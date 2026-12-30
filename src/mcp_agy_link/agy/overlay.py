"""Ephemeral Antigravity CLI overlay staging and child environment sanitization."""

from __future__ import annotations

import contextlib
import functools
import json
import logging
import os
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType

from mcp_agy_link.agy.sandbox import (
    _ensure_secure_dir_nofollow,
    _has_symlink_ancestor,
    _paths_overlap,
    _protected_vault_sets,
    state_dir_candidates,
)
from mcp_agy_link.models import Pathway

_logger = logging.getLogger(__name__)

_LOW_DENY_RULES: tuple[str, ...] = (
    "read_file(/home/*/.gemini/**)",
    "read_file(/Users/*/.gemini/**)",
    "read_file(**/.gemini/**)",
    "read_file(**/.ssh/**)",
    "read_file(**/.aws/**)",
    "read_file(**/.gnupg/**)",
    "read_file(**/.password-store/**)",
    "read_file(**/.kube/**)",
    "read_file(**/.docker/**)",
    "read_file(**/.config/gcloud/**)",
    "read_file(**/.config/gh/**)",
    "read_file(**/.netrc)",
    "read_file(**/.git-credentials)",
    "read_file(**/.npmrc)",
    "read_file(**/.pypirc)",
    "read_file(**/*credentials*.json)",
    "read_file(**/.*_history)",
    "read_file(**/CREDENTIALS*)",
    "read_file(**/*_key)",
    "read_file(**/.env*)",
    "read_file(**/*.pem)",
    "read_file(**/*.key)",
    "unsandboxed(*)",
    "write_file(*)",
    "edit_file(*)",
)

_ALLOWED_LOW_ENV_VARS: frozenset[str] = frozenset(
    {
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "COLORTERM",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LC_MESSAGES",
        "TZ",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "no_proxy",
    }
)

# Pathway 2 (yolo) builds the child environment from an explicit ALLOWLIST. Anything not
# listed here (cloud credentials, API keys, loader and interpreter hooks, ...) never reaches
# the unsandboxed ``agy acp`` child. Operators can extend it with the comma-separated
# ``MCP_AGY_YOLO_ENV_PASSTHROUGH`` variable; the always-blocked set below still wins.
_YOLO_ALLOWED_ENV: frozenset[str] = frozenset(
    {
        *_ALLOWED_LOW_ENV_VARS,
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "SSH_AUTH_SOCK",
        "TMPDIR",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
        "NODE_EXTRA_CA_CERTS",
        "ALL_PROXY",
        "all_proxy",
    }
)
_POSIX_LOCALE_ENV_VARS: frozenset[str] = frozenset(
    {
        "LC_ALL",
        "LC_COLLATE",
        "LC_CTYPE",
        "LC_MESSAGES",
        "LC_MONETARY",
        "LC_NUMERIC",
        "LC_TIME",
        "LC_ADDRESS",
        "LC_IDENTIFICATION",
        "LC_MEASUREMENT",
        "LC_NAME",
        "LC_PAPER",
        "LC_TELEPHONE",
    }
)
_YOLO_BLOCKED_EXACT_ENV: frozenset[str] = frozenset(
    {
        "XDG_STATE_HOME",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PROMPT_COMMAND",
        "GCONV_PATH",
        "LOCPATH",
        "NLSPATH",
        "PYTEST_CURRENT_TEST",
        "HMAC_KEY",
        "WEBHOOK_SECRET",
        "OAUTH_SECRET",
        "CLIENT_SECRET",
    }
)
_YOLO_BLOCKED_PREFIXES: tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "PYTHON",
    "MCP_AGY_",
    "RUNNERD_",
    "BRIDGE_",
    "FAKE_AGY_",
)
_YOLO_BLOCKED_SUFFIXES: tuple[str, ...] = (
    "_HMAC_KEY",
    "_WEBHOOK_SECRET",
    "_OAUTH_SECRET",
    "_CLIENT_SECRET",
)
_YOLO_PASSTHROUGH_VAR = "MCP_AGY_YOLO_ENV_PASSTHROUGH"
_FAKE_AGY_TEST_VAR = "MCP_AGY_TEST_ALLOW_FAKE_AGY"
_MIN_GIT_VERSION: tuple[int, int] = (2, 32)
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"


def fake_agy_test_hooks_enabled() -> bool:
    """Return True only when the test harness explicitly opted into ``FAKE_AGY_*`` passthrough.

    The opt-in is ``MCP_AGY_TEST_ALLOW_FAKE_AGY=1`` in the *daemon's own* environment (set by
    ``tests/conftest.py``). It is never derived from ``PYTEST_CURRENT_TEST`` and can never be
    set through any MCP tool argument.
    """
    return os.environ.get(_FAKE_AGY_TEST_VAR) == "1"


def _is_within_path(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _ancestor_chain_trusted(real_entry: str, euid: int) -> bool:
    """Every component from ``/`` to *real_entry* must be root/euid-owned and not writable.

    Group- and world-writable ancestors (``0o022``) are rejected unconditionally unless sticky.
    """
    cur = Path(real_entry)
    for node in (cur, *cur.parents):
        try:
            st = os.lstat(node)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_uid not in (0, euid):
            return False
        sticky = bool(st.st_mode & stat.S_ISVTX)
        if (st.st_mode & 0o022) != 0 and not sticky:
            return False
    return True


def _sanitize_path_env(raw_path: str | None, *, workspace_root: Path | None = None) -> str:
    """Keep only canonical non-symlink PATH dirs whose full ancestor chain is sealed."""
    if not raw_path:
        return _DEFAULT_PATH
    euid = os.geteuid()
    real_ws = Path(os.path.realpath(workspace_root)) if workspace_root is not None else None
    forbidden_tmp = (
        Path("/tmp"),  # noqa: S108
        Path("/var/tmp"),  # noqa: S108
        Path("/private/tmp"),
        Path("/private/var/tmp"),
    )
    safe_entries: list[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry or not os.path.isabs(entry) or entry == ".":
            continue
        try:
            st = os.lstat(entry)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            continue
        if st.st_uid not in (0, euid):
            continue
        if (st.st_mode & 0o022) != 0:
            continue
        if not _ancestor_chain_trusted(entry, euid):
            continue
        real_entry = Path(os.path.realpath(entry))
        if any(_is_within_path(real_entry, tmp_p) for tmp_p in forbidden_tmp):
            continue
        if real_ws is not None and _paths_overlap(real_entry, real_ws):
            continue
        if not _ancestor_chain_trusted(str(real_entry), euid):
            continue
        real_str = str(real_entry)
        if real_str not in safe_entries:
            safe_entries.append(real_str)
    return os.pathsep.join(safe_entries) if safe_entries else _DEFAULT_PATH


@functools.lru_cache(maxsize=8)
def _git_version_at(git_path: str) -> tuple[int, int] | None:
    try:
        proc = subprocess.run(  # noqa: S603
            [git_path, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env={"PATH": _DEFAULT_PATH, "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    parts = proc.stdout.strip().split()
    if len(parts) < 3 or parts[0] != "git":
        return None
    nums = parts[2].split(".")
    try:
        return int(nums[0]), int(nums[1])
    except (ValueError, IndexError):
        return None


def ensure_git_supported(*, workspace_root: Path | None = None) -> None:
    """Fail closed if the ``git`` on the sanitized PATH is older than 2.32.

    Pathway 1 relies on ``GIT_CONFIG_COUNT``/``GIT_CONFIG_KEY_*`` (2.31+) and
    ``safe.bareRepository`` (2.38 honored, ignored safely earlier). A missing git binary is
    accepted (nothing to exploit); an unparseable or too-old version is not.
    """
    sanitized_path = _sanitize_path_env(os.environ.get("PATH"), workspace_root=workspace_root)
    git_path = shutil.which("git", path=sanitized_path)
    if git_path is None:
        return
    version = _git_version_at(os.path.realpath(git_path))
    if version is None or version < _MIN_GIT_VERSION:
        raise PermissionError(
            f"git >= {_MIN_GIT_VERSION[0]}.{_MIN_GIT_VERSION[1]} is required for Pathway 1 "
            f"(found {version if version is not None else 'unknown'})."
        )


def _default_hook_guard_executable() -> str:
    """Resolve the exact isolated interpreter/entrypoint prefix for ``hook-guard``."""
    sibling = Path(sys.executable).with_name("mcp-agy-link")
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return shlex.quote(str(sibling))
    return f"{shlex.quote(sys.executable)} -I -P -E -s -m mcp_agy_link"


@dataclass(frozen=True)
class OverlayContext:
    """Staged Antigravity CLI overlay configuration and lifecycle handle.

    Contract:
    - Never emits ``--gemini-dir`` or ``--app-data-dir`` flags.
    - Context manager exit always invokes ``cleanup()`` idempotently.
    """

    pathway: Pathway
    agy_flags: tuple[str, ...]
    overlay_dir: Path | None
    cleanup: Callable[[], None]

    def __enter__(self) -> OverlayContext:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.cleanup()


_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_FORBIDDEN_OVERLAY_EXEC_ROOTS: tuple[Path, ...] = (
    Path("/opt"),
    Path("/usr"),
    Path("/bin"),
    Path("/lib"),
    Path("/lib64"),
)


def _open_verified_parent_fd(parent: Path, euid: int) -> int:
    """Walk from ``/`` to *parent* with ``O_DIRECTORY|O_NOFOLLOW`` and return the open parent FD."""
    parts = parent.parts
    if not parts or parts[0] != "/":
        raise PermissionError(f"app_data_dir parent must be absolute: {parent}")
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    cur_fd = os.open("/", dir_flags)
    try:
        for seg in parts[1:]:
            next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            try:
                st = os.fstat(next_fd)
                trusted = (
                    stat.S_ISDIR(st.st_mode)
                    and st.st_uid in (0, euid)
                    and (bool(st.st_mode & stat.S_ISVTX) or (st.st_mode & 0o022) == 0)
                )
            except BaseException:
                os.close(next_fd)
                raise
            if not trusted:
                os.close(next_fd)
                raise PermissionError(f"Untrusted ancestor along app_data_dir: {parent}")
            os.close(cur_fd)
            cur_fd = next_fd
        ret_fd = cur_fd
        cur_fd = -1
        return ret_fd
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _write_secure_json(
    path: Path | str, payload: Mapping[str, object], *, dir_fd: int | None = None
) -> None:
    """Write JSON atomically with O_EXCL | O_NOFOLLOW and strict 0o600 permissions.

    When *dir_fd* is given, *path* is resolved relative to that directory descriptor so the
    write cannot be redirected by swapping path components after staging.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(path, flags, 0o600, dir_fd=dir_fd)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        os.close(fd)
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def _rmtree_logged(target: Path) -> None:
    """Remove *target*; log (never silently swallow) failures, then retry best-effort."""
    try:
        shutil.rmtree(target)
    except OSError as exc:
        _logger.warning("Overlay cleanup failed for %s: %s", target, exc)
        shutil.rmtree(target, ignore_errors=True)


def stage_overlay(
    pathway: Pathway,
    workspace_root: Path,
    *,
    app_data_dir: Path | None = None,
    hook_command: str | None = None,
    state_dir: Path | None = None,
    home_dir: Path | None = None,
) -> OverlayContext:
    """Stage an ephemeral ``agy`` CLI overlay for *pathway*.

    - ``"low"``: creates ``.mcp-agy-link-low-<hex>`` under *app_data_dir*
      (defaulting to ``~/.gemini/antigravity-cli``), writes ``settings.json``
      and ``hooks.json`` with ``0o600`` permissions (binding ``--workspace``
      and ``--pathway low`` when *hook_command* is ``None``), and emits ONLY
      ``("--cli_dir_name", rel_name)``.
    - ``"yolo"``: emits ``("--dangerously-skip-permissions",)`` with ``overlay_dir=None``
      so native shared history is preserved; ``state_dir`` protection in ``yolo`` relies
      on explicit launch approval and direct ``evaluate_pre_tool_use`` checks (no
      ``hooks.json`` is staged).
    """
    if pathway == "yolo":
        return OverlayContext(
            pathway="yolo",
            agy_flags=("--dangerously-skip-permissions",),
            overlay_dir=None,
            cleanup=lambda: None,
        )
    if pathway != "low":
        raise ValueError(f"Unsupported pathway: {pathway!r}")

    real_workspace = Path(os.path.realpath(workspace_root))
    effective_home = home_dir if home_dir is not None else Path.home()
    real_home = Path(os.path.realpath(effective_home))
    if state_dir is not None:
        real_state = Path(os.path.realpath(state_dir))
    else:
        xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
        if xdg_state and os.path.isabs(xdg_state):
            real_state = Path(os.path.realpath(Path(xdg_state) / "mcp-agy-link"))
        else:
            real_state = Path(os.path.realpath(real_home / ".local" / "state" / "mcp-agy-link"))

    resolved_hook_cmd = (
        hook_command
        if hook_command is not None
        else (
            f"{_default_hook_guard_executable()} hook-guard "
            f"--workspace {shlex.quote(str(real_workspace))} --pathway low "
            f"--state-dir {shlex.quote(str(real_state))} "
            f"--home-dir {shlex.quote(str(real_home))}"
        )
    )

    base_dir = (
        app_data_dir if app_data_dir is not None else real_home / ".gemini" / "antigravity-cli"
    )
    if _has_symlink_ancestor(base_dir):
        raise PermissionError(f"Refusing symlinked app_data_dir: {base_dir}")
    real_base = Path(os.path.realpath(base_dir))
    if not real_base.name or real_base == Path("/"):
        raise PermissionError(f"Refusing root '/' as app_data_dir: {base_dir}")

    state_cands = state_dir_candidates(real_home, real_state)
    if _paths_overlap(real_base, real_workspace) or any(
        _paths_overlap(real_base, st_cand) for st_cand in state_cands
    ):
        raise PermissionError(f"app_data_dir overlaps workspace_root or state_dir: {base_dir}")
    if real_base == real_home or _is_within_path(real_home, real_base):
        raise PermissionError(f"app_data_dir overlaps home_dir: {base_dir}")

    rel_name = f".mcp-agy-link-low-{secrets.token_hex(8)}"
    real_overlay = real_base / rel_name
    read_vaults, write_vaults = _protected_vault_sets(real_home)
    agy_daemon_vault = Path(os.path.realpath(real_home / ".gemini" / "antigravity-cli" / "daemon"))
    for vault in (*read_vaults, *write_vaults):
        if _paths_overlap(real_overlay, vault) or _is_within_path(real_base, vault):
            raise PermissionError(f"app_data_dir overlaps protected vault ({vault}): {base_dir}")
        if vault != agy_daemon_vault and _paths_overlap(real_base, vault):
            raise PermissionError(f"app_data_dir overlaps protected vault ({vault}): {base_dir}")

    exec_roots = (
        *_FORBIDDEN_OVERLAY_EXEC_ROOTS,
        Path(os.path.realpath(sys.prefix)),
        Path(os.path.realpath(sys.base_prefix)),
    )
    if any(_is_within_path(real_base, exec_root) for exec_root in exec_roots):
        raise PermissionError(
            f"app_data_dir resides beneath executable system/runtime root: {base_dir}"
        )

    ensure_git_supported(workspace_root=real_workspace)

    if not _ensure_secure_dir_nofollow(real_base.parent, tighten_leaf=False):
        raise PermissionError(f"Cannot securely prepare app_data_dir parent: {base_dir}")
    euid = os.geteuid()
    overlay_dir = real_overlay
    parent_fd = _open_verified_parent_fd(real_base.parent, euid)
    try:
        with contextlib.suppress(FileExistsError):
            os.mkdir(real_base.name, 0o700, dir_fd=parent_fd)
        base_fd = os.open(
            real_base.name,
            os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
            dir_fd=parent_fd,
        )
    finally:
        os.close(parent_fd)
    try:
        base_st = os.fstat(base_fd)
        if not stat.S_ISDIR(base_st.st_mode):
            raise PermissionError(f"app_data_dir is not a directory: {base_dir}")
        if base_st.st_uid != euid:
            raise PermissionError(f"app_data_dir owned by uid={base_st.st_uid}, expected {euid}")
        if (base_st.st_mode & 0o022) != 0:
            raise PermissionError(f"app_data_dir is group- or world-writable: {base_dir}")
        os.mkdir(rel_name, mode=0o700, dir_fd=base_fd)
        overlay_fd = os.open(
            rel_name,
            os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
            dir_fd=base_fd,
        )
        try:
            os.fchmod(overlay_fd, 0o700)
            os.mkdir("tmp", mode=0o700, dir_fd=overlay_fd)
            settings_payload: dict[str, object] = {
                "allowNonWorkspaceAccess": False,
                "toolPermission": "strict",
                "permissions": {
                    "allow": ["command(git *)"],
                    "deny": list(_LOW_DENY_RULES),
                },
            }
            hooks_payload: dict[str, object] = {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": resolved_hook_cmd,
                                }
                            ],
                        }
                    ]
                }
            }
            _write_secure_json("settings.json", settings_payload, dir_fd=overlay_fd)
            _write_secure_json("hooks.json", hooks_payload, dir_fd=overlay_fd)
        except BaseException:
            _rmtree_logged(overlay_dir)
            raise
        finally:
            os.close(overlay_fd)
    finally:
        os.close(base_fd)

    def _cleanup() -> None:
        if overlay_dir.exists():
            _rmtree_logged(overlay_dir)

    return OverlayContext(
        pathway="low",
        agy_flags=("--cli_dir_name", rel_name),
        overlay_dir=overlay_dir,
        cleanup=_cleanup,
    )


def build_sanitized_child_env(
    base_env: Mapping[str, str] | None = None,
    *,
    pathway: Pathway = "low",
    workspace_root: Path | None = None,
    private_tmp_dir: Path | None = None,
    allow_fake_agy: bool = False,
) -> dict[str, str]:
    """Return a child process environment dictionary for *pathway*."""
    src_env = os.environ if base_env is None else base_env
    if pathway == "yolo":
        passthrough = {
            name.strip()
            for name in src_env.get(_YOLO_PASSTHROUGH_VAR, "").split(",")
            if name.strip()
        }
        yolo_env: dict[str, str] = {}
        for key, val in src_env.items():
            upper = key.upper()
            if allow_fake_agy and key.startswith("FAKE_AGY_"):
                yolo_env[key] = val
                continue
            if (
                key in _YOLO_BLOCKED_EXACT_ENV
                or upper in _YOLO_BLOCKED_EXACT_ENV
                or upper.startswith(_YOLO_BLOCKED_PREFIXES)
                or upper.endswith(_YOLO_BLOCKED_SUFFIXES)
            ):
                continue
            if key in _YOLO_ALLOWED_ENV or key in _POSIX_LOCALE_ENV_VARS or key in passthrough:
                yolo_env[key] = val
        if "PATH" in src_env:
            yolo_env["PATH"] = _sanitize_path_env(
                src_env.get("PATH"), workspace_root=workspace_root
            )
        return yolo_env
    if pathway != "low":
        raise ValueError(f"Unsupported pathway: {pathway!r}")

    env: dict[str, str] = {
        key: val
        for key, val in src_env.items()
        if key in _ALLOWED_LOW_ENV_VARS or (allow_fake_agy and key.startswith("FAKE_AGY_"))
    }
    env["PATH"] = _sanitize_path_env(src_env.get("PATH"), workspace_root=workspace_root)

    if workspace_root is None:
        raise ValueError("workspace_root is required for the low pathway (git ceiling).")

    if private_tmp_dir is not None:
        real_tmp = str(Path(os.path.realpath(private_tmp_dir)))
        env["TMPDIR"] = real_tmp
        env["TEMP"] = real_tmp
        env["TMP"] = real_tmp

    raw_xdg_cache = src_env.get("XDG_CACHE_HOME", "").strip()
    if raw_xdg_cache and os.path.isabs(raw_xdg_cache):
        env["XDG_CACHE_HOME"] = raw_xdg_cache

    ceiling = str(Path(os.path.realpath(workspace_root)).parent)
    env.update(
        {
            "GIT_CEILING_DIRECTORIES": ceiling,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_CONFIG_COUNT": "13",
            "GIT_CONFIG_KEY_0": "core.fsmonitor",
            "GIT_CONFIG_VALUE_0": "false",
            "GIT_CONFIG_KEY_1": "core.hooksPath",
            "GIT_CONFIG_VALUE_1": "/dev/null",
            "GIT_CONFIG_KEY_2": "protocol.allow",
            "GIT_CONFIG_VALUE_2": "never",
            "GIT_CONFIG_KEY_3": "log.showSignature",
            "GIT_CONFIG_VALUE_3": "false",
            "GIT_CONFIG_KEY_4": "submodule.recurse",
            "GIT_CONFIG_VALUE_4": "false",
            "GIT_CONFIG_KEY_5": "status.submoduleSummary",
            "GIT_CONFIG_VALUE_5": "false",
            "GIT_CONFIG_KEY_6": "diff.external",
            "GIT_CONFIG_VALUE_6": "",
            "GIT_CONFIG_KEY_7": "core.pager",
            "GIT_CONFIG_VALUE_7": "cat",
            "GIT_CONFIG_KEY_8": "core.editor",
            "GIT_CONFIG_VALUE_8": "false",
            "GIT_CONFIG_KEY_9": "core.askPass",
            "GIT_CONFIG_VALUE_9": "",
            "GIT_CONFIG_KEY_10": "core.attributesFile",
            "GIT_CONFIG_VALUE_10": "/dev/null",
            "GIT_CONFIG_KEY_11": "core.excludesFile",
            "GIT_CONFIG_VALUE_11": "/dev/null",
            "GIT_CONFIG_KEY_12": "safe.bareRepository",
            "GIT_CONFIG_VALUE_12": "explicit",
        }
    )
    return env
