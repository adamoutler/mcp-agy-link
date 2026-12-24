"""Fail-closed Landlock LSM, bwrap, and Seatbelt sandboxing for Pathway 1 (send_msg)."""

from __future__ import annotations

import contextlib
import ctypes
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from mcp_agy_link.config import validate_safe_workspace_root

# Linux syscall numbers (identical on x86_64 and aarch64)
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38
_O_PATH = getattr(os, "O_PATH", 0x200000)

# Landlock FS access flags
_FS_EXECUTE = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_READ_FILE = 1 << 2
_FS_READ_DIR = 1 << 3
_FS_REMOVE_DIR = 1 << 4
_FS_REMOVE_FILE = 1 << 5
_FS_MAKE_CHAR = 1 << 6
_FS_MAKE_DIR = 1 << 7
_FS_MAKE_REG = 1 << 8
_FS_MAKE_SOCK = 1 << 9
_FS_MAKE_FIFO = 1 << 10
_FS_MAKE_BLOCK = 1 << 11
_FS_MAKE_SYM = 1 << 12
_FS_REFER = 1 << 13
_FS_TRUNCATE = 1 << 14
_FS_IOCTL_DEV = 1 << 15

_READ_EXEC_DIR = _FS_EXECUTE | _FS_READ_FILE | _FS_READ_DIR
_READ_EXEC_FILE = _FS_EXECUTE | _FS_READ_FILE
_WRITE_DIR = (
    _FS_WRITE_FILE
    | _FS_REMOVE_DIR
    | _FS_REMOVE_FILE
    | _FS_MAKE_CHAR
    | _FS_MAKE_DIR
    | _FS_MAKE_REG
    | _FS_MAKE_SOCK
    | _FS_MAKE_FIFO
    | _FS_MAKE_BLOCK
    | _FS_MAKE_SYM
    | _FS_REFER
    | _FS_TRUNCATE
)
_WRITE_FILE = _FS_WRITE_FILE | _FS_TRUNCATE

_AGY_WRITABLE_SUBDIRS: tuple[str, ...] = (
    "conversations",
    "brain",
    "annotations",
    "presence",
    "cache",
    "crashes",
    "implicit",
    "log",
    "media_cas",
    "scratch",
    "chapter_titles",
    "updater",
)

_BWRAP_APPARMOR_REMEDIATION = (
    "bwrap userns blocked or missing. Install/configure /etc/apparmor.d/bwrap:\n"
    "  abi <abi/4.0>,\n"
    "  include <tunables/global>\n"
    "  profile bwrap /usr/bin/bwrap flags=(unconfined) {\n"
    "    userns,\n"
    "    include if exists <local/bwrap>\n"
    "  }\n"
    "Then run: sudo apparmor_parser -r /etc/apparmor.d/bwrap"
)


class SandboxError(RuntimeError):
    """Raised when a fail-closed sandbox prerequisite or enforcement step fails."""


@dataclass(frozen=True, slots=True)
class SandboxSpec:
    """Declarative filesystem and network allowlist for a sandboxed child process."""

    workspace_root: Path
    read_paths: tuple[Path, ...]
    write_paths: tuple[Path, ...]
    allow_network: bool = False
    overlay_dir: Path | None = None


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


def _handled_fs_mask_for_abi(abi: int) -> int:
    """Clamp handled_access_fs bits to those supported by the running kernel ABI."""
    mask = (1 << 13) - 1  # ABI 1: bits 0..12
    if abi >= 2:
        mask |= _FS_REFER
    if abi >= 3:
        mask |= _FS_TRUNCATE
    if abi >= 5:
        mask |= _FS_IOCTL_DEV
    return mask


def probe_landlock() -> int:
    """Return the active Linux Landlock ABI version, or 0 if unsupported."""
    if sys.platform != "linux":
        return 0
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        with contextlib.suppress(AttributeError):
            libc.syscall.restype = ctypes.c_long
        abi = int(
            libc.syscall(
                _SYS_LANDLOCK_CREATE_RULESET,
                None,
                ctypes.c_size_t(0),
                ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION),
            )
        )
    except OSError:
        return 0
    return abi if abi >= 1 else 0


def probe_bwrap() -> tuple[bool, str]:
    """Probe bubblewrap user-namespace execution and return (ok, detail)."""
    bwrap_bin = shutil.which("bwrap") or "/usr/bin/bwrap"
    try:
        proc = subprocess.run(  # noqa: S603
            [bwrap_bin, "--ro-bind", "/", "/", "/bin/true"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except FileNotFoundError:
        return False, _BWRAP_APPARMOR_REMEDIATION
    except subprocess.TimeoutExpired:
        return False, "bwrap probe timed out after 5s"

    if proc.returncode == 0:
        return True, "bwrap userns available"

    stderr = (proc.stderr or "").strip()
    if any(tok in stderr.lower() for tok in ("eacces", "permission denied", "uid map", "userns")):
        return False, f"{stderr}\n{_BWRAP_APPARMOR_REMEDIATION}"
    return False, stderr or f"bwrap exited with status {proc.returncode}"


def build_seatbelt_profile(spec: SandboxSpec) -> str:
    """Generate a macOS sandbox-exec (SBPL) profile from a SandboxSpec."""
    lines: list[str] = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec)",
        "(allow process-fork)",
        "(allow sysctl-read)",
    ]
    if spec.allow_network:
        lines.append("(allow network*)")
    else:
        lines.append("(deny network*)")

    for path in spec.read_paths:
        escaped = str(path).replace('"', '\\"')
        lines.append(f'(allow file-read* (subpath "{escaped}"))')
    for path in spec.write_paths:
        escaped = str(path).replace('"', '\\"')
        lines.append(f'(allow file-read* file-write* (subpath "{escaped}"))')
    return "\n".join(lines) + "\n"


def build_bwrap_argv(spec: SandboxSpec, inner_cmd: Sequence[str]) -> list[str]:
    """Build a bubblewrap command line with kernel-enforced ``--die-with-parent`` teardown."""
    argv: list[str] = ["bwrap", "--die-with-parent", "--proc", "/proc", "--dev", "/dev"]
    if not spec.allow_network:
        argv.append("--unshare-net")
    seen_ro: set[Path] = set()
    for path in spec.read_paths:
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            continue
        if resolved in seen_ro:
            continue
        seen_ro.add(resolved)
        argv.extend(["--ro-bind", str(resolved), str(resolved)])
    seen_rw: set[Path] = set()
    for path in spec.write_paths:
        if path.is_symlink():
            raise SandboxError(f"Refusing symlinked write_path: {path}")
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            continue
        if resolved in seen_rw:
            continue
        seen_rw.add(resolved)
        argv.extend(["--bind", str(resolved), str(resolved)])
    argv.append("--")
    argv.extend(inner_cmd)
    return argv


def build_default_sandbox_spec(
    workspace_root: Path,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
    overlay_dir: Path | None = None,
    extra_read_paths: tuple[Path, ...] = (),
    extra_write_paths: tuple[Path, ...] = (),
) -> SandboxSpec:
    """Build the fail-closed Pathway 1 additive allowlist omitting credential vaults."""
    home = home_dir if home_dir is not None else Path.home()
    try:
        validated_ws = validate_safe_workspace_root(
            workspace_root,
            home_dir=home,
            state_dir=state_dir,
        )
    except ValueError as exc:
        raise SandboxError(str(exc)) from exc
    workspace_root = validated_ws
    cache = (
        cache_dir
        if cache_dir is not None
        else Path(os.environ.get("XDG_CACHE_HOME", home / ".cache"))
    )
    _ = state_dir  # Explicitly excluded from read/write allowlists.

    gemini_dir = home / ".gemini"
    agy_cli_dir = gemini_dir / "antigravity-cli"

    expanded_extra_reads: list[Path] = []
    for extra in extra_read_paths:
        expanded_extra_reads.append(extra)
        with contextlib.suppress(OSError):
            resolved_extra = extra.resolve(strict=True)
            expanded_extra_reads.append(resolved_extra)

    read_candidates: list[Path] = [
        workspace_root,
        home / ".local" / "bin",
        gemini_dir / "GEMINI.md",
        gemini_dir / "config",
        gemini_dir / "skills",
        gemini_dir / "agents",
        gemini_dir / "installation_id",
        gemini_dir / "projects.json",
        agy_cli_dir / "builtin",
        agy_cli_dir / "skills",
        agy_cli_dir / "installation_id",
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path("/usr"),
        Path("/bin"),
        Path("/lib"),
        Path("/lib64"),
        Path("/opt"),
        Path("/proc"),
        Path("/sys"),
        Path("/etc/resolv.conf"),
        Path("/etc/hosts"),
        Path("/etc/nsswitch.conf"),
        Path("/etc/localtime"),
        Path("/etc/ssl"),
        Path("/etc/ca-certificates"),
        Path("/etc/ld.so.cache"),
        Path("/etc/passwd"),
        Path("/etc/group"),
        *expanded_extra_reads,
    ]
    if overlay_dir is not None:
        read_candidates.append(overlay_dir)

    # Note on antigravity-oauth-token: Landlock permits the `agy` binary itself
    # to access `antigravity-oauth-token` (required for `agy acp` auth refresh),
    # while AGYLINK-6 `settings.json` + `PreToolUse` `hook_guard.py` block the
    # LLM agent's `read_file` tool from reading it. `agy_cli_dir / "daemon"` and
    # `$HOME` secret vaults (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.password-store`,
    # `~/.kube`, `~/.docker`, `state_dir`) remain completely excluded.
    write_candidates: list[Path] = [
        *(agy_cli_dir / sub for sub in _AGY_WRITABLE_SUBDIRS),
        agy_cli_dir / "antigravity-oauth-token",
        agy_cli_dir / "antigravity_state.pbtxt",
        agy_cli_dir / "agyhub_summaries_proto.pb",
        agy_cli_dir / "last_check.timestamp",
        agy_cli_dir / "conversation_summaries.db",
        agy_cli_dir / "conversation_summaries.db-wal",
        agy_cli_dir / "conversation_summaries.db-shm",
        agy_cli_dir / "conversation_summaries.db-journal",
        cache / "mcp-agy-link" / "acp-logs",
        Path(tempfile.gettempdir()),
        Path("/dev/null"),
        Path("/dev/urandom"),
        *extra_write_paths,
    ]
    if overlay_dir is not None:
        write_candidates.append(overlay_dir / "cache")

    # NOTE: allow_network=False is enforced at the OS network-namespace level only by
    # Bubblewrap (--unshare-net). Linux Landlock enforces filesystem-only isolation here
    # because `agy acp` requires outbound HTTPS to Google Antigravity APIs; agent-level
    # network tools (curl/wget/ssh/nc) are blocked by PreToolUse hook_guard.py.
    return SandboxSpec(
        workspace_root=workspace_root,
        read_paths=tuple(read_candidates),
        write_paths=tuple(write_candidates),
        allow_network=False,
        overlay_dir=overlay_dir,
    )


def _touch_secure_nofollow(path: Path) -> bool:
    """Atomically pre-create a 0o600 regular file with O_NOFOLLOW; return True if regular."""
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        os.fchmod(fd, 0o600)
        return True
    finally:
        os.close(fd)


def _prepare_pre_landlock_write_targets(
    write_paths: tuple[Path, ...],
    *,
    init_sqlite_wal: bool,
) -> None:
    """Pre-create expected writable runtime subdirs and 0o600 SQLite WAL targets.

    When called from the parent process before ``fork()`` (``init_sqlite_wal=True``),
    initializes missing ``.db`` files into WAL mode after atomic ``O_NOFOLLOW`` ``0o600``
    creation. Inside a forked ``preexec_fn`` child (``init_sqlite_wal=False``), executes
    only direct ``os.mkdir`` / ``os.open`` syscalls without touching ``sqlite3.connect``.
    """
    for path in write_paths:
        if path.is_symlink() or path.exists():
            continue
        name = path.name
        parent = path.parent
        if parent.is_symlink():
            continue
        if name in (*_AGY_WRITABLE_SUBDIRS, "acp-logs"):
            if name == "acp-logs" or parent.is_dir():
                with contextlib.suppress(OSError):
                    path.mkdir(parents=True, exist_ok=True)
        elif name.endswith(".db") and parent.is_dir():
            if _touch_secure_nofollow(path) and init_sqlite_wal:
                with contextlib.suppress(OSError, sqlite3.Error):
                    conn = sqlite3.connect(path)
                    conn.execute("PRAGMA journal_mode=WAL;")
                    conn.close()
        elif (
            name.endswith(".db-wal") or name.endswith(".db-shm") or name.endswith(".db-journal")
        ) and parent.is_dir():
            _touch_secure_nofollow(path)


def prepare_sandbox_write_targets(spec: SandboxSpec) -> None:
    """Parent-safe pre-fork preparation of writable dirs and 0o600 SQLite WAL files."""
    _prepare_pre_landlock_write_targets(spec.write_paths, init_sqlite_wal=True)


def _add_path_rule(libc: ctypes.CDLL, ruleset_fd: int, path: Path, access_mask: int) -> None:
    """Open path with O_PATH|O_CLOEXEC|O_NOFOLLOW and attach a Landlock path_beneath rule."""
    try:
        fd = os.open(path, _O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    try:
        attr = _LandlockPathBeneathAttr(
            allowed_access=ctypes.c_uint64(access_mask),
            parent_fd=ctypes.c_int32(fd),
        )
        rc = int(
            libc.syscall(
                _SYS_LANDLOCK_ADD_RULE,
                ctypes.c_int(ruleset_fd),
                ctypes.c_int(_LANDLOCK_RULE_PATH_BENEATH),
                ctypes.byref(attr),
                ctypes.c_uint32(0),
            )
        )
        if rc != 0:
            err = ctypes.get_errno()
            raise SandboxError(f"landlock_add_rule failed for {path}: errno={err}")
    finally:
        os.close(fd)


def apply_landlock_in_child(spec: SandboxSpec) -> None:
    """Enforce Landlock LSM ruleset on the current process; fail closed if unsupported."""
    abi = probe_landlock()
    if abi < 1:
        raise SandboxError("Landlock LSM is unavailable on this host (ABI < 1)")

    _prepare_pre_landlock_write_targets(spec.write_paths, init_sqlite_wal=False)

    handled_fs = _handled_fs_mask_for_abi(abi)
    libc = ctypes.CDLL(None, use_errno=True)
    with contextlib.suppress(AttributeError):
        libc.syscall.restype = ctypes.c_long

    ruleset_attr = _LandlockRulesetAttr(handled_access_fs=ctypes.c_uint64(handled_fs))
    ruleset_fd = int(
        libc.syscall(
            _SYS_LANDLOCK_CREATE_RULESET,
            ctypes.byref(ruleset_attr),
            ctypes.c_size_t(ctypes.sizeof(ruleset_attr)),
            ctypes.c_uint32(0),
        )
    )
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise SandboxError(f"landlock_create_ruleset failed: errno={err}")

    try:
        seen_read: set[Path] = set()
        for path in spec.read_paths:
            try:
                resolved = path.resolve(strict=True)
            except OSError:
                continue
            if resolved in seen_read:
                continue
            seen_read.add(resolved)
            mask = (_READ_EXEC_DIR if resolved.is_dir() else _READ_EXEC_FILE) & handled_fs
            _add_path_rule(libc, ruleset_fd, resolved, mask)

        seen_write: set[Path] = set()
        for path in spec.write_paths:
            if path.is_symlink():
                raise SandboxError(f"Refusing symlinked write_path: {path}")
            try:
                resolved = path.resolve(strict=True)
            except OSError:
                continue
            if resolved in seen_write:
                continue
            seen_write.add(resolved)
            st_mode = resolved.stat().st_mode
            if stat.S_ISDIR(st_mode):
                mask = (_READ_EXEC_DIR | _WRITE_DIR) & handled_fs
            elif stat.S_ISCHR(st_mode):
                mask = (_READ_EXEC_FILE | _WRITE_FILE | _FS_IOCTL_DEV) & handled_fs
            else:
                mask = (_READ_EXEC_FILE | _WRITE_FILE) & handled_fs
            _add_path_rule(libc, ruleset_fd, resolved, mask)

        if int(libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) != 0:
            err = ctypes.get_errno()
            raise SandboxError(f"prctl(PR_SET_NO_NEW_PRIVS) failed: errno={err}")

        if (
            int(
                libc.syscall(
                    _SYS_LANDLOCK_RESTRICT_SELF,
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_uint32(0),
                )
            )
            != 0
        ):
            err = ctypes.get_errno()
            raise SandboxError(f"landlock_restrict_self failed: errno={err}")
    finally:
        os.close(ruleset_fd)
