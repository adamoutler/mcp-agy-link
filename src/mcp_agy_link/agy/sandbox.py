"""Fail-closed Landlock LSM, bwrap, and Seatbelt sandboxing for Pathway 1 (send_msg)."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from mcp_agy_link.config import get_protected_vaults, validate_safe_workspace_root

_logger = logging.getLogger(__name__)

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
    | _FS_MAKE_DIR
    | _FS_MAKE_REG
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

_YAMA_PTRACE_SCOPE_PATH = Path("/proc/sys/kernel/yama/ptrace_scope")


def read_linux_yama_ptrace_scope(
    *,
    scope_path: Path | None = None,
    platform: str | None = None,
) -> int | None:
    """Read Linux ``/proc/sys/kernel/yama/ptrace_scope``, returning None when absent/invalid."""
    active_platform = sys.platform if platform is None else platform
    if active_platform != "linux":
        return None
    target_path = _YAMA_PTRACE_SCOPE_PATH if scope_path is None else scope_path
    try:
        raw = target_path.read_text(encoding="ascii").strip()
    except OSError:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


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
    state_dir: Path | None = None
    home_dir: Path | None = None
    pinned_workspace_id: tuple[int, int] | None = None
    extra_state_dirs: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        """Pin ``workspace_root`` identity at construction when the caller did not."""
        if self.pinned_workspace_id is None:
            try:
                st = os.lstat(self.workspace_root)
            except OSError:
                return
            object.__setattr__(self, "pinned_workspace_id", (st.st_dev, st.st_ino))


@dataclass(frozen=True, slots=True)
class YoloStateExclusionSpec:
    """OS-level Landlock/bwrap/Seatbelt state_dir exclusion spec for Pathway 2 (yolo)."""

    state_dir: Path
    ancestor_read_dirs: tuple[Path, ...]
    sibling_rwx_paths: tuple[Path, ...]
    excluded_dirs: tuple[Path, ...] = ()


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


_TRUSTED_BWRAP_DIRS: frozenset[str] = frozenset(
    {"/usr/bin", "/bin", "/usr/local/bin", "/run/current-system/sw/bin"}
)


def _bwrap_candidate_is_trusted(candidate: str) -> str | None:
    """Canonicalize *candidate* and return it only if it is a root-owned trusted binary."""
    real = os.path.realpath(candidate)
    if str(Path(real).parent) not in _TRUSTED_BWRAP_DIRS:
        return None
    try:
        st = os.stat(real)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022) != 0:
        return None
    if not os.access(real, os.X_OK):
        return None
    return real


def _resolve_bwrap_binary() -> str | None:
    """Resolve ``bwrap`` from trusted system directories (root-owned, not group/world-writable)."""
    which_bwrap = shutil.which("bwrap")
    if which_bwrap:
        trusted = _bwrap_candidate_is_trusted(which_bwrap)
        if trusted is not None:
            return trusted
    for trusted_dir in ("/usr/bin", "/bin"):
        trusted = _bwrap_candidate_is_trusted(os.path.join(trusted_dir, "bwrap"))
        if trusted is not None:
            return trusted
    return None


def _has_symlink_ancestor(path: Path) -> bool:
    """Return True if *path* has ``..``/NUL or any existing ancestor up to ``/`` is a symlink."""
    raw_str = str(path)
    if "\x00" in raw_str or ".." in path.parts:
        return True
    anchored = path if path.is_absolute() else Path(os.getcwd()) / path
    if ".." in anchored.parts or not anchored.parts or anchored.parts[0] != "/":
        return True

    cur = Path("/")
    parts = anchored.parts[1:]
    last_idx = len(parts) - 1
    for idx, seg in enumerate(parts):
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
        if idx < last_idx and not stat.S_ISDIR(st.st_mode):
            return True
    return False


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _paths_overlap(a: Path, b: Path) -> bool:
    return _is_within(a, b) or _is_within(b, a)


def probe_bwrap() -> tuple[bool, str]:
    """Probe bubblewrap user-namespace execution and return (ok, detail)."""
    bwrap_bin = _resolve_bwrap_binary()
    if bwrap_bin is None:
        return False, _BWRAP_APPARMOR_REMEDIATION
    try:
        proc = subprocess.run(  # noqa: S603
            [
                bwrap_bin,
                "--die-with-parent",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-cgroup",
                "--new-session",
                "--unshare-net",
                "--clearenv",
                "--ro-bind",
                "/",
                "/",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "/bin/true",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except FileNotFoundError:
        return False, _BWRAP_APPARMOR_REMEDIATION
    except PermissionError as exc:
        return False, f"{exc}\n{_BWRAP_APPARMOR_REMEDIATION}"
    except OSError as exc:
        return False, f"bwrap probe failed: {exc}"
    except subprocess.TimeoutExpired:
        return False, "bwrap probe timed out after 5s"

    if proc.returncode == 0:
        return True, "bwrap userns available"

    stderr = (proc.stderr or "").strip()
    if any(tok in stderr.lower() for tok in ("eacces", "permission denied", "uid map", "userns")):
        return False, f"{stderr}\n{_BWRAP_APPARMOR_REMEDIATION}"
    return False, stderr or f"bwrap exited with status {proc.returncode}"


def _escape_seatbelt_path(path: Path, *, check_symlink: bool) -> str:
    raw = str(path)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise SandboxError(f"Control characters are not allowed in Seatbelt path: {raw!r}")
    if check_symlink and _has_symlink_ancestor(path):
        raise SandboxError(f"Refusing symlinked write_path: {path}")
    return raw.replace("\\", "\\\\").replace('"', '\\"')


def _seatbelt_rule_op_lstat(path: Path, *, check_symlink: bool) -> str:
    """Select ``literal`` vs ``subpath`` via one ``os.lstat()`` call (fail-closed on symlinks)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "subpath"
    except OSError as exc:
        raise SandboxError(f"Cannot lstat Seatbelt path {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        if check_symlink:
            raise SandboxError(f"Refusing symlinked write_path: {path}")
        try:
            target_st = os.stat(path)
        except OSError:
            return "subpath"
        return "subpath" if stat.S_ISDIR(target_st.st_mode) else "literal"
    return "subpath" if stat.S_ISDIR(st.st_mode) else "literal"


def build_seatbelt_profile(spec: SandboxSpec) -> str:
    """Generate a macOS sandbox-exec (SBPL) profile from a pinned SandboxSpec."""
    _verify_pinned_workspace(spec, require_pin=True)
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
        escaped = _escape_seatbelt_path(path, check_symlink=False)
        _assert_safe_resolved_read(Path(os.path.realpath(path)), spec)
        rule_op = _seatbelt_rule_op_lstat(path, check_symlink=False)
        lines.append(f'(allow file-read* ({rule_op} "{escaped}"))')
    for path in spec.write_paths:
        escaped = _escape_seatbelt_path(path, check_symlink=True)
        _assert_safe_resolved_write(Path(os.path.realpath(path)), spec)
        rule_op = _seatbelt_rule_op_lstat(path, check_symlink=True)
        lines.append(f'(allow file-read* file-write* ({rule_op} "{escaped}"))')
    return "\n".join(lines) + "\n"


def _protected_vault_sets(home: Path) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    """Return ``(read_vaults, write_vaults)`` aligned with ``config.py``."""
    real_home = Path(os.path.realpath(home))
    config_vaults = get_protected_vaults(real_home)
    gemini_root = real_home / ".gemini"
    filtered = [Path(os.path.realpath(v)) for v in config_vaults if v != gemini_root]
    common_vaults: tuple[Path, ...] = tuple(
        dict.fromkeys(
            [
                real_home / ".gemini" / "antigravity-cli" / "daemon",
                *config_vaults,
                *filtered,
            ]
        )
    )
    # Exclude ~/.gemini root from read_vaults because specific safe subpaths
    # (GEMINI.md, config, skills, agents) are explicitly allowlisted as read_paths.
    read_vaults: tuple[Path, ...] = tuple(
        v for v in common_vaults if v not in (gemini_root, Path(os.path.realpath(gemini_root)))
    )
    raw_write_only: tuple[Path, ...] = (
        real_home / ".bashrc",
        real_home / ".bash_profile",
        real_home / ".bash_login",
        real_home / ".profile",
        real_home / ".zshrc",
        real_home / ".zprofile",
        real_home / ".zshenv",
        real_home / ".gitconfig",
        real_home / ".local" / "bin",
        real_home / ".gemini" / "config",
        real_home / ".gemini" / "GEMINI.md",
        real_home / ".gemini" / "skills",
        real_home / ".gemini" / "agents",
        real_home / ".config" / "autostart",
        real_home / ".config" / "systemd",
    )
    write_only_vaults: tuple[Path, ...] = tuple(
        dict.fromkeys([*raw_write_only, *(Path(os.path.realpath(v)) for v in raw_write_only)])
    )
    return read_vaults, tuple(dict.fromkeys([*read_vaults, *write_only_vaults]))


def _state_dir_candidates(
    home: Path, state_dir: Path | None, extra: Sequence[Path] = ()
) -> tuple[Path, ...]:
    """Return all active and default ``state_dir`` candidates to protect."""
    real_home = Path(os.path.realpath(home))
    cands: list[Path] = []
    if state_dir is not None:
        cands.append(Path(os.path.realpath(state_dir)))
    cands.extend(Path(os.path.realpath(e)) for e in extra)
    cands.append(Path(os.path.realpath(real_home / ".local" / "state" / "mcp-agy-link")))
    raw_xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if raw_xdg_state and os.path.isabs(raw_xdg_state):
        cands.append(Path(os.path.realpath(Path(raw_xdg_state) / "mcp-agy-link")))
    return tuple(dict.fromkeys(cands))


def state_dir_candidates(
    home: Path, state_dir: Path | None, extra: Sequence[Path] = ()
) -> tuple[Path, ...]:
    """Public alias of ``_state_dir_candidates``: every state_dir location the sandbox hides.

    Callers that launch a trampoline MUST evaluate this in the *daemon* process (where the
    original ``XDG_STATE_HOME`` is still set) and pass the result through the trampoline.
    """
    return _state_dir_candidates(home, state_dir, extra)


def _open_nofollow_chain(path: Path) -> int:
    """Open *path* as ``O_PATH`` walking every component with ``O_NOFOLLOW`` (race-free)."""
    parts = path.parts
    cur = os.open("/", _O_PATH | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0))
    try:
        for seg in parts[1:-1]:
            nxt = os.open(
                seg,
                _O_PATH | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW,
                dir_fd=cur,
            )
            os.close(cur)
            cur = nxt
        return os.open(parts[-1], _O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=cur)
    finally:
        if cur != -1:
            os.close(cur)


def _open_checked_path_fd(
    path: Path, *, check_symlink: bool
) -> tuple[int, Path, tuple[int, int]] | None:
    """Open *path* with ``O_PATH|O_CLOEXEC`` (+``O_NOFOLLOW`` when *check_symlink*)."""
    if check_symlink and _has_symlink_ancestor(path):
        raise SandboxError(f"Refusing symlinked write_path: {path}")
    try:
        if check_symlink and path.is_absolute() and len(path.parts) > 1:
            fd = _open_nofollow_chain(path)
        else:
            fd = os.open(
                path,
                _O_PATH | os.O_CLOEXEC | (os.O_NOFOLLOW if check_symlink else 0),
            )
    except OSError:
        if check_symlink and _has_symlink_ancestor(path):
            raise SandboxError(f"Refusing symlinked write_path: {path}") from None
        return None
    try:
        st_f = os.fstat(fd)
        if check_symlink and stat.S_ISLNK(st_f.st_mode):
            raise SandboxError(f"Refusing symlinked write_path: {path}")
        resolved = Path(os.path.realpath(path))
        if check_symlink:
            st_l = os.lstat(resolved)
            if (st_l.st_dev, st_l.st_ino) != (st_f.st_dev, st_f.st_ino):
                raise SandboxError(f"Path identity changed during open (TOCTOU): {path}")
        return fd, resolved, (st_f.st_dev, st_f.st_ino)
    except Exception:
        os.close(fd)
        raise


def _resolve_checked_path(path: Path, *, check_symlink: bool) -> Path | None:
    """Resolve *path* using ``O_PATH|O_NOFOLLOW`` on the leaf and ancestor checks."""
    opened = _open_checked_path_fd(path, check_symlink=check_symlink)
    if opened is None:
        return None
    fd, resolved, _dev_ino = opened
    os.close(fd)
    return resolved


def _verify_pinned_workspace(spec: SandboxSpec, *, require_pin: bool = False) -> None:
    """Verify ``spec.workspace_root`` has no symlinks and matches ``(st_dev, st_ino)``.

    With *require_pin* (used by every enforcement entry point) a missing
    ``pinned_workspace_id`` is a hard failure rather than a silently skipped check.
    """
    if _has_symlink_ancestor(spec.workspace_root):
        raise SandboxError(f"Refusing symlinked workspace_root: {spec.workspace_root}")
    if require_pin and spec.pinned_workspace_id is None:
        raise SandboxError("pinned_workspace_id is required to enforce workspace identity.")
    if spec.pinned_workspace_id is not None:
        try:
            st = os.lstat(spec.workspace_root)
        except OSError as exc:
            raise SandboxError(
                f"Cannot stat pinned workspace_root {spec.workspace_root}: {exc}"
            ) from exc
        if (st.st_dev, st.st_ino) != spec.pinned_workspace_id:
            raise SandboxError(f"workspace_root changed identity (TOCTOU): {spec.workspace_root}")


def _assert_safe_resolved_read(resolved: Path, spec: SandboxSpec) -> None:
    """Verify a resolved read_path does not overlap state_dir or protected read vaults."""
    home = spec.home_dir if spec.home_dir is not None else Path.home()
    state_cands = _state_dir_candidates(home, spec.state_dir, spec.extra_state_dirs)
    if any(_paths_overlap(resolved, st_dir) for st_dir in state_cands):
        raise SandboxError(f"Resolved read_path overlaps state_dir: {resolved}")
    read_vaults, _ = _protected_vault_sets(home)
    if any(_paths_overlap(resolved, vault) for vault in read_vaults):
        raise SandboxError(f"Resolved read_path overlaps protected vault: {resolved}")


def _assert_safe_resolved_write(resolved: Path, spec: SandboxSpec) -> None:
    """Verify a resolved write_path is disjoint from state_dir, vaults, workspace and $HOME."""
    home = spec.home_dir if spec.home_dir is not None else Path.home()
    real_home = Path(os.path.realpath(home))
    state_cands = _state_dir_candidates(home, spec.state_dir, spec.extra_state_dirs)
    if any(_paths_overlap(resolved, st_dir) for st_dir in state_cands):
        raise SandboxError(f"Resolved write_path overlaps state_dir: {resolved}")
    _, write_vaults = _protected_vault_sets(home)
    if any(_paths_overlap(resolved, vault) for vault in write_vaults):
        raise SandboxError(f"Resolved write_path overlaps protected vault: {resolved}")
    if _paths_overlap(resolved, Path(os.path.realpath(spec.workspace_root))):
        raise SandboxError(f"Resolved write_path overlaps workspace_root: {resolved}")
    if resolved == real_home or _is_within(real_home, resolved):
        raise SandboxError(f"Resolved write_path overlaps home_dir: {resolved}")


def _yolo_excluded_dirs(
    state_dir: Path,
    extra: Sequence[Path],
    *,
    home_dir: Path | None = None,
) -> tuple[Path, ...]:
    """All state locations hidden from yolo: configured, default and ``$XDG_STATE_HOME`` ones."""
    base_home = home_dir if home_dir is not None else Path.home()
    return _state_dir_candidates(base_home, state_dir, extra)


def build_yolo_seatbelt_profile(
    state_dir: Path,
    extra_state_dirs: Sequence[Path] = (),
    *,
    home_dir: Path | None = None,
) -> str:
    """Build a macOS Seatbelt SBPL profile excluding every state_dir candidate (yolo)."""
    lines = ["(version 1)", "(allow default)"]
    for excluded in _yolo_excluded_dirs(state_dir, extra_state_dirs, home_dir=home_dir):
        escaped = _escape_seatbelt_path(excluded, check_symlink=False)
        lines.append(f'(deny file* (subpath "{escaped}"))')
    return "\n".join(lines) + "\n"


def build_yolo_bwrap_argv(
    state_dir: Path,
    inner_cmd: Sequence[str],
    *,
    extra_state_dirs: Sequence[Path] = (),
    child_env: Mapping[str, str] | None = None,
    home_dir: Path | None = None,
) -> list[str]:
    """Build a bubblewrap command hiding every state_dir candidate and host procfs for yolo.

    Uses a private PID namespace with a fresh ``/proc`` (so runnerd procfs entries are not
    inspectable), a private IPC namespace and ``--new-session``. Never serializes environment
    values onto world-readable ``/proc/<pid>/cmdline`` via ``--setenv``: when *child_env* is
    supplied, ``create_subprocess_exec(..., env=child_env)`` passes it strictly via mode ``0400``
    ``/proc/<pid>/environ``; when *child_env* is ``None``, ``--clearenv`` fails closed.
    """
    bwrap_bin = _resolve_bwrap_binary()
    if bwrap_bin is None:
        raise SandboxError("bwrap binary not found in trusted system directories.")
    argv: list[str] = [
        bwrap_bin,
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-ipc",
        "--new-session",
    ]
    if child_env is None:
        argv.append("--clearenv")
    argv.extend(["--dev-bind", "/", "/", "--proc", "/proc"])
    for excluded in _yolo_excluded_dirs(state_dir, extra_state_dirs, home_dir=home_dir):
        argv.extend(["--tmpfs", str(excluded)])
    argv.append("--")
    argv.extend(inner_cmd)
    return argv


def build_yolo_state_exclusion_spec(
    state_dir: Path, extra_state_dirs: Sequence[Path] = ()
) -> YoloStateExclusionSpec:
    """Build a Landlock exclusion spec hiding *state_dir*, extra candidates, and host ``/proc``."""
    real_state = Path(os.path.realpath(state_dir))
    if real_state == Path("/"):
        raise SandboxError("Refusing to use '/' as state_dir.")
    excluded = tuple(
        dict.fromkeys([real_state, *(Path(os.path.realpath(e)) for e in extra_state_dirs)])
    )
    if Path("/") in excluded:
        raise SandboxError("Refusing to use '/' as state_dir.")

    excluded_set = set(excluded)
    ancestor_set: set[Path] = set()
    for exc in excluded:
        ancestor_set.update(exc.parents)
    ancestors_top_down = tuple(sorted(ancestor_set, key=lambda p: len(p.parts)))
    sibling_rwx: list[Path] = []
    for ancestor in ancestors_top_down:
        try:
            with os.scandir(ancestor) as entries:
                for entry in entries:
                    child = Path(entry.path)
                    if child in ancestor_set or child in excluded_set or child == Path("/proc"):
                        continue
                    sibling_rwx.append(child)
        except OSError:
            continue

    return YoloStateExclusionSpec(
        state_dir=real_state,
        ancestor_read_dirs=ancestors_top_down,
        sibling_rwx_paths=tuple(sibling_rwx),
        excluded_dirs=excluded,
    )


def apply_yolo_landlock_in_child(
    state_dir: Path,
    extra_state_dirs: Sequence[Path] = (),
    *,
    home_dir: Path | None = None,
) -> None:
    """Enforce Landlock exclusion of every state_dir candidate and host ``/proc`` in yolo child."""
    abi = probe_landlock()
    if abi < 1:
        raise SandboxError("Landlock LSM is unavailable on this host (ABI < 1)")
    if sys.platform == "linux":
        yama_scope = read_linux_yama_ptrace_scope()
        if yama_scope not in (1, 2, 3):
            raise SandboxError(
                f"Refusing Pathway 2 Linux Landlock fallback when kernel.yama.ptrace_scope == "
                f"{yama_scope!r} (must be in (1, 2, 3)); bwrap (--unshare-pid) is required."
            )
    excl = build_yolo_state_exclusion_spec(
        state_dir,
        _yolo_excluded_dirs(state_dir, extra_state_dirs, home_dir=home_dir),
    )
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
        anc_mask = (_FS_READ_DIR | _FS_EXECUTE) & handled_fs
        for anc in excl.ancestor_read_dirs:
            _add_raw_landlock_rule(libc, ruleset_fd, anc, anc_mask)
        rwx_mask = (_READ_EXEC_DIR | _WRITE_DIR) & handled_fs
        for sib in excl.sibling_rwx_paths:
            if sib in excl.excluded_dirs or sib == Path("/proc"):
                continue
            try:
                fd = os.open(sib, _O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
            except OSError:
                continue
            try:
                st_mode = os.fstat(fd).st_mode
                if stat.S_ISDIR(st_mode):
                    mask = rwx_mask
                elif stat.S_ISREG(st_mode):
                    mask = (_READ_EXEC_FILE | _WRITE_FILE) & handled_fs
                elif stat.S_ISCHR(st_mode):
                    mask = (_FS_READ_FILE | _FS_WRITE_FILE | _FS_IOCTL_DEV) & handled_fs
                else:
                    continue
                _add_fd_landlock_rule(libc, ruleset_fd, fd, mask, sib)
            finally:
                os.close(fd)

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


def build_bwrap_argv(
    spec: SandboxSpec,
    inner_cmd: Sequence[str],
    *,
    child_env: Mapping[str, str] | None = None,
) -> list[str]:
    """Build a bubblewrap command line with kernel-enforced ``--die-with-parent`` teardown.

    Security notes:
    - Never passes ``--setenv KEY VAL`` on argv so child environment values and proxy
      credentials stay exclusively in mode ``0400`` ``/proc/<pid>/environ`` (supplied via
      ``create_subprocess_exec(..., env=child_env)``); when *child_env* is ``None``, emits
      ``--clearenv`` fail-closed.
    - Unprivileged ``bwrap --bind`` preserves the host mount's VFS flags (bubblewrap offers no
      per-bind ``noexec`` CLI switch); W^X execution blocking on writable scratch directories is
      enforced in Pathway 1 via ``PreToolUse`` ``hook_guard.py`` (read-only ``git`` only) and
      Landlock ``no_exec=True`` when the Landlock backend is active.
    """
    _verify_pinned_workspace(spec, require_pin=True)
    bwrap_bin = _resolve_bwrap_binary()
    if bwrap_bin is None:
        raise SandboxError("bwrap binary not found in trusted system directories.")
    argv: list[str] = [
        bwrap_bin,
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--new-session",
    ]
    if child_env is None:
        argv.append("--clearenv")
    argv.extend(["--proc", "/proc", "--dev", "/dev"])
    if not spec.allow_network:
        argv.append("--unshare-net")

    seen_ro: set[tuple[Path, Path]] = set()
    for path in spec.read_paths:
        if path in (Path("/proc"), Path("/dev")):
            continue
        if path in (Path("/bin"), Path("/lib"), Path("/lib64")) and path.is_symlink():
            try:
                target = os.readlink(path)
                argv.extend(["--symlink", target, str(path)])
                continue
            except OSError:
                pass
        resolved = _resolve_checked_path(path, check_symlink=False)
        if resolved is None:
            continue
        _assert_safe_resolved_read(resolved, spec)
        if (resolved, resolved) not in seen_ro:
            seen_ro.add((resolved, resolved))
            argv.extend(["--ro-bind", str(resolved), str(resolved)])
        if (
            path.is_absolute()
            and ".." not in path.parts
            and path != resolved
            and (resolved, path) not in seen_ro
        ):
            _assert_safe_resolved_read(path, spec)
            seen_ro.add((resolved, path))
            argv.extend(["--ro-bind", str(resolved), str(path)])
    seen_rw: set[Path] = set()
    for path in spec.write_paths:
        resolved = _resolve_checked_path(path, check_symlink=True)
        if resolved is None:
            continue
        _assert_safe_resolved_write(resolved, spec)
        if resolved in seen_rw:
            continue
        seen_rw.add(resolved)
        argv.extend(["--bind", str(resolved), str(resolved)])
    argv.append("--")
    argv.extend(inner_cmd)
    return argv


def _python_runtime_read_paths(real_home: Path) -> list[Path]:
    """Collect Python venv/base prefixes and intermediate symlink-chain prefixes safely."""
    candidates: list[Path] = [Path(sys.prefix), Path(sys.base_prefix)]
    cur = Path(sys.executable)
    for _ in range(16):
        try:
            if not cur.is_symlink():
                break
            raw_target = os.readlink(cur)
        except OSError:
            break
        nxt = Path(os.path.normpath(os.path.join(str(cur.parent), raw_target)))
        prefix = nxt.parent.parent if nxt.parent.name == "bin" else nxt.parent
        if prefix not in (Path("/"), Path("/home"), Path("/Users"), real_home):
            candidates.append(prefix)
        cur = nxt
    return list(dict.fromkeys(candidates))


def build_default_sandbox_spec(
    workspace_root: Path,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
    overlay_dir: Path | None = None,
    extra_read_paths: tuple[Path, ...] = (),
    extra_write_paths: tuple[Path, ...] = (),
    extra_state_dirs: tuple[Path, ...] = (),
) -> SandboxSpec:
    """Build the fail-closed Pathway 1 additive allowlist omitting credential vaults."""
    home = home_dir if home_dir is not None else Path.home()
    raw_xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
    if cache_dir is not None:
        cache = cache_dir
    elif raw_xdg_cache and Path(raw_xdg_cache).is_absolute():
        cache = Path(raw_xdg_cache)
    else:
        cache = home / ".cache"

    try:
        validated_ws = validate_safe_workspace_root(
            workspace_root,
            home_dir=home,
            state_dir=state_dir,
            cache_dir=cache,
        )
    except ValueError as exc:
        msg = str(exc)
        if "overlaps cache/tmp" in msg:
            raise SandboxError(f"{msg} (overlaps workspace_root)") from exc
        raise SandboxError(msg) from exc
    workspace_root = validated_ws

    real_home = Path(os.path.realpath(home))
    state_candidates = _state_dir_candidates(home, state_dir, extra_state_dirs)
    read_vaults, write_vaults = _protected_vault_sets(home)

    def _validate_extra_path(candidate: Path, *, is_write: bool) -> None:
        resolved = Path(os.path.realpath(candidate))
        if state_dir is not None and _paths_overlap(resolved, Path(os.path.realpath(state_dir))):
            raise SandboxError(f"Sandbox path overlaps state_dir: {candidate}")
        for st_cand in state_candidates:
            if _paths_overlap(resolved, st_cand):
                raise SandboxError(f"Sandbox path overlaps state_dir: {candidate}")
        vaults = write_vaults if is_write else read_vaults
        if any(_paths_overlap(resolved, vault) for vault in vaults):
            raise SandboxError(f"Sandbox path overlaps protected vault: {candidate}")
        if is_write:
            if _paths_overlap(resolved, workspace_root):
                raise SandboxError(f"Writable sandbox path overlaps workspace_root: {candidate}")
            if resolved == real_home or _is_within(real_home, resolved):
                raise SandboxError(f"Writable sandbox path overlaps home_dir: {candidate}")

    _validate_extra_path(cache, is_write=True)
    for extra_w in extra_write_paths:
        _validate_extra_path(extra_w, is_write=True)

    gemini_dir = home / ".gemini"
    agy_cli_dir = gemini_dir / "antigravity-cli"

    expanded_extra_reads: list[Path] = []
    for extra in extra_read_paths:
        _validate_extra_path(extra, is_write=False)
        expanded_extra_reads.append(extra)
        with contextlib.suppress(OSError):
            resolved_extra = extra.resolve(strict=True)
            _validate_extra_path(resolved_extra, is_write=False)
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
        *_python_runtime_read_paths(real_home),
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
    if sys.platform == "darwin":
        read_candidates.extend(
            [
                Path("/System"),
                Path("/Library"),
                Path("/private/etc"),
                Path("/private/var/folders"),
                Path("/usr/lib"),
                Path("/usr/share"),
            ]
        )
    if overlay_dir is not None:
        _validate_extra_path(overlay_dir, is_write=False)
        real_overlay = Path(os.path.realpath(overlay_dir))
        if _paths_overlap(real_overlay, workspace_root):
            raise SandboxError(f"overlay_dir overlaps workspace_root: {overlay_dir}")
        for exec_rc in read_candidates:
            real_rc = Path(os.path.realpath(exec_rc))
            if _is_within(real_overlay, real_rc):
                raise SandboxError(
                    f"overlay_dir overlaps executable read_path {exec_rc}: {overlay_dir}"
                )
        read_candidates.append(overlay_dir)

    acp_logs_dir = (
        cache
        if cache.name == "acp-logs" and cache.parent.name == "mcp-agy-link"
        else cache / "mcp-agy-link" / "acp-logs"
    )
    private_tmp_dir = (
        overlay_dir / "tmp" if overlay_dir is not None else acp_logs_dir.parent / "tmp"
    )
    _validate_extra_path(acp_logs_dir, is_write=True)
    _validate_extra_path(private_tmp_dir, is_write=True)
    if overlay_dir is not None:
        _validate_extra_path(overlay_dir / "cache", is_write=True)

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
        acp_logs_dir,
        private_tmp_dir,
        Path("/dev/null"),
        Path("/dev/urandom"),
        *extra_write_paths,
    ]
    if overlay_dir is not None:
        write_candidates.append(overlay_dir / "cache")
    if cache_dir is not None and cache.name.startswith("mcp-agy-doctor-"):
        write_candidates.append(cache)

    # NOTE: allow_network=False is enforced at the OS network-namespace level only by
    # Bubblewrap (--unshare-net). Linux Landlock enforces filesystem-only isolation here
    # because `agy acp` requires outbound HTTPS to Google Antigravity APIs; agent-level
    # network tools (curl/wget/ssh/nc) are blocked by PreToolUse hook_guard.py.
    ws_stat = os.lstat(workspace_root)
    return SandboxSpec(
        workspace_root=workspace_root,
        read_paths=tuple(read_candidates),
        write_paths=tuple(write_candidates),
        allow_network=False,
        overlay_dir=overlay_dir,
        state_dir=state_dir,
        home_dir=home,
        pinned_workspace_id=(ws_stat.st_dev, ws_stat.st_ino),
        extra_state_dirs=extra_state_dirs,
    )


def _ensure_secure_dir_nofollow(path: Path, *, tighten_leaf: bool = True) -> bool:
    """Walk/create *path* step-by-step with ``O_DIRECTORY|O_NOFOLLOW``, enforcing ``0o700``.

    Every ancestor must be a directory owned by root or the current user and must not be
    group- or world-writable (``0o022``) unless it carries the sticky bit. Returns False
    (fail closed) otherwise.
    """
    if _has_symlink_ancestor(path):
        return False
    parts = path.parts
    if not parts or parts[0] != "/":
        return False
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    euid = os.geteuid()
    cur_fd: int | None = None
    try:
        cur_fd = os.open("/", dir_flags)
        for seg in parts[1:]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                try:
                    os.fchmod(next_fd, 0o700)
                except OSError:
                    os.close(next_fd)
                    raise
            try:
                st = os.fstat(next_fd)
                trusted = (
                    stat.S_ISDIR(st.st_mode)
                    and st.st_uid in (0, euid)
                    and (bool(st.st_mode & stat.S_ISVTX) or (st.st_mode & 0o022) == 0)
                )
            except OSError:
                os.close(next_fd)
                raise
            if not trusted:
                os.close(next_fd)
                return False
            os.close(cur_fd)
            cur_fd = next_fd
        if not tighten_leaf:
            return True
        # Enforce 0o700 on the leaf directory (owned by current user).
        if os.fstat(cur_fd).st_uid != euid:
            return False
        os.fchmod(cur_fd, 0o700)
        return True
    except OSError as exc:
        _logger.warning("Failed secure directory walk for %s: %s", path, exc)
        return False
    finally:
        if cur_fd is not None:
            os.close(cur_fd)


def _fchmod_leaf_nofollow(path: Path, mode: int) -> bool:
    """Tighten *path* via O_NOFOLLOW when parent ancestors were already verified."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return True
    except OSError as exc:
        _logger.warning("Failed to open %s for fchmod: %s", path, exc)
        return False
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or st.st_nlink != 1
            or (st.st_mode & 0o022) != 0
        ):
            _logger.warning("Refusing unsafe target for fchmod: %s", path)
            return False
        os.fchmod(fd, mode)
        return True
    except OSError as exc:
        _logger.warning("Failed fchmod on %s: %s", path, exc)
        return False
    finally:
        os.close(fd)


def _fchmod_existing_nofollow(path: Path, mode: int) -> bool:
    """Apply ``fchmod`` to an existing regular, owned, single-link, non-0o022 file."""
    if _has_symlink_ancestor(path):
        _logger.warning("Refusing symlinked path for fchmod: %s", path)
        return False
    return _fchmod_leaf_nofollow(path, mode)


def _touch_secure_nofollow(path: Path) -> bool:
    """Atomically pre-create/verify a 0o600 owned single-link regular file with O_NOFOLLOW."""
    if _has_symlink_ancestor(path):
        _logger.warning("Refusing symlinked path for secure touch: %s", path)
        return False
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        _logger.warning("Failed secure touch for %s: %s", path, exc)
        return False
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or st.st_nlink != 1
            or (st.st_mode & 0o022) != 0
        ):
            return False
        os.fchmod(fd, 0o600)
        return True
    except OSError as exc:
        _logger.warning("Failed fchmod during secure touch for %s: %s", path, exc)
        return False
    finally:
        os.close(fd)


def _init_sqlite_wal_secure(path: Path) -> None:
    """Create *path* in WAL mode with 0o600 sidecars inside a 0o700 parent (no umask mutation)."""
    raw_str = str(path)
    if "\x00" in raw_str or ".." in path.parts or _has_symlink_ancestor(path.parent):
        raise SandboxError(f"Refusing symlinked DB target: {path}")
    euid = os.geteuid()
    try:
        parent_st = os.lstat(path.parent)
    except OSError as exc:
        raise SandboxError(f"Cannot stat DB parent directory {path.parent}: {exc}") from exc
    if (
        stat.S_ISLNK(parent_st.st_mode)
        or not stat.S_ISDIR(parent_st.st_mode)
        or parent_st.st_uid != euid
        or (parent_st.st_mode & 0o777) != 0o700
    ):
        raise SandboxError(
            f"Refusing DB WAL init outside euid-owned 0o700 parent directory: {path.parent}"
        )

    pre_st = os.lstat(path)
    if (
        stat.S_ISLNK(pre_st.st_mode)
        or not stat.S_ISREG(pre_st.st_mode)
        or pre_st.st_uid != euid
        or pre_st.st_nlink != 1
        or (pre_st.st_mode & 0o022) != 0
    ):
        raise SandboxError(
            f"Refusing non-regular, hardlinked, writable, or foreign DB target: {path}"
        )
    if not _fchmod_leaf_nofollow(path, 0o600):
        raise SandboxError(f"Failed to tighten DB target to 0o600: {path}")

    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{path}{suffix}")
        if not _touch_secure_nofollow(sidecar):
            raise SandboxError(f"Refusing unsafe SQLite WAL sidecar target: {sidecar}")

    try:
        with contextlib.closing(sqlite3.connect(path)) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
    except sqlite3.Error as exc:
        _logger.warning("Failed WAL initialization on %s: %s", path, exc)

    post_st = os.lstat(path)
    if (
        (post_st.st_dev, post_st.st_ino) != (pre_st.st_dev, pre_st.st_ino)
        or not stat.S_ISREG(post_st.st_mode)
        or post_st.st_uid != euid
        or post_st.st_nlink != 1
        or (post_st.st_mode & 0o022) != 0
    ):
        raise SandboxError(f"DB target changed identity during WAL init: {path}")
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{path}{suffix}")
        if not _fchmod_leaf_nofollow(sidecar, 0o600):
            raise SandboxError(f"SQLite WAL sidecar failed post-init verification: {sidecar}")


def _prepare_pre_landlock_write_targets(
    write_paths: tuple[Path, ...],
    *,
    init_sqlite_wal: bool,
) -> None:
    """Pre-create/tighten expected writable runtime subdirs and 0o600 SQLite WAL targets."""
    for path in write_paths:
        if _has_symlink_ancestor(path):
            continue
        name = path.name
        parent = path.parent
        if name in (*_AGY_WRITABLE_SUBDIRS, "acp-logs", "tmp"):
            needs_dir = path.exists() or name in ("acp-logs", "tmp") or parent.is_dir()
            if needs_dir and not _ensure_secure_dir_nofollow(path):
                raise SandboxError(f"Cannot securely create writable directory: {path}")
        elif name.endswith(".db") and parent.is_dir():
            if not _ensure_secure_dir_nofollow(parent):
                raise SandboxError(f"Cannot securely tighten DB parent directory: {parent}")
            if path.exists():
                if not _fchmod_existing_nofollow(path, 0o600):
                    raise SandboxError(f"Refusing insecure pre-existing DB target: {path}")
            elif not _touch_secure_nofollow(path):
                raise SandboxError(f"Cannot securely create DB target: {path}")
            if init_sqlite_wal:
                _init_sqlite_wal_secure(path)
        elif (
            name.endswith(".db-wal") or name.endswith(".db-shm") or name.endswith(".db-journal")
        ) and parent.is_dir():
            if path.exists():
                if not _fchmod_existing_nofollow(path, 0o600):
                    raise SandboxError(f"Refusing insecure pre-existing DB sidecar: {path}")
            elif not _touch_secure_nofollow(path):
                raise SandboxError(f"Cannot securely create DB sidecar: {path}")


def prepare_sandbox_write_targets(spec: SandboxSpec) -> None:
    """Parent-safe pre-fork preparation of writable dirs and 0o600 SQLite WAL files."""
    _prepare_pre_landlock_write_targets(spec.write_paths, init_sqlite_wal=True)


def _add_fd_landlock_rule(
    libc: ctypes.CDLL,
    ruleset_fd: int,
    fd: int,
    access_mask: int,
    label: Path,
) -> None:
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
        raise SandboxError(f"landlock_add_rule failed for {label}: errno={err}")


def _add_raw_landlock_rule(
    libc: ctypes.CDLL,
    ruleset_fd: int,
    path: Path,
    access_mask: int,
) -> None:
    try:
        fd = os.open(path, _O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        return
    try:
        _add_fd_landlock_rule(libc, ruleset_fd, fd, access_mask, path)
    finally:
        os.close(fd)


def _add_fd_path_rule(
    libc: ctypes.CDLL,
    ruleset_fd: int,
    fd: int,
    handled_fs: int,
    *,
    writable: bool,
    label: Path,
    no_exec: bool = False,
) -> None:
    """Attach a Landlock rule directly to an already-opened ``O_PATH`` file descriptor.

    ``no_exec`` grants read-only access *without* ``EXECUTE`` (used for the overlay dir so
    writable ``tmp``/``cache`` children never inherit W+X through additive rules).
    """
    st_mode = os.fstat(fd).st_mode
    if writable:
        if stat.S_ISDIR(st_mode):
            access_mask = (_FS_READ_FILE | _FS_READ_DIR | _WRITE_DIR) & handled_fs
        elif stat.S_ISCHR(st_mode):
            access_mask = (_FS_READ_FILE | _WRITE_FILE | _FS_IOCTL_DEV) & handled_fs
        else:
            access_mask = (_FS_READ_FILE | _WRITE_FILE) & handled_fs
    elif no_exec:
        access_mask = (_FS_READ_FILE | _FS_READ_DIR) & handled_fs
    else:
        access_mask = (_READ_EXEC_DIR if stat.S_ISDIR(st_mode) else _READ_EXEC_FILE) & handled_fs
    _add_fd_landlock_rule(libc, ruleset_fd, fd, access_mask, label)


def apply_landlock_in_child(spec: SandboxSpec) -> None:
    """Enforce Landlock LSM ruleset on the current process; fail closed if unsupported."""
    abi = probe_landlock()
    if abi < 1:
        raise SandboxError("Landlock LSM is unavailable on this host (ABI < 1)")
    _verify_pinned_workspace(spec, require_pin=True)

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
        seen_read_ids: set[tuple[int, int]] = set()
        for path in spec.read_paths:
            is_ws = path == spec.workspace_root
            opened = _open_checked_path_fd(path, check_symlink=is_ws)
            if opened is None:
                continue
            fd, resolved, dev_ino = opened
            try:
                _assert_safe_resolved_read(resolved, spec)
                if dev_ino in seen_read_ids:
                    continue
                seen_read_ids.add(dev_ino)
                _add_fd_path_rule(
                    libc,
                    ruleset_fd,
                    fd,
                    handled_fs,
                    writable=False,
                    label=resolved,
                    no_exec=(
                        spec.overlay_dir is not None
                        and resolved == Path(os.path.realpath(spec.overlay_dir))
                    ),
                )
            finally:
                os.close(fd)

        seen_write_ids: set[tuple[int, int]] = set()
        for path in spec.write_paths:
            opened = _open_checked_path_fd(path, check_symlink=True)
            if opened is None:
                continue
            fd, resolved, dev_ino = opened
            try:
                _assert_safe_resolved_write(resolved, spec)
                if dev_ino in seen_write_ids:
                    continue
                seen_write_ids.add(dev_ino)
                _add_fd_path_rule(libc, ruleset_fd, fd, handled_fs, writable=True, label=resolved)
            finally:
                os.close(fd)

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
