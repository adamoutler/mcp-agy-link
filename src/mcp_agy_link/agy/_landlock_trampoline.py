"""Out-of-process Landlock trampoline so ACP turns never run ctypes/CDLL in preexec_fn."""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import pwd
import sys
from dataclasses import replace
from pathlib import Path

from mcp_agy_link.agy.sandbox import (
    SandboxError,
    SandboxSpec,
    _assert_safe_resolved_read,
    _assert_safe_resolved_write,
    apply_landlock_in_child,
    apply_yolo_landlock_in_child,
    probe_landlock,
)

# Interpreter flags the trampoline MUST be launched with. ``-I`` (isolated: implies ``-E -s`` and
# removes the script dir/cwd from sys.path), ``-P`` (never prepend cwd) and ``-E``/``-s`` (ignore
# PYTHON* variables and user site) stop a hostile workspace cwd or environment from shadowing
# ``mcp_agy_link`` or ``sandbox`` before Landlock is applied.
TRAMPOLINE_PYTHON_FLAGS: tuple[str, ...] = ("-I", "-P", "-E", "-s")
_TRAMPOLINE_MODULE = "mcp_agy_link.agy._landlock_trampoline"
_MAX_SPEC_FD_BYTES = 1024 * 1024

_LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
_LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_RESTRICT_SELF = 446
_PR_SET_NO_NEW_PRIVS = 38


def _parse_abs_path(value: object, field_name: str) -> Path:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise SandboxError(f"Invalid {field_name} in Landlock trampoline spec.")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise SandboxError(f"Non-absolute or '..' {field_name} in Landlock trampoline spec.")
    return path


def _parse_optional_abs_path(value: object, field_name: str) -> Path | None:
    if value is None:
        return None
    return _parse_abs_path(value, field_name)


def _parse_abs_path_list(value: object, field_name: str) -> tuple[Path, ...]:
    if not isinstance(value, list):
        raise SandboxError(f"Invalid {field_name} list in Landlock trampoline spec.")
    return tuple(_parse_abs_path(item, field_name) for item in value)


def serialize_spec(spec: SandboxSpec) -> str:
    """Serialize a ``SandboxSpec`` for ``--low-spec-json`` / ``--low-spec-fd`` (lossless)."""
    return json.dumps(
        {
            "workspace_root": str(spec.workspace_root),
            "read_paths": [str(p) for p in spec.read_paths],
            "write_paths": [str(p) for p in spec.write_paths],
            "allow_network": spec.allow_network,
            "home_dir": str(spec.home_dir) if spec.home_dir is not None else None,
            "state_dir": str(spec.state_dir) if spec.state_dir is not None else None,
            "overlay_dir": str(spec.overlay_dir) if spec.overlay_dir is not None else None,
            "pinned_workspace_id": (
                list(spec.pinned_workspace_id) if spec.pinned_workspace_id is not None else None
            ),
            "extra_state_dirs": [str(p) for p in spec.extra_state_dirs],
        }
    )


def spec_from_json(raw_json: str, *, require_pinned_id: bool = False) -> SandboxSpec:
    """Rebuild a ``SandboxSpec`` from :func:`serialize_spec` output (fails closed on bad data)."""
    try:
        raw = json.loads(raw_json)
    except (json.JSONDecodeError, RecursionError, TypeError) as exc:
        raise SandboxError("Malformed JSON in Landlock trampoline spec.") from exc
    if not isinstance(raw, dict):
        raise SandboxError("Landlock trampoline spec root must be a JSON object.")

    workspace_root = _parse_abs_path(raw.get("workspace_root"), "workspace_root")
    allow_net = raw.get("allow_network")
    if type(allow_net) is not bool:
        raise SandboxError("allow_network in Landlock trampoline spec must be a JSON boolean.")

    pinned_raw = raw.get("pinned_workspace_id")
    if pinned_raw is None:
        if require_pinned_id:
            raise SandboxError("Missing required pinned_workspace_id in Landlock trampoline spec.")
        # Legacy direct caller that did not forward the pin: pin to the identity observed now so
        # enforcement entry points still verify later changes.
        st = os.lstat(workspace_root)
        pinned: tuple[int, int] = (st.st_dev, st.st_ino)
    else:
        if (
            not isinstance(pinned_raw, list)
            or len(pinned_raw) != 2
            or not all(type(v) is int for v in pinned_raw)
        ):
            raise SandboxError("Invalid pinned_workspace_id in Landlock trampoline spec.")
        pinned = (pinned_raw[0], pinned_raw[1])

    read_paths = _parse_abs_path_list(raw.get("read_paths"), "read_paths")
    write_paths = _parse_abs_path_list(raw.get("write_paths"), "write_paths")
    extra_raw = raw.get("extra_state_dirs", [])
    extra_state_dirs = _parse_abs_path_list(extra_raw, "extra_state_dirs")
    return SandboxSpec(
        workspace_root=workspace_root,
        read_paths=read_paths,
        write_paths=write_paths,
        allow_network=allow_net,
        overlay_dir=_parse_optional_abs_path(raw.get("overlay_dir"), "overlay_dir"),
        home_dir=_parse_optional_abs_path(raw.get("home_dir"), "home_dir"),
        state_dir=_parse_optional_abs_path(raw.get("state_dir"), "state_dir"),
        pinned_workspace_id=pinned,
        extra_state_dirs=extra_state_dirs,
    )


def build_low_trampoline_argv(
    spec: SandboxSpec,
    inner_cmd: list[str],
    *,
    python: str | None = None,
    spec_fd: int | None = None,
    chdir: Path | None = None,
) -> list[str]:
    """Return the isolated argv (``python -I -P -E -s -m ...``) for a Pathway 1 trampoline.

    When *spec_fd* is given, the serialized spec is read from that inherited descriptor rather
    than exposed in ``/proc/<pid>/cmdline`` via ``--low-spec-json``.
    """
    argv = [
        python or sys.executable,
        *TRAMPOLINE_PYTHON_FLAGS,
        "-m",
        _TRAMPOLINE_MODULE,
    ]
    if spec_fd is not None:
        if type(spec_fd) is not int or spec_fd < 0:
            raise SandboxError(f"Invalid spec_fd for Landlock trampoline: {spec_fd!r}")
        argv.extend(["--low-spec-fd", str(spec_fd)])
    else:
        argv.extend(["--low-spec-json", serialize_spec(spec)])
    if chdir is not None:
        argv.extend(["--chdir", str(chdir)])
    argv.extend(["--", *inner_cmd])
    return argv


def build_yolo_trampoline_argv(
    state_dirs: list[Path],
    inner_cmd: list[str],
    *,
    python: str | None = None,
    chdir: Path | None = None,
) -> list[str]:
    """Return the isolated argv for a Pathway 2 trampoline hiding every path in *state_dirs*."""
    argv = [python or sys.executable, *TRAMPOLINE_PYTHON_FLAGS, "-m", _TRAMPOLINE_MODULE]
    for state_dir in state_dirs:
        argv.extend(["--yolo-state-dir", str(state_dir)])
    if chdir is not None:
        argv.extend(["--chdir", str(chdir)])
    argv.extend(["--", *inner_cmd])
    return argv


def _read_and_close_spec_fd(fd_str: str) -> str:
    if not fd_str.isdigit():
        raise SandboxError("Invalid --low-spec-fd descriptor number.")
    fd = int(fd_str)
    if fd <= 2:
        raise SandboxError("Refusing stdio descriptor for --low-spec-fd.")
    chunks: list[bytes] = []
    total = 0
    try:
        while total <= _MAX_SPEC_FD_BYTES:
            chunk = os.read(fd, min(65536, _MAX_SPEC_FD_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        raise SandboxError(f"Failed reading --low-spec-fd {fd}: {exc}") from exc
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    if total == 0 or total > _MAX_SPEC_FD_BYTES:
        raise SandboxError("--low-spec-fd payload is empty or exceeds maximum size.")
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SandboxError("--low-spec-fd payload is not valid UTF-8.") from exc


def _resolve_euid_pw_home() -> Path:
    """Derive canonical home directory from ``pwd.getpwuid(os.geteuid()).pw_dir``."""
    try:
        pw_dir = pwd.getpwuid(os.geteuid()).pw_dir
    except (KeyError, OSError) as exc:
        raise SandboxError("Cannot resolve home directory for euid via pwd database.") from exc
    if not isinstance(pw_dir, str) or not pw_dir or "\x00" in pw_dir:
        raise SandboxError("Invalid pw_dir returned for euid.")
    raw_home = Path(pw_dir)
    if not raw_home.is_absolute() or ".." in raw_home.parts:
        raise SandboxError("Non-absolute or '..' pw_dir returned for euid.")
    return Path(os.path.realpath(raw_home))


def _validate_exec_cmd(
    cmd: list[str],
    *,
    low_spec: SandboxSpec | None = None,
    pw_home: Path | None = None,
) -> None:
    if not cmd or any(not isinstance(tok, str) or "\x00" in tok for tok in cmd):
        raise SandboxError("Invalid target command for Landlock trampoline.")
    exe = cmd[0]
    if not exe or exe.startswith("-") or not os.path.isabs(exe) or ".." in Path(exe).parts:
        raise SandboxError(
            f"Refusing relative or flag (non-absolute) target executable in trampoline: {exe!r}"
        )
    if low_spec is not None:
        resolved_exe = Path(os.path.realpath(exe))
        _assert_safe_resolved_read(resolved_exe, low_spec)
        if pw_home is not None and low_spec.home_dir != pw_home:
            _assert_safe_resolved_read(resolved_exe, replace(low_spec, home_dir=pw_home))


def _validate_spec_paths_pre_prepare(
    spec: SandboxSpec,
    *,
    pw_home: Path | None = None,
) -> None:
    """Validate read_paths and write_paths BEFORE pre-Landlock write target creation."""
    specs_to_check: list[SandboxSpec] = [spec]
    if pw_home is not None and spec.home_dir != pw_home:
        specs_to_check.append(replace(spec, home_dir=pw_home))
    for active_spec in specs_to_check:
        for rp in spec.read_paths:
            _assert_safe_resolved_read(Path(os.path.realpath(rp)), active_spec)
        for wp in spec.write_paths:
            _assert_safe_resolved_write(Path(os.path.realpath(wp)), active_spec)


class _LandlockNetRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


def _restrict_landlock_network() -> None:
    """Block TCP bind and connect on Linux kernels with Landlock ABI >= 4; fail closed < 4."""
    if probe_landlock() < 4:
        raise SandboxError(
            "Landlock ABI < 4 cannot enforce allow_network=False TCP isolation; "
            "bwrap (--unshare-net) is required."
        )
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    attr = _LandlockNetRulesetAttr(
        handled_access_fs=0,
        handled_access_net=(_LANDLOCK_ACCESS_NET_BIND_TCP | _LANDLOCK_ACCESS_NET_CONNECT_TCP),
    )
    ruleset_fd = int(
        libc.syscall(
            _SYS_LANDLOCK_CREATE_RULESET,
            ctypes.byref(attr),
            ctypes.c_size_t(ctypes.sizeof(attr)),
            ctypes.c_uint32(0),
        )
    )
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise SandboxError(f"landlock_create_ruleset(net) failed: errno={err}")
    try:
        if int(libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) != 0:
            raise SandboxError(f"prctl(PR_SET_NO_NEW_PRIVS) failed: errno={ctypes.get_errno()}")
        if int(libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(ruleset_fd), 0)) != 0:
            raise SandboxError(f"landlock_restrict_self(net) failed: errno={ctypes.get_errno()}")
    finally:
        os.close(ruleset_fd)


def main(argv: list[str] | None = None) -> None:
    """Apply Landlock policy in a clean single-threaded child process, chdir, then exec."""
    args = list(sys.argv[1:] if argv is None else argv)
    if "--" not in args:
        raise SandboxError("Missing '--' command separator for Landlock trampoline.")
    sep = args.index("--")
    opts = args[:sep]
    cmd = args[sep + 1 :]
    if not cmd:
        raise SandboxError("Missing target command for Landlock trampoline.")

    chdir_target: Path | None = None
    filtered_opts: list[str] = []
    idx = 0
    while idx < len(opts):
        if opts[idx] == "--chdir":
            if chdir_target is not None or idx + 1 >= len(opts):
                raise SandboxError("Invalid --chdir option for Landlock trampoline.")
            chdir_target = _parse_abs_path(opts[idx + 1], "chdir")
            idx += 2
        else:
            filtered_opts.append(opts[idx])
            idx += 1

    pw_home = _resolve_euid_pw_home()
    is_yolo = (
        bool(filtered_opts)
        and len(filtered_opts) % 2 == 0
        and all(filtered_opts[i] == "--yolo-state-dir" for i in range(0, len(filtered_opts), 2))
    )
    if is_yolo:
        _validate_exec_cmd(cmd, pw_home=pw_home)
        state_dirs = [
            _parse_abs_path(filtered_opts[i + 1], "yolo_state_dir")
            for i in range(0, len(filtered_opts), 2)
        ]
        if len(state_dirs) == 1:
            apply_yolo_landlock_in_child(state_dirs[0], home_dir=pw_home)
        else:
            apply_yolo_landlock_in_child(state_dirs[0], tuple(state_dirs[1:]), home_dir=pw_home)
        if chdir_target is not None:
            os.chdir(chdir_target)
    elif len(filtered_opts) == 2 and filtered_opts[0] in ("--low-spec-json", "--low-spec-fd"):
        raw_spec = (
            _read_and_close_spec_fd(filtered_opts[1])
            if filtered_opts[0] == "--low-spec-fd"
            else filtered_opts[1]
        )
        spec = spec_from_json(raw_spec, require_pinned_id=True)
        if spec.home_dir is None:
            spec = replace(spec, home_dir=pw_home)
        _validate_spec_paths_pre_prepare(spec, pw_home=pw_home)
        _validate_exec_cmd(cmd, low_spec=spec, pw_home=pw_home)
        if chdir_target is not None and Path(os.path.realpath(chdir_target)) != Path(
            os.path.realpath(spec.workspace_root)
        ):
            raise SandboxError("Trampoline --chdir does not match spec.workspace_root.")
        apply_landlock_in_child(spec)
        if not spec.allow_network:
            _restrict_landlock_network()
        if chdir_target is not None:
            os.chdir(chdir_target)
    else:
        raise SandboxError("Invalid options for Landlock trampoline.")

    os.execvp(cmd[0], cmd)  # noqa: S606


if __name__ == "__main__":
    if not sys.flags.isolated:
        raise SandboxError(
            "Landlock trampoline must run under 'python -I -P -E -s' (isolated interpreter)."
        )
    main()
