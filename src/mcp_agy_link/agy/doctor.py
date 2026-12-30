"""Runtime diagnostics for mcp-agy-link (`mcp-agy-link doctor`)."""

from __future__ import annotations

import json
import os
import re
import selectors
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path

from mcp_agy_link.agy.conv_service import delete_conversation_sync_best_effort
from mcp_agy_link.agy.locks import UidSplitBrainError, verify_uid_and_db_inode
from mcp_agy_link.agy.overlay import stage_overlay
from mcp_agy_link.agy.proc_safety import safe_terminate_sync
from mcp_agy_link.agy.sandbox import (
    SandboxError,
    SandboxSpec,
    apply_landlock_in_child,
    build_default_sandbox_spec,
    prepare_sandbox_write_targets,
    probe_bwrap,
    probe_landlock,
)
from mcp_agy_link.config import resolve_default_workspace_dir, validate_safe_workspace_root
from mcp_agy_link.security.redactor import redact

_MAX_RPC_LINE_BYTES = 1024 * 1024
_MAX_HOOK_FILE_BYTES = 64 * 1024
_SAFE_SESSION_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_PROBE_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
)


def _sanitize_text(text: str) -> str:
    return _CONTROL_CHAR_RE.sub(" ", redact(text)).strip()


def _sanitized_probe_env(
    *,
    include_pythonpath: bool = False,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {"PYTHONSAFEPATH": "1"}
    for key in _SAFE_PROBE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    if include_pythonpath:
        src_root = Path(__file__).resolve().parents[2]
        if (src_root / "mcp_agy_link").is_dir():
            env["PYTHONPATH"] = str(src_root)
    if extra_env is not None:
        env.update(extra_env)
    return env


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Structured health report produced by `run_doctor`."""

    healthy: bool
    euid: int
    uid_check_ok: bool
    uid_check_detail: str
    landlock_abi: int
    bwrap_ok: bool
    bwrap_detail: str
    acp_handshake_ok: bool
    acp_handshake_detail: str
    pre_tool_use_ok: bool
    network_isolation: str = "hook_guard_only_landlock_fs"

    def to_json(self) -> str:
        """Serialize the report to formatted JSON."""
        return json.dumps(asdict(self), indent=2)

    def to_human(self) -> str:
        """Format the report as human-readable diagnostic lines."""
        status = "HEALTHY" if self.healthy else "UNHEALTHY"
        lines = [
            f"mcp-agy-link doctor: {status}",
            f"  euid:          {self.euid}",
            f"  uid/inode:     {'OK' if self.uid_check_ok else 'FAIL'} ({self.uid_check_detail})",
            f"  landlock abi:  {self.landlock_abi}",
            f"  bwrap:         {'OK' if self.bwrap_ok else 'WARN'} "
            f"({(self.bwrap_detail.splitlines() or [''])[0]})",
            f"  acp handshake: {'OK' if self.acp_handshake_ok else 'FAIL'} "
            f"({self.acp_handshake_detail})",
            f"  pre-tool-use:  {'OK' if self.pre_tool_use_ok else 'FAIL'}",
            f"  network isol:  {self.network_isolation}",
        ]
        return "\n".join(lines)


def _check_uid_and_db(cli_db_path: Path) -> tuple[bool, str]:
    euid = os.geteuid()
    if euid == 0:
        return False, "Refusing to run as root (euid=0)"
    try:
        os.lstat(cli_db_path)
    except FileNotFoundError:
        sys_tmp = Path(tempfile.gettempdir())
        for anc in (cli_db_path.parent, cli_db_path.parent.parent):
            if anc in (Path("/"), sys_tmp):
                continue
            try:
                anc_st = os.lstat(anc)
            except FileNotFoundError:
                continue
            except OSError as exc:
                return False, f"Cannot stat parent directory {anc}: {exc}"
            if stat.S_ISLNK(anc_st.st_mode) or not stat.S_ISDIR(anc_st.st_mode):
                return False, f"Profile parent {anc} must be a non-symlink directory"
            if anc_st.st_uid != euid:
                return (
                    False,
                    f"Profile parent {anc} owned by uid={anc_st.st_uid}, expected euid={euid}",
                )
            if (anc_st.st_mode & 0o022) != 0:
                return (
                    False,
                    f"Profile parent {anc} must not be group- or world-writable",
                )
        return True, f"DB not yet present at {cli_db_path}"
    except OSError as exc:
        return False, f"Cannot stat CLI DB {cli_db_path}: {exc}"

    try:
        verify_uid_and_db_inode(cli_db_path)
    except UidSplitBrainError as exc:
        return False, str(exc)
    return True, f"verified {cli_db_path}"


def _read_rpc_response_by_id(
    proc: subprocess.Popen[bytes],
    expected_id: int,
    deadline: float,
    *,
    stderr_buf: bytearray | None = None,
    max_stderr_bytes: int = 4096,
) -> tuple[dict[str, object] | None, str | None]:
    """Read newline-delimited JSON-RPC frames while draining stderr concurrently."""
    if proc.stdout is None:
        return None, "EOF"
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno() if proc.stderr is not None and not proc.stderr.closed else None
    buf = bytearray()
    sel = selectors.DefaultSelector()
    sel.register(stdout_fd, selectors.EVENT_READ, data="stdout")
    if stderr_fd is not None:
        sel.register(stderr_fd, selectors.EVENT_READ, data="stderr")
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, "TIMEOUT"
            events = sel.select(timeout=remaining)
            if not events:
                return None, "TIMEOUT"
            for key, _mask in events:
                if key.data == "stderr":
                    try:
                        err_chunk = os.read(key.fd, 4096)
                    except OSError:
                        err_chunk = b""
                    if not err_chunk:
                        sel.unregister(key.fd)
                    elif stderr_buf is not None and len(stderr_buf) < max_stderr_bytes:
                        take = max_stderr_bytes - len(stderr_buf)
                        stderr_buf.extend(err_chunk[:take])
                    continue

                try:
                    chunk = os.read(stdout_fd, 4096)
                except OSError as exc:
                    return None, f"RPC read error: {exc}"
                if not chunk:
                    return None, "EOF"
                buf.extend(chunk)
                if len(buf) > _MAX_RPC_LINE_BYTES and b"\n" not in buf:
                    return None, "RPC response line exceeded maximum size"
                while b"\n" in buf:
                    line_bytes, _, rest = buf.partition(b"\n")
                    buf = bytearray(rest)
                    if len(line_bytes) > _MAX_RPC_LINE_BYTES:
                        return None, "RPC response line exceeded maximum size"
                    raw_line = line_bytes.decode("utf-8", errors="replace").strip()
                    if not raw_line:
                        continue
                    try:
                        msg = json.loads(raw_line)
                    except (json.JSONDecodeError, RecursionError) as exc:
                        return None, f"invalid JSON-RPC response: {exc}"
                    if not isinstance(msg, dict):
                        return None, f"invalid JSON-RPC frame: {_sanitize_text(raw_line)}"
                    # Skip JSON-RPC notifications (e.g., session/update) that carry no request id.
                    if "id" not in msg:
                        continue
                    msg_id = msg.get("id")
                    if type(msg_id) is int and msg_id == expected_id:
                        return msg, None
    finally:
        sel.close()


def _drain_stderr_bounded(proc: subprocess.Popen[bytes], max_bytes: int = 4096) -> str:
    """Deadline-bounded (100ms) non-blocking stderr drain via selectors (never hangs)."""
    if proc.stderr is None or proc.stderr.closed:
        return ""
    fd = proc.stderr.fileno()
    buf = bytearray()
    deadline = time.monotonic() + 0.1
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    try:
        while len(buf) < max_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not sel.select(timeout=min(0.05, remaining)):
                break
            chunk = os.read(fd, min(1024, max_bytes - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
    except (OSError, ValueError):
        pass
    finally:
        sel.close()
    return buf.decode("utf-8", errors="replace").strip()


def _read_overlay_json_nofollow(path: Path) -> object | None:
    """Safely read a regular, euid-owned overlay JSON file without following symlinks."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if os.name == "posix" and o_nofollow == 0:
        return None
    flags = os.O_RDONLY | o_nofollow | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o022) != 0
            or st.st_size <= 0
            or st.st_size > _MAX_HOOK_FILE_BYTES
        ):
            return None
        raw = os.read(fd, _MAX_HOOK_FILE_BYTES).decode("utf-8")
        parsed: object = json.loads(raw)
        return parsed
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    finally:
        os.close(fd)


def _extract_staged_hook_cmd(hooks_file: Path, settings_file: Path) -> list[str] | None:
    """Parse and validate staged ``settings.json`` and ``hooks.json`` overlay contracts."""
    settings_data = _read_overlay_json_nofollow(settings_file)
    hooks_data = _read_overlay_json_nofollow(hooks_file)
    if not isinstance(settings_data, dict) or settings_data.get("toolPermission") != "strict":
        return None
    if settings_data.get("allowNonWorkspaceAccess") is not False:
        return None
    if any(
        settings_data.get(bad_key)
        for bad_key in ("disabled", "disableHooks", "allowAllTools", "bypassPermissions")
    ):
        return None
    if not isinstance(hooks_data, dict):
        return None
    hooks_obj = hooks_data.get("hooks")
    if not isinstance(hooks_obj, dict):
        return None
    pre_list = hooks_obj.get("PreToolUse")
    if not isinstance(pre_list, list) or not pre_list:
        return None
    first_cmd: list[str] | None = None
    for entry in pre_list:
        if not isinstance(entry, dict):
            return None
        if entry.get("matcher") not in ("*", ".*"):
            return None
        inner_hooks = entry.get("hooks")
        if not isinstance(inner_hooks, list) or not inner_hooks:
            return None
        for hook_item in inner_hooks:
            if not isinstance(hook_item, dict):
                return None
            if hook_item.get("type") != "command":
                return None
            raw_cmd = hook_item.get("command")
            if not isinstance(raw_cmd, str) or not raw_cmd.strip():
                return None
            try:
                parsed = shlex.split(raw_cmd)
            except ValueError:
                return None
            if not parsed or "hook-guard" not in parsed:
                return None
            if first_cmd is None:
                first_cmd = parsed
            elif parsed != first_cmd:
                return None
    return first_cmd


def _run_pre_tool_use_probe(
    workspace_root: Path,
    spec: SandboxSpec,
    landlock_abi: int,
    overlay_dir: Path | None,
) -> bool:
    """Verify staged hooks.json/settings.json and execute Landlock-confined hook-guard probe."""
    if landlock_abi < 1 or overlay_dir is None:
        return False
    hooks_file = overlay_dir / "hooks.json"
    settings_file = overlay_dir / "settings.json"
    if not hooks_file.is_file() or not settings_file.is_file():
        return False

    cmd = _extract_staged_hook_cmd(hooks_file, settings_file)
    if cmd is None:
        return False

    env = _sanitized_probe_env(include_pythonpath=True)

    allow_payload = json.dumps({"tool_name": "read_file", "tool_input": {"Path": "README.md"}})
    deny_payload = json.dumps(
        {"tool_name": "read_file", "tool_input": {"Path": "~/.ssh/id_ed25519"}}
    )
    try:
        allow_proc = subprocess.run(  # noqa: S603
            cmd,
            input=allow_payload,
            capture_output=True,
            text=True,
            timeout=5,
            cwd=workspace_root,
            env=env,
            preexec_fn=lambda: apply_landlock_in_child(spec),
            check=False,
        )
        deny_proc = subprocess.run(  # noqa: S603
            cmd,
            input=deny_payload,
            capture_output=True,
            text=True,
            timeout=5,
            cwd=workspace_root,
            env=env,
            preexec_fn=lambda: apply_landlock_in_child(spec),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False

    if allow_proc.returncode != 0 or deny_proc.returncode != 0:
        return False
    try:
        allow_dec = json.loads(allow_proc.stdout.strip())
        deny_dec = json.loads(deny_proc.stdout.strip())
    except json.JSONDecodeError:
        return False
    return (
        isinstance(allow_dec, dict)
        and allow_dec.get("decision") == "allow"
        and isinstance(deny_dec, dict)
        and deny_dec.get("decision") == "deny"
    )


def _run_acp_handshake(
    agy_bin: str,
    workspace_root: Path,
    landlock_abi: int,
    *,
    handshake_timeout: float = 10.0,
    overlay_app_data_dir: Path | None = None,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    extra_read_paths: tuple[Path, ...] = (),
    extra_write_paths: tuple[Path, ...] = (),
    probe_env_overrides: Mapping[str, str] | None = None,
) -> tuple[bool, str, bool]:
    if landlock_abi < 1:
        return False, "skipped: OS sandbox unavailable (landlock_abi < 1)", False
    try:
        cmd = shlex.split(agy_bin)
    except ValueError as exc:
        return False, f"invalid agy binary command: {exc}", False
    if not cmd:
        return False, "empty agy binary command", False
    if os.path.sep in cmd[0] or Path(cmd[0]).is_absolute():
        cand = cmd[0]
        resolved_first: str | None = (
            cand if os.path.isfile(cand) and os.access(cand, os.X_OK) else None
        )
    else:
        resolved_first = shutil.which(cmd[0])
    if resolved_first is None:
        return False, f"agy binary not found or not executable: {cmd[0]}", False

    eff_home = home_dir if home_dir is not None else Path.home()
    eff_state = state_dir
    if eff_state is None:
        xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
        eff_state = (
            Path(xdg_state) / "mcp-agy-link"
            if xdg_state and Path(xdg_state).is_absolute()
            else eff_home / ".local" / "state" / "mcp-agy-link"
        )

    with (
        tempfile.TemporaryDirectory(prefix="mcp-agy-doctor-") as tmp,
        stage_overlay("low", workspace_root, app_data_dir=overlay_app_data_dir) as overlay_ctx,
    ):
        tmp_path = Path(tmp)
        log_file = tmp_path / "doctor-acp.log"
        pkg_src = Path(__file__).resolve().parents[1]
        src_parent = pkg_src.parent
        extra_src_paths = (pkg_src, src_parent) if src_parent.name == "src" else (pkg_src,)
        cmd_read_paths = tuple(
            p for p in (Path(resolved_first), *extra_src_paths, *extra_read_paths) if p.exists()
        )
        spec = build_default_sandbox_spec(
            workspace_root=workspace_root,
            home_dir=eff_home,
            state_dir=eff_state,
            cache_dir=tmp_path,
            overlay_dir=overlay_ctx.overlay_dir,
            extra_read_paths=cmd_read_paths,
            extra_write_paths=extra_write_paths,
        )
        # Never mutate live ~/.gemini/antigravity-cli/ pre-fork from doctor:
        # scope pre-fork write target creation strictly to doctor's temp dir and overlay cache.
        isolated_write_paths = tuple(
            p
            for p in spec.write_paths
            if p == tmp_path
            or tmp_path in p.parents
            or (overlay_ctx.overlay_dir is not None and p == overlay_ctx.overlay_dir / "cache")
            or p in extra_write_paths
        )
        prepare_sandbox_write_targets(
            SandboxSpec(
                workspace_root=spec.workspace_root,
                read_paths=spec.read_paths,
                write_paths=isolated_write_paths,
                allow_network=spec.allow_network,
                overlay_dir=spec.overlay_dir,
                state_dir=spec.state_dir,
                home_dir=spec.home_dir,
                pinned_workspace_id=spec.pinned_workspace_id,
            )
        )
        env = _sanitized_probe_env(extra_env=probe_env_overrides)

        full_cmd = [
            *cmd,
            "acp",
            *overlay_ctx.agy_flags,
            "--process-per-session",
            "--log-file",
            str(log_file),
        ]
        try:
            with subprocess.Popen(  # noqa: S603
                full_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                preexec_fn=lambda: apply_landlock_in_child(spec),
            ) as proc:
                deadline = time.monotonic() + handshake_timeout
                raw_session_id: str | None = None
                session_id = "unknown"
                err_msg: str | None = None
                eof_default: str | None = None
                terminated_cleanly = True
                stderr_buf = bytearray()
                try:
                    stdin_pipe = proc.stdin
                    if stdin_pipe is None:  # pragma: no cover
                        raise BrokenPipeError("acp child stdin unavailable")
                    init_req = {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": 1, "clientCapabilities": {}},
                    }
                    stdin_pipe.write((json.dumps(init_req) + "\n").encode("utf-8"))
                    stdin_pipe.flush()

                    init_resp, init_err = _read_rpc_response_by_id(
                        proc, 1, deadline, stderr_buf=stderr_buf
                    )
                    if init_err == "TIMEOUT":
                        err_msg = "acp handshake timed out"
                    elif init_resp is None:
                        if init_err and init_err != "EOF":
                            err_msg = init_err
                        else:
                            eof_default = "expected 2 JSON-RPC responses, got 0"
                    elif "result" not in init_resp:
                        err_msg = f"JSON-RPC error: {_sanitize_text(str(init_resp))}"
                    else:
                        sess_req = {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "session/new",
                            "params": {"cwd": str(workspace_root), "mcpServers": []},
                        }
                        stdin_pipe.write((json.dumps(sess_req) + "\n").encode("utf-8"))
                        stdin_pipe.flush()

                        sess_resp, sess_err = _read_rpc_response_by_id(
                            proc, 2, deadline, stderr_buf=stderr_buf
                        )
                        if sess_err == "TIMEOUT":
                            err_msg = "acp handshake timed out"
                        elif sess_resp is None:
                            if sess_err and sess_err != "EOF":
                                err_msg = sess_err
                            else:
                                eof_default = "expected 2 JSON-RPC responses, got 1"
                        elif "result" not in sess_resp or not isinstance(sess_resp["result"], dict):
                            err_msg = f"JSON-RPC error: {_sanitize_text(str(sess_resp))}"
                        else:
                            raw_val = sess_resp["result"].get("sessionId")
                            if isinstance(raw_val, str):
                                raw_session_id = raw_val
                                session_id = _sanitize_text(raw_val) or "unknown"
                except BrokenPipeError:
                    eof_default = "acp child closed stdin unexpectedly"
                finally:
                    stderr_out = ""
                    if eof_default:
                        tail = _drain_stderr_bounded(proc)
                        combined_err = (
                            stderr_buf.decode("utf-8", errors="replace").strip() + " " + tail
                        ).strip()
                        stderr_out = _sanitize_text(combined_err)
                    terminated_cleanly = safe_terminate_sync(
                        proc, eof_wait_seconds=1.5, term_wait_seconds=3.0
                    )
                    if raw_session_id is not None and _SAFE_SESSION_ID_RE.fullmatch(raw_session_id):
                        try:
                            uuid.UUID(raw_session_id)
                        except ValueError:
                            pass
                        else:
                            delete_conversation_sync_best_effort(
                                raw_session_id,
                                app_data_dir=overlay_app_data_dir,
                            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"failed to spawn {cmd[0]}: {exc}", False

        if err_msg is not None:
            return False, _sanitize_text(err_msg), False
        if eof_default is not None:
            return False, stderr_out or eof_default, False
        if not terminated_cleanly:
            return False, "acp child failed clean termination", False

        pre_tool_ok = _run_pre_tool_use_probe(
            workspace_root,
            spec,
            landlock_abi,
            overlay_ctx.overlay_dir,
        )
        return True, f"initialize + session/new ok (sessionId={session_id})", pre_tool_ok


def run_doctor(
    *,
    agy_bin: str | None = None,
    workspace_root: Path | None = None,
    cli_db_path: Path | None = None,
    handshake_timeout: float = 10.0,
    overlay_app_data_dir: Path | None = None,
    extra_read_paths: tuple[Path, ...] = (),
    extra_write_paths: tuple[Path, ...] = (),
    probe_env_overrides: Mapping[str, str] | None = None,
) -> DoctorReport:
    """Run all runtime, sandbox, and ACP handshake checks."""
    db_path = cli_db_path or (
        Path.home() / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )
    uid_ok, uid_detail = _check_uid_and_db(db_path)
    landlock_abi = probe_landlock()

    if not uid_ok:
        return DoctorReport(
            healthy=False,
            euid=os.geteuid(),
            uid_check_ok=False,
            uid_check_detail=uid_detail,
            landlock_abi=landlock_abi,
            bwrap_ok=False,
            bwrap_detail="skipped: uid/inode check failed",
            acp_handshake_ok=False,
            acp_handshake_detail="skipped: uid/inode check failed",
            pre_tool_use_ok=False,
            network_isolation=("hook_guard_only_landlock_fs" if landlock_abi >= 1 else "none"),
        )

    bwrap_ok, bwrap_detail = probe_bwrap()
    if sys.platform != "linux" or landlock_abi < 1:
        return DoctorReport(
            healthy=False,
            euid=os.geteuid(),
            uid_check_ok=True,
            uid_check_detail=uid_detail,
            landlock_abi=landlock_abi,
            bwrap_ok=bwrap_ok,
            bwrap_detail=bwrap_detail,
            acp_handshake_ok=False,
            acp_handshake_detail="skipped: OS sandbox unavailable (landlock_abi < 1)",
            pre_tool_use_ok=False,
            network_isolation="none",
        )

    try:
        ws = (
            validate_safe_workspace_root(workspace_root)
            if workspace_root is not None
            else resolve_default_workspace_dir()
        )
        resolved_bin = agy_bin if agy_bin is not None else (shutil.which("agy") or "agy")

        acp_ok, acp_detail, pre_tool_ok = _run_acp_handshake(
            resolved_bin,
            ws,
            landlock_abi,
            handshake_timeout=handshake_timeout,
            overlay_app_data_dir=overlay_app_data_dir,
            extra_read_paths=extra_read_paths,
            extra_write_paths=extra_write_paths,
            probe_env_overrides=probe_env_overrides,
        )
    except (ValueError, OSError, SandboxError) as exc:
        return DoctorReport(
            healthy=False,
            euid=os.geteuid(),
            uid_check_ok=uid_ok,
            uid_check_detail=uid_detail,
            landlock_abi=landlock_abi,
            bwrap_ok=bwrap_ok,
            bwrap_detail=bwrap_detail,
            acp_handshake_ok=False,
            acp_handshake_detail=_sanitize_text(str(exc)),
            pre_tool_use_ok=False,
            network_isolation="hook_guard_only_landlock_fs",
        )

    healthy = uid_ok and acp_ok and pre_tool_ok and landlock_abi >= 1
    return DoctorReport(
        healthy=healthy,
        euid=os.geteuid(),
        uid_check_ok=uid_ok,
        uid_check_detail=uid_detail,
        landlock_abi=landlock_abi,
        bwrap_ok=bwrap_ok,
        bwrap_detail=bwrap_detail,
        acp_handshake_ok=acp_ok,
        acp_handshake_detail=acp_detail,
        pre_tool_use_ok=pre_tool_ok,
        network_isolation="hook_guard_only_landlock_fs",
    )
