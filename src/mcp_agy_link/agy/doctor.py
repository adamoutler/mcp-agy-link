"""Runtime diagnostics for mcp-agy-link (`mcp-agy-link doctor`)."""

from __future__ import annotations

import json
import os
import selectors
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from mcp_agy_link.agy.conv_service import delete_conversation_sync_best_effort
from mcp_agy_link.agy.locks import UidSplitBrainError, verify_uid_and_db_inode
from mcp_agy_link.agy.overlay import stage_overlay
from mcp_agy_link.agy.proc_safety import safe_terminate_sync
from mcp_agy_link.agy.sandbox import (
    SandboxSpec,
    apply_landlock_in_child,
    build_default_sandbox_spec,
    prepare_sandbox_write_targets,
    probe_bwrap,
    probe_landlock,
)
from mcp_agy_link.config import resolve_default_workspace_dir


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
            f"({self.bwrap_detail.splitlines()[0]})",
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
) -> tuple[dict[str, object] | None, str | None]:
    """Read newline-delimited JSON-RPC frames until expected_id or deadline."""
    if proc.stdout is None:
        return None, "EOF"
    fd = proc.stdout.fileno()
    buf = bytearray()
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, "TIMEOUT"
            events = sel.select(timeout=remaining)
            if not events:
                return None, "TIMEOUT"
            chunk = os.read(fd, 1)
            if not chunk:
                return None, "EOF"
            if chunk == b"\n":
                raw_line = buf.decode("utf-8", errors="replace").strip()
                buf.clear()
                if not raw_line:
                    continue
                try:
                    msg = json.loads(raw_line)
                except json.JSONDecodeError as exc:
                    return None, f"invalid JSON-RPC response: {exc}"
                if not isinstance(msg, dict):
                    return None, f"invalid JSON-RPC frame: {raw_line}"
                # Skip JSON-RPC notifications (e.g., session/update) that carry no request id.
                if "id" not in msg:
                    continue
                if msg.get("id") == expected_id:
                    return msg, None
            else:
                buf.extend(chunk)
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


def _extract_staged_hook_cmd(hooks_file: Path, settings_file: Path) -> list[str] | None:
    """Parse and validate staged ``settings.json`` and ``hooks.json`` overlay contracts."""
    try:
        settings_data = json.loads(settings_file.read_text(encoding="utf-8"))
        hooks_data = json.loads(hooks_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(settings_data, dict) or settings_data.get("toolPermission") != "strict":
        return None
    if settings_data.get("allowNonWorkspaceAccess") is not False:
        return None
    if not isinstance(hooks_data, dict):
        return None
    hooks_obj = hooks_data.get("hooks")
    if not isinstance(hooks_obj, dict):
        return None
    pre_list = hooks_obj.get("PreToolUse")
    if not isinstance(pre_list, list) or not pre_list or not isinstance(pre_list[0], dict):
        return None
    inner_hooks = pre_list[0].get("hooks")
    if not isinstance(inner_hooks, list) or not inner_hooks or not isinstance(inner_hooks[0], dict):
        return None
    raw_cmd = inner_hooks[0].get("command")
    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        return None
    try:
        parsed = shlex.split(raw_cmd)
    except ValueError:
        return None
    return parsed if parsed else None


def _run_pre_tool_use_probe(
    workspace_root: Path,
    spec: SandboxSpec,
    landlock_abi: int,
    overlay_dir: Path | None,
) -> bool:
    """Verify staged hooks.json/settings.json and execute Landlock-confined hook-guard probe."""
    if overlay_dir is None:
        return False
    hooks_file = overlay_dir / "hooks.json"
    settings_file = overlay_dir / "settings.json"
    if not hooks_file.is_file() or not settings_file.is_file():
        return False

    cmd = _extract_staged_hook_cmd(hooks_file, settings_file)
    if cmd is None:
        return False

    if landlock_abi >= 1:
        prepare_sandbox_write_targets(spec)
    preexec = (lambda: apply_landlock_in_child(spec)) if landlock_abi >= 1 else None
    src_dir = str(Path(__file__).resolve().parents[2])
    env = {**os.environ, "PYTHONPATH": src_dir}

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
            env=env,
            preexec_fn=preexec,
            check=False,
        )
        deny_proc = subprocess.run(  # noqa: S603
            cmd,
            input=deny_payload,
            capture_output=True,
            text=True,
            timeout=5,
            env=env,
            preexec_fn=preexec,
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
) -> tuple[bool, str, bool]:
    cmd = shlex.split(agy_bin)
    if not cmd:
        return False, "empty agy binary command", False
    resolved_first = shutil.which(cmd[0]) if not Path(cmd[0]).exists() else cmd[0]
    if resolved_first is None:
        return False, f"agy binary not found: {cmd[0]}", False

    with (
        tempfile.TemporaryDirectory(prefix="mcp-agy-doctor-") as tmp,
        stage_overlay("low", workspace_root, app_data_dir=overlay_app_data_dir) as overlay_ctx,
    ):
        tmp_path = Path(tmp)
        log_file = tmp_path / "doctor-acp.log"
        db_file = tmp_path / "conversation_summaries.db"
        repo_src = Path(__file__).resolve().parents[2]
        cmd_read_paths = tuple(
            Path(tok) for tok in (resolved_first, *cmd[1:], str(repo_src)) if Path(tok).exists()
        )
        spec = build_default_sandbox_spec(
            workspace_root=workspace_root,
            cache_dir=tmp_path,
            overlay_dir=overlay_ctx.overlay_dir,
            extra_read_paths=cmd_read_paths,
        )
        if landlock_abi >= 1:
            prepare_sandbox_write_targets(spec)
        env = os.environ.copy()
        env["FAKE_AGY_DB_PATH"] = str(db_file)

        preexec = (lambda: apply_landlock_in_child(spec)) if landlock_abi >= 1 else None
        full_cmd = [
            *cmd,
            "acp",
            *overlay_ctx.agy_flags,
            "--process-per-session",
            "--log-file",
            str(log_file),
        ]
        try:
            proc = subprocess.Popen(  # noqa: S603
                full_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                preexec_fn=preexec,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"failed to spawn {cmd[0]}: {exc}", False

        deadline = time.monotonic() + handshake_timeout
        session_id = "unknown"
        err_msg: str | None = None
        eof_default: str | None = None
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

            init_resp, init_err = _read_rpc_response_by_id(proc, 1, deadline)
            if init_err == "TIMEOUT":
                err_msg = "acp handshake timed out"
            elif init_resp is None:
                if init_err and init_err != "EOF":
                    err_msg = init_err
                else:
                    eof_default = "expected 2 JSON-RPC responses, got 0"
            elif "result" not in init_resp:
                err_msg = f"JSON-RPC error: {init_resp}"
            else:
                sess_req = {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/new",
                    "params": {"cwd": str(workspace_root), "mcpServers": []},
                }
                stdin_pipe.write((json.dumps(sess_req) + "\n").encode("utf-8"))
                stdin_pipe.flush()

                sess_resp, sess_err = _read_rpc_response_by_id(proc, 2, deadline)
                if sess_err == "TIMEOUT":
                    err_msg = "acp handshake timed out"
                elif sess_resp is None:
                    if sess_err and sess_err != "EOF":
                        err_msg = sess_err
                    else:
                        eof_default = "expected 2 JSON-RPC responses, got 1"
                elif "result" not in sess_resp or not isinstance(sess_resp["result"], dict):
                    err_msg = f"JSON-RPC error: {sess_resp}"
                else:
                    session_id = str(sess_resp["result"].get("sessionId", "unknown"))
        except BrokenPipeError:
            eof_default = "acp child closed stdin unexpectedly"
        finally:
            stderr_out = _drain_stderr_bounded(proc) if eof_default is not None else ""
            safe_terminate_sync(proc, eof_wait_seconds=1.5, term_wait_seconds=3.0)
            if session_id != "unknown":
                delete_conversation_sync_best_effort(
                    session_id,
                    app_data_dir=overlay_app_data_dir,
                )

        if err_msg is not None:
            return False, err_msg, False
        if eof_default is not None:
            return False, stderr_out or eof_default, False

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
) -> DoctorReport:
    """Run all runtime, sandbox, and ACP handshake checks."""
    ws = workspace_root.resolve() if workspace_root is not None else resolve_default_workspace_dir()
    db_path = cli_db_path or (
        Path.home() / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )
    resolved_bin = agy_bin if agy_bin is not None else (shutil.which("agy") or "agy")

    uid_ok, uid_detail = _check_uid_and_db(db_path)
    landlock_abi = probe_landlock()
    bwrap_ok, bwrap_detail = probe_bwrap()
    if not uid_ok:
        acp_ok, acp_detail, pre_tool_ok = (
            False,
            "skipped: uid/inode check failed",
            False,
        )
    else:
        acp_ok, acp_detail, pre_tool_ok = _run_acp_handshake(
            resolved_bin,
            ws,
            landlock_abi,
            handshake_timeout=handshake_timeout,
            overlay_app_data_dir=overlay_app_data_dir,
        )

    healthy = uid_ok and acp_ok and pre_tool_ok and (sys.platform != "linux" or landlock_abi >= 1)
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
        network_isolation=("bwrap_unshare_net" if bwrap_ok else "hook_guard_only_landlock_fs"),
    )
