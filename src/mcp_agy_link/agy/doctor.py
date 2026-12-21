"""Runtime diagnostics for mcp-agy-link (`mcp-agy-link doctor`)."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from mcp_agy_link.agy.locks import UidSplitBrainError, verify_uid_and_db_inode
from mcp_agy_link.agy.proc_safety import safe_terminate_sync
from mcp_agy_link.agy.sandbox import (
    build_default_sandbox_spec,
    probe_bwrap,
    probe_landlock,
)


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
        ]
        return "\n".join(lines)


def _check_uid_and_db(cli_db_path: Path) -> tuple[bool, str]:
    if os.geteuid() == 0:
        return False, "Refusing to run as root (euid=0)"
    if not cli_db_path.exists():
        return True, f"DB not yet present at {cli_db_path}"
    try:
        verify_uid_and_db_inode(cli_db_path)
    except UidSplitBrainError as exc:
        return False, str(exc)
    return True, f"verified {cli_db_path}"


def _run_acp_handshake(
    agy_bin: str,
    workspace_root: Path,
    landlock_abi: int,
    *,
    handshake_timeout: float = 10.0,
) -> tuple[bool, str, bool]:
    cmd = shlex.split(agy_bin)
    if not cmd:
        return False, "empty agy binary command", False
    if not Path(cmd[0]).exists() and shutil.which(cmd[0]) is None:
        return False, f"agy binary not found: {cmd[0]}", False

    with tempfile.TemporaryDirectory(prefix="mcp-agy-doctor-") as tmp:
        tmp_path = Path(tmp)
        log_file = tmp_path / "doctor-acp.log"
        db_file = tmp_path / "conversation_summaries.db"
        sentinel_file = tmp_path / "pre_tool_use_sentinel.txt"
        cmd_read_paths = tuple(Path(tok) for tok in cmd if Path(tok).exists())
        spec = build_default_sandbox_spec(
            workspace_root=workspace_root,
            cache_dir=tmp_path,
            extra_read_paths=cmd_read_paths,
        )
        env = os.environ.copy()
        env["FAKE_AGY_DB_PATH"] = str(db_file)
        sentinel_cmd = (
            f"from pathlib import Path; "
            f"Path({str(sentinel_file)!r}).write_text('ok', encoding='utf-8')"
        )
        env["PRE_TOOL_USE_CMD"] = f"{shlex.quote(sys.executable)} -c {shlex.quote(sentinel_cmd)}"

        preexec = None
        if landlock_abi >= 1:
            from mcp_agy_link.agy.sandbox import apply_landlock_in_child

            def _confine() -> None:
                apply_landlock_in_child(spec)

            preexec = _confine

        full_cmd = [*cmd, "acp", "--process-per-session", "--log-file", str(log_file)]
        try:
            proc = subprocess.Popen(  # noqa: S603
                full_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                preexec_fn=preexec,
            )
        except OSError as exc:
            return False, f"failed to spawn {cmd[0]}: {exc}", False

        try:
            reqs = (
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {}})
                + "\n"
            )
            stdout_data, stderr_data = proc.communicate(input=reqs, timeout=handshake_timeout)
        except subprocess.TimeoutExpired:
            safe_terminate_sync(proc, eof_wait_seconds=0.5, term_wait_seconds=3.0)
            return False, "acp handshake timed out", False

        lines = [line for line in stdout_data.splitlines() if line.strip()]
        if len(lines) < 2:
            detail = stderr_data.strip() or f"expected 2 JSON-RPC responses, got {len(lines)}"
            return False, detail, False

        try:
            init_resp = json.loads(lines[0])
            sess_resp = json.loads(lines[1])
        except json.JSONDecodeError as exc:
            return False, f"invalid JSON-RPC response: {exc}", False

        if "result" not in init_resp or "result" not in sess_resp:
            return False, f"JSON-RPC error: {lines}", False

        session_id = sess_resp["result"].get("sessionId", "unknown")
        sentinel_written = (
            sentinel_file.is_file() and sentinel_file.read_text(encoding="utf-8").strip() == "ok"
        )
        return True, f"initialize + session/new ok (sessionId={session_id})", sentinel_written


def run_doctor(
    *,
    agy_bin: str | None = None,
    workspace_root: Path | None = None,
    cli_db_path: Path | None = None,
    handshake_timeout: float = 10.0,
) -> DoctorReport:
    """Run all runtime, sandbox, and ACP handshake checks."""
    ws = (workspace_root or Path.cwd()).resolve()
    db_path = cli_db_path or (
        Path.home() / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )
    resolved_bin = agy_bin if agy_bin is not None else (shutil.which("agy") or "agy")

    uid_ok, uid_detail = _check_uid_and_db(db_path)
    landlock_abi = probe_landlock()
    bwrap_ok, bwrap_detail = probe_bwrap()
    acp_ok, acp_detail, pre_tool_ok = _run_acp_handshake(
        resolved_bin,
        ws,
        landlock_abi,
        handshake_timeout=handshake_timeout,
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
    )
