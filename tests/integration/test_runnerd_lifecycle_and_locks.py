"""Integration tests for runnerd socket, ACP worker, PresenceLock, and SIGTERM teardown."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_agy_link.agy.acp_worker import (
    AcpTurnRequest,
    escape_leading_slash_for_low,
    prepare_prompt_text,
    run_acp_turn,
)
from mcp_agy_link.agy.catalog import list_conversations
from mcp_agy_link.agy.locks import ConversationBusyError, PresenceLock
from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.yolo_gate import build_yolo_approval_proof, pin_directory_stat
from mcp_agy_link.models import JobStatus
from mcp_agy_link.runner.client import RunnerClient, RunnerClientError
from mcp_agy_link.runner.daemon import RunnerDaemon, _remove_stale_socket
from mcp_agy_link.runner.spool import append_spool_event, read_spool_events, validate_job_id

_FAKE_AGY = Path(__file__).resolve().parents[1] / "fake_agy" / "cli.py"


def _yolo_proof_kwargs(
    daemon: RunnerDaemon,
    *,
    message: str,
    conversation_id: str | None = None,
    enable_browser: bool = False,
    slash_command: str | None = None,
    when_quota_ready: bool = False,
    wait_seconds: int = 8,
    caller_client_id: str = "local-ipc",
    pinned_project_id: str = "default-cli-project",
) -> dict[str, Any]:
    ws_str = str(daemon.config.default_dir.resolve())
    st = pin_directory_stat(Path(ws_str))
    assert st is not None
    actual_pid = "" if conversation_id is not None else pinned_project_id
    proof = build_yolo_approval_proof(
        daemon.state_db.hmac_key,
        message=message,
        workspace_root=ws_str,
        st_dev=st[0],
        st_ino=st[1],
        conversation_id=conversation_id,
        enable_browser=enable_browser,
        slash_command=slash_command,
        caller_client_id=caller_client_id,
        pinned_project_id=actual_pid,
        when_quota_ready=when_quota_ready,
        wait_seconds=wait_seconds,
    )
    return {
        "pinned_workspace_root": ws_str,
        "pinned_project_id": actual_pid,
        "pinned_workspace_stat": st,
        "approval_proof": proof,
        "caller_client_id": caller_client_id,
    }


def _make_config(
    tmp_path: Path, *, webhook_url: str | None = None, allow_yolo: bool = True
) -> AppConfig:
    ws = tmp_path / "default_ws"
    ws.mkdir(parents=True, exist_ok=True)
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    return AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=allow_yolo,
        wait_seconds=8,
        new_title_prefix="[Bridge]",
        webhook_url=webhook_url,
    )


def test_slash_command_escaping_and_prompt_prep() -> None:
    assert escape_leading_slash_for_low("/browser open") == "\\/browser open"
    assert escape_leading_slash_for_low("  /swarm run") == "  \\/swarm run"
    assert escape_leading_slash_for_low("plain prompt") == "plain prompt"
    assert prepare_prompt_text("/goal hi", pathway="low") == "\\/goal hi"
    assert (
        prepare_prompt_text("check page", pathway="yolo", enable_browser=True)
        == "/browser check page"
    )
    assert prepare_prompt_text("run", pathway="yolo", slash_command="/plan") == "/plan run"
    assert prepare_prompt_text("/browser already", pathway="yolo", enable_browser=True) == (
        "/browser already"
    )
    assert prepare_prompt_text("plain", pathway="yolo") == "plain"


def test_spool_security_and_stale_socket_guard(tmp_path: Path) -> None:
    state_dir = tmp_path / "state" / "mcp-agy-link"
    with pytest.raises(ValueError, match="Unsafe job_id"):
        validate_job_id("../escape")
    ev_path = append_spool_event(state_dir, "job-ok-1", {"type": "chunk", "text": "hello"})
    assert stat.S_IMODE(os.lstat(ev_path).st_mode) == 0o600
    assert read_spool_events(state_dir, "job-ok-1") == [{"type": "chunk", "text": "hello"}]
    assert read_spool_events(state_dir, "job-missing") == []

    # Oversized spool cap enforced
    with pytest.raises(ValueError, match="byte cap"):
        append_spool_event(state_dir, "job-cap", {"data": "x" * 200}, max_bytes=50)

    # Pre-planted symlinked spool rejected
    sym_spool = state_dir / "jobs" / "job-sym.ndjson"
    real_target = tmp_path / "target.txt"
    real_target.write_text("x", encoding="utf-8")
    sym_spool.symlink_to(real_target)
    with pytest.raises(OSError):
        append_spool_event(state_dir, "job-sym", {"k": "v"})

    # Non-socket path refused by _remove_stale_socket
    not_sock = tmp_path / "regular.sock"
    not_sock.write_text("not a socket", encoding="utf-8")
    with pytest.raises(PermissionError, match="non-socket"):
        _remove_stale_socket(not_sock)


@pytest.mark.asyncio
async def test_runnerd_shared_history_low_new_then_yolo_continue_and_webhook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_data = tmp_path / "home" / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True)
    cli_db = app_data / "conversation_summaries.db"
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(cli_db))
    monkeypatch.setenv("FAKE_AGY_ECHO_ARGS", "1")
    monkeypatch.setenv("FAKE_AGY_SESSION_TITLE", "Meatloaf Prototype Plan")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    webhook_events: list[tuple[str, dict[str, Any]]] = []

    async def _fake_webhook(url: str, payload: dict[str, Any]) -> int:
        webhook_events.append((url, payload))
        return 200

    cfg = _make_config(tmp_path, webhook_url="https://hooks.example.com/done")
    daemon = RunnerDaemon(
        cfg,
        agy_bin=(sys.executable, str(_FAKE_AGY)),
        cli_db_path=cli_db,
        app_data_dir=app_data,
        home_dir=tmp_path / "home",
        presence_dir=app_data / "presence",
        webhook_sender=_fake_webhook,
        skip_uid_check=True,
    )
    await daemon.start()
    try:
        assert stat.S_IMODE(os.lstat(daemon.socket_path).st_mode) == 0o600
        client = RunnerClient(daemon.socket_path)
        assert await client.ping() is True
        tel = await client.telemetry()
        assert tel["ok"] is True

        # 1. Start a NEW chat in default_dir via Pathway 1 ("low")
        low_res = await client.dispatch_turn(
            message="/browser turn idea into plan",
            pathway="low",
            project=None,
            conversation_id=None,
            wait_seconds=5,
        )
        assert low_res["ok"] is True, low_res
        assert low_res["status"] == JobStatus.COMPLETED.value
        conv_uuid = low_res["conversation_uuid"]
        assert isinstance(conv_uuid, str) and len(conv_uuid) == 36
        assert low_res["title"] == "[Bridge] Meatloaf Prototype Plan"
        assert "mode=plan" in low_res["response_text"]
        assert "\\/browser" in low_res["response_text"]
        assert "skip_perms=False" in low_res["response_text"]
        assert (app_data / "conversations" / f"{conv_uuid}.db").is_file()

        # Immediately visible in main conversation_summaries.db via list_conversations()
        listed = list_conversations(cfg, cli_db_path=cli_db, desktop_db_path=tmp_path / "none.db")
        assert any(c.conversation_id == conv_uuid for c in listed)

        # 2. Continue that EXACT shared chat in Pathway 2 ("yolo") with enable_browser=True
        monkeypatch.setenv("FAKE_AGY_SESSION_TITLE", "Should Not Overwrite")
        yolo_res = await client.dispatch_turn(
            message="execute plan",
            pathway="yolo",
            project=None,
            conversation_id=conv_uuid,
            enable_browser=True,
            wait_seconds=5,
            **_yolo_proof_kwargs(
                daemon,
                message="execute plan",
                conversation_id=conv_uuid,
                enable_browser=True,
                wait_seconds=5,
            ),
        )
        assert yolo_res["ok"] is True, yolo_res
        assert yolo_res["status"] == JobStatus.COMPLETED.value
        assert yolo_res["conversation_uuid"] == conv_uuid
        assert yolo_res["title"] == "Meatloaf Prototype Plan"
        assert "Should Not Overwrite" not in yolo_res["title"]
        assert "skip_perms=True" in yolo_res["response_text"]
        assert "/browser execute plan" in yolo_res["response_text"]
        assert len(webhook_events) == 2

        # 3. Unknown action & >1 MiB frame rejected gracefully
        bad_act = await client.request({"action": "nope"})
        assert bad_act["ok"] is False
        with pytest.raises(RunnerClientError, match="1 MiB"):
            await client.request({"action": "ping", "pad": "x" * 1_100_000})

        # Send raw >1 MiB frame directly over socket
        reader, writer = await asyncio.open_unix_connection(str(daemon.socket_path))
        writer.write(b"{" + (b"a" * 1_100_000) + b"\n")
        await writer.drain()
        raw_err = await reader.readline()
        writer.close()
        await writer.wait_closed()
        assert json.loads(raw_err.decode("utf-8"))["ok"] is False

        # Send malformed JSON frame
        reader2, writer2 = await asyncio.open_unix_connection(str(daemon.socket_path))
        writer2.write(b"{bad json\n")
        await writer2.drain()
        raw_bad = await reader2.readline()
        writer2.close()
        await writer2.wait_closed()
        assert json.loads(raw_bad.decode("utf-8"))["ok"] is False

        # Send non-dict JSON frame
        reader3, writer3 = await asyncio.open_unix_connection(str(daemon.socket_path))
        writer3.write(b"[1, 2, 3]\n")
        await writer3.drain()
        raw_arr = await reader3.readline()
        writer3.close()
        await writer3.wait_closed()
        assert json.loads(raw_arr.decode("utf-8"))["ok"] is False

        # Calling start on an already-active socket fails closed
        second = RunnerDaemon(cfg, socket_path=daemon.socket_path, skip_uid_check=True)
        with pytest.raises(RuntimeError, match="Active runnerd"):
            await second.start()
        second.state_db.close()

        # get_job & idempotent cancel on completed job
        got = await client.get_job(low_res["job_id"], caller_client_id="local-ipc")
        assert got["status"] == JobStatus.COMPLETED.value
        missing_job = await client.get_job("job-does-not-exist", caller_client_id="local-ipc")
        assert missing_job["ok"] is False
        cancelled_done = await client.cancel_turn(
            job_id=low_res["job_id"],
            caller_scopes=["agy:read", "agy:yolo"],
            caller_client_id="local-ipc",
        )
        assert cancelled_done["status"] == JobStatus.COMPLETED.value
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_acp_worker_3_strike_deny_ignore_eof_quarantine_and_lock_collision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_data = tmp_path / "home" / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True)
    ws = tmp_path / "ws"
    ws.mkdir()
    presence_dir = app_data / "presence"
    cli_db = app_data / "conversation_summaries.db"
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(cli_db))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    # 1. 3-strike denied session/request_permission aborts low-permission turn
    monkeypatch.setenv("FAKE_AGY_REQUEST_DENIED_PERMS", "3")
    res_denied = await run_acp_turn(
        AcpTurnRequest(
            job_id="job-deny-3",
            workspace_root=ws,
            message="try writing",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=tmp_path / "cache" / "deny.log",
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            presence_dir=presence_dir,
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            cache_dir=tmp_path / "cache",
            eof_wait_seconds=0.1,
            term_wait_seconds=1.0,
        )
    )
    assert res_denied.status == JobStatus.FAILED
    assert res_denied.denied_permissions == 3
    assert "3 denied" in (res_denied.error_message or "")
    monkeypatch.delenv("FAKE_AGY_REQUEST_DENIED_PERMS")

    # 2. Slow child ignoring stdin EOF exits cleanly on direct-child SIGTERM
    monkeypatch.setenv("FAKE_AGY_IGNORE_EOF", "1")
    monkeypatch.setenv("FAKE_AGY_IGNORE_EOF_SECONDS", "5")
    res_eof = await run_acp_turn(
        AcpTurnRequest(
            job_id="job-sigterm",
            workspace_root=ws,
            message="slow eof",
            pathway="yolo",
            conversation_uuid=None,
            existing_title=None,
            log_file=tmp_path / "cache" / "eof.log",
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            presence_dir=presence_dir,
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            cache_dir=tmp_path / "cache",
            eof_wait_seconds=0.05,
            term_wait_seconds=2.0,
        )
    )
    assert res_eof.status == JobStatus.COMPLETED
    assert res_eof.quarantined_proc is None
    monkeypatch.delenv("FAKE_AGY_IGNORE_EOF")
    monkeypatch.delenv("FAKE_AGY_IGNORE_EOF_SECONDS")

    # 3. Child ignoring SIGTERM triggers detached quarantine watcher without hanging runnerd
    monkeypatch.setenv("FAKE_AGY_IGNORE_EOF", "1")
    monkeypatch.setenv("FAKE_AGY_IGNORE_EOF_SECONDS", "0.25")
    monkeypatch.setenv("FAKE_AGY_IGNORE_SIGTERM", "1")
    cfg = _make_config(tmp_path)
    daemon = RunnerDaemon(
        cfg,
        agy_bin=(sys.executable, str(_FAKE_AGY)),
        cli_db_path=cli_db,
        app_data_dir=app_data,
        presence_dir=presence_dir,
        eof_wait_seconds=0.02,
        term_wait_seconds=0.05,
        skip_uid_check=True,
    )
    await daemon.start()
    try:
        with monkeypatch.context() as mp_q:
            mp_q.setattr("mcp_agy_link.agy.acp_worker.probe_bwrap", lambda: (False, "landlock"))
            q_res = await daemon.dispatch_turn(
                message="wedged sigterm",
                pathway="yolo",
                wait_seconds=5,
                **_yolo_proof_kwargs(daemon, message="wedged sigterm", wait_seconds=5),
            )
        assert q_res["status"] == JobStatus.FAILED.value
        assert "quarantined" in (q_res["error_message"] or "")
        # Let short-lived fake child (0.25s) exit naturally so quarantine releases cleanly
        await asyncio.sleep(0.35)
    finally:
        await daemon.stop()
    monkeypatch.delenv("FAKE_AGY_IGNORE_SIGTERM")
    monkeypatch.delenv("FAKE_AGY_IGNORE_EOF")
    monkeypatch.delenv("FAKE_AGY_IGNORE_EOF_SECONDS")

    # 4. Bidirectional PresenceLock blocks collision on existing UUID
    busy_uuid = "11111111-2222-4333-8444-555555555555"
    with PresenceLock.acquire(presence_dir, busy_uuid), pytest.raises(ConversationBusyError):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="job-busy",
                workspace_root=ws,
                message="hello",
                pathway="yolo",
                conversation_uuid=busy_uuid,
                existing_title="Busy Chat",
                log_file=tmp_path / "cache" / "busy.log",
                agy_bin=(sys.executable, str(_FAKE_AGY)),
                presence_dir=presence_dir,
                app_data_dir=app_data,
                cache_dir=tmp_path / "cache",
            )
        )


@pytest.mark.asyncio
async def test_runnerd_wait_seconds_ack_cancel_active_and_queued(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_data = tmp_path / "home" / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True)
    cli_db = app_data / "conversation_summaries.db"
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(cli_db))
    monkeypatch.setenv("FAKE_AGY_PROMPT_DELAY_SECONDS", "2.0")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    cfg = _make_config(tmp_path)
    daemon = RunnerDaemon(
        cfg,
        agy_bin=(sys.executable, str(_FAKE_AGY)),
        cli_db_path=cli_db,
        app_data_dir=app_data,
        presence_dir=app_data / "presence",
        eof_wait_seconds=0.05,
        term_wait_seconds=1.5,
        skip_uid_check=True,
    )
    await daemon.start()
    try:
        client = RunnerClient(daemon.socket_path)
        # Immediate running ack (wait_seconds=0) then active cancel_turn
        ack = await client.dispatch_turn(
            message="long running prompt",
            pathway="yolo",
            wait_seconds=0,
            **_yolo_proof_kwargs(daemon, message="long running prompt", wait_seconds=0),
        )
        assert ack["status"] == JobStatus.RUNNING.value
        job_id = ack["job_id"]
        await asyncio.sleep(0.15)
        cancelled = await client.cancel_turn(
            job_id=job_id,
            caller_scopes=["agy:read", "agy:yolo"],
            caller_client_id="local-ipc",
        )
        assert cancelled["status"] in (JobStatus.CANCELLED.value, JobStatus.COMPLETED.value)

        # Queued when_quota_ready turn cancelled before dispatch
        queued = await client.dispatch_turn(
            message="queued later",
            pathway="low",
            when_quota_ready=True,
        )
        assert queued["status"] == JobStatus.QUEUED.value
        q_cancel = await client.cancel_turn(
            job_id=queued["job_id"],
            caller_scopes=["agy:read", "agy:yolo"],
            caller_client_id="local-ipc",
        )
        assert q_cancel["status"] == JobStatus.CANCELLED.value
    finally:
        await daemon.stop()

    # Client ping returns False after daemon stopped
    dead_client = RunnerClient(daemon.socket_path, timeout_seconds=0.5)
    assert await dead_client.ping() is False


@pytest.mark.asyncio
async def test_acp_worker_and_daemon_branch_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_agy_link.agy.acp_worker import (
        _build_low_spawn_spec,
        _evaluate_acp_permission,
        _extract_chunk_text,
        _format_new_title,
        _pick_option_id,
        _resolve_agy_cmd,
    )
    from mcp_agy_link.agy.overlay import stage_overlay
    from mcp_agy_link.agy.quota import QuotaBucket, QuotaGroup, QuotaStatus
    from mcp_agy_link.models import RunnerTelemetry
    from mcp_agy_link.runner.daemon import _ensure_socket_parent
    from mcp_agy_link.runner.spool import ensure_spool_dir

    # Helper unit branches in acp_worker
    assert _format_new_title("[Bridge] Already Prefixed", "[Bridge]") == "[Bridge] Already Prefixed"
    assert _format_new_title("Plain Title", "") == "Plain Title"
    assert _pick_option_id({"options": ["not-dict", {"kind": "other"}]}, "allow_once") is None
    assert _pick_option_id({}, "allow_once") is None
    assert (
        _evaluate_acp_permission(
            {"toolCall": "bad"}, workspace_root=tmp_path, pathway="low", state_dir=None
        )
        is False
    )
    assert (
        _evaluate_acp_permission(
            {"toolCall": {"tool_name": "read_file", "rawInput": "bad"}},
            workspace_root=tmp_path,
            pathway="low",
            state_dir=None,
        )
        is False
    )
    ws = tmp_path / "ws"
    ws.mkdir()
    readme = ws / "README.md"
    readme.write_text("hi", encoding="utf-8")
    assert (
        _evaluate_acp_permission(
            {"toolCall": {"name": "read_file", "rawInput": {"Path": str(readme)}}},
            workspace_root=ws,
            pathway="low",
            state_dir=None,
        )
        is True
    )
    assert (
        _extract_chunk_text(
            {
                "content": [
                    {"type": "text", "text": "a"},
                    {"type": "other"},
                    {"type": "text", "text": "b"},
                ]
            }
        )
        == "ab"
    )
    assert _extract_chunk_text({"text": "fallback"}) == "fallback"
    assert _extract_chunk_text({"content": 123}) == ""
    assert _resolve_agy_cmd(("python3 -u /tmp/fake.py",)) == ["python3", "-u", "/tmp/fake.py"]

    # Darwin seatbelt, prefer_bwrap, and no-sandbox fail-closed branches in _build_low_spawn_spec
    app_data = tmp_path / "home" / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True)
    ov = stage_overlay("low", ws, app_data_dir=app_data)
    try:
        req = AcpTurnRequest(
            job_id="job-spec",
            workspace_root=ws,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=tmp_path / "logs" / "spec.log",
            agy_bin=(sys.executable, "-u", str(_FAKE_AGY)),
            home_dir=tmp_path / "home",
            app_data_dir=app_data,
            prefer_bwrap=True,
        )
        with monkeypatch.context() as mp:
            mp.setattr("mcp_agy_link.agy.acp_worker.probe_bwrap", lambda: (True, "ok"))
            bwrap_cmd, _, use_ll = _build_low_spawn_spec(req, ov, ["agy", "acp"])
            assert Path(bwrap_cmd[0]).name == "bwrap" and use_ll is False

            mp.setattr("mcp_agy_link.agy.acp_worker.probe_landlock", lambda: 0)
            req_fb = AcpTurnRequest(
                job_id="job-fb",
                workspace_root=ws,
                message="hi",
                pathway="low",
                conversation_uuid=None,
                existing_title=None,
                log_file=tmp_path / "logs" / "fb.log",
                home_dir=tmp_path / "home",
                app_data_dir=app_data,
            )
            fb_cmd, _, fb_ll = _build_low_spawn_spec(req_fb, ov, ["agy", "acp"])
            assert Path(fb_cmd[0]).name == "bwrap" and fb_ll is False

            mp.setattr("mcp_agy_link.agy.acp_worker.probe_bwrap", lambda: (False, "no"))
            with pytest.raises(
                RuntimeError,
                match="No network-isolating read-only sandbox|No supported read-only sandbox",
            ):
                _build_low_spawn_spec(req_fb, ov, ["agy", "acp"])

            mp.setattr("mcp_agy_link.agy.acp_worker.sys.platform", "darwin")
            sb_cmd, _, sb_ll = _build_low_spawn_spec(req_fb, ov, ["agy", "acp"])
            assert sb_cmd[0] == "sandbox-exec" and sb_ll is False
    finally:
        ov.cleanup()

    # Invalid pathway & child immediate exit failure in run_acp_turn
    with pytest.raises(ValueError, match="Unsupported pathway"):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="bad-pw",
                workspace_root=ws,
                message="x",
                pathway="invalid",  # type: ignore[arg-type]
                conversation_uuid=None,
                existing_title=None,
                log_file=tmp_path / "bad.log",
            )
        )
    monkeypatch.setattr("mcp_agy_link.agy.acp_worker.probe_landlock", lambda: 8)
    eof_fail = await run_acp_turn(
        AcpTurnRequest(
            job_id="eof-fail",
            workspace_root=ws,
            message="x",
            pathway="yolo",
            conversation_uuid=None,
            existing_title=None,
            log_file=tmp_path / "eof_fail.log",
            agy_bin=(sys.executable, "-c", "pass"),
            app_data_dir=app_data,
            presence_dir=app_data / "presence",
        )
    )
    assert eof_fail.status == JobStatus.FAILED
    assert "closed stdout" in (eof_fail.error_message or "")

    # Spool edge cases: symlinked state_dir / jobs_dir, malformed line skipping, truncation
    sym_state = tmp_path / "sym_state"
    sym_state.symlink_to(ws)
    with pytest.raises(PermissionError, match="state_dir"):
        ensure_spool_dir(sym_state)

    real_state = tmp_path / "real_state"
    real_state.mkdir(mode=0o700)
    (real_state / "jobs").symlink_to(ws)
    with pytest.raises(PermissionError, match="spool dir"):
        ensure_spool_dir(real_state)

    clean_state = tmp_path / "clean_state"
    sp = append_spool_event(clean_state, "job-lines", {"type": "chunk", "text": "one"})
    with sp.open("a", encoding="utf-8") as fh:
        fh.write("\n{bad-json\n[1,2]\n")
    append_spool_event(clean_state, "job-lines", {"type": "chunk", "text": "two"})
    evs = read_spool_events(clean_state, "job-lines")
    assert [e["text"] for e in evs] == ["one", "two"]
    trunc = read_spool_events(clean_state, "job-lines", max_bytes=10)
    assert isinstance(trunc, list)

    # Symlinked socket parent refused
    with pytest.raises(PermissionError, match="socket parent"):
        _ensure_socket_parent(sym_state / "runnerd.sock")

    # Stale dead Unix socket cleaned up automatically on RunnerDaemon.start()
    import socket as _socket

    stale_dir = tmp_path / "stale_sock_dir"
    stale_dir.mkdir(mode=0o700)
    stale_sock = stale_dir / "runnerd.sock"
    raw_srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    raw_srv.bind(str(stale_sock))
    raw_srv.close()
    assert stale_sock.exists()
    _remove_stale_socket(stale_sock)
    assert not stale_sock.exists()

    # RunnerClient error responses (empty EOF, malformed JSON, non-dict JSON)
    fake_sock = stale_dir / "fake.sock"
    responses = [b"", b"{bad\n", b"[1]\n"]

    async def _fake_srv_cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.readline()
        payload = responses.pop(0)
        if payload:
            w.write(payload)
            await w.drain()
        w.close()
        await w.wait_closed()

    srv = await asyncio.start_unix_server(_fake_srv_cb, path=str(fake_sock))
    try:
        fc = RunnerClient(fake_sock, timeout_seconds=1.0)
        for _ in range(3):
            with pytest.raises(RunnerClientError):
                await fc.request({"action": "ping"})
    finally:
        srv.close()
        await srv.wait_closed()

    # RunnerDaemon: --no-yolo block, invalid pathway RPC, queued turn dispatch via QuotaScheduler,
    # cancel_turn by conversation_id (active vs NO_ACTIVE_TURN vs unknown), active_conversation_ref
    cli_db = app_data / "conversation_summaries.db"
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(cli_db))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    no_yolo_cfg = _make_config(tmp_path / "ny", allow_yolo=False)
    ny_daemon = RunnerDaemon(
        no_yolo_cfg,
        agy_bin=(sys.executable, str(_FAKE_AGY)),
        cli_db_path=cli_db,
        app_data_dir=app_data,
        home_dir=tmp_path / "home",
        presence_dir=app_data / "presence",
        quota_provider=lambda: asyncio.sleep(
            0,
            result=QuotaStatus(
                groups=(
                    QuotaGroup(
                        name="Pro",
                        buckets=(
                            QuotaBucket(
                                bucket_id="pro",
                                name="Pro",
                                window="5h",
                                remaining_percent=80.0,
                                reset_time=None,
                            ),
                        ),
                    ),
                ),
                telemetry=RunnerTelemetry(),
                raw_mode="pro",
                cached=False,
            ),
        ),
        quota_poll_seconds=0.05,
        skip_uid_check=True,
    )
    await ny_daemon.start()
    try:
        nyc = RunnerClient(ny_daemon.socket_path)
        yolo_denied = await nyc.dispatch_turn(message="nope", pathway="yolo")
        assert yolo_denied["ok"] is False and "no-yolo" in yolo_denied["error"]

        bad_pw = await nyc.request({"action": "dispatch_turn", "pathway": "bogus", "message": "x"})
        assert bad_pw["ok"] is False

        # Queue turn and let QuotaScheduler dispatch & complete it
        q_turn = await nyc.dispatch_turn(
            message="scheduled hello",
            pathway="low",
            when_quota_ready=True,
        )
        assert q_turn["status"] == JobStatus.QUEUED.value
        for _ in range(30):
            polled = await nyc.get_job(q_turn["job_id"], caller_client_id="local-ipc")
            if polled.get("status") == JobStatus.COMPLETED.value:
                break
            await asyncio.sleep(0.05)
        assert polled["status"] == JobStatus.COMPLETED.value
        conv_id = polled["conversation_uuid"]
        ref = ny_daemon.active_conversation_ref(q_turn["job_id"])
        assert ref is not None and ref.uuid == conv_id
        assert ny_daemon.active_conversation_ref("missing") is None

        # cancel_turn by conversation_id when idle -> NO_ACTIVE_TURN
        idle_cancel = await nyc.cancel_turn(
            conversation_id=conv_id,
            caller_scopes=["agy:read", "agy:yolo"],
            caller_client_id="local-ipc",
        )
        assert idle_cancel["status"] == "NO_ACTIVE_TURN"
        assert (await nyc.cancel_turn(job_id="missing-job"))["ok"] is False

        # Evict in-memory cache so get_job_payload reads from disk spool
        ny_daemon._job_outputs.clear()
        from_spool = ny_daemon.get_job_payload(q_turn["job_id"], caller_client_id="local-ipc")
        assert "Ack:" in from_spool["response_text"]
    finally:
        await ny_daemon.stop()

    # Additional RPC error branches in acp_worker (initialize error, session/new error,
    # session/load error, session/set_mode error, session/prompt error, allowed permission)
    rpc_helper = tmp_path / "rpc_helper.py"
    rpc_helper.write_text(
        "import argparse, json, os, sys\n"
        "def main() -> int:\n"
        "    p = argparse.ArgumentParser()\n"
        "    p.add_argument('cmd')\n"
        "    p.add_argument('--process-per-session', action='store_true')\n"
        "    p.add_argument('--log-file', default=None)\n"
        "    p.add_argument('--cli_dir_name', default=None)\n"
        "    p.add_argument('--dangerously-skip-permissions', action='store_true')\n"
        "    p.parse_args()\n"
        "    fail_on = os.environ.get('FAKE_AGY_FAIL_RPC', '')\n"
        "    allow_path = os.environ.get('FAKE_AGY_ALLOW_PATH', '')\n"
        "    sys.stdout.write('WARNING: benign cli banner on stdout\\n')\n"
        "    sys.stdout.write('\\n'); sys.stdout.flush()\n"
        "    for line in sys.stdin:\n"
        "        if not line.strip(): continue\n"
        "        req = json.loads(line); m = req.get('method'); rid = req.get('id')\n"
        "        if m == 'session/cancel': continue\n"
        "        if m == fail_on:\n"
        "            resp = ({'jsonrpc': '2.0', 'id': rid, 'result': {}} if m == 'session/new' "
        "else {'jsonrpc': '2.0', 'id': rid, 'error': {'code': -1, 'message': 'boom'}})\n"
        "        elif m == 'initialize':\n"
        "            resp = {'jsonrpc': '2.0', 'id': rid, 'result': {'protocolVersion': 1}}\n"
        "        elif m in ('session/new', 'session/load'):\n"
        "            sid = '22222222-3333-4444-8555-666666666666'\n"
        "            resp = {'jsonrpc': '2.0', 'id': rid, 'result': {'sessionId': sid}}\n"
        "        elif m == 'session/set_mode':\n"
        "            resp = {'jsonrpc': '2.0', 'id': rid, 'result': {'modeId': 'plan'}}\n"
        "        elif m == 'session/prompt':\n"
        "            if allow_path:\n"
        "                pr = {'jsonrpc': '2.0', 'id': 99, 'method': 'session/request_permission', "
        "'params': {'toolCall': {'tool_name': 'read_file', 'rawInput': {'Path': allow_path}}, "
        "'options': [{'optionId': 'allow_once', 'kind': 'allow_once'}]}}\n"
        "                sys.stdout.write(json.dumps(pr) + '\\n')\n"
        "                sys.stdout.flush()\n"
        "                sys.stdin.readline()\n"
        "            resp = {'jsonrpc': '2.0', 'id': rid, 'result': {'stopReason': 'end_turn'}}\n"
        "        sys.stdout.write(json.dumps(resp) + '\\n'); sys.stdout.flush()\n"
        "    return 0\n"
        "raise SystemExit(main())\n",
        encoding="utf-8",
    )
    for fail_target, pw, conv_arg in [
        ("initialize", "yolo", None),
        ("session/new", "yolo", None),
        ("session/load", "yolo", "22222222-3333-4444-8555-666666666666"),
        ("session/set_mode", "low", None),
        ("session/prompt", "yolo", None),
    ]:
        monkeypatch.setenv("FAKE_AGY_FAIL_RPC", fail_target)
        r_fail = await run_acp_turn(
            AcpTurnRequest(
                job_id=f"fail-{fail_target.replace('/', '-')}",
                workspace_root=ws,
                message="hi",
                pathway=pw,  # type: ignore[arg-type]
                conversation_uuid=conv_arg,
                existing_title="Existing" if conv_arg else None,
                log_file=tmp_path / "cache" / "rpc_fail.log",
                agy_bin=(sys.executable, str(rpc_helper)),
                app_data_dir=app_data,
                home_dir=tmp_path / "home",
                presence_dir=app_data / "presence",
                cache_dir=tmp_path / "cache",
            )
        )
        assert r_fail.status == JobStatus.FAILED

    monkeypatch.delenv("FAKE_AGY_FAIL_RPC")
    monkeypatch.setenv("FAKE_AGY_ALLOW_PATH", str(readme))
    r_allow = await run_acp_turn(
        AcpTurnRequest(
            job_id="allow-perm",
            workspace_root=ws,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=tmp_path / "cache" / "rpc_allow.log",
            agy_bin=(sys.executable, str(rpc_helper)),
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            presence_dir=app_data / "presence",
            cache_dir=tmp_path / "cache",
        )
    )
    assert r_allow.status == JobStatus.COMPLETED, r_allow.error_message
    monkeypatch.delenv("FAKE_AGY_ALLOW_PATH")

    # FIFO non-regular spool guard
    fifo_state = tmp_path / "fifo_state"
    ensure_spool_dir(fifo_state)
    os.mkfifo(fifo_state / "jobs" / "job-fifo.ndjson")
    with pytest.raises(OSError):
        append_spool_event(fifo_state, "job-fifo", {"type": "chunk"})
    with pytest.raises(PermissionError):
        read_spool_events(fifo_state, "job-fifo")

    # Peer UID mismatch closes connection cleanly + extra daemon/spool branches
    import contextlib as _contextlib

    from mcp_agy_link.runner.daemon import _read_peer_uid

    mismatch_cfg = _make_config(tmp_path / "mm", webhook_url="https://hooks.example.com/hook")
    mm_app_data = tmp_path / "mm_home" / ".gemini" / "antigravity-cli"
    mm_app_data.mkdir(parents=True)
    mm_cli_db = mm_app_data / "conversation_summaries.db"
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(mm_cli_db))
    mm_daemon = RunnerDaemon(
        mismatch_cfg,
        agy_bin=(sys.executable, str(_FAKE_AGY)),
        cli_db_path=mm_cli_db,
        app_data_dir=mm_app_data,
        home_dir=tmp_path / "mm_home",
        presence_dir=mm_app_data / "presence",
        skip_uid_check=False,
    )
    await mm_daemon.start()
    try:
        # Empty EOF close
        r0, w0 = await asyncio.open_unix_connection(str(mm_daemon.socket_path))
        w0.close()
        await w0.wait_closed()
        assert await r0.read() == b""

        # Peer UID mismatch: server rejects before reading/responding
        with monkeypatch.context() as mp:
            mp.setattr("mcp_agy_link.runner.daemon._read_peer_uid", lambda _s: 999999)
            r1, w1 = await asyncio.open_unix_connection(str(mm_daemon.socket_path))
            w1.write(b'{"action":"ping"}\n')
            with _contextlib.suppress(ConnectionError, OSError):
                await w1.drain()
                assert await r1.read() == b""
            w1.close()
            with _contextlib.suppress(ConnectionError, OSError):
                await w1.wait_closed()

        # Default _get_quota and default _fire_webhook (via patched send_completion_webhook)
        q_stat = await mm_daemon._get_quota()
        assert q_stat.raw_mode == "pro"
        sent_hooks: list[str] = []

        async def _patched_send_hook(url: str, payload: dict[str, Any], **_kwargs: Any) -> int:
            sent_hooks.append(url)
            return 200

        with monkeypatch.context() as mp:
            mp.setattr("mcp_agy_link.runner.daemon.send_completion_webhook", _patched_send_hook)
            await mm_daemon._fire_webhook({"ok": True})
        assert sent_hooks == ["https://hooks.example.com/hook"]

        # ConversationBusyError & generic exception paths inside _run_job_task
        busy_id = "33333333-4444-4555-8666-777777777777"
        mm_cli_db.parent.mkdir(parents=True, exist_ok=True)
        # Seed conversation in cli_db so resolve_conversation finds it
        first = await mm_daemon.dispatch_turn(
            message="seed",
            pathway="yolo",
            wait_seconds=5,
            **_yolo_proof_kwargs(mm_daemon, message="seed", wait_seconds=5),
        )
        seeded_uuid = first["conversation_uuid"]
        with PresenceLock.acquire(mm_app_data / "presence", seeded_uuid):
            busy_res = await mm_daemon.dispatch_turn(
                message="collide",
                pathway="yolo",
                conversation_id=seeded_uuid,
                wait_seconds=5,
                **_yolo_proof_kwargs(
                    mm_daemon,
                    message="collide",
                    conversation_id=seeded_uuid,
                    wait_seconds=5,
                ),
            )
        assert busy_res["status"] == JobStatus.FAILED.value
        _ = busy_id

        with monkeypatch.context() as mp:

            async def _boom(*_a: Any, **_k: Any) -> Any:
                raise RuntimeError("synthetic worker crash")

            mp.setattr("mcp_agy_link.runner.daemon.run_acp_turn", _boom)
            crash_res = await mm_daemon.dispatch_turn(
                message="crash",
                pathway="yolo",
                wait_seconds=5,
                **_yolo_proof_kwargs(mm_daemon, message="crash", wait_seconds=5),
            )
            assert crash_res["status"] == JobStatus.FAILED.value
            assert "synthetic worker crash" in (crash_res["error_message"] or "")

        # Active turn cancelled by conversation_id (without job_id) + stop() cancelling active turn
        monkeypatch.setenv("FAKE_AGY_PROMPT_DELAY_SECONDS", "2.0")
        long_turn = await mm_daemon.dispatch_turn(
            message="long for conv cancel",
            pathway="yolo",
            conversation_id=seeded_uuid,
            wait_seconds=0,
            **_yolo_proof_kwargs(
                mm_daemon,
                message="long for conv cancel",
                conversation_id=seeded_uuid,
                wait_seconds=0,
            ),
        )
        await asyncio.sleep(0.15)
        by_conv = await mm_daemon.cancel_turn(
            conversation_id=seeded_uuid,
            caller_scopes=["agy:read", "agy:yolo"],
            caller_client_id="local-ipc",
        )
        assert by_conv["status"] in (JobStatus.CANCELLED.value, JobStatus.COMPLETED.value)
        _ = long_turn

        # Start another slow turn and let stop() cancel active tasks + serve_forever cancellation
        await mm_daemon.dispatch_turn(
            message="stop while active",
            pathway="yolo",
            wait_seconds=0,
            **_yolo_proof_kwargs(mm_daemon, message="stop while active", wait_seconds=0),
        )
        await asyncio.sleep(0.1)
    finally:
        await mm_daemon.stop()
        monkeypatch.delenv("FAKE_AGY_PROMPT_DELAY_SECONDS", raising=False)

    # Exercise verify_uid_and_db_inode & serve_forever cancellation on existing cli_db
    sf_daemon = RunnerDaemon(
        _make_config(tmp_path / "sf"),
        cli_db_path=mm_cli_db,
        app_data_dir=mm_app_data,
        skip_uid_check=False,
    )
    sf_task = asyncio.create_task(sf_daemon.serve_forever())
    await asyncio.sleep(0.1)
    sf_task.cancel()
    with _contextlib.suppress(asyncio.CancelledError):
        await sf_task

    # Non-Linux getpeereid fallback branch in _read_peer_uid
    class _FakeSock:
        def fileno(self) -> int:
            return 9

    with monkeypatch.context() as mp:
        mp.setattr("mcp_agy_link.runner.daemon.sys.platform", "darwin")
        mp.setattr(
            "mcp_agy_link.runner.daemon.socket.getpeereid", lambda fd: (1000, 1000), raising=False
        )
        assert _read_peer_uid(_FakeSock()) == 1000  # type: ignore[arg-type]
        mp.delattr("mcp_agy_link.runner.daemon.socket.getpeereid", raising=False)
        assert _read_peer_uid(_FakeSock()) is None  # type: ignore[arg-type]

    # Spool UID mismatch branches via monkeypatched geteuid
    uid_state = tmp_path / "uid_state"
    ensure_spool_dir(uid_state)
    with monkeypatch.context() as mp:
        mp.setattr("mcp_agy_link.runner.spool.os.geteuid", lambda: 999999)
        with pytest.raises(PermissionError, match="uid="):
            ensure_spool_dir(uid_state)

    with monkeypatch.context() as mp:
        mp.setattr("mcp_agy_link.runner.daemon.os.geteuid", lambda: 999999)
        with pytest.raises(PermissionError, match="uid="):
            _ensure_socket_parent(uid_state / "runnerd.sock")

    # Daemon stop() while a quarantined task is still active + idle socket read timeout
    import tempfile as _tempfile

    with _tempfile.TemporaryDirectory(prefix="agyd-") as short_sock_dir:
        q_cfg = _make_config(tmp_path / "qa")
        q_daemon = RunnerDaemon(
            q_cfg,
            socket_path=Path(short_sock_dir) / "q.sock",
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            cli_db_path=mm_cli_db,
            app_data_dir=mm_app_data,
            presence_dir=mm_app_data / "presence",
            eof_wait_seconds=0.01,
            term_wait_seconds=0.02,
            skip_uid_check=True,
        )
        try:
            await q_daemon.start()
            # Cancel with no args when no active conversation matches
            empty_daemon = RunnerDaemon(
                _make_config(tmp_path / "ec"),
                socket_path=Path(short_sock_dir) / "e.sock",
                cli_db_path=tmp_path / "ec" / "none.db",
                skip_uid_check=True,
            )
            try:
                no_match = await empty_daemon.handle_rpc(
                    {"action": "cancel_turn", "conversation_id": "nonexistent"}
                )
                assert no_match["ok"] is False
            finally:
                await empty_daemon.stop()

            # Socket read timeout branch
            with monkeypatch.context() as mp:
                mp.setattr("mcp_agy_link.runner.daemon._READ_TIMEOUT_SECONDS", 0.05)
                rt, wt = await asyncio.open_unix_connection(str(q_daemon.socket_path))
                await asyncio.sleep(0.1)
                assert await rt.read() == b""
                wt.close()
                await wt.wait_closed()

            monkeypatch.setenv("FAKE_AGY_IGNORE_EOF", "1")
            monkeypatch.setenv("FAKE_AGY_IGNORE_EOF_SECONDS", "0.35")
            monkeypatch.setenv("FAKE_AGY_IGNORE_SIGTERM", "1")
            with monkeypatch.context() as mp_q2:
                mp_q2.setattr(
                    "mcp_agy_link.agy.acp_worker.probe_bwrap", lambda: (False, "landlock")
                )
                q_active = await q_daemon.dispatch_turn(
                    message="q stop",
                    pathway="yolo",
                    wait_seconds=5,
                    **_yolo_proof_kwargs(q_daemon, message="q stop", wait_seconds=5),
                )
            assert q_active["status"] == JobStatus.FAILED.value
        finally:
            await q_daemon.stop()
            await asyncio.sleep(0.4)
            monkeypatch.delenv("FAKE_AGY_IGNORE_EOF", raising=False)
            monkeypatch.delenv("FAKE_AGY_IGNORE_EOF_SECONDS", raising=False)
            monkeypatch.delenv("FAKE_AGY_IGNORE_SIGTERM", raising=False)


@pytest.mark.asyncio
async def test_reality_checker_regressions_queued_yolo_custom_cache_and_orphan_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3 as _sqlite3
    import tempfile as _tempfile

    from mcp_agy_link.agy.acp_worker import _build_low_spawn_spec
    from mcp_agy_link.agy.overlay import stage_overlay
    from mcp_agy_link.agy.quota import QuotaBucket, QuotaGroup, QuotaStatus
    from mcp_agy_link.models import JobRecord, RunnerTelemetry
    from mcp_agy_link.store.state_db import StateDB

    app_data = tmp_path / "home" / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True)
    cli_db = app_data / "conversation_summaries.db"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(cli_db))
    monkeypatch.setenv("FAKE_AGY_ECHO_ARGS", "1")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    # 1. Legacy StateDB schema migration adds enable_browser & slash_command automatically
    legacy_db_path = tmp_path / "legacy_state" / "state.db"
    legacy_db_path.parent.mkdir(mode=0o700, parents=True)
    raw_conn = _sqlite3.connect(legacy_db_path)
    raw_conn.execute(
        """
        CREATE TABLE queued_turns (
            turn_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL,
            conversation_uuid TEXT,
            message TEXT NOT NULL,
            pathway TEXT NOT NULL,
            project TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    raw_conn.commit()
    raw_conn.close()
    os.chmod(legacy_db_path, 0o600)
    with StateDB(legacy_db_path) as migrated_db:
        migrated_db.create_job(
            JobRecord(
                job_id="orphan-run",
                conversation_uuid=None,
                title="Crashed Turn",
                pathway="low",
                status=JobStatus.RUNNING,
            )
        )
        assert migrated_db.fail_orphaned_running_jobs() == 1
        rec = migrated_db.get_job("orphan-run")
        assert rec is not None and rec.status == JobStatus.FAILED

    # 2. Custom cache_dir (not ending in mcp-agy-link/acp-logs) puts log_file.parent in write_paths
    #    and symlinked log_file.parent fails closed.
    custom_cache = tmp_path / "flat_custom_logs"
    custom_cache.mkdir()
    sym_logs = tmp_path / "sym_logs"
    sym_logs.symlink_to(custom_cache)
    ov = stage_overlay("low", ws, app_data_dir=app_data)
    try:
        custom_req = AcpTurnRequest(
            job_id="job-custom-cache",
            workspace_root=ws,
            message="check log dir",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=custom_cache / "job-custom-cache.log",
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            home_dir=tmp_path / "home",
            app_data_dir=app_data,
            cache_dir=custom_cache,
        )
        _, spec, _ = _build_low_spawn_spec(custom_req, ov, ["agy", "acp"])
        assert custom_cache in spec.write_paths

        sym_req = AcpTurnRequest(
            job_id="job-sym-log",
            workspace_root=ws,
            message="x",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=sym_logs / "job.log",
            home_dir=tmp_path / "home",
            app_data_dir=app_data,
        )
        with pytest.raises(PermissionError, match="symlinked ACP log directory"):
            _build_low_spawn_spec(sym_req, ov, ["agy", "acp"])
    finally:
        ov.cleanup()

    # 3. Queued when_quota_ready=True YOLO turns preserve enable_browser=True and slash_command,
    #    RunnerDaemon.start() reconciles pre-existing orphaned RUNNING rows, and cancel_turn handles
    #    an orphaned RUNNING row deterministically.
    with _tempfile.TemporaryDirectory(prefix="agyrc-") as sdir:
        state_dir = tmp_path / "rc_state" / "mcp-agy-link"
        cfg = AppConfig(
            default_dir=ws,
            state_dir=state_dir,
            state_db_path=state_dir / "state.db",
            cache_dir=custom_cache,
            allow_yolo=True,
            allow_unattended_yolo=True,
            wait_seconds=8,
        )
        with StateDB(cfg.state_db_path) as pre_db:
            pre_db.create_job(
                JobRecord(
                    job_id="job-pre-crash",
                    conversation_uuid=None,
                    title="Pre Crash",
                    pathway="low",
                    status=JobStatus.RUNNING,
                    caller_client_id="local-ipc",
                )
            )

        daemon = RunnerDaemon(
            cfg,
            socket_path=Path(sdir) / "rc.sock",
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            cli_db_path=cli_db,
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            presence_dir=app_data / "presence",
            quota_provider=lambda: asyncio.sleep(
                0,
                result=QuotaStatus(
                    groups=(
                        QuotaGroup(
                            name="Pro",
                            buckets=(
                                QuotaBucket(
                                    bucket_id="pro",
                                    name="Pro",
                                    window="5h",
                                    remaining_percent=90.0,
                                    reset_time=None,
                                ),
                            ),
                        ),
                    ),
                    telemetry=RunnerTelemetry(),
                    raw_mode="pro",
                    cached=False,
                ),
            ),
            quota_poll_seconds=0.05,
            skip_uid_check=True,
        )
        await daemon.start()
        try:
            # Pre-crash RUNNING job was reconciled on start()
            reconciled = daemon.get_job_payload("job-pre-crash", caller_client_id="local-ipc")
            assert reconciled["status"] == JobStatus.FAILED.value

            # Orphaned RUNNING job inserted without in-memory task is cancelled deterministically
            daemon.state_db.create_job(
                JobRecord(
                    job_id="job-orphan-cancel",
                    conversation_uuid=None,
                    title="Orphan Cancel",
                    pathway="low",
                    status=JobStatus.RUNNING,
                    caller_client_id="local-ipc",
                )
            )
            c_orphan = await daemon.cancel_turn(
                job_id="job-orphan-cancel",
                caller_scopes=["agy:read", "agy:yolo"],
                caller_client_id="local-ipc",
            )
            assert c_orphan["status"] == JobStatus.CANCELLED.value

            # Queued YOLO turn with enable_browser=True
            q_browser = await daemon.dispatch_turn(
                message="inspect gemini devmode",
                pathway="yolo",
                when_quota_ready=True,
                enable_browser=True,
                **_yolo_proof_kwargs(
                    daemon,
                    message="inspect gemini devmode",
                    enable_browser=True,
                    when_quota_ready=True,
                ),
            )
            # Queued YOLO turn with slash_command="/plan"
            q_slash = await daemon.dispatch_turn(
                message="outline architecture",
                pathway="yolo",
                when_quota_ready=True,
                slash_command="/plan",
                **_yolo_proof_kwargs(
                    daemon,
                    message="outline architecture",
                    slash_command="/plan",
                    when_quota_ready=True,
                ),
            )
            for jid in (q_browser["job_id"], q_slash["job_id"]):
                for _ in range(40):
                    got = daemon.get_job_payload(jid, caller_client_id="local-ipc")
                    if got["status"] == JobStatus.COMPLETED.value:
                        break
                    await asyncio.sleep(0.05)

            got_browser = daemon.get_job_payload(q_browser["job_id"], caller_client_id="local-ipc")
            assert got_browser["status"] == JobStatus.COMPLETED.value
            assert "/browser inspect gemini devmode" in got_browser["response_text"]
            assert (custom_cache / f"{q_browser['job_id']}.log").is_file()

            got_slash = daemon.get_job_payload(q_slash["job_id"], caller_client_id="local-ipc")
            assert got_slash["status"] == JobStatus.COMPLETED.value
            assert "/plan outline architecture" in got_slash["response_text"]
        finally:
            await daemon.stop()
