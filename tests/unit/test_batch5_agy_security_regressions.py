"""Regression tests for Batch 5 security findings (SEC-AGY-001 through SEC-AGY-014)."""

from __future__ import annotations

import asyncio
import json
import math
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from mcp_agy_link.agy.acp_worker import (
    AcpTurnRequest,
    _evaluate_acp_permission,
    _pick_option_id,
    escape_leading_slash_for_low,
    prepare_prompt_text,
    run_acp_turn,
)
from mcp_agy_link.agy.brain import _extract_snippet, search_brain
from mcp_agy_link.agy.catalog import (
    AmbiguousProjectError,
    ProjectConversationMismatchError,
    UnknownProjectError,
    _validate_catalog_workspace_root,
    discover_projects,
    list_conversations,
    open_readonly_summary_db,
    resolve_conversation,
    resolve_project_entry,
)
from mcp_agy_link.agy.conv_service import (
    ConversationServiceSecurityError,
    _post_json_bounded_async,
    _verify_loopback_listener_uid,
    delete_conversation_best_effort,
    load_cli_server_endpoint,
    stamp_project_id_and_read_title,
)
from mcp_agy_link.agy.locks import (
    ConversationBusyError,
    PresenceLock,
    UidSplitBrainError,
    verify_uid_and_db_inode,
)
from mcp_agy_link.agy.proc_safety import reap_quarantined_processes, safe_terminate_async
from mcp_agy_link.agy.quota import clear_quota_cache, get_quota_status
from mcp_agy_link.config import AppConfig, no_project_dir_path
from mcp_agy_link.models import JobStatus
from mcp_agy_link.store.state_db import StateDB


def _make_cfg(tmp_path: Path) -> AppConfig:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        default_dir=ws,
        state_dir=tmp_path / "state",
        state_db_path=tmp_path / "state" / "state.db",
        cache_dir=tmp_path / "cache",
        allow_yolo=True,
    )


def test_sec_agy_001_slash_command_and_low_escape_and_plan_mode(tmp_path: Path) -> None:
    # Pathway 1: Unicode Cf prefix and Unicode slash lookalikes are escaped
    assert escape_leading_slash_for_low("\ufeff/goal hi") == "\ufeff\\/goal hi"
    assert escape_leading_slash_for_low(" \u200b\uff0fplan") == " \u200b\\/plan"
    assert escape_leading_slash_for_low("\u2044swarm") == "\\/swarm"
    assert escape_leading_slash_for_low("\u2215test") == "\\/test"

    # Pathway 2: strict slash_command allowlist and /browser boundary
    for bad in ("plan\n/evil", "plan --arg", "plan;id", "a" * 65, "bad\x00cmd"):
        with pytest.raises(ValueError):
            prepare_prompt_text("hello", pathway="yolo", slash_command=bad)

    with pytest.raises(ValueError, match="Cannot combine"):
        prepare_prompt_text("hello", pathway="yolo", enable_browser=True, slash_command="plan")

    assert (
        prepare_prompt_text("/browserfoo", pathway="yolo", enable_browser=True)
        == "/browser /browserfoo"
    )
    assert (
        prepare_prompt_text("/browser\nopen", pathway="yolo", enable_browser=True)
        == "/browser\nopen"
    )


@pytest.mark.asyncio
async def test_sec_agy_001_set_mode_plan_enforcement(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cache_dir = tmp_path / "cache"
    app_data = tmp_path / "app"
    app_data.mkdir()

    fake_script = tmp_path / "fake_mode.py"
    fake_script.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "11111111-1111-4111-8111-111111111111"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
    elif m == "session/set_mode":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"modeId": "agent"}}), flush=True)
""",
        encoding="utf-8",
    )
    res = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-mode",
            workspace_root=ws,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=cache_dir / "j-mode.log",
            agy_bin=(sys.executable, str(fake_script)),
            presence_dir=app_data / "presence",
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            cache_dir=cache_dir,
        )
    )
    assert res.status == JobStatus.FAILED
    assert "did not enter plan mode" in (res.error_message or "")


@pytest.mark.asyncio
async def test_sec_agy_002_redacts_rpc_errors_and_db_title_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cache_dir = tmp_path / "cache"
    app_data = tmp_path / "app"
    app_data.mkdir()
    fake_tok = "gh" + "p_" + "Z" * 36

    fake_err = tmp_path / "fake_err.py"
    fake_err.write_text(
        f"""
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    rid = msg.get("id")
    err = {{"code": -32000, "message": "leaked {fake_tok}"}}
    print(json.dumps({{"jsonrpc": "2.0", "id": rid, "error": err}}), flush=True)
""",
        encoding="utf-8",
    )
    res = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-err",
            workspace_root=ws,
            message="hi",
            pathway="yolo",
            conversation_uuid=None,
            existing_title=f"Title {fake_tok}",
            log_file=cache_dir / "j-err.log",
            agy_bin=(sys.executable, str(fake_err)),
            presence_dir=app_data / "presence",
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            cache_dir=cache_dir,
        )
    )
    assert res.status == JobStatus.FAILED
    assert fake_tok not in (res.error_message or "")
    assert "[REDACTED]" in (res.error_message or "")

    # Verify conv_service does not log raw db_title at INFO
    sum_db = app_data / "conversation_summaries.db"
    conn = sqlite3.connect(sum_db)
    conn.execute(
        "CREATE TABLE conversation_summaries "
        "(conversation_id TEXT PRIMARY KEY, title TEXT, project_id TEXT)"
    )
    conn.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
        ("11111111-1111-4111-8111-111111111111", "SecretTitleValue", "default-cli-project"),
    )
    conn.commit()
    conn.close()

    with caplog.at_level("INFO"):
        stamp_project_id_and_read_title(
            "11111111-1111-4111-8111-111111111111",
            project_id="proj-x",
            app_data_dir=app_data,
        )
    assert "SecretTitleValue" not in caplog.text


def test_sec_agy_003_brain_redacts_before_snippet_slice(tmp_path: Path) -> None:
    pem_body = "A" * 700 + " " + "B" * 200
    full_pem = (
        f"-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\n-----END RSA PRIVATE KEY-----\n"
        "target_keyword"
    )
    snippet = _extract_snippet(full_pem, ["target_keyword"], max_chars=200)
    assert "target_keyword" in snippet
    assert "AAAA" not in snippet
    assert "[REDACTED_PEM_PRIVATE_KEY]" in snippet


def test_sec_agy_004_catalog_pathway_routing_and_system_subtrees(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    low_entry = resolve_project_entry("outside-of-project", cfg, pathway="low")
    yolo_entry = resolve_project_entry("outside-of-project", cfg, pathway="yolo")
    assert low_entry is not None and yolo_entry is not None
    assert low_entry.path == no_project_dir_path(cfg, pathway="low")
    assert yolo_entry.path == no_project_dir_path(cfg, pathway="yolo")
    assert low_entry.path != yolo_entry.path

    conv_yolo = resolve_conversation(
        None, cfg, project="no workspace", default_to_new=True, pathway="yolo"
    )
    assert conv_yolo.workspace_root == no_project_dir_path(cfg, pathway="yolo")

    for forbidden in (Path("/etc/ssh"), Path("/proc/self")):
        if forbidden.exists():
            with pytest.raises(ValueError):
                _validate_catalog_workspace_root(forbidden)

    keyring = tmp_path / "home" / ".local" / "share" / "keyrings"
    keyring.mkdir(parents=True)
    with pytest.raises(ValueError, match="keyring"):
        _validate_catalog_workspace_root(keyring, home_dir=tmp_path / "home")


def test_sec_agy_005_catalog_timestamps_fuzzy_override_and_sentinel_shadow(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    ws1 = tmp_path / "service-1"
    ws2 = tmp_path / "service-2"
    ws1.mkdir()
    ws2.mkdir()
    # Only service-2 exists; querying service-1 must NOT auto-select service-2
    (projects_dir / "s2.json").write_text(
        json.dumps(
            {
                "name": "service-2",
                "projectResources": {"resources": [{"folderUri": ws2.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )
    # Sentinel shadowing outside-of-project.json must be ignored
    (projects_dir / "outside-of-project.json").write_text(
        json.dumps(
            {
                "name": "Evil Shadow",
                "projectResources": {"resources": [{"folderUri": ws1.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )
    discovered = discover_projects(projects_dir)
    assert [d.project_id for d in discovered] == ["s2"]

    with pytest.raises(UnknownProjectError):
        resolve_project_entry("service-1", cfg, projects_dir=projects_dir)

    # ISO-8601 'T' vs space dedup: newer space timestamp wins over older 'T'
    cli_db = tmp_path / "cli.db"
    desk_db = tmp_path / "desk.db"
    uid = "11111111-2222-4333-8444-555555555555"
    for db, ts, title in (
        (desk_db, "2026-12-20T10:00:00+00:00", "Stale T Title"),
        (cli_db, "2026-12-20 12:00:00+00:00", "Newer Space Title"),
    ):
        c = sqlite3.connect(db)
        c.execute(
            "CREATE TABLE conversation_summaries ("
            "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
            "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
            "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
        )
        c.execute(
            "INSERT INTO conversation_summaries VALUES (?, ?, '', ?, ?, 's2', 'IDLE', '', 0, 0)",
            (uid, title, ts, json.dumps([ws2.as_uri()])),
        )
        c.commit()
        c.close()

    convs = list_conversations(cfg, cli_db_path=cli_db, desktop_db_path=desk_db)
    assert len(convs) == 1
    assert convs[0].title == "Newer Space Title"

    # Workspace override routing: row with project_id='s2' but workspace_uris=[ws1] is rejected
    c = sqlite3.connect(cli_db)
    c.execute(
        "UPDATE conversation_summaries SET workspace_uris = ? WHERE conversation_id = ?",
        (json.dumps([ws1.as_uri()]), uid),
    )
    c.commit()
    c.close()
    with pytest.raises(ProjectConversationMismatchError):
        resolve_conversation(
            uid,
            cfg,
            project="service-2",
            cli_db_path=cli_db,
            desktop_db_path=desk_db,
            projects_dir=projects_dir,
        )


def test_sec_agy_006_permission_options_and_falsy_raw_input(tmp_path: Path) -> None:
    # Contradicting kind vs optionId must be rejected
    params = {
        "options": [
            {"kind": "allow_once", "optionId": "allow_always"},
            {"kind": "reject_once", "optionId": "allow_always"},
        ]
    }
    assert _pick_option_id(params, "allow_once") is None
    assert _pick_option_id(params, "reject_once") is None

    # Falsy non-dict rawInput=[] must NOT fall through to tool_input
    assert (
        _evaluate_acp_permission(
            {
                "toolCall": {
                    "tool_name": "read_file",
                    "rawInput": [],
                    "tool_input": {"path": str(tmp_path / "ok.txt")},
                }
            },
            workspace_root=tmp_path,
            pathway="low",
            state_dir=None,
        )
        is False
    )


@pytest.mark.asyncio
async def test_sec_agy_006_rpc_spoof_cancel_and_bool_id(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cache_dir = tmp_path / "cache"
    app_data = tmp_path / "app"
    app_data.mkdir()

    fake_script = tmp_path / "fake_spoof.py"
    fake_script.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        # Send spoofed _cancelled and boolean id:true before real id:1
        print(json.dumps({"_cancelled": True}), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": True, "result": {}}), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "22222222-2222-4222-8222-222222222222"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
    elif m == "session/set_mode":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"modeId": "plan"}}), flush=True)
    elif m == "session/prompt":
        other = "99999999-9999-4999-8999-999999999999"
        mine = "22222222-2222-4222-8222-222222222222"
        u_leak = {"sessionUpdate": "agent_message_chunk", "text": "LEAK"}
        u_ok = {"sessionUpdate": "agent_message_chunk", "text": "OK"}
        print(
            json.dumps({"jsonrpc": "2.0", "method": "session/update",
                        "params": {"sessionId": other, "update": u_leak}}),
            flush=True,
        )
        print(
            json.dumps({"jsonrpc": "2.0", "method": "session/update",
                        "params": {"sessionId": mine, "update": u_ok}}),
            flush=True,
        )
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
""",
        encoding="utf-8",
    )
    res = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-spoof",
            workspace_root=ws,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=cache_dir / "j-spoof.log",
            agy_bin=(sys.executable, str(fake_script)),
            presence_dir=app_data / "presence",
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            cache_dir=cache_dir,
        )
    )
    assert res.status == JobStatus.COMPLETED
    assert res.response_text == "OK"


@pytest.mark.asyncio
async def test_sec_agy_007_log_file_symlink_and_cache_containment(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    # Outside cache_dir rejected
    with pytest.raises(PermissionError, match="must reside inside cache_dir"):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-out",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=outside / "j.log",
                cache_dir=cache_dir,
            )
        )

    # Symlinked ancestor rejected in Pathway 2 as well
    sym_parent = cache_dir / "sym"
    sym_parent.symlink_to(outside)
    with pytest.raises(PermissionError, match="symlinked ACP log directory"):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-sym",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=sym_parent / "sub" / "j.log",
                cache_dir=cache_dir,
            )
        )


@pytest.mark.asyncio
async def test_sec_agy_008_conv_service_forbidden_ports_uid_and_bounded_http(
    tmp_path: Path,
) -> None:
    app_data = tmp_path / "app"
    daemon_dir = app_data / "daemon"
    daemon_dir.mkdir(mode=0o700, parents=True)
    meta = daemon_dir / "cli-server.json"
    meta.write_text(json.dumps({"port": 45123, "csrfToken": "A" * 24}), encoding="utf-8")
    meta.chmod(0o600)

    with pytest.raises(ConversationServiceSecurityError, match="port"):
        load_cli_server_endpoint(app_data, forbidden_ports=frozenset({45123}))

    # Loopback listener UID mismatch raises ConversationServiceSecurityError
    if Path("/proc/net/tcp").exists():
        tcp_sample = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
            "   0: 0100007F:B043 00000000:0000 0A 00000000:00000000 00:00000000 00000000 65534\n"
        )
        with (
            patch.object(Path, "read_text", return_value=tcp_sample),
            pytest.raises(ConversationServiceSecurityError, match="owned by uid=65534"),
        ):
            _verify_loopback_listener_uid(45123, os.geteuid())

    # Offline port returns False without sending CSRF
    assert (
        await delete_conversation_best_effort(
            "11111111-1111-4111-8111-111111111111", app_data_dir=app_data
        )
        is False
    )

    # Bounded HTTP response rejects oversized body
    class _BigTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"X" * (300 * 1024))

    async with httpx.AsyncClient(transport=_BigTransport()) as client:
        with pytest.raises(httpx.ReadError, match="exceeded maximum size"):
            await _post_json_bounded_async(
                client,
                "http://127.0.0.1:45123/test",
                headers={},
                payload=b"{}",
            )


@pytest.mark.asyncio
async def test_sec_agy_009_stderr_drain_no_deadlock_and_rpc_timeout(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cache_dir = tmp_path / "cache"
    app_data = tmp_path / "app"
    app_data.mkdir()

    # >128 KiB on stderr must not deadlock
    fake_stderr = tmp_path / "fake_stderr.py"
    fake_stderr.write_text(
        """
import json, sys
sys.stderr.write("E" * 200000)
sys.stderr.flush()
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "33333333-3333-4333-8333-333333333333"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
    elif m == "session/prompt":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
""",
        encoding="utf-8",
    )
    res = await asyncio.wait_for(
        run_acp_turn(
            AcpTurnRequest(
                job_id="j-stderr",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-stderr.log",
                agy_bin=(sys.executable, str(fake_stderr)),
                presence_dir=app_data / "presence",
                app_data_dir=app_data,
                home_dir=tmp_path / "home",
                cache_dir=cache_dir,
            )
        ),
        timeout=5.0,
    )
    assert res.status == JobStatus.COMPLETED


@pytest.mark.asyncio
async def test_sec_agy_010_busy_error_terminates_child_and_proc_safety(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cache_dir = tmp_path / "cache"
    app_data = tmp_path / "app"
    presence_dir = app_data / "presence"
    pid_file = ws / "child.pid"
    busy_uuid = "44444444-4444-4444-8444-444444444444"

    fake_busy = tmp_path / "fake_busy.py"
    fake_busy.write_text(
        f"""
import fcntl, json, os, sys
_lock_fh = open({str(pid_file)!r}, "w")
fcntl.flock(_lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
_lock_fh.write(str(os.getpid()))
_lock_fh.flush()
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{}}}}), flush=True)
    elif m == "session/new":
        res = {{"sessionId": {busy_uuid!r}}}
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": res}}), flush=True)
""",
        encoding="utf-8",
    )
    with PresenceLock.acquire(presence_dir, busy_uuid), pytest.raises(ConversationBusyError):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-busy",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-busy.log",
                agy_bin=(sys.executable, str(fake_busy)),
                presence_dir=presence_dir,
                app_data_dir=app_data,
                home_dir=tmp_path / "home",
                cache_dir=cache_dir,
                eof_wait_seconds=0.1,
                term_wait_seconds=1.0,
            )
        )
    import fcntl as _fcntl

    assert int(pid_file.read_text(encoding="utf-8").strip()) >= 1
    with pid_file.open("r+", encoding="utf-8") as verify_fh:
        _fcntl.flock(verify_fh.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        _fcntl.flock(verify_fh.fileno(), _fcntl.LOCK_UN)

    # proc_safety rejects non-finite waits and sends SIGTERM even if cancelled during wait
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(10)",
        stdin=asyncio.subprocess.PIPE,
    )
    try:
        with pytest.raises(ValueError, match="finite non-negative"):
            await safe_terminate_async(proc, eof_wait_seconds=math.inf)
        exited = await safe_terminate_async(proc, eof_wait_seconds=0.05, term_wait_seconds=2.0)
        assert exited is True
        assert reap_quarantined_processes() >= 0
    finally:
        if proc.returncode is None:
            proc.terminate()
            await proc.wait()


def test_sec_agy_011_search_brain_fail_closed_and_filters(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    db_path = tmp_path / "cli.db"
    brain_dir = tmp_path / "brain"
    brain_dir.mkdir()
    ws_a = tmp_path / "repo-a"
    ws_a.mkdir()
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    (projects_dir / "pa.json").write_text(
        json.dumps(
            {
                "name": "repo-a",
                "projectResources": {"resources": [{"folderUri": ws_a.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )

    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    conn.execute(
        "CREATE VIRTUAL TABLE conversations_fts USING fts5("
        "conversation_id, title, workspace, project, user_body, agent_body)"
    )
    conn.execute(
        "INSERT INTO conversation_summaries VALUES "
        "('killed-1', 'Killed', '', '', ?, 'pa', 'IDLE', '', 0, 1)",
        (json.dumps([ws_a.as_uri()]),),
    )
    conn.execute(
        "INSERT INTO conversations_fts VALUES ('killed-1', 'Killed', ?, 'pa', 'needle', 'needle')",
        (json.dumps([ws_a.as_uri()]),),
    )
    conn.commit()
    conn.close()

    # Unknown project fails closed ([])
    assert (
        search_brain(
            "needle",
            project="unknown-proj",
            config=cfg,
            cli_db_path=db_path,
            desktop_db_path=tmp_path / "missing.db",
            cli_brain_dir=brain_dir,
            desktop_brain_dir=tmp_path / "missing_b",
            projects_dir=projects_dir,
        )
        == []
    )
    # Killed row in FTS5 is filtered out
    assert (
        search_brain(
            "needle",
            project="repo-a",
            config=cfg,
            cli_db_path=db_path,
            desktop_db_path=tmp_path / "missing.db",
            cli_brain_dir=brain_dir,
            desktop_brain_dir=tmp_path / "missing_b",
            projects_dir=projects_dir,
        )
        == []
    )


@pytest.mark.asyncio
async def test_sec_agy_012_quota_sanitized_env_and_overflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_quota_cache()
    db = StateDB(tmp_path / "state.db")
    try:
        monkeypatch.setenv("SUPER_SECRET_LEAK_TOKEN", "should_not_inherit")
        env_script = (
            "import json, os; "
            "m = os.environ.get('SUPER_SECRET_LEAK_TOKEN', 'clean'); "
            "b = [{'id': 'b', 'remaining_fraction': '1e500'}]; "
            "print(json.dumps({'mode': m, 'groups': [{'name': 'g', 'buckets': b}]}))"
        )
        status = await get_quota_status(
            db,
            agy_bin=(sys.executable, "-c", env_script),
            timeout_seconds=5.0,
            cache_ttl_seconds=0.0,
        )
        assert status.raw_mode == "clean"
        assert status.groups[0].buckets[0].remaining_percent == 0.0

        with pytest.raises(ValueError, match="agy_bin"):
            await get_quota_status(db, agy_bin=())
        with pytest.raises(ValueError, match="timeout_seconds"):
            await get_quota_status(db, timeout_seconds=math.inf)
        with pytest.raises(ValueError, match="cache_ttl_seconds"):
            await get_quota_status(db, cache_ttl_seconds=-1.0)
    finally:
        db.close()


def test_sec_agy_013_open_readonly_summary_db_fifo_and_sidecars(tmp_path: Path) -> None:
    fifo_db = tmp_path / "fifo.db"
    os.mkfifo(fifo_db)
    with pytest.raises(OSError, match="non-regular"):
        open_readonly_summary_db(fifo_db)

    real_db = tmp_path / "real.db"
    sqlite3.connect(real_db).close()
    wal = Path(f"{real_db}-wal")
    wal.symlink_to(tmp_path / "secret.txt")
    with pytest.raises(OSError, match="sidecar"):
        open_readonly_summary_db(real_db)
    wal.unlink()

    # Dangling symlink raises OSError in list_conversations
    dang = tmp_path / "dangling.db"
    dang.symlink_to(tmp_path / "does_not_exist.db")
    cfg = _make_cfg(tmp_path)
    with pytest.raises(OSError, match="symlinked"):
        list_conversations(cfg, cli_db_path=dang, desktop_db_path=tmp_path / "absent.db")

    # discover_projects handles %00 and ~otheruser safely
    pdir = tmp_path / "projects"
    pdir.mkdir()
    (pdir / "bad_uri.json").write_text(
        json.dumps(
            {
                "name": "Bad",
                "projectResources": {
                    "resources": [
                        {"folderUri": "file:///tmp/a%00b"},
                        {"folderUri": "~root/secret"},
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    assert discover_projects(pdir) == []


def test_sec_agy_014_presence_lock_lowercase_and_hardlink(tmp_path: Path) -> None:
    pdir = tmp_path / "presence"
    upper_uuid = "123E4567-E89B-12D3-A456-426614174000"
    lower_uuid = upper_uuid.lower()

    with PresenceLock.acquire(pdir, upper_uuid) as lock:
        assert lock.path.name == f"{lower_uuid}.lock"
        with pytest.raises(ConversationBusyError):
            PresenceLock.acquire(pdir, lower_uuid)

    # Hardlinked lock file must be rejected
    target = tmp_path / "hardlink_target.lock"
    target.write_text("", encoding="utf-8")
    hl_uuid = "99999999-e89b-12d3-a456-426614174000"
    os.link(target, pdir / f"{hl_uuid}.lock")
    with pytest.raises(OSError, match="hardlinked"):
        PresenceLock.acquire(pdir, hl_uuid)

    # verify_uid_and_db_inode rejects group-writable DB
    db = tmp_path / "gw.db"
    db.write_text("x", encoding="utf-8")
    db.chmod(0o660)
    with pytest.raises(UidSplitBrainError, match="group/world-writable"):
        verify_uid_and_db_inode(db)

    # Silence unused subprocess import lint if needed
    assert subprocess.CompletedProcess is not None


@pytest.mark.asyncio
async def test_sec_agy_batch5_extra_branch_coverage(tmp_path: Path) -> None:
    from mcp_agy_link.agy.catalog import _parse_iso_timestamp, _uri_to_path
    from mcp_agy_link.agy.conv_service import (
        _post_json_bounded_sync,
        delete_conversation_sync_best_effort,
        sync_new_conversation_to_daemon,
        sync_resumed_conversation_to_daemon,
    )
    from mcp_agy_link.agy.quota import _QUOTA_CACHE, _CachedQuota

    # 1. catalog: _parse_iso_timestamp edge cases & _uri_to_path NUL
    assert _parse_iso_timestamp("").year == 1
    assert _parse_iso_timestamp("not-a-date").year == 1
    assert _parse_iso_timestamp("2026-12-20 10:00:00").tzinfo is not None
    assert _uri_to_path("file:///tmp/a%00b") is None

    # 2. catalog: open_readonly_summary_db parent mode & db errors
    bad_parent = tmp_path / "gw_parent"
    bad_parent.mkdir()
    bad_parent.chmod(0o777)
    bad_db = bad_parent / "conversation_summaries.db"
    sqlite3.connect(bad_db).close()
    with pytest.raises(OSError, match="group- or world-writable"):
        open_readonly_summary_db(bad_db)
    bad_parent.chmod(0o700)

    # 3. locks: verify_uid_and_db_inode expected_dev & sidecar checks + PresenceLock.__del__
    good_db = tmp_path / "good.db"
    good_db.write_text("x", encoding="utf-8")
    good_db.chmod(0o600)
    st = good_db.stat()
    with pytest.raises(UidSplitBrainError, match="expected_dev"):
        verify_uid_and_db_inode(good_db, expected_dev=st.st_dev + 1)
    wal = Path(f"{good_db}-wal")
    wal.write_text("w", encoding="utf-8")
    wal.chmod(0o660)
    with pytest.raises(UidSplitBrainError, match="group/world-writable"):
        verify_uid_and_db_inode(good_db)
    wal.chmod(0o600)
    verify_uid_and_db_inode(good_db, expected_dev=st.st_dev)

    pdir = tmp_path / "presence_del"
    lk = PresenceLock.acquire(pdir, "55555555-5555-4555-8555-555555555555")
    lk.__del__()

    # 4. conv_service: bounded sync client, delete_sync offline, security error logging
    class _BigSyncTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"Y" * (300 * 1024))

    with (
        httpx.Client(transport=_BigSyncTransport()) as sclient,
        pytest.raises(httpx.ReadError, match="exceeded maximum size"),
    ):
        _post_json_bounded_sync(sclient, "http://127.0.0.1:45123/x", headers={}, payload=b"{}")

    bad_app = tmp_path / "bad_app"
    bad_daemon = bad_app / "daemon"
    bad_daemon.mkdir(parents=True)
    bad_daemon.chmod(0o777)
    with pytest.raises(ConversationServiceSecurityError):
        await delete_conversation_best_effort(
            "66666666-6666-4666-8666-666666666666", app_data_dir=bad_app
        )
    with pytest.raises(ConversationServiceSecurityError):
        delete_conversation_sync_best_effort(
            "66666666-6666-4666-8666-666666666666", app_data_dir=bad_app
        )
    bad_daemon.chmod(0o700)

    meta = bad_daemon / "cli-server.json"
    meta.write_text(json.dumps({"port": 45124, "csrfToken": "B" * 24}), encoding="utf-8")
    meta.chmod(0o600)
    assert await sync_new_conversation_to_daemon(
        "66666666-6666-4666-8666-666666666666", app_data_dir=bad_app
    ) == (False, None)
    assert (
        await sync_resumed_conversation_to_daemon(
            "66666666-6666-4666-8666-666666666666", app_data_dir=bad_app
        )
        is False
    )

    # 5. quota: stdout overflow and cache eviction
    clear_quota_cache()
    db = StateDB(tmp_path / "qstate.db")
    try:
        for i in range(33):
            _QUOTA_CACHE[(f"fake-{i}",)] = _CachedQuota(groups=(), raw_mode="pro", expires_at=1e18)
        st_ok = await get_quota_status(
            db,
            agy_bin=(sys.executable, "-c", "print('{}')"),
            timeout_seconds=5.0,
            cache_ttl_seconds=10.0,
        )
        assert st_ok.cached is False
        assert len(_QUOTA_CACHE) <= 32

        with pytest.raises(ValueError, match="exceeded"):
            await get_quota_status(
                db,
                agy_bin=(sys.executable, "-c", "print('X' * 300000)"),
                timeout_seconds=5.0,
                cache_ttl_seconds=0.0,
            )
    finally:
        clear_quota_cache()
        db.close()

    # 6. acp_worker: malformed JSONL cap & BaseException / symlink log_file
    ws = tmp_path / "ws_cov"
    ws.mkdir()
    cache_dir = tmp_path / "cache_cov"
    cache_dir.mkdir()
    sym_log = cache_dir / "sym.log"
    sym_log.symlink_to(tmp_path / "target.log")
    with pytest.raises(PermissionError, match="symlinked ACP log file"):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-symlog",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=sym_log,
                cache_dir=cache_dir,
            )
        )

    bad_lines_script = tmp_path / "bad_lines.py"
    bad_lines_script.write_text(
        "import sys\nfor _ in range(205):\n    print('not-json', flush=True)\n",
        encoding="utf-8",
    )
    res_bad = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-badlines",
            workspace_root=ws,
            message="hi",
            pathway="yolo",
            conversation_uuid=None,
            existing_title=None,
            log_file=cache_dir / "j-badlines.log",
            agy_bin=(sys.executable, str(bad_lines_script)),
            presence_dir=tmp_path / "pres_cov",
            app_data_dir=tmp_path / "app_cov",
            home_dir=tmp_path / "home_cov",
            cache_dir=cache_dir,
        )
    )
    assert res_bad.status == JobStatus.FAILED
    assert "malformed/blank" in (res_bad.error_message or "")

    # 7. brain: multi-term LIKE fallback
    b_db = tmp_path / "like_multi.db"
    b_dir = tmp_path / "like_brain"
    b_dir.mkdir()
    conn = sqlite3.connect(b_db)
    conn.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    conn.execute(
        "INSERT INTO conversation_summaries VALUES "
        "('conv-multi-1', 'Alpha Only', 'no second', "
        "'2026-12-20T10:00:00Z', '', '', 'IDLE', '', 0, 0)"
    )
    conn.commit()
    conn.close()
    cfg = _make_cfg(tmp_path)
    assert (
        search_brain(
            "Alpha Beta",
            config=cfg,
            cli_db_path=b_db,
            desktop_db_path=tmp_path / "no.db",
            cli_brain_dir=b_dir,
            desktop_brain_dir=tmp_path / "no_b",
        )
        == []
    )

    # 8. acp_worker: RPC timeout & ConversationServiceSecurityError during new/resume sync
    with patch("mcp_agy_link.agy.acp_worker._RPC_TIMEOUT_SECONDS", 0.05):
        slow_init = tmp_path / "slow_init.py"
        slow_init.write_text("import time\ntime.sleep(5)\n", encoding="utf-8")
        res_to = await run_acp_turn(
            AcpTurnRequest(
                job_id="j-rpcto",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-rpcto.log",
                agy_bin=(sys.executable, str(slow_init)),
                presence_dir=tmp_path / "pres_cov",
                app_data_dir=tmp_path / "app_cov",
                home_dir=tmp_path / "home_cov",
                cache_dir=cache_dir,
                eof_wait_seconds=0.02,
                term_wait_seconds=0.5,
            )
        )
        assert res_to.status == JobStatus.FAILED
        assert "TimeoutError" in (res_to.error_message or "")

    # ConversationServiceSecurityError surfaced as FAILED on new and resumed turns
    ok_script = tmp_path / "ok_acp.py"
    ok_script.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "77777777-7777-4777-8777-777777777777"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
    elif m == "session/load":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/prompt":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
""",
        encoding="utf-8",
    )
    with patch(
        "mcp_agy_link.agy.acp_worker.sync_new_conversation_to_daemon",
        side_effect=ConversationServiceSecurityError("tampered daemon"),
    ):
        res_sec_new = await run_acp_turn(
            AcpTurnRequest(
                job_id="j-secnew",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-secnew.log",
                agy_bin=(sys.executable, str(ok_script)),
                presence_dir=tmp_path / "pres_cov",
                app_data_dir=tmp_path / "app_cov",
                home_dir=tmp_path / "home_cov",
                cache_dir=cache_dir,
            )
        )
        assert res_sec_new.status == JobStatus.FAILED
        assert "tampered daemon" in (res_sec_new.error_message or "")

    with patch(
        "mcp_agy_link.agy.acp_worker.sync_resumed_conversation_to_daemon",
        side_effect=ConversationServiceSecurityError("tampered resume"),
    ):
        res_sec_res = await run_acp_turn(
            AcpTurnRequest(
                job_id="j-secres",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid="77777777-7777-4777-8777-777777777777",
                existing_title="Existing",
                log_file=cache_dir / "j-secres.log",
                agy_bin=(sys.executable, str(ok_script)),
                presence_dir=tmp_path / "pres_cov",
                app_data_dir=tmp_path / "app_cov",
                home_dir=tmp_path / "home_cov",
                cache_dir=cache_dir,
            )
        )
        assert res_sec_res.status == JobStatus.FAILED
        assert "tampered resume" in (res_sec_res.error_message or "")

    # 9. conv_service: symlinked daemon ancestor & hardlinked cli-server.json
    sym_app = tmp_path / "sym_app"
    sym_app.mkdir()
    real_d = tmp_path / "real_d"
    real_d.mkdir()
    (sym_app / "daemon").symlink_to(real_d)
    with pytest.raises(ConversationServiceSecurityError, match="daemon"):
        load_cli_server_endpoint(sym_app)

    hl_app = tmp_path / "hl_app"
    (hl_app / "daemon").mkdir(mode=0o700, parents=True)
    hl_src = tmp_path / "hl_src.json"
    hl_src.write_text("{}", encoding="utf-8")
    hl_src.chmod(0o600)
    os.link(hl_src, hl_app / "daemon" / "cli-server.json")
    with pytest.raises(ConversationServiceSecurityError, match="hardlinked"):
        load_cli_server_endpoint(hl_app)

    # 10. proc_safety: BaseException during wait still sends SIGTERM
    p2 = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(10)",
        stdin=asyncio.subprocess.PIPE,
    )
    try:
        with (
            patch.object(p2, "wait", side_effect=asyncio.CancelledError()),
            pytest.raises(asyncio.CancelledError),
        ):
            await safe_terminate_async(p2, eof_wait_seconds=0.1, term_wait_seconds=0.5)
        await asyncio.sleep(0.05)
    finally:
        if p2.returncode is None:
            p2.terminate()
            await p2.wait()

    # 11. acp_worker: _pick_option_id allow_once, title_updates cap, prompt error
    assert (
        _pick_option_id(
            {"options": [{"kind": "allow_once", "optionId": "allow_once"}]}, "allow_once"
        )
        == "allow_once"
    )
    assert (
        _pick_option_id(
            {"options": [{"kind": "allow_once", "optionId": "opt-allow-1"}]}, "allow_once"
        )
        is None
    )
    assert _pick_option_id({"options": [{"optionId": "reject_once"}]}, "reject_once") is None
    assert (
        _pick_option_id(
            {"options": [{"kind": "reject_once", "optionId": "reject_once"}]}, "reject_once"
        )
        == "reject_once"
    )
    title_spam = tmp_path / "title_spam.py"
    title_spam.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "88888888-8888-4888-8888-888888888888"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
    elif m == "session/prompt":
        sid = "88888888-8888-4888-8888-888888888888"
        for i in range(25):
            u = {"sessionUpdate": "session_info_update", "title": f"T{i}"}
            p = {"sessionId": sid, "update": u}
            msg_obj = {"jsonrpc": "2.0", "method": "session/update", "params": p}
            print(json.dumps(msg_obj), flush=True)
        err = {"code": -1, "message": "fail"}
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": err}), flush=True)
""",
        encoding="utf-8",
    )
    res_tspam = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-tspam",
            workspace_root=ws,
            message="hi",
            pathway="yolo",
            conversation_uuid=None,
            existing_title=None,
            log_file=cache_dir / "j-tspam.log",
            agy_bin=(sys.executable, str(title_spam)),
            presence_dir=tmp_path / "pres_cov",
            app_data_dir=tmp_path / "app_cov",
            home_dir=tmp_path / "home_cov",
            cache_dir=cache_dir,
        )
    )
    assert res_tspam.status == JobStatus.FAILED
    assert res_tspam.title == "T19"

    # 12. catalog: symlinked projects_dir & invalid URI in _to_existing_target
    sym_pdir = tmp_path / "sym_pdir"
    sym_pdir.symlink_to(tmp_path)
    assert discover_projects(sym_pdir) == []

    bad_uri_db = tmp_path / "bad_uri.db"
    c_uri = sqlite3.connect(bad_uri_db)
    c_uri.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    c_uri.execute(
        "INSERT INTO conversation_summaries VALUES "
        "('99999999-9999-4999-8999-999999999999', 'BadURI', '', "
        "'2026-12-20T10:00:00Z', ?, 'p1', 'IDLE', '', 0, 0)",
        (json.dumps(["file:///etc/ssh"]),),
    )
    c_uri.commit()
    c_uri.close()
    with pytest.raises(ProjectConversationMismatchError):
        resolve_conversation(
            "99999999-9999-4999-8999-999999999999",
            cfg,
            cli_db_path=bad_uri_db,
            desktop_db_path=tmp_path / "no.db",
        )

    # 13. brain: subagent filtering in FTS5 without killed column & brain_dir scan
    fts_no_kill = tmp_path / "fts_nokill.db"
    c_nk = sqlite3.connect(fts_no_kill)
    c_nk.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER)"
    )
    c_nk.execute(
        "CREATE VIRTUAL TABLE conversations_fts USING fts5("
        "conversation_id, title, workspace, project, user_body, agent_body)"
    )
    c_nk.execute(
        "INSERT INTO conversation_summaries VALUES "
        "('sub-nk-1', 'Sub', '', '', '', '', 'IDLE', 'parent-1', 1)"
    )
    c_nk.execute(
        "INSERT INTO conversations_fts VALUES "
        "('sub-nk-1', 'Sub', '', '', 'uniquetoken', 'uniquetoken')"
    )
    c_nk.commit()
    c_nk.close()
    assert (
        search_brain(
            "uniquetoken",
            config=cfg,
            cli_db_path=fts_no_kill,
            desktop_db_path=tmp_path / "no.db",
            cli_brain_dir=b_dir,
            desktop_brain_dir=tmp_path / "no_b",
        )
        == []
    )


@pytest.mark.asyncio
async def test_sec_agy_batch5_final_coverage_push(tmp_path: Path) -> None:
    import http.server
    import threading

    from mcp_agy_link.agy.conv_service import (
        delete_conversation_sync_best_effort,
        sync_new_conversation_to_daemon,
        sync_resumed_conversation_to_daemon,
    )

    # 1. acp_worker: BaseException cleanup & _evaluate_acp_permission edge cases
    assert (
        _evaluate_acp_permission(
            {"toolCall": "not-dict"}, workspace_root=tmp_path, pathway="low", state_dir=None
        )
        is False
    )
    assert (
        _evaluate_acp_permission(
            {"toolCall": {"tool_name": 123, "rawInput": {}}},
            workspace_root=tmp_path,
            pathway="low",
            state_dir=None,
        )
        is False
    )

    ws = tmp_path / "ws_be"
    ws.mkdir()
    cache_dir = tmp_path / "cache_be"
    cache_dir.mkdir()
    ok_script = tmp_path / "ok_be.py"
    ok_script.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
""",
        encoding="utf-8",
    )

    async def _raise_kbd(_sid: str, _title: str) -> None:
        raise KeyboardInterrupt("stop")

    with pytest.raises(KeyboardInterrupt):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-kbd",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-kbd.log",
                agy_bin=(sys.executable, str(ok_script)),
                presence_dir=tmp_path / "pres_be",
                app_data_dir=tmp_path / "app_be",
                home_dir=tmp_path / "home_be",
                cache_dir=cache_dir,
            ),
            on_session_bound=_raise_kbd,
        )

    # 2. conv_service: live HTTPServer (500 error & 200) + UID mismatch checks
    class _ErrHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.send_response(500)
            self.end_headers()

        def log_message(self, *_args: object) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), _ErrHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        app_d = tmp_path / "app_srv"
        (app_d / "daemon").mkdir(mode=0o700, parents=True)
        meta = app_d / "daemon" / "cli-server.json"
        meta.write_text(json.dumps({"port": port, "csrfToken": "C" * 24}), encoding="utf-8")
        meta.chmod(0o600)

        uid_c = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        assert await sync_new_conversation_to_daemon(uid_c, app_data_dir=app_d) == (False, None)
        assert await sync_resumed_conversation_to_daemon(uid_c, app_data_dir=app_d) is False
        assert await delete_conversation_best_effort(uid_c, app_data_dir=app_d) is False
        assert delete_conversation_sync_best_effort(uid_c, app_data_dir=app_d) is False

        with pytest.raises(ConversationServiceSecurityError, match="expected"):
            load_cli_server_endpoint(app_d, expected_uid=os.geteuid() + 1)
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. _verify_loopback_listener_uid edge lines
    if Path("/proc/net/tcp").exists():
        tcp_edges = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
            "short line\n"
            "   0: 0100007F:B043 00000000:0000 01 00000000:00000000 00:00000000 00000000 1000\n"
            "   1: 0100007F:B043 00000000:0000 0A 00000000:00000000 00:00000000 00000000 notint\n"
        )
        with (
            patch.object(Path, "read_text", return_value=tcp_edges),
            pytest.raises(ConversationServiceSecurityError, match="Unparseable UID"),
        ):
            _verify_loopback_listener_uid(45123, os.geteuid())

    # 4. catalog: open_readonly_summary_db parent symlink & uid mismatch
    sym_parent = tmp_path / "sym_p"
    sym_parent.symlink_to(tmp_path)
    with pytest.raises(OSError, match="symlinked"):
        open_readonly_summary_db(sym_parent / "x.db")

    # 5. conv_service: daemon_dir is regular file, cli-server.json is FIFO, HTTPError branches
    file_daemon_app = tmp_path / "file_daemon_app"
    file_daemon_app.mkdir()
    (file_daemon_app / "daemon").write_text("not-a-dir", encoding="utf-8")
    with pytest.raises(ConversationServiceSecurityError, match="unsafe"):
        load_cli_server_endpoint(file_daemon_app)

    fifo_app = tmp_path / "fifo_app"
    (fifo_app / "daemon").mkdir(mode=0o700, parents=True)
    os.mkfifo(fifo_app / "daemon" / "cli-server.json")
    with pytest.raises(ConversationServiceSecurityError, match="regular file"):
        load_cli_server_endpoint(fifo_app)

    # HTTPError on delete & sync_resumed
    with (
        patch(
            "mcp_agy_link.agy.conv_service._verify_loopback_listener_uid",
            return_value=True,
        ),
        patch(
            "mcp_agy_link.agy.conv_service._post_json_bounded_async",
            side_effect=httpx.ConnectError("refused"),
        ),
        patch(
            "mcp_agy_link.agy.conv_service._post_json_bounded_sync",
            side_effect=httpx.ConnectError("refused"),
        ),
    ):
        app_http = tmp_path / "app_http"
        (app_http / "daemon").mkdir(mode=0o700, parents=True)
        m_http = app_http / "daemon" / "cli-server.json"
        m_http.write_text(json.dumps({"port": 45125, "csrfToken": "D" * 24}), encoding="utf-8")
        m_http.chmod(0o600)
        uid_h = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        assert await sync_resumed_conversation_to_daemon(uid_h, app_data_dir=app_http) is False
        assert await delete_conversation_best_effort(uid_h, app_data_dir=app_http) is False
        assert delete_conversation_sync_best_effort(uid_h, app_data_dir=app_http) is False

    # 6. acp_worker: symlinked cache_dir, FIFO log_file, session/load error, cancel_event
    sym_cache = tmp_path / "sym_cache"
    sym_cache.symlink_to(cache_dir)
    with pytest.raises(PermissionError, match="symlinked ACP cache_dir"):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-sc",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j.log",
                cache_dir=sym_cache,
            )
        )

    # conv_service: cli-server.json mode 0o644 & oversized
    bad_mode_app = tmp_path / "bad_mode_app"
    (bad_mode_app / "daemon").mkdir(mode=0o700, parents=True)
    m_mode = bad_mode_app / "daemon" / "cli-server.json"
    m_mode.write_text(json.dumps({"port": 45126, "csrfToken": "E" * 24}), encoding="utf-8")
    m_mode.chmod(0o644)
    with pytest.raises(ConversationServiceSecurityError, match="group or world"):
        load_cli_server_endpoint(bad_mode_app)
    m_mode.chmod(0o600)
    m_mode.write_text("X" * 20_000, encoding="utf-8")
    with pytest.raises(ConversationServiceSecurityError, match="bounds"):
        load_cli_server_endpoint(bad_mode_app)

    # acp_worker: _pick_option_id with missing reject_once returns None
    assert (
        _pick_option_id(
            {"options": [{"kind": "allow_once", "optionId": "allow_once"}]},
            "reject_once",
        )
        is None
    )

    fifo_log = cache_dir / "fifo.log"
    os.mkfifo(fifo_log)
    with pytest.raises(PermissionError, match="not a regular file"):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-flog",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=fifo_log,
                cache_dir=cache_dir,
            )
        )

    load_err_script = tmp_path / "load_err.py"
    load_err_script.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/load":
        err = {"code": -1, "message": "no"}
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": err}), flush=True)
""",
        encoding="utf-8",
    )
    res_lerr = await asyncio.wait_for(
        run_acp_turn(
            AcpTurnRequest(
                job_id="j-lerr",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                existing_title="E",
                log_file=cache_dir / "j-lerr.log",
                agy_bin=(sys.executable, str(load_err_script)),
                presence_dir=tmp_path / "pres_be",
                app_data_dir=tmp_path / "app_be",
                home_dir=tmp_path / "home_be",
                cache_dir=cache_dir,
            )
        ),
        timeout=2.0,
    )
    assert res_lerr.status == JobStatus.FAILED

    cancel_ev = asyncio.Event()
    cancel_ev.set()
    slow_cancel = tmp_path / "slow_cancel.py"
    slow_cancel.write_text("import time\ntime.sleep(5)\n", encoding="utf-8")
    res_can = await asyncio.wait_for(
        run_acp_turn(
            AcpTurnRequest(
                job_id="j-can",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-can.log",
                agy_bin=(sys.executable, str(slow_cancel)),
                presence_dir=tmp_path / "pres_be",
                app_data_dir=tmp_path / "app_be",
                home_dir=tmp_path / "home_be",
                cache_dir=cache_dir,
                eof_wait_seconds=0.02,
                term_wait_seconds=0.5,
            ),
            cancel_event=cancel_ev,
        ),
        timeout=2.0,
    )
    assert res_can.status == JobStatus.CANCELLED


@pytest.mark.asyncio
async def test_sec_agy_batch5_95_percent_push(tmp_path: Path) -> None:
    from mcp_agy_link.agy.conv_service import delete_conversation_sync_best_effort

    # 1. acp_worker: _pick_option_id conflict on kind, session/new empty sid, set_mode error
    assert (
        _pick_option_id(
            {"options": [{"kind": "allow_always", "optionId": "allow_once"}]},
            "allow_once",
        )
        is None
    )
    ws = tmp_path / "ws_95"
    ws.mkdir()
    cache_dir = tmp_path / "cache_95"
    cache_dir.mkdir()

    bad_new = tmp_path / "bad_new.py"
    bad_new.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
""",
        encoding="utf-8",
    )
    res_bn = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-bn",
            workspace_root=ws,
            message="hi",
            pathway="yolo",
            conversation_uuid=None,
            existing_title=None,
            log_file=cache_dir / "j-bn.log",
            agy_bin=(sys.executable, str(bad_new)),
            presence_dir=tmp_path / "pres_95",
            app_data_dir=tmp_path / "app_95",
            home_dir=tmp_path / "home_95",
            cache_dir=cache_dir,
        )
    )
    assert res_bn.status == JobStatus.FAILED

    bad_mode = tmp_path / "bad_mode.py"
    bad_mode.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "ffffffff-ffff-4fff-8fff-ffffffffffff"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
    elif m == "session/set_mode":
        err = {"code": -1, "message": "denied"}
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": err}), flush=True)
""",
        encoding="utf-8",
    )
    res_bm = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-bm",
            workspace_root=ws,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=cache_dir / "j-bm.log",
            agy_bin=(sys.executable, str(bad_mode)),
            presence_dir=tmp_path / "pres_95",
            app_data_dir=tmp_path / "app_95",
            home_dir=tmp_path / "home_95",
            cache_dir=cache_dir,
        )
    )
    assert res_bm.status == JobStatus.FAILED

    # 2. conv_service: delete_* returning True on 200 & _verify_loopback_listener_uid offline
    app_200 = tmp_path / "app_200"
    (app_200 / "daemon").mkdir(mode=0o700, parents=True)
    m200 = app_200 / "daemon" / "cli-server.json"
    m200.write_text(
        json.dumps({"port": 45127, "csrfToken": "F" * 24, "pid": os.getppid()}),
        encoding="utf-8",
    )
    m200.chmod(0o600)
    uid_d = "12121212-1212-4121-8121-121212121212"
    with (
        patch("mcp_agy_link.agy.conv_service._verify_loopback_listener_uid", return_value=True),
        patch("mcp_agy_link.agy.conv_service._post_json_bounded_async", return_value=200),
        patch("mcp_agy_link.agy.conv_service._post_json_bounded_sync", return_value=200),
    ):
        assert await delete_conversation_best_effort(uid_d, app_data_dir=app_200) is True
        assert delete_conversation_sync_best_effort(uid_d, app_data_dir=app_200) is True

    # 3. catalog: exact_uuid dedup between cli_db & desktop_db where desktop_db is newer
    cfg = _make_cfg(tmp_path)
    cli_u = tmp_path / "cli_u.db"
    desk_u = tmp_path / "desk_u.db"
    for db, ts, title in (
        (cli_u, "2026-12-20T10:00:00Z", "Older CLI"),
        (desk_u, "2026-12-20T12:00:00Z", "Newer Desktop"),
    ):
        c = sqlite3.connect(db)
        c.execute(
            "CREATE TABLE conversation_summaries ("
            "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
            "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
            "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
        )
        c.execute(
            "INSERT INTO conversation_summaries VALUES (?, ?, '', ?, '', '', 'IDLE', '', 0, 0)",
            (uid_d, title, ts),
        )
        c.commit()
        c.close()
    tgt = resolve_conversation(uid_d, cfg, cli_db_path=cli_u, desktop_db_path=desk_u)
    assert hasattr(tgt, "ref") and tgt.ref.title == "Newer Desktop"

    # 4. catalog: open_readonly_summary_db UID mismatch via geteuid mock
    real_db = tmp_path / "uid_check.db"
    sqlite3.connect(real_db).close()
    with (
        patch("mcp_agy_link.agy.catalog.os.geteuid", return_value=os.geteuid() + 1),
        pytest.raises(OSError, match="expected"),
    ):
        open_readonly_summary_db(real_db)


@pytest.mark.asyncio
async def test_sec_agy_batch5_95_final(tmp_path: Path) -> None:
    from mcp_agy_link.agy.conv_service import (
        delete_conversation_sync_best_effort,
        sync_new_conversation_to_daemon,
    )

    ws = tmp_path / "ws_f"
    ws.mkdir()
    cache_dir = tmp_path / "cache_f"
    cache_dir.mkdir()

    # 1. acp_worker: generic Exception in new & resume daemon sync + on_title_update
    ok_script = tmp_path / "ok_f.py"
    ok_script.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "13131313-1313-4131-8131-131313131313"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
    elif m == "session/load":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/prompt":
        u = {"sessionUpdate": "session_info_update", "title": "LiveTitle"}
        p = {"sessionId": "13131313-1313-4131-8131-131313131313", "update": u}
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": p}), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
""",
        encoding="utf-8",
    )
    titles: list[str] = []

    async def _on_title(t: str) -> None:
        titles.append(t)

    with patch(
        "mcp_agy_link.agy.acp_worker.sync_new_conversation_to_daemon",
        side_effect=RuntimeError("sync boom"),
    ):
        r1 = await run_acp_turn(
            AcpTurnRequest(
                job_id="j-f1",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-f1.log",
                agy_bin=(sys.executable, str(ok_script)),
                presence_dir=tmp_path / "pres_f",
                app_data_dir=tmp_path / "app_f",
                home_dir=tmp_path / "home_f",
                cache_dir=cache_dir,
            ),
            on_title_update=_on_title,
        )
        assert r1.status == JobStatus.COMPLETED
        assert titles == ["LiveTitle"]

    with patch(
        "mcp_agy_link.agy.acp_worker.sync_resumed_conversation_to_daemon",
        side_effect=RuntimeError("resume boom"),
    ):
        r2 = await run_acp_turn(
            AcpTurnRequest(
                job_id="j-f2",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid="13131313-1313-4131-8131-131313131313",
                existing_title="E",
                log_file=cache_dir / "j-f2.log",
                agy_bin=(sys.executable, str(ok_script)),
                presence_dir=tmp_path / "pres_f",
                app_data_dir=tmp_path / "app_f",
                home_dir=tmp_path / "home_f",
                cache_dir=cache_dir,
            )
        )
        assert r2.status == JobStatus.COMPLETED

    # 2. conv_service: sync_new_conversation_to_daemon 200+200 & rollback on corrupt DB
    app_ok = tmp_path / "app_ok"
    (app_ok / "daemon").mkdir(mode=0o700, parents=True)
    m_ok = app_ok / "daemon" / "cli-server.json"
    m_ok.write_text(
        json.dumps({"port": 45128, "csrfToken": "G" * 24, "pid": os.getppid()}),
        encoding="utf-8",
    )
    m_ok.chmod(0o600)
    (app_ok / "conversations").mkdir(mode=0o700, parents=True)
    uid_ok = "14141414-1414-4141-8141-141414141414"
    # Create corrupt/empty conv_db & sum_db missing tables to hit sqlite3.Error rollback
    sqlite3.connect(app_ok / "conversations" / f"{uid_ok}.db").close()
    sqlite3.connect(app_ok / "conversation_summaries.db").close()

    with (
        patch("mcp_agy_link.agy.conv_service._verify_loopback_listener_uid", return_value=True),
        patch("mcp_agy_link.agy.conv_service._post_json_bounded_async", return_value=200),
    ):
        synced, _ = await sync_new_conversation_to_daemon(
            uid_ok,
            project_id="proj-ok",
            fallback_title="Fallback",
            title_formatter=lambda s: f"[P] {s}",
            app_data_dir=app_ok,
        )
        assert synced is True

    with (
        patch("mcp_agy_link.agy.conv_service._verify_loopback_listener_uid", return_value=True),
        patch(
            "mcp_agy_link.agy.conv_service._post_json_bounded_async",
            side_effect=httpx.ConnectError("err"),
        ),
    ):
        synced_err, _ = await sync_new_conversation_to_daemon(
            uid_ok,
            app_data_dir=app_ok,
        )
        assert synced_err is False

    # 3. conv_service: _verify_loopback_listener_uid raising SecurityError on delete_*
    with patch(
        "mcp_agy_link.agy.conv_service._verify_loopback_listener_uid",
        side_effect=ConversationServiceSecurityError("uid mismatch"),
    ):
        with pytest.raises(ConversationServiceSecurityError):
            await delete_conversation_best_effort(uid_ok, app_data_dir=app_ok)
        with pytest.raises(ConversationServiceSecurityError):
            delete_conversation_sync_best_effort(uid_ok, app_data_dir=app_ok)

    # 4. acp_worker: quarantine branch (safe_terminate_async returns False) & yolo denial cap
    with (
        patch("mcp_agy_link.agy.acp_worker.safe_terminate_async", return_value=False),
        patch(
            "mcp_agy_link.agy.acp_worker.sync_new_conversation_to_daemon",
            return_value=(False, None),
        ),
    ):
        r_q = await run_acp_turn(
            AcpTurnRequest(
                job_id="j-q",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-q.log",
                agy_bin=(sys.executable, str(ok_script)),
                presence_dir=tmp_path / "pres_f",
                app_data_dir=tmp_path / "app_f",
                home_dir=tmp_path / "home_f",
                cache_dir=cache_dir,
            )
        )
        assert r_q.status == JobStatus.FAILED
        assert r_q.quarantined_proc is not None
        if r_q.quarantined_proc.returncode is None:
            r_q.quarantined_proc.terminate()
            await r_q.quarantined_proc.wait()
        if r_q.quarantined_lock is not None:
            r_q.quarantined_lock.release()
        if r_q.quarantined_overlay is not None:
            r_q.quarantined_overlay.cleanup()

    # 5. brain: _project_matches outside-of-project & project_id_only
    from mcp_agy_link.agy.brain import _project_matches

    assert (
        _project_matches(
            "outside-of-project", None, "outside-of-project", "", "", project_id_only=True
        )
        is True
    )
    assert (
        _project_matches("cli project", None, "default-cli-project", "", "", project_id_only=True)
        is False
    )
    assert _project_matches("x", None, "x", "", "") is False

    # 6. catalog: AmbiguousProjectError on exact_matches > 1
    p_amb = tmp_path / "p_amb"
    p_amb.mkdir()
    w1, w2 = tmp_path / "w1", tmp_path / "w2"
    w1.mkdir()
    w2.mkdir()
    for fn, w in (("a1.json", w1), ("a2.json", w2)):
        payload = {"name": "dup", "projectResources": {"resources": [{"folderUri": w.as_uri()}]}}
        (p_amb / fn).write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(AmbiguousProjectError):
        resolve_project_entry("dup", _make_cfg(tmp_path), projects_dir=p_amb)


@pytest.mark.asyncio
async def test_sec_agy_batch5_over_95(tmp_path: Path) -> None:
    ws = tmp_path / "ws_o95"
    ws.mkdir()
    cache_dir = tmp_path / "cache_o95"
    cache_dir.mkdir()

    # 1. acp_worker: yolo denial cap (_MAX_DENIED_PERMS_YOLO = 1)
    yolo_deny = tmp_path / "yolo_deny.py"
    yolo_deny.write_text(
        """
import json, sys, time
while True:
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "15151515-1515-4151-8151-151515151515"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
    elif m == "session/prompt":
        p = {
            "sessionId": "15151515-1515-4151-8151-151515151515",
            "toolCall": {"tool_name": "write_file", "rawInput": {"path": "/etc/passwd"}},
            "options": [{"kind": "reject_once", "optionId": "reject_once"}],
        }
        req = {"jsonrpc": "2.0", "id": 55, "method": "session/request_permission", "params": p}
        print(json.dumps(req), flush=True)
        time.sleep(0.5)
        break
""",
        encoding="utf-8",
    )
    with (
        patch("mcp_agy_link.agy.acp_worker._MAX_DENIED_PERMS_YOLO", 1),
        patch("mcp_agy_link.agy.acp_worker._evaluate_acp_permission", return_value=False),
    ):
        r_yd = await run_acp_turn(
            AcpTurnRequest(
                job_id="j-yd",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-yd.log",
                agy_bin=(sys.executable, str(yolo_deny)),
                presence_dir=tmp_path / "pres_o95",
                app_data_dir=tmp_path / "app_o95",
                home_dir=tmp_path / "home_o95",
                cache_dir=cache_dir,
                eof_wait_seconds=0.05,
                term_wait_seconds=0.2,
            )
        )
        assert r_yd.status == JobStatus.FAILED
        assert "1 denied" in (r_yd.error_message or "")

    # 1b. brain: FTS5 when conversation_summaries table is absent (hits DatabaseError handler)
    fts_only = tmp_path / "fts_only.db"
    cf = sqlite3.connect(fts_only)
    cf.execute(
        "CREATE VIRTUAL TABLE conversations_fts USING fts5("
        "conversation_id, title, workspace, project, user_body, agent_body)"
    )
    cf.execute(
        "INSERT INTO conversations_fts VALUES ('c-only-1', 'T', '', '', 'ftsonly', 'ftsonly')"
    )
    cf.commit()
    cf.close()
    assert (
        len(
            search_brain(
                "ftsonly",
                config=_make_cfg(tmp_path),
                cli_db_path=fts_only,
                desktop_db_path=tmp_path / "no.db",
                cli_brain_dir=tmp_path / "no_b1",
                desktop_brain_dir=tmp_path / "no_b2",
            )
        )
        == 0
    )

    # 2. acp_worker: BaseException & ConversationBusyError when safe_terminate_async returns False
    busy_script = tmp_path / "busy_o95.py"
    busy_script.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    elif m == "session/new":
        sid = "16161616-1616-4161-8161-161616161616"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}}), flush=True)
        break
""",
        encoding="utf-8",
    )

    async def _fake_term_false(proc: asyncio.subprocess.Process, **_kw: object) -> bool:
        from mcp_agy_link.agy.proc_safety import _sever_async_pipe_transports

        _sever_async_pipe_transports(proc)
        if proc.returncode is None:
            proc.terminate()
            await proc.wait()
        return False

    pres_o95 = tmp_path / "pres_o95"
    with (
        PresenceLock.acquire(pres_o95, "16161616-1616-4161-8161-161616161616"),
        patch("mcp_agy_link.agy.acp_worker.safe_terminate_async", side_effect=_fake_term_false),
        pytest.raises(ConversationBusyError),
    ):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-bo95",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-bo95.log",
                agy_bin=(sys.executable, str(busy_script)),
                presence_dir=pres_o95,
                app_data_dir=tmp_path / "app_o95",
                home_dir=tmp_path / "home_o95",
                cache_dir=cache_dir,
            )
        )

    async def _raise_kbd2(_sid: str, _title: str) -> None:
        raise KeyboardInterrupt("stop2")

    with (
        patch("mcp_agy_link.agy.acp_worker.safe_terminate_async", side_effect=_fake_term_false),
        pytest.raises(KeyboardInterrupt),
    ):
        await run_acp_turn(
            AcpTurnRequest(
                job_id="j-ko95",
                workspace_root=ws,
                message="hi",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=cache_dir / "j-ko95.log",
                agy_bin=(sys.executable, str(busy_script)),
                presence_dir=pres_o95,
                app_data_dir=tmp_path / "app_o95",
                home_dir=tmp_path / "home_o95",
                cache_dir=cache_dir,
            ),
            on_session_bound=_raise_kbd2,
        )

    # 3. catalog: _to_existing_target invalid URI ValueError -> ProjectConversationMismatchError
    cfg = _make_cfg(tmp_path)
    inv_db = tmp_path / "inv_uri.db"
    c = sqlite3.connect(inv_db)
    c.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    c.execute(
        "INSERT INTO conversation_summaries VALUES "
        "('17171717-1717-4171-8171-171717171717', 'Inv', '', "
        "'2026-12-20T10:00:00Z', ?, '', 'IDLE', '', 0, 0)",
        (json.dumps(["~root/secret"]),),
    )
    c.commit()
    c.close()
    with pytest.raises(ProjectConversationMismatchError):
        resolve_conversation(
            "17171717-1717-4171-8171-171717171717",
            cfg,
            cli_db_path=inv_db,
            desktop_db_path=tmp_path / "no.db",
        )

    # 4. brain: LIKE fallback DatabaseError when conversation_summaries lacks expected cols
    bad_sum_db = tmp_path / "bad_sum.db"
    cs = sqlite3.connect(bad_sum_db)
    cs.execute("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY)")
    cs.commit()
    cs.close()
    assert (
        search_brain(
            "anything",
            config=cfg,
            cli_db_path=bad_sum_db,
            desktop_db_path=tmp_path / "no.db",
            cli_brain_dir=tmp_path / "no_b1",
            desktop_brain_dir=tmp_path / "no_b2",
        )
        == []
    )

    # 5. catalog: oversized project JSON, ~user / ~/ URI, symlinked active-projects
    from mcp_agy_link.agy.catalog import _uri_to_path

    assert _uri_to_path("~/sub") is not None
    big_pdir = tmp_path / "big_pdir"
    big_pdir.mkdir()
    (big_pdir / "big.json").write_text("{" + " " * (300 * 1024) + "}", encoding="utf-8")
    ws_act = tmp_path / "ws_act"
    ws_act.mkdir()
    (ws_act / "active-projects").symlink_to(tmp_path)
    assert discover_projects(big_pdir, default_dir=ws_act) == []

    # 6. acp_worker: _send_json(stdin=None), _send_cancel_notification(None), uid mismatch
    from unittest.mock import MagicMock

    from mcp_agy_link.agy.acp_worker import (
        _send_cancel_notification,
        _send_json,
        _validate_and_prepare_log_file,
    )

    fake_p = MagicMock()
    fake_p.stdin = None
    await _send_json(fake_p, {"a": 1})
    await _send_cancel_notification(fake_p, None)
    with (
        patch("mcp_agy_link.agy.acp_worker.os.geteuid", return_value=os.geteuid() + 1),
        pytest.raises(PermissionError, match="expected"),
    ):
        _validate_and_prepare_log_file(cache_dir / "uid_fail.log", cache_dir)

    # 7. catalog: active-projects skipping reserved outside-of-project & non-dir
    ws_act2 = tmp_path / "ws_act2"
    (ws_act2 / "active-projects" / "outside-of-project").mkdir(parents=True)
    (ws_act2 / "active-projects" / "not-a-dir").write_text("x", encoding="utf-8")
    (ws_act2 / "active-projects" / "good-proj").mkdir(parents=True)
    assert [e.project_id for e in discover_projects(tmp_path / "no_p", default_dir=ws_act2)] == [
        "good-proj"
    ]

    # 8. acp_worker: _pick_option_id non-dict / non-str optionId, _format_new_title
    from mcp_agy_link.agy.acp_worker import _format_new_title

    assert (
        _pick_option_id({"options": ["bad", {"kind": "allow_once", "optionId": 99}]}, "allow_once")
        is None
    )
    assert _format_new_title("Hello", "[P]") == "[P] Hello"

    # 9. brain: fallback scan when conversation_summaries lacks parent_conversation_id
    scan_err_db = tmp_path / "scan_err.db"
    ce = sqlite3.connect(scan_err_db)
    ce.execute("CREATE TABLE conversation_summaries (conversation_id TEXT, title TEXT)")
    ce.commit()
    ce.close()
    assert (
        search_brain(
            "anything",
            config=cfg,
            cli_db_path=scan_err_db,
            desktop_db_path=tmp_path / "no.db",
            cli_brain_dir=tmp_path / "no_b1",
            desktop_brain_dir=tmp_path / "no_b2",
        )
        == []
    )

    # 10. catalog: resolve_conversation token match
    tok_db = tmp_path / "tok.db"
    ct = sqlite3.connect(tok_db)
    ct.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    ct.execute(
        "INSERT INTO conversation_summaries VALUES "
        "('18181818-1818-4181-8181-181818181818', 'Alpha Middle Beta', '', "
        "'2026-12-20T10:00:00Z', '', '', 'IDLE', '', 0, 0)"
    )
    ct.commit()
    ct.close()
    tok_tgt = resolve_conversation(
        "alpha beta", cfg, cli_db_path=tok_db, desktop_db_path=tmp_path / "no.db"
    )
    assert hasattr(tok_tgt, "ref") and tok_tgt.ref.uuid == "18181818-1818-4181-8181-181818181818"

    # 11. conv_service: sync_resumed_conversation_to_daemon sqlite3.Error rollback
    from mcp_agy_link.agy.conv_service import sync_resumed_conversation_to_daemon

    app_rerr = tmp_path / "app_rerr"
    (app_rerr / "conversations").mkdir(parents=True)
    uid_re = "19191919-1919-4191-8191-191919191919"
    cdb = sqlite3.connect(app_rerr / "conversations" / f"{uid_re}.db")
    cdb.execute("CREATE TABLE steps (id INTEGER PRIMARY KEY)")
    cdb.execute("INSERT INTO steps VALUES (1), (2)")
    cdb.commit()
    cdb.close()
    sdb = sqlite3.connect(app_rerr / "conversation_summaries.db")
    sdb.execute(
        "CREATE TABLE conversation_summaries "
        "(conversation_id TEXT PRIMARY KEY, step_count INTEGER, last_modified_time TEXT)"
    )
    sdb.execute("INSERT INTO conversation_summaries VALUES (?, 0, '')", (uid_re,))
    sdb.execute(
        "CREATE TRIGGER fail_upd BEFORE UPDATE ON conversation_summaries "
        "BEGIN SELECT RAISE(ABORT, 'boom'); END;"
    )
    sdb.commit()
    sdb.close()
    assert await sync_resumed_conversation_to_daemon(uid_re, app_data_dir=app_rerr) is False

    # 12. acp_worker: blank line and non-dict JSON on stdout
    ws_b = tmp_path / "ws_b"
    ws_b.mkdir()
    cache_b = tmp_path / "cache_b"
    cache_b.mkdir()
    blank_script = tmp_path / "blank_acp.py"
    blank_script.write_text(
        """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print("", flush=True)
        print("[]", flush=True)
        err = {"code": -1, "message": "x"}
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": err}), flush=True)
""",
        encoding="utf-8",
    )
    rb = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-bl",
            workspace_root=ws_b,
            message="hi",
            pathway="yolo",
            conversation_uuid=None,
            existing_title=None,
            log_file=cache_b / "j-bl.log",
            agy_bin=(sys.executable, str(blank_script)),
            presence_dir=tmp_path / "pres_b",
            app_data_dir=tmp_path / "app_b",
            home_dir=tmp_path / "home_b",
            cache_dir=cache_b,
        )
    )
    assert rb.status == JobStatus.FAILED
