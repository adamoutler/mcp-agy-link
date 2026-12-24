"""Unit tests for 5-tier default dir, LoadTrajectory sync, stale MCP sessions, and logging."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import logging
import os
import sqlite3
import struct
import sys
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_agy_link.agy.acp_worker import AcpTurnRequest, run_acp_turn
from mcp_agy_link.agy.brain import search_brain
from mcp_agy_link.agy.catalog import (
    DEFAULT_CLI_PROJECT_ID,
    NewConversationTarget,
    discover_projects,
    list_conversations,
    resolve_conversation,
    resolve_project_entry,
    resolve_project_for_workspace,
    resolve_workspace,
)
from mcp_agy_link.agy.conv_service import (
    ConversationServiceSecurityError,
    _encode_proto_fields,
    _iter_proto_fields,
    delete_conversation_best_effort,
    delete_conversation_sync_best_effort,
    is_valid_named_project_id,
    load_cli_server_endpoint,
    rewrite_raw_summary_project_id,
    rewrite_trajectory_metadata_project_id,
    stamp_project_id_and_read_title,
    sync_new_conversation_to_daemon,
)
from mcp_agy_link.agy.sandbox import SandboxError, build_default_sandbox_spec
from mcp_agy_link.config import (
    AppConfig,
    read_system_default_project_id,
    resolve_default_workspace_dir,
    validate_safe_workspace_root,
)
from mcp_agy_link.logging_utils import configure_logging, get_logger
from mcp_agy_link.mcp_server.http_app import create_http_app
from mcp_agy_link.models import JobStatus
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.runner.daemon import RunnerDaemon
from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.store.state_db import StateDB
from tests.integration.test_http_mcp_and_oauth21 import _lifespan_context


def _start_realistic_antigravity_daemon(
    *,
    app_data_dir: Path,
    expected_csrf: str,
    load_status: int = 200,
    update_status: int = 200,
    delete_status: int = 200,
) -> tuple[
    http.server.ThreadingHTTPServer,
    list[tuple[str, dict[str, Any]]],
    dict[str, dict[str, Any]],
]:
    """Emulate `agy remote-control serve` (PID 3803) in-memory trajectory cache behavior.

    Specifically models the real daemon invariant:
    - `CreateConversation` pins an empty 0-step object in `loaded_trajectories`.
    - `LoadTrajectory` ONLY loads steps/metadata from `conversations/<uuid>.db` on disk if
      `cascadeId` is NOT already pinned in `loaded_trajectories`!
    """
    calls: list[tuple[str, dict[str, Any]]] = []
    loaded_trajectories: dict[str, dict[str, Any]] = {}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            csrf_hdr = self.headers.get("x-antigravity-csrf-token") or self.headers.get(
                "x-codeium-csrf-token"
            )
            if csrf_hdr != expected_csrf:
                self.send_response(403)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            calls.append((self.path, payload))

            if self.path.endswith("/CreateConversation"):
                cid = "00000000-0000-4000-8000-000000000000"
                loaded_trajectories[cid] = {
                    "step_count": 0,
                    "project_id": payload.get("projectId", "default-cli-project"),
                    "title": "",
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"conversation": {"id": cid}}).encode("utf-8"))
                return

            if self.path.endswith("/LoadTrajectory"):
                cid = str(payload.get("cascadeId", ""))
                if load_status == 200 and cid not in loaded_trajectories:
                    conv_db = app_data_dir / "conversations" / f"{cid}.db"
                    step_count = 0
                    proj_id = "default-cli-project"
                    if conv_db.exists():
                        con = sqlite3.connect(f"file:{conv_db}?mode=ro", uri=True)
                        try:
                            step_count = int(
                                con.execute("SELECT COUNT(*) FROM steps;").fetchone()[0]
                            )
                            mrow = con.execute(
                                "SELECT data FROM trajectory_metadata_blob WHERE id='main';"
                            ).fetchone()
                            if mrow and isinstance(mrow[0], bytes):
                                for fno, wt, pbytes in _iter_proto_fields(mrow[0]):
                                    if fno == 18 and wt == 2:
                                        proj_id = pbytes.decode("utf-8")
                        finally:
                            con.close()
                    loaded_trajectories[cid] = {
                        "step_count": step_count,
                        "project_id": proj_id,
                        "title": "",
                    }
                self.send_response(load_status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")
                return

            if self.path.endswith("/UpdateConversation"):
                cid = str(payload.get("conversationId", ""))
                ann = payload.get("annotations") or {}
                if cid in loaded_trajectories and isinstance(ann.get("title"), str):
                    loaded_trajectories[cid]["title"] = ann["title"]
                self.send_response(update_status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"id": cid, "annotations": ann}).encode("utf-8"))
                return

            if self.path.endswith("/DeleteConversation"):
                cid = str(payload.get("conversationId", ""))
                loaded_trajectories.pop(cid, None)
                self.send_response(delete_status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")
                return

            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, calls, loaded_trajectories


def _write_cli_server_json(app_data_dir: Path, port: int, csrf_token: str) -> Path:
    daemon_dir = app_data_dir / "daemon"
    daemon_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(daemon_dir, 0o700)
    meta = daemon_dir / "cli-server.json"
    meta.write_text(json.dumps({"port": port, "csrfToken": csrf_token}), encoding="utf-8")
    os.chmod(meta, 0o600)
    return meta


def test_5_tier_default_workspace_precedence_and_vault_guards(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir(mode=0o700)
    state_dir = fake_home / ".local" / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    (fake_home / ".ssh").mkdir(mode=0o700)
    (fake_home / ".gemini" / "antigravity-cli" / "cache").mkdir(parents=True)
    (fake_home / ".gemini" / "config" / "projects").mkdir(parents=True)

    custom_parent = tmp_path / "srv-agy"
    custom_state = custom_parent / "state" / "mcp-agy-link"
    custom_state.mkdir(parents=True)
    with pytest.raises(ValueError, match="state_dir"):
        validate_safe_workspace_root(custom_parent, home_dir=fake_home, state_dir=custom_state)

    for bad in (
        fake_home,
        tmp_path,
        Path("/"),
        Path("/tmp"),
        fake_home / ".ssh",
        fake_home / ".gemini",
        fake_home / ".local",
        state_dir,
    ):
        with pytest.raises(ValueError):
            validate_safe_workspace_root(bad, home_dir=fake_home, state_dir=state_dir)
        with pytest.raises(SandboxError):
            build_default_sandbox_spec(bad, home_dir=fake_home, state_dir=state_dir)

    (fake_home / ".gemini" / "antigravity-cli" / "cache" / "default_project_id.txt").write_text(
        "default-cli-project\n",
        encoding="utf-8",
    )
    (fake_home / ".gemini" / "config" / "projects" / "default-cli-project.json").write_text(
        json.dumps({"id": "default-cli-project", "name": "CLI Project", "projectResources": {}}),
        encoding="utf-8",
    )
    assert read_system_default_project_id(fake_home) == "default-cli-project"

    cfg_fallback = AppConfig.from_env(env={}, home_dir=fake_home, cwd=fake_home)
    assert cfg_fallback.default_dir == (fake_home / "Antigravity").resolve()
    assert (os.lstat(cfg_fallback.default_dir).st_mode & 0o777) == 0o700

    (fake_home / "Antigravity").rmdir()
    outside = tmp_path / "outside-target"
    outside.mkdir()
    (fake_home / "Antigravity").symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        resolve_default_workspace_dir(env={}, home_dir=fake_home, cwd=fake_home)
    (fake_home / "Antigravity").unlink()

    new_folder = fake_home / "my-brand-new-folder"
    new_folder.mkdir()
    assert resolve_default_workspace_dir(env={}, home_dir=fake_home, cwd=new_folder) == new_folder

    pinned_ws = fake_home / "pinned-default-proj"
    pinned_ws.mkdir()
    id_file = fake_home / ".gemini" / "antigravity-cli" / "cache" / "default_project_id.txt"
    id_file.write_text("custom-default\n", encoding="utf-8")
    (fake_home / ".gemini" / "config" / "projects" / "custom-default.json").write_text(
        json.dumps(
            {
                "id": "custom-default",
                "projectResources": {
                    "resources": [{"gitFolder": {"folderUri": f"file://{pinned_ws}"}}]
                },
            }
        ),
        encoding="utf-8",
    )
    assert read_system_default_project_id(fake_home) == "custom-default"
    assert resolve_default_workspace_dir(env={}, home_dir=fake_home, cwd=new_folder) == pinned_ws

    (fake_home / ".gemini" / "config" / "projects" / "custom-default.json").write_text(
        json.dumps(
            {
                "id": "custom-default",
                "projectResources": {"resources": [{"folderUri": f"file://{fake_home}"}]},
            }
        ),
        encoding="utf-8",
    )
    assert resolve_default_workspace_dir(env={}, home_dir=fake_home, cwd=new_folder) == new_folder

    id_file.write_text("", encoding="utf-8")
    assert read_system_default_project_id(fake_home) == "default-cli-project"
    id_file.write_text("../evil\n", encoding="utf-8")
    assert read_system_default_project_id(fake_home) == "default-cli-project"

    id_file.write_text("shape-proj\n", encoding="utf-8")
    shape_json = fake_home / ".gemini" / "config" / "projects" / "shape-proj.json"
    assert resolve_default_workspace_dir(env={}, home_dir=fake_home, cwd=new_folder) == new_folder
    for raw_shape in (
        "",
        "{bad",
        "[]",
        json.dumps({"projectResources": "not-dict"}),
        json.dumps({"projectResources": {"resources": "not-list"}}),
        json.dumps(
            {
                "projectResources": {
                    "resources": [
                        "not-dict",
                        {"folderUri": "https://remote.invalid/repo"},
                        {"folderUri": "file://remote-host/repo"},
                    ]
                }
            }
        ),
    ):
        shape_json.write_text(raw_shape, encoding="utf-8")
        assert (
            resolve_default_workspace_dir(env={}, home_dir=fake_home, cwd=new_folder) == new_folder
        )

    env_ws = fake_home / "env-ws"
    cli_ws = fake_home / "cli-ws"
    env_ws.mkdir()
    cli_ws.mkdir()
    assert (
        resolve_default_workspace_dir(
            env={"MCP_AGY_DEFAULT_DIR": str(env_ws)},
            home_dir=fake_home,
            cwd=new_folder,
        )
        == env_ws
    )
    assert (
        resolve_default_workspace_dir(
            cli_ws,
            env={"MCP_AGY_DEFAULT_DIR": str(env_ws)},
            home_dir=fake_home,
            cwd=new_folder,
        )
        == cli_ws
    )


def test_conv_service_security_checks_and_protobuf_wire_roundtrip(tmp_path: Path) -> None:
    app_data = tmp_path / "antigravity-cli"
    assert load_cli_server_endpoint(app_data) is None
    assert not is_valid_named_project_id(None)
    assert not is_valid_named_project_id("default-cli-project")
    assert not is_valid_named_project_id("outside-of-project")
    assert not is_valid_named_project_id("../escape")
    assert is_valid_named_project_id("f686d804-aa45-4c85-9286-592c027c9fe0")

    # Protobuf wire types 0 (varint), 1 (fixed64), 2 (bytes), 5 (fixed32) roundtrip cleanly
    sample_meta = _encode_proto_fields(
        [
            (1, 2, b"file:///home/user/MeatloafBot"),
            (2, 0, b"\x01"),
            (3, 1, struct.pack("<Q", 0x1122334455667788)),
            (4, 5, struct.pack("<I", 0xAABBCCDD)),
            (18, 2, b"default-cli-project"),
            (25, 0, b"\x01"),
        ]
    )
    assert _encode_proto_fields(_iter_proto_fields(sample_meta)) == sample_meta
    rewritten_meta = rewrite_trajectory_metadata_project_id(
        sample_meta, "f686d804-aa45-4c85-9286-592c027c9fe0"
    )
    f18 = [p for fno, wt, p in _iter_proto_fields(rewritten_meta) if fno == 18 and wt == 2]
    assert f18 == [b"f686d804-aa45-4c85-9286-592c027c9fe0"]
    assert rewrite_trajectory_metadata_project_id(b"", "proj") == b""
    assert rewrite_raw_summary_project_id(b"", "proj") == b""

    sample_raw_summary = _encode_proto_fields(
        [
            (1, 2, b"Chat Title"),
            (2, 0, b"\x02"),
            (17, 2, sample_meta),
            (28, 0, b"\x02"),
        ]
    )
    rewritten_summary = rewrite_raw_summary_project_id(
        sample_raw_summary, "f686d804-aa45-4c85-9286-592c027c9fe0"
    )
    nested_17 = [p for fno, wt, p in _iter_proto_fields(rewritten_summary) if fno == 17][0]
    nested_18 = [p for fno, wt, p in _iter_proto_fields(nested_17) if fno == 18]
    assert nested_18 == [b"f686d804-aa45-4c85-9286-592c027c9fe0"]

    for bad_proto in (
        b"\x80",  # truncated varint
        b"\x00\x01",  # field_no == 0
        b"\x09abc",  # truncated fixed64
        b"\x15ab",  # truncated fixed32
        b"\x12\x10short",  # truncated bytes
        b"\x0b",  # wire_type 3 unsupported
    ):
        with pytest.raises(ValueError):
            _iter_proto_fields(bad_proto)

    daemon_dir = app_data / "daemon"
    daemon_dir.mkdir(mode=0o700, parents=True)
    assert load_cli_server_endpoint(app_data) is None

    sym_app = tmp_path / "sym-app"
    sym_app.mkdir()
    (sym_app / "daemon").symlink_to(daemon_dir)
    with pytest.raises(ConversationServiceSecurityError, match="symlink"):
        load_cli_server_endpoint(sym_app)

    with pytest.raises(ConversationServiceSecurityError, match="owned by uid"):
        load_cli_server_endpoint(app_data, expected_uid=os.geteuid() + 1)

    csrf = "csrf-secret-token-value-12345678"
    meta = _write_cli_server_json(app_data, 38311, csrf)

    with pytest.raises(ConversationServiceSecurityError, match="owned by uid"):
        load_cli_server_endpoint(app_data, expected_uid=os.geteuid() + 1)

    meta.unlink()
    real_meta = tmp_path / "real-cli.json"
    real_meta.write_text(json.dumps({"port": 38311, "csrfToken": csrf}), encoding="utf-8")
    meta.symlink_to(real_meta)
    with pytest.raises(ConversationServiceSecurityError):
        load_cli_server_endpoint(app_data)
    meta.unlink()

    for bad_text in (
        "",
        "{bad",
        "[]",
        json.dumps({"port": True, "csrfToken": csrf}),
        json.dumps({"port": 80, "csrfToken": csrf}),
        json.dumps({"port": 38311, "csrfToken": "short"}),
        json.dumps({"port": 38311, "csrfToken": "bad\r\nheader-inject-12345"}),
    ):
        meta.write_text(bad_text, encoding="utf-8")
        os.chmod(meta, 0o600)
        with pytest.raises(ConversationServiceSecurityError):
            load_cli_server_endpoint(app_data)

    meta.write_text(json.dumps({"port": 8787, "csrfToken": csrf}), encoding="utf-8")
    os.chmod(meta, 0o600)
    with pytest.raises(ConversationServiceSecurityError, match="port"):
        load_cli_server_endpoint(app_data, forbidden_ports=frozenset({8787}))

    # Symlinked SQLite DB rejected by stamp_project_id_and_read_title
    sym_conv_dir = app_data / "conversations"
    sym_conv_dir.mkdir(parents=True, exist_ok=True)
    real_db = tmp_path / "real.db"
    real_db.write_text("", encoding="utf-8")
    sample_cid = "11111111-2222-4333-8444-555555555555"
    (sym_conv_dir / f"{sample_cid}.db").symlink_to(real_db)
    with pytest.raises(ConversationServiceSecurityError, match="SQLite"):
        stamp_project_id_and_read_title(
            sample_cid,
            project_id="f686d804-aa45-4c85-9286-592c027c9fe0",
            app_data_dir=app_data,
        )
    (sym_conv_dir / f"{sample_cid}.db").unlink()


@pytest.mark.asyncio
async def test_acp_worker_reproduces_and_fixes_0_step_ui_visibility_with_structured_logs(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Reproduce the 0-step UI visibility bug and verify post-ACP stamp + LoadTrajectory fix."""
    caplog.set_level(logging.INFO)
    ws = tmp_path / "MeatloafBot"
    ws.mkdir()
    app_data = tmp_path / "antigravity-cli"
    (app_data / "conversations").mkdir(parents=True)
    presence_dir = app_data / "presence"
    csrf = "csrf-secret-token-acp-worker-12345"
    chat_uuid = "a3f8ba0e-8682-4aa8-b738-3f49a7f00a86"
    target_proj = "f686d804-aa45-4c85-9286-592c027c9fe0"

    initial_meta = _encode_proto_fields(
        [
            (1, 2, f"file://{ws}".encode()),
            (18, 2, b"default-cli-project"),
        ]
    )
    initial_raw_summary = _encode_proto_fields(
        [
            (1, 2, b"Generated Semantic Summary"),
            (2, 0, b"\x02"),
            (17, 2, initial_meta),
        ]
    )

    # Fake `agy acp` writing real `conversations/<uuid>.db` (2 steps) and `conversation_summaries`
    fake_script = tmp_path / "fake_agy_acp.py"
    fake_script.write_text(
        "\n".join(
            [
                "import json, pathlib, sqlite3, sys",
                f"app_data = pathlib.Path({str(app_data)!r})",
                f"cid = {chat_uuid!r}",
                f"meta_blob = {initial_meta!r}",
                f"raw_sum = {initial_raw_summary!r}",
                "def emit(obj):",
                "    sys.stdout.write(json.dumps(obj) + '\\n')",
                "    sys.stdout.flush()",
                "for line in sys.stdin:",
                "    msg = json.loads(line)",
                "    m, mid = msg.get('method'), msg.get('id')",
                "    if m == 'initialize':",
                "        emit({'jsonrpc':'2.0','id':mid,'result':{'protocolVersion':1}})",
                "    elif m == 'session/new':",
                "        cdb = app_data / 'conversations' / f'{cid}.db'",
                "        c = sqlite3.connect(cdb)",
                "        c.execute('CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INT)')",
                "        c.execute('CREATE TABLE trajectory_metadata_blob '",
                "                  '(id TEXT PRIMARY KEY, data BLOB)')",
                "        c.execute('INSERT INTO trajectory_metadata_blob VALUES (\"main\", ?)',",
                "                  (meta_blob,))",
                "        c.commit(); c.close()",
                "        emit({'jsonrpc':'2.0','id':mid,'result':{'sessionId':cid}})",
                "    elif m == 'session/set_mode':",
                "        emit({'jsonrpc':'2.0','id':mid,'result':{}})",
                "    elif m == 'session/prompt':",
                "        cdb = app_data / 'conversations' / f'{cid}.db'",
                "        c = sqlite3.connect(cdb)",
                "        c.executemany('INSERT INTO steps VALUES (?, ?)', [(0, 14), (1, 15)])",
                "        c.commit(); c.close()",
                "        sdb = app_data / 'conversation_summaries.db'",
                "        s = sqlite3.connect(sdb)",
                "        s.execute('CREATE TABLE IF NOT EXISTS conversation_summaries ('",
                "                  'conversation_id TEXT PRIMARY KEY, title TEXT, '",
                "                  'project_id TEXT, raw_summary BLOB)')",
                "        s.execute('INSERT OR REPLACE INTO conversation_summaries '",
                "                  'VALUES (?, ?, ?, ?)',",
                "                  (cid, 'Generated Semantic Summary', 'default-cli-project',",
                "                   raw_sum))",
                "        s.commit(); s.close()",
                "        c2 = {'type':'text','text':'AGYLINK-UI-VISIBLE-OK'}",
                "        u2 = {'sessionUpdate':'agent_message_chunk','content':c2}",
                "        p2 = {'sessionId':cid,'update':u2}",
                "        emit({'jsonrpc':'2.0','method':'session/update','params':p2})",
                "        emit({'jsonrpc':'2.0','id':mid,'result':{'stopReason':'end_turn'}})",
                "",
            ]
        ),
        encoding="utf-8",
    )

    srv, calls, loaded_trajectories = _start_realistic_antigravity_daemon(
        app_data_dir=app_data,
        expected_csrf=csrf,
    )
    try:
        _write_cli_server_json(app_data, int(srv.server_address[1]), csrf)

        res = await run_acp_turn(
            AcpTurnRequest(
                job_id="job-ui-vis-1",
                workspace_root=ws,
                message="Summarize AGYLINK status",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=tmp_path / "logs" / "job-ui-vis-1.log",
                agy_bin=(sys.executable, str(fake_script)),
                presence_dir=presence_dir,
                app_data_dir=app_data,
                home_dir=tmp_path,
                new_title_prefix="[Bridge]",
                project_id=target_proj,
            )
        )
        assert res.status is JobStatus.COMPLETED
        assert res.conversation_uuid == chat_uuid
        assert res.title == "[Bridge] Generated Semantic Summary"
        assert res.response_text == "AGYLINK-UI-VISIBLE-OK"

        # Crucial proof: CreateConversation was NEVER called (zero 0-step cache poisoning!),
        # and LoadTrajectory + UpdateConversation loaded all 2 steps with MeatloafBot project_id!
        rpc_names = [c[0].rsplit("/", 1)[-1] for c in calls]
        assert "CreateConversation" not in rpc_names
        assert rpc_names == ["LoadTrajectory", "UpdateConversation"]
        assert loaded_trajectories[chat_uuid] == {
            "step_count": 2,
            "project_id": target_proj,
            "title": "[Bridge] Generated Semantic Summary",
        }

        # Verify SQLite row & raw_summary protobuf on disk were both stamped atomically
        scon = sqlite3.connect(app_data / "conversation_summaries.db")
        try:
            p_col, raw_col = scon.execute(
                "SELECT project_id, raw_summary FROM conversation_summaries "
                "WHERE conversation_id = ?",
                (chat_uuid,),
            ).fetchone()
            assert p_col == target_proj
            sub17 = [p for fno, wt, p in _iter_proto_fields(raw_col) if fno == 17][0]
            assert [p for fno, wt, p in _iter_proto_fields(sub17) if fno == 18] == [
                target_proj.encode()
            ]
        finally:
            scon.close()

        # Verify DeleteConversation helpers + non-redirect protection
        assert await delete_conversation_best_effort("bad-id", app_data_dir=app_data) is False
        assert delete_conversation_sync_best_effort("bad-id", app_data_dir=app_data) is False
        assert await delete_conversation_best_effort(chat_uuid, app_data_dir=app_data) is True
        assert delete_conversation_sync_best_effort(chat_uuid, app_data_dir=app_data) is True
    finally:
        srv.shutdown()
        srv.server_close()

    # Offline daemon (port closed, cli-server.json still present) hits HTTPError warning branch
    synced_http_err, db_t_err = await sync_new_conversation_to_daemon(
        chat_uuid,
        project_id=target_proj,
        app_data_dir=app_data,
    )
    assert synced_http_err is False
    assert db_t_err == "Generated Semantic Summary"

    # Offline daemon (cli-server.json removed) returns (False, db_title) cleanly
    (app_data / "daemon" / "cli-server.json").unlink(missing_ok=True)
    synced_off, db_t = await sync_new_conversation_to_daemon(
        chat_uuid,
        project_id="default-cli-project",
        app_data_dir=app_data,
    )
    assert synced_off is False
    assert db_t == "Generated Semantic Summary"

    # Also test stamping without raw_summary blob and rollback on corrupt protobuf bytes
    scon2 = sqlite3.connect(app_data / "conversation_summaries.db")
    scon2.execute(
        "UPDATE conversation_summaries SET raw_summary = NULL WHERE conversation_id = ?",
        (chat_uuid,),
    )
    scon2.commit()
    scon2.close()
    assert (
        stamp_project_id_and_read_title(chat_uuid, project_id=target_proj, app_data_dir=app_data)
        == "Generated Semantic Summary"
    )
    ccon2 = sqlite3.connect(app_data / "conversations" / f"{chat_uuid}.db")
    ccon2.execute("UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'", (b"\x80",))
    ccon2.commit()
    ccon2.close()
    assert (
        stamp_project_id_and_read_title(chat_uuid, project_id=target_proj, app_data_dir=app_data)
        == "Generated Semantic Summary"
    )
    assert await sync_new_conversation_to_daemon("not-a-uuid", app_data_dir=app_data) == (
        False,
        None,
    )
    assert stamp_project_id_and_read_title("not-a-uuid", project_id=target_proj) is None

    # Redirect (302) on DeleteConversation is NOT followed and returns False
    redirect_hits: list[str] = []

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            redirect_hits.append(self.path)
            if self.path.endswith("/DeleteConversation"):
                port = getattr(self.server, "server_port", 0)
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{port}/leak")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv_redir = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    threading.Thread(target=srv_redir.serve_forever, daemon=True).start()
    try:
        _write_cli_server_json(app_data, int(srv_redir.server_address[1]), csrf)
        assert delete_conversation_sync_best_effort(chat_uuid, app_data_dir=app_data) is False
        assert not any("/leak" in p for p in redirect_hits)
    finally:
        srv_redir.shutdown()
        srv_redir.server_close()

    # Structured logs captured in caplog with zero unredacted csrf token
    joined_logs = "\n".join(r.getMessage() for r in caplog.records)
    assert "acp.turn.start" in joined_logs
    assert "conv_service.project_stamped" in joined_logs
    assert "conv_service.daemon_synced" in joined_logs
    assert "acp.turn.done" in joined_logs
    assert csrf not in joined_logs


@pytest.mark.asyncio
async def test_stale_mcp_session_id_whitespace_send_msg_recovers_with_structured_logs(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Reproduce Gemini's post-restart stale Mcp-Session-Id whitespace send_msg probe."""
    caplog.set_level(logging.INFO)
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    app_data = tmp_path / "antigravity-cli"
    app_data.mkdir(parents=True)

    cfg = AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=True,
        allow_unattended_yolo=False,
        public_url="https://agylink.hackedyour.info",
    )

    sdb = StateDB(cfg.state_db_path)
    sdb.upsert_oauth_client(
        client_id="agy-client-gemini",
        client_secret_digest=None,
        client_name="Google",
        redirect_uris=json.dumps(["https://oauth-redirect.googleusercontent.com/r/custom"]),
        scopes="agy:read agy:yolo",
        token_endpoint_auth_method="none",
    )
    raw_token = "tok-live-gemini-bearer-token-1234567890"
    tok_digest = hmac.new(sdb.hmac_key, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
    sdb.store_oauth_token_digest(
        token_digest=tok_digest,
        client_id="agy-client-gemini",
        scopes="agy:read agy:yolo",
        resource_aud="https://agylink.hackedyour.info/mcp",
        expires_at="2099-01-01T00:00:00+00:00",
    )

    sock_path = tmp_path / "runnerd.sock"
    daemon = RunnerDaemon(
        cfg,
        state_db=sdb,
        socket_path=sock_path,
        app_data_dir=app_data,
        skip_uid_check=True,
    )
    await daemon.start()
    rc = RunnerClient(sock_path)
    app = create_http_app(
        cfg,
        public_url="https://agylink.hackedyour.info",
        trusted_proxies=("127.0.0.1",),
        runner_client=rc,
        state_db=sdb,
        app_data_dir=app_data,
        skip_uid_check=True,
    )

    stale_sid = "deadbeefcafebabe0123456789abcdef"
    base_headers = {
        "Host": "agylink.hackedyour.info",
        "X-Forwarded-Proto": "https",
        "Authorization": f"Bearer {raw_token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Mcp-Session-Id": stale_sid,
    }

    try:
        async with _lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="https://agylink.hackedyour.info",
            ) as client:
                # 1. Exact reproduction: whitespace-only send_msg with stale Mcp-Session-Id
                # Previously returned 404 -> Gemini INTERNAL_ERROR: MCP session terminated
                resp = await client.post(
                    "/mcp",
                    headers=base_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 42,
                        "method": "tools/call",
                        "params": {
                            "name": "send_msg",
                            "arguments": {
                                "message": "   ",
                                "conversation_id": "e96c1219-6d85-4f05-acb5-e3e46b789a08",
                            },
                        },
                    },
                )
                assert resp.status_code == 200
                assert "Message cannot be empty." in resp.text
                assert '"isError":true' in resp.text or '"isError": true' in resp.text

                # 2. Stale Mcp-Session-Id on send_msg_yolo still fails closed (AGY-01 preserved!)
                resp_yolo = await client.post(
                    "/mcp",
                    headers=base_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 43,
                        "method": "tools/call",
                        "params": {
                            "name": "send_msg_yolo",
                            "arguments": {"message": "echo hi"},
                        },
                    },
                )
                assert resp_yolo.status_code == 200
                assert "elicitation" in resp_yolo.text.lower()
                assert '"isError":true' in resp_yolo.text or '"isError": true' in resp_yolo.text

                # 3. Stale DELETE /mcp returns 204 No Content (never 404); stale GET returns 404
                del_resp = await client.delete("/mcp", headers=base_headers)
                assert del_resp.status_code == 204
                get_resp = await client.get("/mcp", headers=base_headers)
                assert get_resp.status_code == 404

                # 3b. Stale POST malformed JSON & oversized (>4 MiB) body handling
                bad_json_resp = await client.post(
                    "/mcp",
                    headers=base_headers,
                    content=b"{not-json",
                )
                assert bad_json_resp.status_code == 400
                too_big_resp = await client.post(
                    "/mcp",
                    headers=base_headers,
                    content=b"x" * (4 * 1024 * 1024 + 16),
                )
                assert too_big_resp.status_code == 413

                # 4. Stale Mcp-Session-Id on initialize mints a fresh stateful Mcp-Session-Id
                init_resp = await client.post(
                    "/mcp",
                    headers=base_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "gemini", "version": "1.0"},
                        },
                    },
                )
                assert init_resp.status_code == 200
                fresh_sid = init_resp.headers.get("mcp-session-id", "")
                assert fresh_sid and fresh_sid != stale_sid
    finally:
        await daemon.stop()
        sdb.close()

    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert "mcp.http.stale_session_fallback" in logs
    assert "mcp.tool.call tool=send_msg" in logs
    assert "mcp.tool.rejected_empty_message" in logs
    assert "mcp.http.stale_session_delete" in logs
    assert raw_token not in logs


def test_catalog_brain_logging_filter_and_redactor_guards(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from tests.unit.test_catalog_and_resolver import _create_summary_db

    # Test RedactingLogFilter with literal % characters and tracebacks containing secrets
    configure_logging("INFO")
    configure_logging(logging.INFO)
    lgr = get_logger("mcp_agy_link.test_redaction")
    caplog.set_level(logging.INFO)
    uuid_csrf = "123e4567-e89b-42d3-a456-426614174000"
    lgr.info('pct=95%% url=%%20 header={"csrfToken": "%s"}', uuid_csrf)
    try:
        raise RuntimeError(f"boom x-antigravity-csrf-token: {uuid_csrf}")
    except RuntimeError:
        lgr.exception("caught failure with 100%% fidelity")

    rendered_all = "\n".join(f"{r.getMessage()}\n{r.exc_text or ''}" for r in caplog.records)
    assert uuid_csrf not in rendered_all
    assert "[REDACTED]" in rendered_all

    # Catalog & Brain CLI Project + unsafe folderUri filtering
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    ws_meatloaf = tmp_path / "MeatloafBot"
    ws_unregistered = tmp_path / "brand-new-dir"
    ws_meatloaf.mkdir()
    ws_unregistered.mkdir()

    (projects_dir / "f686d804-aa45-4c85-9286-592c027c9fe0.json").write_text(
        json.dumps(
            {
                "id": "f686d804-aa45-4c85-9286-592c027c9fe0",
                "name": "MeatloafBot",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_meatloaf}"}]},
            }
        ),
        encoding="utf-8",
    )
    (projects_dir / "unsafe-tmp.json").write_text(
        json.dumps(
            {
                "id": "unsafe-tmp",
                "name": "Unsafe Tmp",
                "projectResources": {"resources": [{"folderUri": "file:///tmp"}]},
            }
        ),
        encoding="utf-8",
    )
    assert "unsafe-tmp" not in {p.project_id for p in discover_projects(projects_dir)}

    cfg_meatloaf = AppConfig(
        default_dir=ws_meatloaf,
        state_dir=tmp_path / "state",
        state_db_path=tmp_path / "state" / "state.db",
        cache_dir=tmp_path / "cache",
    )
    cfg_unreg = AppConfig(
        default_dir=ws_unregistered,
        state_dir=tmp_path / "state",
        state_db_path=tmp_path / "state" / "state.db",
        cache_dir=tmp_path / "cache",
    )

    assert resolve_project_for_workspace(ws_meatloaf, projects_dir=projects_dir) is not None
    assert resolve_project_for_workspace(ws_unregistered, projects_dir=projects_dir) is None

    t_default = resolve_conversation(
        None, cfg_meatloaf, default_to_new=True, projects_dir=projects_dir
    )
    assert isinstance(t_default, NewConversationTarget)
    assert t_default.project_id == "f686d804-aa45-4c85-9286-592c027c9fe0"

    t_unreg = resolve_conversation(None, cfg_unreg, default_to_new=True, projects_dir=projects_dir)
    assert isinstance(t_unreg, NewConversationTarget)
    assert t_unreg.project_id == DEFAULT_CLI_PROJECT_ID

    t_cli = resolve_conversation(
        None, cfg_meatloaf, project="CLI Project", default_to_new=True, projects_dir=projects_dir
    )
    assert isinstance(t_cli, NewConversationTarget)
    assert t_cli.project_id == DEFAULT_CLI_PROJECT_ID
    assert resolve_workspace("CLI Project", cfg_meatloaf, projects_dir=projects_dir) == ws_meatloaf
    entry_cli = resolve_project_entry(
        "default-cli-project", cfg_meatloaf, projects_dir=projects_dir
    )
    assert entry_cli is not None and entry_cli.source == "default_cli"

    cli_db = tmp_path / "cli" / "conversation_summaries.db"
    brain_dir = tmp_path / "cli" / "brain"
    c_cli = "11111111-1111-4111-8111-111111111111"
    c_named = "22222222-2222-4222-8222-222222222222"
    _create_summary_db(
        cli_db,
        [
            (
                c_cli,
                "CLI Scratch Chat",
                "unique_cli_token",
                2,
                "2026-12-24 22:00:00+00:00",
                json.dumps([f"file://{ws_unregistered}"]),
                "CASCADE_RUN_STATUS_IDLE",
                "",
                "default-cli-project",
                "",
                0,
                0,
                0,
                "2026-12-24 22:00:00+00:00",
            ),
            (
                c_named,
                "Meatloaf Chat",
                "unique_cli_token",
                2,
                "2026-12-24 22:01:00+00:00",
                json.dumps([f"file://{ws_meatloaf}"]),
                "CASCADE_RUN_STATUS_IDLE",
                "",
                "f686d804-aa45-4c85-9286-592c027c9fe0",
                "",
                0,
                0,
                0,
                "2026-12-24 22:01:00+00:00",
            ),
        ],
    )
    (brain_dir / c_cli).mkdir(parents=True)
    (brain_dir / c_cli / "notes.md").write_text("unique_cli_token in cli", encoding="utf-8")
    (brain_dir / c_named).mkdir(parents=True)
    (brain_dir / c_named / "notes.md").write_text("unique_cli_token in meatloaf", encoding="utf-8")

    assert [
        c.conversation_id
        for c in list_conversations(
            cfg_meatloaf,
            project="CLI Project",
            cli_db_path=cli_db,
            desktop_db_path=tmp_path / "missing.db",
            projects_dir=projects_dir,
        )
    ] == [c_cli]

    assert [
        h.ref.uuid
        for h in search_brain(
            "unique_cli_token",
            project="CLI Project",
            config=cfg_meatloaf,
            cli_db_path=cli_db,
            desktop_db_path=tmp_path / "missing.db",
            cli_brain_dir=brain_dir,
            desktop_brain_dir=tmp_path / "missing-brain",
            projects_dir=projects_dir,
        )
    ] == [c_cli]

    active_proj = ws_meatloaf / "active-projects" / "sub-proj"
    active_proj.mkdir(parents=True)
    assert (
        list_conversations(
            cfg_meatloaf,
            project="sub-proj",
            cli_db_path=cli_db,
            desktop_db_path=tmp_path / "missing.db",
            projects_dir=projects_dir,
        )
        == []
    )

    # Redactor & hook_guard extra vaults
    sample = (
        f'{{"csrfToken": "{uuid_csrf}"}}\n'
        f"x-antigravity-csrf-token: {uuid_csrf}\n"
        f"x-codeium-csrf-token: {uuid_csrf}\n"
        f"CSRF_TOKEN={uuid_csrf}\n"
        f"https://127.0.0.1:38311/rpc?csrf_token={uuid_csrf}\n"
    )
    scrubbed = redact(sample)
    assert uuid_csrf not in scrubbed
    assert scrubbed.count("[REDACTED]") == 5

    for secret_rel in (
        ".kube/config",
        ".docker/config.json",
        ".config/gcloud/access_tokens.db",
        ".config/gh/hosts.yml",
        ".netrc",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        "application_default_credentials.json",
        ".bash_history",
    ):
        target = ws_meatloaf / secret_rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("secret", encoding="utf-8")
        decision = evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"path": str(target)}},
            workspace_root=ws_meatloaf,
            pathway="low",
        )
        assert decision["decision"] == "deny", f"Expected deny for {secret_rel}"

    git_decision = evaluate_pre_tool_use(
        {
            "tool_name": "run_command",
            "tool_input": {"command": "git show HEAD:.config/gh/hosts.yml"},
        },
        workspace_root=ws_meatloaf,
        pathway="low",
    )
    assert git_decision["decision"] == "deny"


@pytest.mark.asyncio
async def test_conv_service_sidecar_and_log_filter_edge_cases(tmp_path: Path) -> None:
    import logging

    from mcp_agy_link.agy.conv_service import (
        ConversationServiceSecurityError,
        _open_regular_sqlite_rw,
        delete_conversation_best_effort,
        delete_conversation_sync_best_effort,
        stamp_project_id_and_read_title,
    )
    from mcp_agy_link.logging_utils import RedactingLogFilter

    chat_uuid = "55555555-6666-4777-8888-999999999999"
    app_data = tmp_path / "app-data"
    (app_data / "conversations").mkdir(parents=True)
    db_file = app_data / "conversations" / f"{chat_uuid}.db"
    db_file.write_bytes(b"")

    # Symlinked -wal sidecar is rejected fail-closed
    wal_link = Path(f"{db_file}-wal")
    wal_link.symlink_to(tmp_path / "victim")
    with pytest.raises(ConversationServiceSecurityError, match="sidecar"):
        _open_regular_sqlite_rw(db_file)
    wal_link.unlink()

    # Non-regular directory DB path is rejected fail-closed
    dir_db = tmp_path / "dir.db"
    dir_db.mkdir()
    with pytest.raises(ConversationServiceSecurityError, match="non-regular"):
        _open_regular_sqlite_rw(dir_db)

    # Corrupt raw_summary rolls back cleanly without crashing stamp_project_id_and_read_title
    sum_db = app_data / "conversation_summaries.db"
    scon = sqlite3.connect(sum_db)
    scon.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, project_id TEXT, raw_summary BLOB)"
    )
    scon.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?)",
        (chat_uuid, "Bad Summary Proto", None, b"\x80"),
    )
    scon.commit()
    scon.close()
    assert (
        stamp_project_id_and_read_title(
            chat_uuid,
            project_id="f686d804-aa45-4c85-9286-592c027c9fe0",
            app_data_dir=app_data,
        )
        == "Bad Summary Proto"
    )

    # DeleteConversation returns False cleanly on missing daemon, symlinked daemon, and dead port
    assert await delete_conversation_best_effort(chat_uuid, app_data_dir=app_data) is False
    assert delete_conversation_sync_best_effort(chat_uuid, app_data_dir=app_data) is False

    sym_daemon = app_data / "daemon"
    sym_daemon.symlink_to(tmp_path)
    assert await delete_conversation_best_effort(chat_uuid, app_data_dir=app_data) is False
    assert delete_conversation_sync_best_effort(chat_uuid, app_data_dir=app_data) is False
    sym_daemon.unlink()

    sym_daemon.mkdir(mode=0o700)
    meta = sym_daemon / "cli-server.json"
    meta.write_text('{"port": 1, "csrfToken": "dead-port-csrf-token-1234"}', encoding="utf-8")
    meta.chmod(0o600)
    assert await delete_conversation_best_effort(chat_uuid, app_data_dir=app_data) is False
    assert delete_conversation_sync_best_effort(chat_uuid, app_data_dir=app_data) is False

    # RedactingLogFilter handles broken % formatting + pre-populated exc_text cleanly
    filt = RedactingLogFilter()
    rec = logging.LogRecord(
        name="mcp_agy_link.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="broken %s %s CSRF_TOKEN=my-secret-token-value-1234",
        args=("only-one-arg",),
        exc_info=None,
    )
    rec.exc_text = "x-antigravity-csrf-token: deadbeef-1111-4222-8333-444455556666"
    assert filt.filter(rec) is True
    assert "my-secret-token-value-1234" not in str(rec.msg)
    assert "deadbeef-1111-4222-8333-444455556666" not in (rec.exc_text or "")
