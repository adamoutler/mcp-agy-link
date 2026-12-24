"""Unit tests for 5-tier system-default workspace resolution and project binding."""

from __future__ import annotations

import http.server
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any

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
    delete_conversation_best_effort,
    delete_conversation_sync_best_effort,
    is_valid_named_project_id,
    load_cli_server_endpoint,
    precreate_project_conversation,
)
from mcp_agy_link.agy.locks import PresenceLock
from mcp_agy_link.agy.sandbox import SandboxError, build_default_sandbox_spec
from mcp_agy_link.config import (
    AppConfig,
    read_system_default_project_id,
    resolve_default_workspace_dir,
    validate_safe_workspace_root,
)
from mcp_agy_link.models import JobStatus
from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use
from mcp_agy_link.security.redactor import redact


def _start_local_conv_service(
    *,
    expected_csrf: str,
    created_uuid: str = "11111111-2222-4333-8444-555555555555",
    create_status: int = 200,
    delete_status: int = 200,
    raw_create_body: bytes | None = None,
) -> tuple[http.server.ThreadingHTTPServer, list[tuple[str, dict[str, Any]]]]:
    calls: list[tuple[str, dict[str, Any]]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.headers.get("x-antigravity-csrf-token") != expected_csrf:
                self.send_response(403)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            calls.append((self.path, payload))
            if self.path.endswith("/CreateConversation"):
                self.send_response(create_status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                body = (
                    raw_create_body
                    if raw_create_body is not None
                    else json.dumps(
                        {
                            "conversation": {
                                "id": created_uuid,
                                "metadata": {"projectId": payload.get("projectId", "")},
                            }
                        }
                    ).encode("utf-8")
                )
                self.wfile.write(body)
                return
            if self.path.endswith("/DeleteConversation"):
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
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, calls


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

    # Reject $HOME, ancestors, /tmp, protected vaults, AND ancestor of custom state_dir
    custom_parent = tmp_path / "srv-agy"
    custom_state = custom_parent / "state" / "mcp-agy-link"
    custom_state.mkdir(parents=True)
    with pytest.raises(ValueError, match="state_dir"):
        validate_safe_workspace_root(custom_parent, home_dir=fake_home, state_dir=custom_state)

    for bad in (
        fake_home,
        tmp_path,  # ancestor of fake_home
        Path("/"),
        Path("/tmp"),
        fake_home / ".ssh",
        fake_home / ".gemini",
        fake_home / ".local",  # ancestor of ~/.local/state/mcp-agy-link
        state_dir,
    ):
        with pytest.raises(ValueError):
            validate_safe_workspace_root(bad, home_dir=fake_home, state_dir=state_dir)
        with pytest.raises(SandboxError):
            build_default_sandbox_spec(bad, home_dir=fake_home, state_dir=state_dir)

    # Tier 5: launched from $HOME with empty default-cli-project.json -> ~/Antigravity (0700)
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

    # Reject symlinked ~/Antigravity
    (fake_home / "Antigravity").rmdir()
    outside = tmp_path / "outside-target"
    outside.mkdir()
    (fake_home / "Antigravity").symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        resolve_default_workspace_dir(env={}, home_dir=fake_home, cwd=fake_home)
    (fake_home / "Antigravity").unlink()

    # Tier 4: safe launch cwd (emulates typing `agy` from a brand-new folder)
    new_folder = fake_home / "my-brand-new-folder"
    new_folder.mkdir()
    assert resolve_default_workspace_dir(env={}, home_dir=fake_home, cwd=new_folder) == new_folder

    # Tier 3: default_project_id.txt pointing to a project JSON with nested gitFolder folderUri
    pinned_ws = fake_home / "pinned-default-proj"
    pinned_ws.mkdir()
    (fake_home / ".gemini" / "antigravity-cli" / "cache" / "default_project_id.txt").write_text(
        "custom-default\n",
        encoding="utf-8",
    )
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

    # Unsafe folderUri in default project JSON (e.g. $HOME) cleanly falls through to Tier 4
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

    # Invalid or empty default_project_id.txt and malformed default project JSON shapes
    id_file = fake_home / ".gemini" / "antigravity-cli" / "cache" / "default_project_id.txt"
    id_file.write_text("", encoding="utf-8")
    assert read_system_default_project_id(fake_home) == "default-cli-project"
    id_file.write_text("../evil\n", encoding="utf-8")
    assert read_system_default_project_id(fake_home) == "default-cli-project"

    id_file.write_text("shape-proj\n", encoding="utf-8")
    shape_json = fake_home / ".gemini" / "config" / "projects" / "shape-proj.json"
    # Missing JSON falls through to Tier 4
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

    # Tier 2 & Tier 1: MCP_AGY_DEFAULT_DIR and explicit --default-dir win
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


def test_conv_service_security_checks_and_http_lifecycle(tmp_path: Path) -> None:
    app_data = tmp_path / "antigravity-cli"
    assert load_cli_server_endpoint(app_data) is None
    assert not is_valid_named_project_id(None)
    assert not is_valid_named_project_id("default-cli-project")
    assert not is_valid_named_project_id("outside-of-project")
    assert not is_valid_named_project_id("../escape")
    assert is_valid_named_project_id("f686d804-aa45-4c85-9286-592c027c9fe0")

    daemon_dir = app_data / "daemon"
    daemon_dir.mkdir(mode=0o700, parents=True)
    assert load_cli_server_endpoint(app_data) is None

    # Group-writable daemon dir rejected
    os.chmod(daemon_dir, 0o720)
    with pytest.raises(ConversationServiceSecurityError, match="writable"):
        load_cli_server_endpoint(app_data)
    os.chmod(daemon_dir, 0o700)

    # Symlinked daemon dir rejected
    sym_app = tmp_path / "sym-app"
    sym_app.mkdir()
    (sym_app / "daemon").symlink_to(daemon_dir)
    with pytest.raises(ConversationServiceSecurityError, match="symlink"):
        load_cli_server_endpoint(sym_app)

    # Mismatched UID on daemon dir rejected
    with pytest.raises(ConversationServiceSecurityError, match="owned by uid"):
        load_cli_server_endpoint(app_data, expected_uid=os.geteuid() + 1)

    csrf = "csrf-secret-token-value-12345678"
    meta = _write_cli_server_json(app_data, 38311, csrf)

    # Group-readable cli-server.json rejected
    os.chmod(meta, 0o640)
    with pytest.raises(ConversationServiceSecurityError, match="permissions"):
        load_cli_server_endpoint(app_data)
    os.chmod(meta, 0o600)

    # Symlinked cli-server.json rejected
    meta.unlink()
    real_meta = tmp_path / "real-cli.json"
    real_meta.write_text(json.dumps({"port": 38311, "csrfToken": csrf}), encoding="utf-8")
    meta.symlink_to(real_meta)
    with pytest.raises(ConversationServiceSecurityError):
        load_cli_server_endpoint(app_data)
    meta.unlink()

    # Invalid JSON / empty / UID mismatch / port / csrfToken rejected
    meta.write_text(json.dumps({"port": 38311, "csrfToken": csrf}), encoding="utf-8")
    os.chmod(meta, 0o600)
    with pytest.raises(ConversationServiceSecurityError, match="owned by uid"):
        load_cli_server_endpoint(app_data, expected_uid=os.geteuid() + 1)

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

    # Tampered permissions cause best-effort delete helpers to return False safely
    meta.write_text(json.dumps({"port": 38311, "csrfToken": csrf}), encoding="utf-8")
    os.chmod(meta, 0o640)
    sample_id = "11111111-2222-4333-8444-555555555555"
    assert delete_conversation_sync_best_effort(sample_id, app_data_dir=app_data) is False
    os.chmod(meta, 0o600)

    # Forbidden port rejected
    meta.write_text(json.dumps({"port": 8787, "csrfToken": csrf}), encoding="utf-8")
    os.chmod(meta, 0o600)
    with pytest.raises(ConversationServiceSecurityError, match="port"):
        load_cli_server_endpoint(app_data, forbidden_ports=frozenset({8787}))


@pytest.mark.asyncio
async def test_precreate_and_delete_conversation_roundtrip_and_fallbacks(tmp_path: Path) -> None:
    app_data = tmp_path / "antigravity-cli"
    csrf = "csrf-secret-token-value-98765432"
    expected_uuid = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"

    assert (
        await precreate_project_conversation("default-cli-project", app_data_dir=app_data) is None
    )
    assert await precreate_project_conversation("proj-uuid-1", app_data_dir=app_data) is None
    assert not await delete_conversation_best_effort("not-a-uuid", app_data_dir=app_data)
    assert not delete_conversation_sync_best_effort("not-a-uuid", app_data_dir=app_data)
    assert not await delete_conversation_best_effort(expected_uuid, app_data_dir=app_data)
    assert not delete_conversation_sync_best_effort(expected_uuid, app_data_dir=app_data)

    srv, calls = _start_local_conv_service(expected_csrf=csrf, created_uuid=expected_uuid)
    try:
        port = int(srv.server_address[1])
        _write_cli_server_json(app_data, port, csrf)

        cid = await precreate_project_conversation(
            "f686d804-aa45-4c85-9286-592c027c9fe0",
            app_data_dir=app_data,
        )
        assert cid == expected_uuid.lower()
        assert await delete_conversation_best_effort(cid, app_data_dir=app_data) is True
        assert delete_conversation_sync_best_effort(cid, app_data_dir=app_data) is True
        assert [c[0].rsplit("/", 1)[-1] for c in calls] == [
            "CreateConversation",
            "DeleteConversation",
            "DeleteConversation",
        ]
    finally:
        srv.shutdown()
        srv.server_close()

    # Offline daemon after shutdown returns None / False cleanly (no exception)
    assert (
        await precreate_project_conversation(
            "f686d804-aa45-4c85-9286-592c027c9fe0",
            app_data_dir=app_data,
        )
        is None
    )
    assert (
        await delete_conversation_best_effort(expected_uuid.lower(), app_data_dir=app_data) is False
    )
    assert (
        delete_conversation_sync_best_effort(expected_uuid.lower(), app_data_dir=app_data) is False
    )

    # Invalid response bodies / non-200 / non-UUID return None cleanly
    for status_code, raw_body in (
        (500, b'{"error":"fail"}'),
        (200, b"{not-json"),
        (200, b"[]"),
        (200, b'{"conversation":"not-dict"}'),
        (200, b'{"conversation":{"id":"../../traversal"}}'),
    ):
        srv_bad, _ = _start_local_conv_service(
            expected_csrf=csrf,
            create_status=status_code,
            raw_create_body=raw_body,
        )
        try:
            _write_cli_server_json(app_data, int(srv_bad.server_address[1]), csrf)
            assert (
                await precreate_project_conversation(
                    "f686d804-aa45-4c85-9286-592c027c9fe0",
                    app_data_dir=app_data,
                )
                is None
            )
        finally:
            srv_bad.shutdown()
            srv_bad.server_close()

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
        assert (
            delete_conversation_sync_best_effort(expected_uuid.lower(), app_data_dir=app_data)
            is False
        )
        assert not any("/leak" in p for p in redirect_hits)
    finally:
        srv_redir.shutdown()
        srv_redir.server_close()

    # Tampered permissions also return False in async delete_conversation_best_effort
    os.chmod(app_data / "daemon" / "cli-server.json", 0o640)
    assert (
        await delete_conversation_best_effort(expected_uuid.lower(), app_data_dir=app_data) is False
    )


def test_catalog_and_brain_support_cli_project_and_reverse_workspace_lookup(
    tmp_path: Path,
) -> None:
    from tests.unit.test_catalog_and_resolver import _create_summary_db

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

    # Unsafe folderUri (/tmp) in projects/*.json is filtered out by discover_projects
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
    discovered_ids = {p.project_id for p in discover_projects(projects_dir)}
    assert "unsafe-tmp" not in discovered_ids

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

    # Default folder matching MeatloafBot automatically binds project_id = f686d804-...
    assert resolve_project_for_workspace(ws_meatloaf, projects_dir=projects_dir) is not None
    assert resolve_project_for_workspace(ws_unregistered, projects_dir=projects_dir) is None

    t_default_meatloaf = resolve_conversation(
        None,
        cfg_meatloaf,
        default_to_new=True,
        projects_dir=projects_dir,
    )
    assert isinstance(t_default_meatloaf, NewConversationTarget)
    assert t_default_meatloaf.workspace_root == ws_meatloaf
    assert t_default_meatloaf.project_id == "f686d804-aa45-4c85-9286-592c027c9fe0"

    # Unregistered folder or explicit "CLI Project" binds project_id = "default-cli-project"
    t_unreg = resolve_conversation(None, cfg_unreg, default_to_new=True, projects_dir=projects_dir)
    assert isinstance(t_unreg, NewConversationTarget)
    assert t_unreg.project_id == DEFAULT_CLI_PROJECT_ID

    t_cli = resolve_conversation(
        None,
        cfg_meatloaf,
        project="CLI Project",
        default_to_new=True,
        projects_dir=projects_dir,
    )
    assert isinstance(t_cli, NewConversationTarget)
    assert t_cli.project_id == DEFAULT_CLI_PROJECT_ID
    assert resolve_workspace("CLI Project", cfg_meatloaf, projects_dir=projects_dir) == ws_meatloaf
    entry_cli = resolve_project_entry(
        "default-cli-project", cfg_meatloaf, projects_dir=projects_dir
    )
    assert entry_cli is not None and entry_cli.source == "default_cli"

    # list_conversations & search_brain filter CLI Project by project_id == "default-cli-project"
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

    cli_only = list_conversations(
        cfg_meatloaf,
        project="CLI Project",
        cli_db_path=cli_db,
        desktop_db_path=tmp_path / "missing.db",
        projects_dir=projects_dir,
    )
    assert [c.conversation_id for c in cli_only] == [c_cli]

    # active-projects/* workspace filtering path in list_conversations
    active_proj = ws_meatloaf / "active-projects" / "sub-proj"
    active_proj.mkdir(parents=True)
    active_list = list_conversations(
        cfg_meatloaf,
        project="sub-proj",
        cli_db_path=cli_db,
        desktop_db_path=tmp_path / "missing.db",
        projects_dir=projects_dir,
    )
    assert active_list == []

    hits_cli = search_brain(
        "unique_cli_token",
        project="CLI Project",
        config=cfg_meatloaf,
        cli_db_path=cli_db,
        desktop_db_path=tmp_path / "missing.db",
        cli_brain_dir=brain_dir,
        desktop_brain_dir=tmp_path / "missing-brain",
        projects_dir=projects_dir,
    )
    assert [h.ref.uuid for h in hits_cli] == [c_cli]


@pytest.mark.asyncio
async def test_acp_worker_precreated_project_attach_and_fallback_on_load_error(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    app_data = tmp_path / "antigravity-cli"
    presence_dir = app_data / "presence"
    csrf = "csrf-secret-token-acp-worker-12345"
    precreated_id = "99999999-8888-4777-8666-555555555555"
    fallback_id = "77777777-6666-4555-8444-333333333333"

    # Write a minimal fake ACP server script supporting load-success or load-error -> session/new
    fake_script = tmp_path / "fake_acp.py"
    fake_script.write_text(
        "\n".join(
            [
                "import json, os, sys",
                "fail_load = os.environ.get('FAKE_FAIL_LOAD') == '1'",
                "def emit(obj):",
                "    sys.stdout.write(json.dumps(obj) + '\\n')",
                "    sys.stdout.flush()",
                "for line in sys.stdin:",
                "    msg = json.loads(line)",
                "    m, mid = msg.get('method'), msg.get('id')",
                "    if m == 'initialize':",
                "        emit({'jsonrpc':'2.0','id':mid,'result':{'protocolVersion':1}})",
                "    elif m == 'session/load':",
                "        if fail_load:",
                "            err = {'code': -32000, 'message': 'load failed'}",
                "            emit({'jsonrpc':'2.0','id':mid,'error':err})",
                "        else:",
                "            sid = msg['params']['sessionId']",
                "            emit({'jsonrpc':'2.0','id':mid,'result':{'sessionId':sid}})",
                "    elif m == 'session/new':",
                f"        fb = '{fallback_id}'",
                "        emit({'jsonrpc':'2.0','id':mid,'result':{'sessionId':fb}})",
                "    elif m == 'session/set_mode':",
                "        emit({'jsonrpc':'2.0','id':mid,'result':{}})",
                "    elif m == 'session/prompt':",
                "        sid = msg['params']['sessionId']",
                "        u1 = {'sessionUpdate':'session_info_update',"
                "'title':'Auto Generated Title'}",
                "        p1 = {'sessionId':sid,'update':u1}",
                "        emit({'jsonrpc':'2.0','method':'session/update','params':p1})",
                "        c2 = {'type':'text','text':'OK_TURN'}",
                "        u2 = {'sessionUpdate':'agent_message_chunk','content':c2}",
                "        p2 = {'sessionId':sid,'update':u2}",
                "        emit({'jsonrpc':'2.0','method':'session/update','params':p2})",
                "        emit({'jsonrpc':'2.0','id':mid,'result':{'stopReason':'end_turn'}})",
                "",
            ]
        ),
        encoding="utf-8",
    )

    srv, calls = _start_local_conv_service(expected_csrf=csrf, created_uuid=precreated_id)
    try:
        _write_cli_server_json(app_data, int(srv.server_address[1]), csrf)

        # 1. Pre-creates in named projectId, attaches via session/load, accepts Turn-1 title
        res_ok = await run_acp_turn(
            AcpTurnRequest(
                job_id="job-pre-1",
                workspace_root=ws,
                message="Hello MeatloafBot",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=tmp_path / "logs" / "job-pre-1.log",
                agy_bin=(sys.executable, str(fake_script)),
                presence_dir=presence_dir,
                app_data_dir=app_data,
                home_dir=tmp_path,
                project_id="f686d804-aa45-4c85-9286-592c027c9fe0",
            )
        )
        assert res_ok.status is JobStatus.COMPLETED
        assert res_ok.conversation_uuid == precreated_id
        assert res_ok.title == "Auto Generated Title"
        assert res_ok.response_text == "OK_TURN"

        # 2. Contended PresenceLock falls back to session/new without deleting busy chat
        held = PresenceLock.acquire(presence_dir, precreated_id)
        try:
            res_busy = await run_acp_turn(
                AcpTurnRequest(
                    job_id="job-pre-busy",
                    workspace_root=ws,
                    message="Contended lock fallback",
                    pathway="yolo",
                    conversation_uuid=None,
                    existing_title=None,
                    log_file=tmp_path / "logs" / "job-pre-busy.log",
                    agy_bin=(sys.executable, str(fake_script)),
                    presence_dir=presence_dir,
                    app_data_dir=app_data,
                    home_dir=tmp_path,
                    project_id="f686d804-aa45-4c85-9286-592c027c9fe0",
                )
            )
            assert res_busy.status is JobStatus.COMPLETED
            assert res_busy.conversation_uuid == fallback_id
        finally:
            held.release()

        # 3. session/load failure deletes empty stub and falls back to session/new
        old_val = os.environ.get("FAKE_FAIL_LOAD")
        os.environ["FAKE_FAIL_LOAD"] = "1"
        try:
            # Note: build_sanitized_child_env strips unknown env vars, so embed fail_load script
            fail_script = tmp_path / "fake_acp_fail_load.py"
            fail_script.write_text(
                fake_script.read_text(encoding="utf-8").replace(
                    "os.environ.get('FAKE_FAIL_LOAD') == '1'", "True"
                ),
                encoding="utf-8",
            )
            res_fallback = await run_acp_turn(
                AcpTurnRequest(
                    job_id="job-pre-fallback",
                    workspace_root=ws,
                    message="Fallback after load error",
                    pathway="yolo",
                    conversation_uuid=None,
                    existing_title=None,
                    log_file=tmp_path / "logs" / "job-pre-fallback.log",
                    agy_bin=(sys.executable, str(fail_script)),
                    presence_dir=presence_dir,
                    app_data_dir=app_data,
                    home_dir=tmp_path,
                    project_id="f686d804-aa45-4c85-9286-592c027c9fe0",
                )
            )
            assert res_fallback.status is JobStatus.COMPLETED
            assert res_fallback.conversation_uuid == fallback_id
            assert any(c[0].endswith("/DeleteConversation") for c in calls)
        finally:
            if old_val is None:
                os.environ.pop("FAKE_FAIL_LOAD", None)
            else:
                os.environ["FAKE_FAIL_LOAD"] = old_val
        # 4. Pre-prompt failure (initialize error) deletes precreated_uuid so zero orphan stub leaks
        calls_before = len(calls)
        init_err_script = tmp_path / "fake_acp_init_err.py"
        init_err_script.write_text(
            "import json, sys\n"
            "line = sys.stdin.readline()\n"
            "msg = json.loads(line)\n"
            "err = {'code': -32603, 'message': 'init boom'}\n"
            "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':msg['id'],'error':err}) + '\\n')\n"
            "sys.stdout.flush()\n",
            encoding="utf-8",
        )
        res_init_err = await run_acp_turn(
            AcpTurnRequest(
                job_id="job-pre-init-err",
                workspace_root=ws,
                message="Init failure cleanup",
                pathway="yolo",
                conversation_uuid=None,
                existing_title=None,
                log_file=tmp_path / "logs" / "job-pre-init-err.log",
                agy_bin=(sys.executable, str(init_err_script)),
                presence_dir=presence_dir,
                app_data_dir=app_data,
                home_dir=tmp_path,
                project_id="f686d804-aa45-4c85-9286-592c027c9fe0",
            )
        )
        assert res_init_err.status is JobStatus.FAILED
        assert res_init_err.conversation_uuid is None
        new_calls = [c[0].rsplit("/", 1)[-1] for c in calls[calls_before:]]
        assert new_calls == ["CreateConversation", "DeleteConversation"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_redactor_scrubs_camelcase_csrftoken_and_headers_and_hook_guard_blocks_extra_vaults(
    tmp_path: Path,
) -> None:
    uuid_csrf = "123e4567-e89b-42d3-a456-426614174000"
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

    ws = tmp_path / "ws"
    ws.mkdir()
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
        target = ws / secret_rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("secret", encoding="utf-8")
        decision = evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"path": str(target)}},
            workspace_root=ws,
            pathway="low",
        )
        assert decision["decision"] == "deny", f"Expected deny for {secret_rel}"

    git_cmd = "git show HEAD:.config/gh/hosts.yml"
    git_decision = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": git_cmd}},
        workspace_root=ws,
        pathway="low",
    )
    assert git_decision["decision"] == "deny"
