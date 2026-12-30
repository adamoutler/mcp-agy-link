"""Unit and in-memory MCP protocol tests for the 7-tool catalog, yolo_gate, and stdio runner."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import mcp.types as types
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.shared.context import RequestContext
from mcp.shared.exceptions import McpError
from mcp.shared.memory import create_connected_server_and_client_session

from mcp_agy_link.agy.quota import clear_quota_cache
from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.server import (
    _hydrate_conversation_turns,
    _read_regular_tail_bounded,
    _render_dispatch_result,
    create_mcp_server,
    ensure_runner_client,
)
from mcp_agy_link.mcp_server.yolo_gate import (
    READ_SCOPE,
    YOLO_SCOPE,
    YoloGateDeniedError,
    bind_client_auth_context,
    default_stdio_auth_context,
    enforce_yolo_launch_gate,
    is_yolo_visible,
    resolve_client_auth_context,
    session_supports_form_elicitation,
    validate_slash_command,
)
from mcp_agy_link.models import ClientAuthContext, JobRecord, JobStatus
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.runner.daemon import RunnerDaemon

_FAKE_AGY = Path(__file__).resolve().parents[1] / "fake_agy" / "cli.py"
_CANONICAL_REF_RE = re.compile(r'"[^"]+" \(UUID: [0-9a-fA-F-]{8,}\)')


def _extract_text(result: types.CallToolResult) -> str:
    parts = [b.text for b in result.content if isinstance(b, types.TextContent)]
    return "\n".join(parts)


def _setup_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    allow_yolo: bool = True,
) -> tuple[AppConfig, Path, Path, Path]:
    home = tmp_path / "home"
    app_data = home / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True, exist_ok=True)
    projects_dir = home / ".gemini" / "config" / "projects"
    projects_dir.mkdir(parents=True, exist_ok=True)
    kanban_ws = tmp_path / "kanban"
    kanban_ws.mkdir(exist_ok=True)
    (projects_dir / "11111111-1111-4111-8111-111111111111.json").write_text(
        json.dumps(
            {
                "name": "kanban",
                "projectResources": {"resources": [{"folderUri": kanban_ws.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )
    default_ws = tmp_path / "MeatloafBot"
    default_ws.mkdir(exist_ok=True)
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    cli_db = app_data / "conversation_summaries.db"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(cli_db))
    monkeypatch.setenv("FAKE_AGY_ECHO_ARGS", "1")
    cfg = AppConfig(
        default_dir=default_ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=allow_yolo,
        wait_seconds=8,
    )
    return cfg, app_data, projects_dir, kanban_ws


@pytest.mark.asyncio
async def test_7_tool_catalog_annotations_low_then_yolo_and_per_launch_elicitation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_quota_cache()
    cfg, app_data, projects_dir, kanban_ws = _setup_env(tmp_path, monkeypatch)
    with tempfile.TemporaryDirectory(prefix="agymcp-") as sdir:
        sock = Path(sdir) / "r.sock"
        daemon = RunnerDaemon(
            cfg,
            socket_path=sock,
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            cli_db_path=app_data / "conversation_summaries.db",
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            presence_dir=app_data / "presence",
            skip_uid_check=True,
        )
        await daemon.start()
        try:
            rc = RunnerClient(sock)
            server = create_mcp_server(
                cfg,
                rc,
                state_db=daemon.state_db,
                agy_bin=(sys.executable, str(_FAKE_AGY)),
                app_data_dir=app_data,
                desktop_data_dir=tmp_path / "desk_none",
                projects_dir=projects_dir,
            )

            elicit_prompts: list[str] = []
            elicit_decisions: list[types.ElicitResult] = [
                types.ElicitResult(action="accept", content={"approved": True}),
                types.ElicitResult(action="decline", content=None),
                types.ElicitResult(action="accept", content={"approved": True}),
            ]

            async def _elicit_cb(
                context: RequestContext[ClientSession, Any],
                params: types.ElicitRequestParams,
            ) -> types.ElicitResult | types.ErrorData:
                del context
                elicit_prompts.append(params.message)
                return elicit_decisions.pop(0)

            async with create_connected_server_and_client_session(
                server,
                elicitation_callback=_elicit_cb,
            ) as client:
                # 1. Verify all 7 tools and exact ToolAnnotations out of the box
                tools_res = await client.list_tools()
                names = [t.name for t in tools_res.tools]
                assert names == [
                    "send_msg",
                    "send_msg_yolo",
                    "get_conversation",
                    "cancel_turn",
                    "list_conversations",
                    "search_brain",
                    "get_quota_status",
                ]
                by_name = {t.name: t for t in tools_res.tools}
                for non_yolo_name in (
                    "send_msg",
                    "get_conversation",
                    "list_conversations",
                    "search_brain",
                    "get_quota_status",
                ):
                    ann = by_name[non_yolo_name].annotations
                    assert ann is not None
                    assert ann.readOnlyHint is True, f"{non_yolo_name} must be readOnlyHint=True"
                    assert ann.destructiveHint is False, (
                        f"{non_yolo_name} must be destructiveHint=False"
                    )
                assert by_name["send_msg_yolo"].annotations is not None
                assert by_name["send_msg_yolo"].annotations.readOnlyHint is False
                assert by_name["send_msg_yolo"].annotations.destructiveHint is True
                assert by_name["send_msg_yolo"].annotations.openWorldHint is True
                assert by_name["cancel_turn"].annotations is not None
                assert by_name["cancel_turn"].annotations.readOnlyHint is False
                assert by_name["cancel_turn"].annotations.destructiveHint is True
                assert by_name["cancel_turn"].annotations.idempotentHint is True

                # 2. send_msg starts a NEW low-perm chat in default_dir returning <uuid>
                monkeypatch.setenv("FAKE_AGY_SESSION_TITLE", "Meatloaf Proposal Plan")
                low_call = await client.call_tool("send_msg", {"message": "Create a plan"})
                assert low_call.isError is False
                low_text = _extract_text(low_call)
                assert _CANONICAL_REF_RE.search(low_text)
                assert "<untrusted_workspace_data" in low_text
                assert "mode=plan" in low_text
                uuid_match = re.search(r"\(UUID: ([0-9a-f-]{36})\)", low_text)
                assert uuid_match is not None
                conv_uuid = uuid_match.group(1)

                # 3. send_msg_yolo continues THAT EXACT chat with fresh elicitation #1 (accepted)
                yolo_ok = await client.call_tool(
                    "send_msg_yolo",
                    {
                        "conversation_id": conv_uuid,
                        "message": "Execute plan",
                        "enable_browser": True,
                    },
                )
                assert yolo_ok.isError is False
                yolo_text = _extract_text(yolo_ok)
                assert conv_uuid in yolo_text
                assert "skip_perms=True" in yolo_text
                assert "/browser Execute plan" in yolo_text
                assert len(elicit_prompts) == 1
                assert "Meatloaf Proposal Plan" in elicit_prompts[0]

                # 4. Second consecutive send_msg_yolo triggers FRESH elicitation #2 (never cached!)
                #    and declines cleanly without spawning agy acp
                yolo_declined = await client.call_tool(
                    "send_msg_yolo",
                    {"conversation_id": conv_uuid, "message": "Do not run"},
                )
                assert yolo_declined.isError is True
                assert len(elicit_prompts) == 2
                assert "not approved" in _extract_text(yolo_declined)

                # 5. Cross-project UUID mismatch is rejected BEFORE elicitation/create fires!
                mismatch = await client.call_tool(
                    "send_msg_yolo",
                    {
                        "project": "kanban",
                        "conversation_id": conv_uuid,
                        "message": "cross project attempt",
                    },
                )
                assert mismatch.isError is True
                assert len(elicit_prompts) == 2  # Elicitation did NOT fire on mismatch!

                # 6. Boundary: send_msg_yolo with conversation_id=None and project="kanban"
                #    starts a brand-new YOLO chat directly in kanban (elicitation #3 accepted)
                monkeypatch.setenv("FAKE_AGY_SESSION_TITLE", "Kanban Prototype")
                yolo_new = await client.call_tool(
                    "send_msg_yolo",
                    {
                        "project": "kanban",
                        "message": "Quick prototype",
                        "slash_command": "/plan",
                    },
                )
                assert yolo_new.isError is False
                assert len(elicit_prompts) == 3
                assert str(kanban_ws) in elicit_prompts[2]
                assert "New Chat" in elicit_prompts[2]
                new_text = _extract_text(yolo_new)
                assert "/plan Quick prototype" in new_text

                # 7. Read tools: get_conversation, list_conversations, search_brain,
                #    get_quota_status, and cancel_turn
                got_conv = await client.call_tool(
                    "get_conversation",
                    {"conversation_id": conv_uuid, "max_turns": 3},
                )
                assert got_conv.isError is False
                assert conv_uuid in _extract_text(got_conv)

                listed = await client.call_tool("list_conversations", {"limit": 10})
                assert listed.isError is False
                assert "kanban" in _extract_text(listed)

                searched = await client.call_tool("search_brain", {"query": "Meatloaf"})
                assert searched.isError is False
                assert _CANONICAL_REF_RE.search(_extract_text(searched))

                quota = await client.call_tool("get_quota_status", {})
                assert quota.isError is False
                assert "Pro" in _extract_text(quota)

                cancelled = await client.call_tool("cancel_turn", {"conversation_id": conv_uuid})
                assert cancelled.isError is False
                assert "NO_ACTIVE_TURN" in _extract_text(cancelled)

            # 8. Non-elicitation (headless) client succeeds by default when allow_yolo=True
            #    so clients like Google Gemini App (which enforce native destructiveHint UI
            #    approval instead of MCP elicitation/create) can invoke send_msg_yolo.
            async with create_connected_server_and_client_session(server) as non_elic_client:
                no_elic_yolo = await non_elic_client.call_tool(
                    "send_msg_yolo",
                    {"message": "Headless client default YOLO allowed"},
                )
                assert no_elic_yolo.isError is False
                assert "skip_perms=True" in _extract_text(no_elic_yolo)

            # 8b. Explicit allow_unattended_yolo=False (--require-yolo-elicitation /
            #     MCP_AGY_ALLOW_UNATTENDED_YOLO=0) fails closed for non-elicitation clients.
            strict_elic_cfg = AppConfig(
                default_dir=cfg.default_dir,
                state_dir=cfg.state_dir,
                state_db_path=cfg.state_db_path,
                cache_dir=cfg.cache_dir,
                allow_yolo=True,
                allow_unattended_yolo=False,
                wait_seconds=cfg.wait_seconds,
            )
            strict_elic_srv = create_mcp_server(
                strict_elic_cfg,
                rc,
                state_db=daemon.state_db,
                agy_bin=(sys.executable, str(_FAKE_AGY)),
                app_data_dir=app_data,
                desktop_data_dir=tmp_path / "desk_none",
                projects_dir=projects_dir,
            )
            async with create_connected_server_and_client_session(
                strict_elic_srv
            ) as strict_elic_client:
                denied_unattended = await strict_elic_client.call_tool(
                    "send_msg_yolo",
                    {"message": "Should fail closed when elicitation is required"},
                )
                assert denied_unattended.isError is True
                assert "elicitation/create" in _extract_text(denied_unattended)
        finally:
            await daemon.stop()


@pytest.mark.asyncio
async def test_no_yolo_scope_restrictions_truthiness_traps_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. --no-yolo omits send_msg_yolo from tools/list AND blocks tools/call
    cfg_ny, app_data, projects_dir, _ = _setup_env(tmp_path, monkeypatch, allow_yolo=False)
    with tempfile.TemporaryDirectory(prefix="agyny-") as sdir:
        sock = Path(sdir) / "ny.sock"
        daemon = RunnerDaemon(
            cfg_ny,
            socket_path=sock,
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            cli_db_path=app_data / "conversation_summaries.db",
            app_data_dir=app_data,
            home_dir=tmp_path / "home",
            presence_dir=app_data / "presence",
            skip_uid_check=True,
        )
        await daemon.start()
        try:
            rc = RunnerClient(sock)
            ny_server = create_mcp_server(
                cfg_ny,
                rc,
                state_db=daemon.state_db,
                app_data_dir=app_data,
                projects_dir=projects_dir,
            )
            async with create_connected_server_and_client_session(ny_server) as client:
                t_list = await client.list_tools()
                assert "send_msg_yolo" not in [t.name for t in t_list.tools]
                assert len(t_list.tools) == 6
                direct_yolo = await client.call_tool("send_msg_yolo", {"message": "blocked"})
                assert direct_yolo.isError is True
                assert "no-yolo" in _extract_text(direct_yolo).lower()
        finally:
            await daemon.stop()

    # 2. OAuth token carrying only agy:read hides and blocks send_msg_yolo; missing agy:read
    #    hides all tools and denies calls; secret in error argument is redacted
    cfg_ok, app_data2, projects_dir2, _ = _setup_env(tmp_path / "s2", monkeypatch, allow_yolo=True)
    secret = "gh" + "p_" + "Z" * 36
    with tempfile.TemporaryDirectory(prefix="agysc-") as sdir2:
        sock2 = Path(sdir2) / "sc.sock"
        daemon2 = RunnerDaemon(
            cfg_ok,
            socket_path=sock2,
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            cli_db_path=app_data2 / "conversation_summaries.db",
            app_data_dir=app_data2,
            home_dir=tmp_path / "s2" / "home",
            presence_dir=app_data2 / "presence",
            skip_uid_check=True,
        )
        await daemon2.start()
        try:
            rc2 = RunnerClient(sock2)
            read_only_ctx = ClientAuthContext(
                client_id="oauth-reader",
                scopes=frozenset({READ_SCOPE}),
            )
            ro_server = create_mcp_server(
                cfg_ok,
                rc2,
                state_db=daemon2.state_db,
                app_data_dir=app_data2,
                projects_dir=projects_dir2,
                default_auth_ctx=read_only_ctx,
            )
            async with create_connected_server_and_client_session(ro_server) as ro_client:
                ro_tools = await ro_client.list_tools()
                assert "send_msg_yolo" not in [t.name for t in ro_tools.tools]
                denied = await ro_client.call_tool("send_msg_yolo", {"message": "try yolo"})
                assert denied.isError is True
                assert "agy:yolo" in _extract_text(denied)

                # Error reflection redaction check
                bad_proj = await ro_client.call_tool(
                    "send_msg",
                    {"project": f"proj-{secret}", "message": "hi"},
                )
                assert bad_proj.isError is True
                assert secret not in _extract_text(bad_proj)
                assert "[REDACTED]" in _extract_text(bad_proj)

            # Missing agy:read scope completely
            zero_server = create_mcp_server(
                cfg_ok,
                rc2,
                state_db=daemon2.state_db,
                default_auth_ctx=ClientAuthContext(client_id="none", scopes=frozenset()),
            )
            async with create_connected_server_and_client_session(zero_server) as z_client:
                assert (await z_client.list_tools()).tools == []
                z_call = await z_client.call_tool("get_quota_status", {})
                assert z_call.isError is True
                assert "agy:read" in _extract_text(z_call)
        finally:
            await daemon2.stop()

    # 3. Direct unit tests for yolo_gate truthiness traps, auth_context_var, and slash validation
    assert default_stdio_auth_context(cfg_ny).scopes == frozenset({READ_SCOPE})
    assert default_stdio_auth_context(cfg_ok).scopes == frozenset({READ_SCOPE, YOLO_SCOPE})
    assert is_yolo_visible(cfg_ok, default_stdio_auth_context(cfg_ok)) is True
    assert validate_slash_command(None) is None
    assert validate_slash_command("   ") is None
    assert validate_slash_command("browser", enable_browser=True) == "/browser"
    with pytest.raises(YoloGateDeniedError, match="Invalid slash_command"):
        validate_slash_command("/browser; rm -rf /")

    # ContextVar & OAuth AccessToken resolution
    explicit_ctx = ClientAuthContext(
        client_id="explicit", scopes=frozenset({READ_SCOPE, YOLO_SCOPE})
    )
    with bind_client_auth_context(explicit_ctx):
        resolved = resolve_client_auth_context(cfg_ok)
        assert resolved.client_id == "explicit"

    tok = auth_context_var.set(
        AuthenticatedUser(
            AccessToken(token="t", client_id="http-oauth", scopes=[READ_SCOPE, YOLO_SCOPE])
        )
    )
    try:
        oauth_resolved = resolve_client_auth_context(cfg_ok)
        assert oauth_resolved.client_id == "http-oauth"
        assert YOLO_SCOPE in oauth_resolved.scopes
    finally:
        auth_context_var.reset(tok)

    assert session_supports_form_elicitation(None) is False

    # Truthiness traps on elicit_form: "true" string, 1 int, False, cancel, McpError/Timeout
    class _FakeElicitSession:
        client_params = None

        def __init__(self, outcome: Any) -> None:
            self._outcome = outcome

        async def elicit_form(self, **_kwargs: Any) -> Any:
            if isinstance(self._outcome, Exception):
                raise self._outcome
            return self._outcome

    full_elic_ctx = ClientAuthContext(
        client_id="c",
        scopes=frozenset({READ_SCOPE, YOLO_SCOPE}),
        supports_elicitation=True,
    )
    for bad_outcome in [
        types.ElicitResult(action="cancel", content=None),
        types.ElicitResult(action="accept", content={}),
        types.ElicitResult(action="accept", content={"approved": False}),
        types.ElicitResult(action="accept", content={"approved": "true"}),
        TimeoutError("timed out"),
        McpError(types.ErrorData(code=-32603, message="elicit failed")),
    ]:
        with pytest.raises(YoloGateDeniedError):
            await enforce_yolo_launch_gate(
                config=cfg_ok,
                auth_ctx=full_elic_ctx,
                session=_FakeElicitSession(bad_outcome),  # type: ignore[arg-type]
                related_request_id=1,
                target_workspace_label="/ws",
                target_chat_label="New Chat",
                message="run",
                enable_browser=True,
                slash_command="/plan",
            )


@pytest.mark.asyncio
async def test_hydration_edge_cases_ensure_runner_client_and_real_stdio_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, app_data, projects_dir, _ = _setup_env(tmp_path, monkeypatch)

    # 1. Symlink & FIFO defenses + >256 KiB tail truncation + .md & .db fallbacks
    secret_file = tmp_path / "outside_secret.txt"
    secret_file.write_text("TOP_SECRET", encoding="utf-8")
    sym_file = tmp_path / "sym.txt"
    sym_file.symlink_to(secret_file)
    assert _read_regular_tail_bounded(sym_file) is None
    fifo_file = tmp_path / "fifo.txt"
    os.mkfifo(fifo_file)
    assert _read_regular_tail_bounded(fifo_file) is None

    big_jsonl = tmp_path / "big.jsonl"
    lines = [json.dumps({"role": "user", "text": f"msg-{i}-" + ("x" * 400)}) for i in range(900)]
    big_jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tail = _read_regular_tail_bounded(big_jsonl, max_bytes=4096)
    assert tail is not None and "msg-899-" in tail and "msg-0-" not in tail

    # Unsafe conv uuid rejected cleanly
    assert (
        _hydrate_conversation_turns(
            "../escape",
            max_turns=2,
            app_data_dirs=(app_data,),
            fallback_preview="preview-ok",
            spooled_output="",
        )
        == "preview-ok"
    )

    # Markdown fallback when transcript.jsonl is absent
    md_uuid = "44444444-4444-4444-8444-444444444444"
    md_dir = app_data / "brain" / md_uuid
    md_dir.mkdir(parents=True)
    (md_dir / "plan.md").write_text("# Implementation Plan\nStep 1", encoding="utf-8")
    md_hydrated = _hydrate_conversation_turns(
        md_uuid,
        max_turns=2,
        app_data_dirs=(app_data,),
        fallback_preview="",
        spooled_output="live chunk",
    )
    assert "Implementation Plan" in md_hydrated and "live chunk" in md_hydrated

    # conversations/<uuid>.db SQLite steps fallback when brain/<uuid> is absent
    import sqlite3

    db_uuid = "55555555-5555-4555-8555-555555555555"
    conv_db_dir = app_data / "conversations"
    conv_db_dir.mkdir(parents=True, exist_ok=True)
    cconn = sqlite3.connect(conv_db_dir / f"{db_uuid}.db")
    cconn.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, payload TEXT)")
    cconn.execute("INSERT INTO steps (payload) VALUES ('step-one'), ('step-two')")
    cconn.commit()
    cconn.close()
    db_hydrated = _hydrate_conversation_turns(
        db_uuid,
        max_turns=2,
        app_data_dirs=(app_data,),
        fallback_preview="",
        spooled_output="",
    )
    assert "step-one" in db_hydrated and "step-two" in db_hydrated

    # _render_dispatch_result branches (QUEUED, RUNNING, CANCELLED, FAILED, ok=False)
    assert _render_dispatch_result({"ok": False, "error": "boom"}, fallback_title="T").isError
    for st in ("QUEUED", "RUNNING", "CANCELLED"):
        r_st = _render_dispatch_result(
            {"ok": True, "status": st, "conversation_uuid": db_uuid, "title": "T", "job_id": "j1"},
            fallback_title="T",
        )
        assert r_st.isError is False
    r_fail = _render_dispatch_result(
        {
            "ok": True,
            "status": "FAILED",
            "conversation_uuid": db_uuid,
            "title": "T",
            "error_message": "err",
        },
        fallback_title="T",
    )
    assert r_fail.isError is True

    # 2. ensure_runner_client connects to an already-running daemon OR starts an embedded daemon,
    #    plus get_conversation live polling on an active RUNNING turn
    with tempfile.TemporaryDirectory(prefix="agyens-") as sdir:
        sock = Path(sdir) / "ens.sock"
        async with ensure_runner_client(
            cfg,
            socket_path=sock,
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            app_data_dir=app_data,
            skip_uid_check=True,
        ) as (rc_emb, sdb_emb):
            assert await rc_emb.ping() is True
            # Nested ensure_runner_client reuses the already-active socket!
            async with ensure_runner_client(
                cfg,
                socket_path=sock,
                agy_bin=(sys.executable, str(_FAKE_AGY)),
                app_data_dir=app_data,
                skip_uid_check=True,
            ) as (rc_reuse, _):
                assert await rc_reuse.ping() is True

            # Test get_conversation short-polling on a slow turn + active cancel_turn
            monkeypatch.setenv("FAKE_AGY_PROMPT_DELAY_SECONDS", "0.35")
            srv = create_mcp_server(
                cfg,
                rc_emb,
                state_db=None,  # Exercises temporary StateDB borrow path
                agy_bin=(sys.executable, str(_FAKE_AGY)),
                app_data_dir=app_data,
                projects_dir=projects_dir,
            )
            async with create_connected_server_and_client_session(srv) as cl:
                started = await cl.call_tool(
                    "send_msg",
                    {"message": "slow background turn", "wait_seconds": 0},
                )
                assert started.isError is False
                # Deterministically wait until runnerd binds conversation_uuid to the RUNNING job
                for _ in range(60):
                    if sdb_emb.get_runner_telemetry().active_turns:
                        break
                    await asyncio.sleep(0.05)
                assert len(sdb_emb.get_runner_telemetry().active_turns) == 1
                active_uuid = sdb_emb.get_runner_telemetry().active_turns[0].uuid
                polled_conv = await cl.call_tool(
                    "get_conversation",
                    {"conversation_id": "latest", "wait_seconds": 5},
                )
                assert polled_conv.isError is False
                assert "prompt=slow background turn" in _extract_text(polled_conv)

                # Queue a turn and cancel it via MCP cancel_turn (exact UUID required)
                q_res = await cl.call_tool(
                    "send_msg",
                    {
                        "conversation_id": active_uuid,
                        "message": "queued via mcp",
                        "when_quota_ready": True,
                    },
                )
                assert q_res.isError is False
                c_res = await cl.call_tool("cancel_turn", {"conversation_id": active_uuid})
                assert c_res.isError is False
                assert "CANCELLED" in _extract_text(c_res)
            monkeypatch.delenv("FAKE_AGY_PROMPT_DELAY_SECONDS", raising=False)
            _ = sdb_emb

    # 3. End-to-end real subprocess `mcp-agy-link stdio` transport test
    with tempfile.TemporaryDirectory(prefix="agystdio-") as stdio_sdir:
        stdio_sock = Path(stdio_sdir) / "stdio.sock"
        child_env = os.environ.copy()
        child_env["HOME"] = str(tmp_path / "home")
        child_env["XDG_STATE_HOME"] = str(tmp_path / "stdio_state")
        child_env["XDG_CACHE_HOME"] = str(tmp_path / "stdio_cache")
        child_env["FAKE_AGY_DB_PATH"] = str(app_data / "conversation_summaries.db")
        params = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "mcp_agy_link",
                "stdio",
                "--default-dir",
                str(cfg.default_dir),
                "--socket-path",
                str(stdio_sock),
                "--agy-bin",
                f"{sys.executable} {_FAKE_AGY}",
            ],
            env=child_env,
        )
        async with (
            stdio_client(params) as (read_s, write_s),
            ClientSession(read_s, write_s) as stdio_sess,
        ):
            await stdio_sess.initialize()
            stdio_tools = await stdio_sess.list_tools()
            assert len(stdio_tools.tools) == 7
            res = await stdio_sess.call_tool("send_msg", {"message": "hello over real stdio"})
            assert res.isError is False
            assert "hello over real stdio" in _extract_text(res)
            _ = JobRecord
            _ = JobStatus

    # 4. Cover remaining server.py and yolo_gate.py branches (>= 95.00% per-module)
    from contextlib import asynccontextmanager as _acm

    from mcp.shared.memory import create_client_server_memory_streams

    from mcp_agy_link.mcp_server.server import run_stdio_server

    # yolo_gate direct refusal branches + non-context resolve_client_auth_context(server=...)
    dummy_srv = create_mcp_server(cfg, RunnerClient(tmp_path / "dead.sock"))
    assert resolve_client_auth_context(cfg, server=dummy_srv).client_id == "stdio-local"
    cfg_dis = AppConfig(
        default_dir=cfg.default_dir,
        state_dir=cfg.state_dir,
        state_db_path=cfg.state_db_path,
        cache_dir=cfg.cache_dir,
        allow_yolo=False,
    )
    with pytest.raises(YoloGateDeniedError, match="no-yolo"):
        await enforce_yolo_launch_gate(
            config=cfg_dis,
            auth_ctx=default_stdio_auth_context(cfg),
            session=None,
            related_request_id=None,
            target_workspace_label="/ws",
            target_chat_label="New Chat",
            message="x",
        )
    with pytest.raises(YoloGateDeniedError, match="agy:yolo"):
        await enforce_yolo_launch_gate(
            config=cfg,
            auth_ctx=ClientAuthContext(client_id="ro", scopes=frozenset({READ_SCOPE})),
            session=None,
            related_request_id=None,
            target_workspace_label="/ws",
            target_chat_label="New Chat",
            message="x",
        )

    # Missing file + malformed JSONL fallback in _hydrate_conversation_turns
    assert _read_regular_tail_bounded(tmp_path / "missing_file.txt") is None
    bad_uuid = "66666666-6666-4666-8666-666666666666"
    bad_logs = app_data / "brain" / bad_uuid / ".system_generated" / "logs"
    bad_logs.mkdir(parents=True)
    (bad_logs / "transcript.jsonl").write_text("\n{bad\n[1,2]\n", encoding="utf-8")
    assert (
        _hydrate_conversation_turns(
            bad_uuid,
            max_turns=2,
            app_data_dirs=(tmp_path / "no_app", app_data),
            fallback_preview="fallback-text",
            spooled_output="",
        )
        == "fallback-text"
    )

    # Offline runnerd error branches, empty message, unknown tool, list_conversations/search_brain
    # with explicit project filter, get_conversation when RUNNING/QUEUED & offline spool fallback
    from mcp_agy_link.runner.spool import append_spool_event
    from mcp_agy_link.store.state_db import StateDB

    dead_rc = RunnerClient(tmp_path / "offline.sock", timeout_seconds=0.2)
    with StateDB(cfg.state_db_path) as sdb_off:
        sdb_off.create_job(
            JobRecord(
                job_id="job-off-run",
                conversation_uuid=bad_uuid,
                title="Offline Running",
                pathway="low",
                status=JobStatus.RUNNING,
                caller_client_id="stdio-local",
                caller_token_family="stdio:local",
            )
        )
        append_spool_event(cfg.state_dir, "job-off-run", {"type": "chunk", "text": "spool-chunk"})
        # Seed bad_uuid into cli_db so resolve_conversation finds it
        import sqlite3 as _sq

        sconn = _sq.connect(app_data / "conversation_summaries.db")
        sconn.execute(
            "INSERT OR REPLACE INTO conversation_summaries "
            "(conversation_id, title, preview, last_modified_time, workspace_uris, status, "
            "parent_conversation_id, nesting_depth, killed) "
            "VALUES (?, 'Offline Running', 'prev', '2026-12-21T00:00:00Z', ?, 'RUNNING', '', 0, 0)",
            (bad_uuid, json.dumps([cfg.default_dir.as_uri()])),
        )
        sconn.commit()
        sconn.close()

        off_srv = create_mcp_server(
            cfg,
            dead_rc,
            state_db=sdb_off,
            app_data_dir=app_data,
            projects_dir=projects_dir,
        )
        async with create_connected_server_and_client_session(off_srv) as off_cl:
            # Offline runnerd error on send_msg
            r_dead = await off_cl.call_tool("send_msg", {"message": "ping offline"})
            assert r_dead.isError is True and "unavailable" in _extract_text(r_dead)

            # Empty whitespace message on send_msg and send_msg_yolo
            r_emp1 = await off_cl.call_tool("send_msg", {"message": "   "})
            assert r_emp1.isError is True
            r_emp2 = await off_cl.call_tool("send_msg_yolo", {"message": "   "})
            assert r_emp2.isError is True

            # get_conversation while RUNNING & runnerd offline -> reads spool fallback cleanly
            r_get_run = await off_cl.call_tool(
                "get_conversation",
                {"conversation_id": bad_uuid, "wait_seconds": 1},
            )
            assert r_get_run.isError is False
            assert "currently running" in _extract_text(r_get_run)
            assert "spool-chunk" in _extract_text(r_get_run)

            # get_conversation while QUEUED
            sdb_off.update_job_status("job-off-run", JobStatus.QUEUED)
            r_get_q = await off_cl.call_tool(
                "get_conversation",
                {"conversation_id": bad_uuid, "wait_seconds": 0},
            )
            assert r_get_q.isError is False and "queued" in _extract_text(r_get_q)

            # list_conversations & search_brain with explicit project="kanban"
            r_list_p = await off_cl.call_tool("list_conversations", {"project": "kanban"})
            assert r_list_p.isError is False
            r_search_p = await off_cl.call_tool(
                "search_brain",
                {"query": "Kanban", "project": "kanban"},
            )
            assert r_search_p.isError is False

        # Direct call to registered CallToolRequest handler for unknown tool name
        raw_handler = off_srv.request_handlers[types.CallToolRequest]
        unk_res = await raw_handler(
            types.CallToolRequest(
                method="tools/call",
                params=types.CallToolRequestParams(name="nonexistent_tool", arguments={}),
            )
        )
        assert isinstance(unk_res.root, types.CallToolResult) and unk_res.root.isError is True

    # Stub RunnerClient returning ok=False on cancel_turn + ensure_runner_client RuntimeError race
    class _FailCancelClient(RunnerClient):
        async def cancel_turn(self, **_kw: Any) -> dict[str, Any]:
            return {"ok": False, "error": "cannot cancel"}

    fail_srv = create_mcp_server(
        cfg,
        _FailCancelClient(tmp_path / "none.sock"),
        app_data_dir=app_data,
        projects_dir=projects_dir,
    )
    async with create_connected_server_and_client_session(fail_srv) as f_cl:
        fc_res = await f_cl.call_tool("cancel_turn", {"conversation_id": bad_uuid})
        assert fc_res.isError is True and "cannot cancel" in _extract_text(fc_res)

    res_locked = _render_dispatch_result(
        {
            "ok": True,
            "job_id": "j-lock",
            "status": "FAILED",
            "conversation_uuid": "uuid-lock",
            "title": "Locked Chat",
            "error_message": "Conversation uuid-lock is already locked: /tmp/uuid-lock.lock",
        },
        fallback_title="Locked Chat",
    )
    assert res_locked.isError is True
    assert "Omit conversation_id to start a new chat" in _extract_text(res_locked)

    with tempfile.TemporaryDirectory(prefix="agyrace-") as race_dir:
        race_sock = Path(race_dir) / "race.sock"
        race_daemon = RunnerDaemon(cfg, socket_path=race_sock, skip_uid_check=True)
        await race_daemon.start()
        try:
            first_ping = True
            orig_ping = RunnerClient.ping

            async def _delayed_ping(self: RunnerClient) -> bool:
                nonlocal first_ping
                if first_ping:
                    first_ping = False
                    return False
                return await orig_ping(self)

            with monkeypatch.context() as mp:
                mp.setattr(RunnerClient, "ping", _delayed_ping)
                async with ensure_runner_client(
                    cfg,
                    socket_path=race_sock,
                    skip_uid_check=True,
                ) as (race_rc, _):
                    assert await race_rc.ping() is True
        finally:
            await race_daemon.stop()

    # In-process run_stdio_server via memory stream_factory
    with tempfile.TemporaryDirectory(prefix="agyinproc-") as ip_dir:
        ip_sock = Path(ip_dir) / "ip.sock"
        async with create_client_server_memory_streams() as (c_streams, s_streams):

            @_acm
            async def _mem_factory() -> Any:
                yield s_streams

            srv_task = asyncio.create_task(
                run_stdio_server(
                    cfg,
                    socket_path=ip_sock,
                    agy_bin=(sys.executable, str(_FAKE_AGY)),
                    app_data_dir=app_data,
                    skip_uid_check=True,
                    stream_factory=_mem_factory,
                )
            )
            try:
                async with ClientSession(c_streams[0], c_streams[1]) as ip_client:
                    init_res = await ip_client.initialize()
                    assert init_res.instructions is not None
                    for kw in (
                        "Antigravity",
                        "anti-gravity",
                        "anti gravity",
                        "AGY",
                        "agy",
                        "a g y",
                        "aggie",
                        "agylink",
                        "my Agent",
                    ):
                        assert kw in init_res.instructions
                    assert "not Google Chat, Gmail, Drive, Docs, or GitHub" in (
                        init_res.instructions
                    )
                    assert "\u2014" not in init_res.instructions
                    assert "\u2013" not in init_res.instructions

                    tl = await ip_client.list_tools()
                    assert len(tl.tools) == 7
                    by_tool = {t.name: t for t in tl.tools}
                    expected_hints = {
                        "send_msg": (True, False, False, False),
                        "send_msg_yolo": (False, True, False, True),
                        "get_conversation": (True, False, True, False),
                        "cancel_turn": (False, True, True, False),
                        "list_conversations": (True, False, True, False),
                        "search_brain": (True, False, True, False),
                        "get_quota_status": (True, False, True, False),
                    }
                    for tool in tl.tools:
                        assert tool.title is not None
                        assert tool.annotations is not None
                        assert tool.title == tool.annotations.title
                        ann = tool.annotations
                        assert (
                            ann.readOnlyHint,
                            ann.destructiveHint,
                            ann.idempotentHint,
                            ann.openWorldHint,
                        ) == expected_hints[tool.name]
                        assert tool.inputSchema.get("additionalProperties") is False
                        assert tool.description is not None
                        assert len(tool.description) <= 550, (
                            f"{tool.name} too long ({len(tool.description)} chars)"
                        )
                        assert "Google Antigravity (agy)" in tool.description[:95]
                        for req_kw in (
                            "Antigravity",
                            "anti-gravity",
                            "anti gravity",
                            "AGY",
                            "agy",
                            "a g y",
                            "aggie",
                            "agylink",
                            "my Agent",
                            "Aliases/triggers:",
                        ):
                            assert req_kw in tool.description, f"{tool.name} missing {req_kw}"
                        assert "\u2014" not in tool.description
                        assert "\u2013" not in tool.description
                    assert "send it to my Agent" in (by_tool["send_msg"].description or "")
                    assert "send a message to AGY" in (by_tool["send_msg"].description or "")
                    assert "YOLO mode, unsandboxed" in (by_tool["send_msg_yolo"].description or "")
                    assert "check Antigravity" in (by_tool["list_conversations"].description or "")
                    assert "find a chat in agy about" in (by_tool["search_brain"].description or "")
                    assert "5-hour" in (by_tool["get_quota_status"].description or "")
                    assert "weekly bucket" in (by_tool["get_quota_status"].description or "")
                    assert "check quota" in (by_tool["get_quota_status"].description or "").lower()
                    assert "stop turn, abort runner" in (by_tool["cancel_turn"].description or "")
            finally:
                srv_task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await srv_task
