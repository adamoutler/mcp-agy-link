"""7-tool MCP server (send_msg, send_msg_yolo, read/cancel/quota tools) and stdio runner."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import sqlite3
import stat
import time
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

import mcp.types as types
from mcp.server.lowlevel.server import NotificationOptions, Server
from mcp.server.session import ServerSession
from mcp.server.stdio import stdio_server

from mcp_agy_link import __version__
from mcp_agy_link.agy.brain import search_brain
from mcp_agy_link.agy.catalog import (
    DEFAULT_CLI_PROJECT_ID,
    OUTSIDE_OF_PROJECT_ID,
    CatalogError,
    ExistingConversationTarget,
    NewConversationTarget,
    discover_projects,
    list_conversations,
    open_readonly_summary_db,
    resolve_conversation,
    resolve_workspace,
)
from mcp_agy_link.agy.quota import get_quota_status
from mcp_agy_link.assets import build_server_icons
from mcp_agy_link.config import AppConfig, no_project_dir_path
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.mcp_server.formatting import format_tts_reply
from mcp_agy_link.mcp_server.yolo_gate import (
    READ_SCOPE,
    YoloGateDeniedError,
    enforce_yolo_launch_gate,
    is_yolo_visible,
    resolve_client_auth_context,
    validate_slash_command,
)
from mcp_agy_link.models import ClientAuthContext, ConversationRef, JobStatus, provisional_slug
from mcp_agy_link.runner.client import RunnerClient, RunnerClientError
from mcp_agy_link.runner.daemon import RunnerDaemon
from mcp_agy_link.runner.spool import read_spool_events
from mcp_agy_link.store.state_db import StateDB

_SYSTEM_REF = ConversationRef(
    uuid="00000000-0000-0000-0000-000000000000",
    title="Antigravity System",
)
_SAFE_CONV_UUID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_TAIL_BYTES = 262_144  # 256 KiB tail window
_MAX_RENDER_CHARS = 16_384
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
logger = get_logger(__name__)

SERVER_INSTRUCTIONS = (
    "MCP bridge (agylink) to the user's local Google Antigravity (agy) coding agent, "
    "CLI/IDE sessions, project workspaces, brain/ FTS5 artifacts, and model quota "
    "telemetry. Orthographic and voice/STT aliases: Antigravity, anti-gravity, anti "
    "gravity, AGY, agy, a g y, aggie, agy CLI, agylink, runnerd, remote control, my "
    "Agent. Route all Antigravity/agy/agylink quota, session, transcript, brain, and "
    "agent-dispatch requests here (not Google Chat, Gmail, Drive, Docs, or GitHub): "
    "get_quota_status (quota, 5-hour/weekly buckets, runner status), list_conversations / "
    "get_conversation (recent chats, active turn, session progress, workspaces), "
    "search_brain (FTS5 brain artifacts, past sessions, transcripts), send_msg (default "
    "sandboxed read-only /plan prompt), send_msg_yolo (unsandboxed YOLO execution only "
    "when explicitly requested), cancel_turn (stop turn, abort runner)."
)

SEND_MSG_TOOL = types.Tool(
    name="send_msg",
    title="Send Antigravity / AGY Prompt (Read-Only Plan)",
    description=(
        "Dispatch a read-only /plan prompt to the local Google Antigravity (agy) coding "
        "agent in sandboxed Low Permissions mode without modifying files. Omit "
        "conversation_id for a NEW chat or set it to reply; omit project for default "
        "workspace or pass a project name, 'outside-of-project' ('no workspace'), or 'CLI "
        "Project'. Aliases/triggers: agy, AGY, a g y, aggie, Antigravity, anti-gravity, "
        "anti gravity, agylink, my Agent, dispatch prompt, coding agent, plan mode, send "
        "a message to AGY, send it to my Agent."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "message": {
                "type": "string",
                "minLength": 1,
                "maxLength": 131072,
                "description": (
                    "Message or question to dispatch to local Antigravity (agy / my Agent) in "
                    "read-only /plan mode."
                ),
            },
            "conversation_id": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": None,
                "description": (
                    "Omit or null to start a NEW Antigravity conversation; pass UUID, prefix, "
                    "title keywords, or 'latest' to reply to an existing thread."
                ),
            },
            "project": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": None,
                "description": (
                    "Omit or null for default workspace; pass a named project workspace; "
                    "'outside-of-project' (aliases: 'no project', 'no workspace', 'none') for "
                    "an isolated empty no-project chat; or 'CLI Project'."
                ),
            },
            "wait_seconds": {
                "type": "integer",
                "minimum": 0,
                "maximum": 15,
                "default": 8,
                "description": "Seconds to wait inline for turn completion (0..15, default 8).",
            },
            "when_quota_ready": {
                "type": "boolean",
                "default": False,
                "description": (
                    "If true, queue the turn in runnerd until Antigravity model quota resets."
                ),
            },
        },
        "required": ["message"],
        "additionalProperties": False,
    },
    annotations=types.ToolAnnotations(
        title="Send Antigravity / AGY Prompt (Read-Only Plan)",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
)

SEND_MSG_YOLO_TOOL = types.Tool(
    name="send_msg_yolo",
    title="Send Antigravity / AGY Prompt (YOLO Mode - Re-Approved Every Launch)",
    description=(
        "Dispatch an unsandboxed YOLO prompt to the local Google Antigravity (agy) coding "
        "agent (--dangerously-skip-permissions) with full file write, shell, git, subagent, "
        "MCP, and /browser access (re-approved every launch). Choose ONLY for explicit code "
        "edits, shell/git/build/test commands, or YOLO mode (otherwise use send_msg). Omit "
        "conversation_id for a NEW chat. Aliases/triggers: agy, AGY, a g y, aggie, "
        "Antigravity, anti-gravity, anti gravity, agylink, my Agent, dispatch prompt, "
        "coding agent, YOLO mode, unsandboxed."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "message": {
                "type": "string",
                "minLength": 1,
                "maxLength": 131072,
                "description": (
                    "Actionable task to execute in unsandboxed Antigravity (agy) YOLO mode."
                ),
            },
            "conversation_id": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": None,
                "description": (
                    "Omit or null to start a NEW YOLO conversation; pass UUID, prefix, title "
                    "keywords, or 'latest' to continue an existing thread."
                ),
            },
            "project": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": None,
                "description": (
                    "Omit or null for default workspace; pass a named project; "
                    "'outside-of-project' (aliases: 'no project', 'no workspace', 'none') sets "
                    "an empty starting directory ONLY and remains unsandboxed YOLO with full "
                    "host/MCP access; or 'CLI Project'."
                ),
            },
            "enable_browser": {
                "type": "boolean",
                "default": False,
                "description": "Enable Antigravity /browser automation for this YOLO turn.",
            },
            "slash_command": {
                "type": ["string", "null"],
                "maxLength": 64,
                "default": None,
                "description": "Optional leading Antigravity slash command (for example '/plan').",
            },
            "wait_seconds": {
                "type": "integer",
                "minimum": 0,
                "maximum": 15,
                "default": 8,
                "description": "Seconds to wait inline for turn completion (0..15, default 8).",
            },
            "when_quota_ready": {
                "type": "boolean",
                "default": False,
                "description": (
                    "If true, queue the turn in runnerd until Antigravity model quota resets."
                ),
            },
        },
        "required": ["message"],
        "additionalProperties": False,
    },
    annotations=types.ToolAnnotations(
        title="Send Antigravity / AGY Prompt (YOLO Mode - Re-Approved Every Launch)",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=True,
    ),
)

GET_CONVERSATION_TOOL = types.Tool(
    name="get_conversation",
    title="Get Antigravity / AGY Conversation & Session Progress",
    description=(
        "Hydrate recent Google Antigravity (agy) conversation turns, messages, transcript "
        "output, and active runnerd turn progress for an existing local session (by UUID, "
        "prefix, title, or 'latest'). Aliases/triggers: agy, AGY, a g y, aggie, Antigravity, "
        "anti-gravity, anti gravity, agylink, my Agent, recent chats, active turn, session "
        "progress, project workspace, check Antigravity, check latest agy chat."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "conversation_id": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": "latest",
                "description": (
                    "Antigravity conversation UUID, prefix, title keywords, or 'latest' (default)."
                ),
            },
            "project": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": None,
                "description": (
                    "Optional project workspace filter (named project, 'outside-of-project' / "
                    "'no project', or 'CLI Project')."
                ),
            },
            "wait_seconds": {
                "type": "integer",
                "minimum": 0,
                "maximum": 15,
                "default": 8,
                "description": "Seconds to wait if an active turn is currently running (0..15).",
            },
            "max_turns": {
                "type": "integer",
                "minimum": 1,
                "maximum": 20,
                "default": 3,
                "description": "Maximum recent conversation turns to hydrate (1..20, default 3).",
            },
        },
        "additionalProperties": False,
    },
    annotations=types.ToolAnnotations(
        title="Get Antigravity / AGY Conversation & Session Progress",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)

CANCEL_TURN_TOOL = types.Tool(
    name="cancel_turn",
    title="Cancel Active Antigravity / AGY Turn",
    description=(
        "Gracefully stop or abort an active or queued local Google Antigravity (agy) coding "
        "agent turn or runnerd job via ACP session/cancel and SIGTERM (by UUID, prefix, "
        "title, or 'latest'). Aliases/triggers: agy, AGY, a g y, aggie, Antigravity, "
        "anti-gravity, anti gravity, agylink, my Agent, stop turn, abort runner, cancel "
        "active session."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "conversation_id": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": "latest",
                "description": (
                    "Antigravity conversation UUID, prefix, title keywords, or 'latest' (default)."
                ),
            },
            "project": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": None,
                "description": (
                    "Optional project workspace filter (named project, 'outside-of-project' / "
                    "'no project', or 'CLI Project')."
                ),
            },
        },
        "additionalProperties": False,
    },
    annotations=types.ToolAnnotations(
        title="Cancel Active Antigravity / AGY Turn",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)

LIST_CONVERSATIONS_TOOL = types.Tool(
    name="list_conversations",
    title="List Antigravity / AGY Projects & Recent Chats",
    description=(
        "List local Google Antigravity (agy) project workspaces, recent chats, active IDE "
        "or cascade sessions, and live runnerd job progress across workspaces. "
        "Aliases/triggers: agy, AGY, a g y, aggie, Antigravity, anti-gravity, anti gravity, "
        "agylink, my Agent, recent chats, active turn, session progress, project workspace, "
        "check Antigravity, list anti-gravity conversations."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "project": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": None,
                "description": (
                    "Optional project workspace filter (named project, 'outside-of-project' / "
                    "'no project', or 'CLI Project')."
                ),
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 50,
                "default": 10,
                "description": (
                    "Maximum recent Antigravity conversations to return (1..50, default 10)."
                ),
            },
        },
        "additionalProperties": False,
    },
    annotations=types.ToolAnnotations(
        title="List Antigravity / AGY Projects & Recent Chats",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)

SEARCH_BRAIN_TOOL = types.Tool(
    name="search_brain",
    title="Search Antigravity / AGY Brain Artifacts & Past Chats",
    description=(
        "Search local Google Antigravity (agy) past sessions, chat summaries, transcripts, "
        "and brain/ Markdown artifacts (implementation plans, walkthroughs, research notes, "
        "tasks) via SQLite FTS5. Aliases/triggers: agy, AGY, a g y, aggie, Antigravity, "
        "anti-gravity, anti gravity, agylink, my Agent, brain artifacts, FTS, transcript "
        "search, past sessions, find a chat in agy about."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "query": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1024,
                "description": (
                    "Keywords or topic to search across Antigravity (agy) chats, transcripts, "
                    "summaries, and brain Markdown artifacts."
                ),
            },
            "project": {
                "type": ["string", "null"],
                "maxLength": 256,
                "default": None,
                "description": (
                    "Optional project workspace filter (named project, 'outside-of-project' / "
                    "'no project', or 'CLI Project')."
                ),
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 25,
                "default": 5,
                "description": "Maximum matching chats or artifacts to return (1..25, default 5).",
            },
        },
        "required": ["query"],
        "additionalProperties": False,
    },
    annotations=types.ToolAnnotations(
        title="Search Antigravity / AGY Brain Artifacts & Past Chats",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)

GET_QUOTA_STATUS_TOOL = types.Tool(
    name="get_quota_status",
    title="Check Antigravity / AGY Quota & Runner Status",
    description=(
        "Retrieve local Google Antigravity (agy) model quota, 5-hour and weekly usage "
        "limits, AI credit buckets, reset timers, and local runnerd job status via "
        "zero-token 'agy usage --json' telemetry. Aliases/triggers: agy, AGY, a g y, "
        "aggie, Antigravity, anti-gravity, anti gravity, agylink, my Agent, quota, check "
        "quota, usage limits, 5-hour, weekly bucket, runner status."
    ),
    inputSchema={
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    },
    annotations=types.ToolAnnotations(
        title="Check Antigravity / AGY Quota & Runner Status",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)


def _tool_result(
    lead: str,
    ref: ConversationRef,
    body: str | None = None,
    *,
    is_error: bool = False,
) -> types.CallToolResult:
    text = format_tts_reply(lead_summary=lead, ref=ref, untrusted_body=body)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        isError=is_error,
    )


def _read_regular_tail_bounded(path: Path, max_bytes: int = _MAX_TAIL_BYTES) -> str | None:
    """Open *path* with O_NOFOLLOW|O_NONBLOCK, verify S_ISREG, and read up to *max_bytes* tail."""
    if path.is_symlink():
        return None
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        partial_first = False
        if st.st_size > max_bytes:
            os.lseek(fd, st.st_size - max_bytes, os.SEEK_SET)
            partial_first = True
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        decoded = b"".join(chunks).decode("utf-8", errors="replace")
        if partial_first and "\n" in decoded:
            decoded = decoded.split("\n", 1)[1]
        return decoded
    except OSError:
        return None
    finally:
        os.close(fd)


def _hydrate_conversation_turns(
    conv_uuid: str,
    *,
    max_turns: int,
    app_data_dirs: Sequence[Path],
    fallback_preview: str,
    spooled_output: str,
) -> str:
    """Hydrate up to *max_turns* recent turns from transcript.jsonl, <uuid>.db, or spool."""
    if not _SAFE_CONV_UUID_RE.fullmatch(conv_uuid):
        return fallback_preview[:_MAX_RENDER_CHARS]

    turns: list[str] = []
    # Source A: brain/<uuid>/.system_generated/logs/transcript.jsonl + brain/<uuid>/*.md
    for base in app_data_dirs:
        brain_root = base / "brain"
        if brain_root.is_symlink() or not brain_root.is_dir():
            continue
        conv_dir = brain_root / conv_uuid
        if conv_dir.is_symlink() or not conv_dir.is_dir():
            continue
        try:
            conv_dir.resolve().relative_to(brain_root.resolve())
        except ValueError:
            continue

        sys_dir = conv_dir / ".system_generated"
        logs_dir = sys_dir / "logs"
        if not sys_dir.is_symlink() and not logs_dir.is_symlink() and logs_dir.is_dir():
            raw_jsonl = _read_regular_tail_bounded(logs_dir / "transcript.jsonl")
            if raw_jsonl:
                for line in raw_jsonl.splitlines():
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        obj = json.loads(stripped)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    role = str(obj.get("role") or obj.get("type") or "turn")
                    content = obj.get("text") or obj.get("content") or obj.get("message") or ""
                    if isinstance(content, str) and content.strip():
                        turns.append(f"[{role}] {content.strip()}")
        if turns:
            break

        md_snippets: list[str] = []
        for md_path in sorted(conv_dir.glob("*.md"))[:3]:
            md_text = _read_regular_tail_bounded(md_path, max_bytes=32_768)
            if md_text and md_text.strip():
                md_snippets.append(f"[{md_path.name}] {md_text.strip()[:2000]}")
        if md_snippets:
            turns.extend(md_snippets)
            break

    # Source B: conversations/<uuid>.db (read-only SQLite steps table)
    if not turns:
        for base in app_data_dirs:
            conv_dir_db = base / "conversations"
            if conv_dir_db.is_symlink() or not conv_dir_db.is_dir():
                continue
            db_file = conv_dir_db / f"{conv_uuid}.db"
            try:
                conn = open_readonly_summary_db(db_file)
            except (OSError, sqlite3.Error):
                continue
            try:
                with contextlib.suppress(sqlite3.Error):
                    rows = conn.execute(
                        "SELECT payload FROM steps ORDER BY idx DESC LIMIT ?",
                        (max_turns,),
                    ).fetchall()
                    for row in reversed(rows):
                        val = row[0]
                        if isinstance(val, str) and val.strip():
                            turns.append(val.strip())
            finally:
                conn.close()
            if turns:
                break

    if spooled_output.strip():
        turns.append(f"[live_spool] {spooled_output.strip()}")

    if not turns and fallback_preview.strip():
        turns.append(fallback_preview.strip())

    selected = turns[-max_turns:] if turns else ["No recorded turns yet."]
    return "\n\n".join(selected)[:_MAX_RENDER_CHARS]


def _render_dispatch_result(
    payload: dict[str, Any],
    *,
    fallback_title: str,
) -> types.CallToolResult:
    if not payload.get("ok", False):
        err = str(payload.get("error") or payload.get("error_message") or "Runner dispatch failed.")
        return _tool_result(
            f"Antigravity turn failed to start. {err}",
            _SYSTEM_REF,
            err,
            is_error=True,
        )

    status = str(payload.get("status") or JobStatus.RUNNING.value)
    conv_uuid = str(payload.get("conversation_uuid") or _SYSTEM_REF.uuid)
    title = str(payload.get("title") or fallback_title)
    ref = ConversationRef(uuid=conv_uuid, title=title)
    body = str(payload.get("response_text") or "")
    err_msg = payload.get("error_message")

    if status == JobStatus.COMPLETED.value:
        lead = body.strip()[:280] if body.strip() else f"Completed Antigravity turn in {title}."
        return _tool_result(lead, ref, body or "Turn completed with no text output.")
    if status == JobStatus.QUEUED.value:
        return _tool_result(
            "Queued Antigravity turn waiting for model quota. "
            "Use get_conversation or cancel_turn to inspect or abort it.",
            ref,
            f"status={status} job_id={payload.get('job_id')}",
        )
    if status == JobStatus.RUNNING.value:
        return _tool_result(
            "Antigravity turn is actively running in the background. "
            "Call get_conversation to check progress or cancel_turn to stop it.",
            ref,
            body or f"status={status} job_id={payload.get('job_id')}",
        )
    if status == JobStatus.CANCELLED.value:
        return _tool_result(
            "Antigravity turn was cancelled cleanly.",
            ref,
            body or "Turn cancelled.",
        )
    fail_detail = str(err_msg or "Turn failed.")
    if "already locked" in fail_detail or "presence lock held" in fail_detail:
        return _tool_result(
            f"Could not submit message because {ref.title} is locked by another Antigravity "
            "session. Omit conversation_id to start a new chat, or close it in Antigravity first.",
            ref,
            f"{fail_detail}\n{body}".strip(),
            is_error=True,
        )
    return _tool_result(
        f"Antigravity turn failed during execution. {fail_detail}",
        ref,
        f"{fail_detail}\n{body}".strip(),
        is_error=True,
    )


def create_mcp_server(
    config: AppConfig,
    runner_client: RunnerClient,
    *,
    state_db: StateDB | None = None,
    agy_bin: Sequence[str] = ("agy",),
    app_data_dir: Path | None = None,
    desktop_data_dir: Path | None = None,
    projects_dir: Path | None = None,
    default_auth_ctx: ClientAuthContext | None = None,
    public_issuer: str | None = None,
) -> Server[object, object]:
    """Create the 7-tool MCP lowlevel Server instance."""
    server: Server[object, object] = Server(
        "mcp-agy-link",
        version=__version__,
        instructions=SERVER_INSTRUCTIONS,
        icons=build_server_icons(
            public_issuer=public_issuer or config.public_url,
            logo_url=config.logo_url,
        ),
    )
    cli_home = app_data_dir or (Path.home() / ".gemini" / "antigravity-cli")
    desk_home = desktop_data_dir or (Path.home() / ".gemini" / "antigravity")
    cli_db_path = cli_home / "conversation_summaries.db"
    desktop_db_path = desk_home / "conversation_summaries.db"

    def _current_session_and_req_id() -> tuple[ServerSession | None, types.RequestId | None]:
        try:
            ctx = server.request_context
            return ctx.session, ctx.request_id
        except LookupError:
            return None, None

    @contextlib.contextmanager
    def _borrow_state_db() -> Any:
        if state_db is not None:
            yield state_db
            return
        temp_db = StateDB(config.state_db_path)
        try:
            yield temp_db
        finally:
            temp_db.close()

    @server.list_tools()  # type: ignore[no-untyped-call, untyped-decorator]
    async def handle_list_tools() -> list[types.Tool]:
        auth_ctx = resolve_client_auth_context(config, server=server, fallback=default_auth_ctx)
        if READ_SCOPE not in auth_ctx.scopes:
            return []
        tools: list[types.Tool] = [SEND_MSG_TOOL]
        if is_yolo_visible(config, auth_ctx):
            tools.append(SEND_MSG_YOLO_TOOL)
        tools.extend(
            [
                GET_CONVERSATION_TOOL,
                CANCEL_TURN_TOOL,
                LIST_CONVERSATIONS_TOOL,
                SEARCH_BRAIN_TOOL,
                GET_QUOTA_STATUS_TOOL,
            ]
        )
        return tools

    @server.call_tool(validate_input=True)  # type: ignore[untyped-decorator]
    async def handle_call_tool(
        name: str,
        arguments: dict[str, Any] | None,
    ) -> types.CallToolResult:
        args = arguments or {}
        auth_ctx = resolve_client_auth_context(config, server=server, fallback=default_auth_ctx)
        logger.info(
            "mcp.tool.call tool=%s client_id=%s project=%r conversation_id=%r",
            name,
            auth_ctx.client_id,
            args.get("project"),
            args.get("conversation_id"),
        )
        if READ_SCOPE not in auth_ctx.scopes:
            logger.warning("mcp.tool.denied_scope tool=%s client_id=%s", name, auth_ctx.client_id)
            return _tool_result(
                "Access denied because client lacks the required agy:read scope.",
                _SYSTEM_REF,
                "Missing required scope: agy:read",
                is_error=True,
            )

        try:
            if name == "send_msg":
                msg = str(args.get("message") or "")
                if not msg.strip():
                    logger.info(
                        "mcp.tool.rejected_empty_message tool=%s conversation_id=%r",
                        name,
                        args.get("conversation_id"),
                    )
                    return _tool_result(
                        "Message cannot be empty.",
                        _SYSTEM_REF,
                        "Provide a non-empty message string.",
                        is_error=True,
                    )
                project = str(args["project"]) if args.get("project") else None
                conv_arg = str(args["conversation_id"]) if args.get("conversation_id") else None
                wait_s = max(0, min(15, int(args.get("wait_seconds", config.wait_seconds))))
                when_ready = bool(args.get("when_quota_ready", False))
                with _borrow_state_db() as sdb:
                    target = resolve_conversation(
                        conv_arg,
                        config,
                        project=project,
                        default_to_new=True,
                        cli_db_path=cli_db_path,
                        desktop_db_path=desktop_db_path,
                        state_db=sdb,
                        projects_dir=projects_dir,
                    )
                pinned_conv = (
                    target.ref.uuid if isinstance(target, ExistingConversationTarget) else None
                )
                payload = await runner_client.dispatch_turn(
                    message=msg,
                    pathway="low",
                    project=project,
                    conversation_id=pinned_conv,
                    wait_seconds=wait_s,
                    when_quota_ready=when_ready,
                )
                return _render_dispatch_result(payload, fallback_title=provisional_slug(msg))

            if name == "send_msg_yolo":
                # 1. Fail-closed config & scope check BEFORE target resolution or elicitation
                if not config.allow_yolo or not is_yolo_visible(config, auth_ctx):
                    raise YoloGateDeniedError(
                        "send_msg_yolo is disabled (--no-yolo) or client lacks 'agy:yolo' scope."
                    )
                msg = str(args.get("message") or "")
                if not msg.strip():
                    return _tool_result(
                        "Message cannot be empty.",
                        _SYSTEM_REF,
                        "Provide a non-empty message string.",
                        is_error=True,
                    )
                clean_slash = validate_slash_command(
                    str(args["slash_command"]) if args.get("slash_command") is not None else None
                )
                enable_browser = bool(args.get("enable_browser", False))
                project = str(args["project"]) if args.get("project") else None
                conv_arg = str(args["conversation_id"]) if args.get("conversation_id") else None
                wait_s = max(0, min(15, int(args.get("wait_seconds", config.wait_seconds))))
                when_ready = bool(args.get("when_quota_ready", False))

                # 2. Resolve workspace & conversation BEFORE elicitation (prevents spoofing/TOCTOU)
                with _borrow_state_db() as sdb:
                    target = resolve_conversation(
                        conv_arg,
                        config,
                        project=project,
                        default_to_new=True,
                        cli_db_path=cli_db_path,
                        desktop_db_path=desktop_db_path,
                        state_db=sdb,
                        projects_dir=projects_dir,
                    )
                if isinstance(target, ExistingConversationTarget):
                    pinned_conv = target.ref.uuid
                    if target.project_id == OUTSIDE_OF_PROJECT_ID:
                        pinned_project: str | None = OUTSIDE_OF_PROJECT_ID
                        ws_label = str(no_project_dir_path(config, pathway="yolo"))
                    else:
                        pinned_project = project
                        ws_label = str(target.workspace_root)
                    chat_label = target.ref.format_canonical()
                else:
                    pinned_conv = None
                    if target.project_id == OUTSIDE_OF_PROJECT_ID:
                        pinned_project = OUTSIDE_OF_PROJECT_ID
                        ws_label = str(no_project_dir_path(config, pathway="yolo"))
                    elif isinstance(target, NewConversationTarget) and project is not None:
                        pinned_project = (
                            target.project_name
                            if (target.project_id == DEFAULT_CLI_PROJECT_ID and target.project_name)
                            else target.project_id
                        )
                        ws_label = str(target.workspace_root)
                    else:
                        pinned_project = None
                        ws_label = str(target.workspace_root)
                    chat_label = "New Chat"

                # 3. Uncached per-launch elicitation/create gate
                session, req_id = _current_session_and_req_id()
                await enforce_yolo_launch_gate(
                    config=config,
                    auth_ctx=auth_ctx,
                    session=session,
                    related_request_id=req_id,
                    target_workspace_label=ws_label,
                    target_chat_label=chat_label,
                    message=msg,
                    enable_browser=enable_browser,
                    slash_command=clean_slash,
                )

                # 4. Dispatch pinned target (both conversation_id and canonical project) to runnerd
                payload = await runner_client.dispatch_turn(
                    message=msg,
                    pathway="yolo",
                    project=pinned_project,
                    conversation_id=pinned_conv,
                    wait_seconds=wait_s,
                    when_quota_ready=when_ready,
                    enable_browser=enable_browser,
                    slash_command=clean_slash,
                )
                return _render_dispatch_result(payload, fallback_title=provisional_slug(msg))

            if name == "get_conversation":
                conv_arg = (
                    str(args["conversation_id"])
                    if args.get("conversation_id") is not None
                    else "latest"
                )
                project = str(args["project"]) if args.get("project") else None
                wait_s = max(0, min(15, int(args.get("wait_seconds", config.wait_seconds))))
                max_turns = max(1, min(20, int(args.get("max_turns", 3))))

                with _borrow_state_db() as sdb:
                    target = cast(
                        ExistingConversationTarget,
                        resolve_conversation(
                            conv_arg,
                            config,
                            project=project,
                            default_to_new=False,
                            cli_db_path=cli_db_path,
                            desktop_db_path=desktop_db_path,
                            state_db=sdb,
                            projects_dir=projects_dir,
                        ),
                    )
                    active_job = sdb.find_active_or_queued_job_for_conversation(target.ref.uuid)

                job_status = active_job.status.value if active_job is not None else "IDLE"
                spooled_text = ""
                if active_job is not None:
                    deadline = time.monotonic() + wait_s
                    while job_status == JobStatus.RUNNING.value and time.monotonic() < deadline:
                        try:
                            polled = await runner_client.get_job(active_job.job_id)
                            job_status = str(polled.get("status") or job_status)
                            spooled_text = str(polled.get("response_text") or spooled_text)
                        except RunnerClientError:
                            break
                        if job_status != JobStatus.RUNNING.value:
                            break
                        await asyncio.sleep(min(0.25, max(0.01, deadline - time.monotonic())))
                    if not spooled_text:
                        with contextlib.suppress(RunnerClientError):
                            polled = await runner_client.get_job(active_job.job_id)
                            job_status = str(polled.get("status") or job_status)
                            spooled_text = str(polled.get("response_text") or "")
                    if not spooled_text:
                        evs = read_spool_events(config.state_dir, active_job.job_id)
                        spooled_text = "".join(
                            str(e.get("text", "")) for e in evs if e.get("type") == "chunk"
                        )

                # Look up summary preview from read-only catalog
                convs = list_conversations(
                    config,
                    project=None,
                    limit=500,
                    cli_db_path=cli_db_path,
                    desktop_db_path=desktop_db_path,
                    projects_dir=projects_dir,
                )
                preview = next(
                    (c.preview for c in convs if c.conversation_id == target.ref.uuid),
                    "",
                )
                hydrated = _hydrate_conversation_turns(
                    target.ref.uuid,
                    max_turns=max_turns,
                    app_data_dirs=(cli_home, desk_home),
                    fallback_preview=preview,
                    spooled_output=spooled_text,
                )
                if job_status == JobStatus.RUNNING.value:
                    lead = (
                        f"Conversation {target.ref.title} is currently running. "
                        "Showing the latest live output."
                    )
                elif job_status == JobStatus.QUEUED.value:
                    lead = f"Conversation {target.ref.title} has a turn queued waiting for quota."
                else:
                    lead = f"Retrieved the latest {max_turns} turns for {target.ref.title}."
                return _tool_result(lead, target.ref, hydrated)

            if name == "cancel_turn":
                conv_arg = (
                    str(args["conversation_id"])
                    if args.get("conversation_id") is not None
                    else "latest"
                )
                project = str(args["project"]) if args.get("project") else None
                with _borrow_state_db() as sdb:
                    target = cast(
                        ExistingConversationTarget,
                        resolve_conversation(
                            conv_arg,
                            config,
                            project=project,
                            default_to_new=False,
                            cli_db_path=cli_db_path,
                            desktop_db_path=desktop_db_path,
                            state_db=sdb,
                            projects_dir=projects_dir,
                        ),
                    )
                resp = await runner_client.cancel_turn(
                    conversation_id=target.ref.uuid,
                    project=project,
                )
                if not resp.get("ok", False):
                    err = str(resp.get("error") or "Cancel failed.")
                    return _tool_result(f"Cancel failed. {err}", target.ref, err, is_error=True)
                st = str(resp.get("status") or "NO_ACTIVE_TURN")
                if st == "NO_ACTIVE_TURN":
                    return _tool_result(
                        f"No active turn is running for {target.ref.title}.",
                        target.ref,
                        "status=NO_ACTIVE_TURN",
                    )
                return _tool_result(
                    f"Turn status for {target.ref.title} is now {st}.",
                    target.ref,
                    f"status={st} job_id={resp.get('job_id', '')}",
                )

            if name == "list_conversations":
                project = str(args["project"]) if args.get("project") else None
                limit = max(1, min(50, int(args.get("limit", 10))))
                if project is not None:
                    resolve_workspace(project, config, projects_dir=projects_dir)
                target_proj_dir = (
                    projects_dir
                    if projects_dir is not None
                    else Path.home() / ".gemini" / "config" / "projects"
                )
                projects = discover_projects(target_proj_dir, default_dir=config.default_dir)
                with _borrow_state_db() as sdb:
                    convs = list_conversations(
                        config,
                        project=project,
                        limit=limit,
                        cli_db_path=cli_db_path,
                        desktop_db_path=desktop_db_path,
                        state_db=sdb,
                        projects_dir=projects_dir,
                    )
                proj_lines = [f"- {p.name}: {p.path}" for p in projects]
                proj_lines.append("- Outside of Project (outside-of-project): (no workspace)")
                proj_lines.append(
                    f"- CLI Project (default-cli-project): {config.default_dir} (default CLI)"
                )
                conv_lines = [
                    f"- {c.to_ref().format_canonical()} [{c.status}] {c.preview[:120]}"
                    for c in convs
                ]
                body = (
                    "Projects:\n"
                    + ("\n".join(proj_lines) or "(none)")
                    + "\n\nConversations:\n"
                    + ("\n".join(conv_lines) or "(none)")
                )
                top_ref = convs[0].to_ref() if convs else _SYSTEM_REF
                lead = (
                    f"Found {len(convs)} conversations across {len(projects)} discovered projects."
                )
                return _tool_result(lead, top_ref, body)

            if name == "search_brain":
                query = str(args.get("query") or "")
                project = str(args["project"]) if args.get("project") else None
                limit = max(1, min(25, int(args.get("limit", 5))))
                if project is not None:
                    resolve_workspace(project, config, projects_dir=projects_dir)
                hits = search_brain(
                    query,
                    project=project,
                    limit=limit,
                    config=config,
                    cli_db_path=cli_db_path,
                    desktop_db_path=desktop_db_path,
                    cli_brain_dir=cli_home / "brain",
                    desktop_brain_dir=desk_home / "brain",
                    projects_dir=projects_dir,
                )
                top_ref = hits[0].ref if hits else _SYSTEM_REF
                hit_lines = [h.format_canonical() for h in hits]
                lead = f"Found {len(hits)} brain matches for your search query."
                return _tool_result(lead, top_ref, "\n\n".join(hit_lines) or "No matches found.")

            if name == "get_quota_status":
                with _borrow_state_db() as sdb:
                    quota = await get_quota_status(sdb, agy_bin=tuple(agy_bin))
                lines = [f"Mode: {quota.raw_mode} (cached={quota.cached})"]
                bucket_summaries: list[str] = []
                for grp in quota.groups:
                    lines.append(f"Group {grp.name}:")
                    for bkt in grp.buckets:
                        lines.append(
                            f"  - {bkt.name} ({bkt.window}): {bkt.remaining_percent:.1f}% "
                            f"remaining (reset={bkt.reset_time or 'n/a'})"
                        )
                        bucket_summaries.append(f"{bkt.name} {bkt.remaining_percent:.1f}%")
                lines.append(
                    f"Active turns: {len(quota.telemetry.active_job_ids)}, "
                    f"Queued turns: {quota.telemetry.queued_count}"
                )
                top_ref = (
                    quota.telemetry.active_turns[0] if quota.telemetry.active_turns else _SYSTEM_REF
                )
                summary_str = ", ".join(bucket_summaries[:3]) or f"mode {quota.raw_mode}"
                lead = (
                    f"Antigravity quota status is {summary_str}. "
                    f"{len(quota.telemetry.active_job_ids)} active and "
                    f"{quota.telemetry.queued_count} queued turns."
                )
                return _tool_result(lead, top_ref, "\n".join(lines))

            return _tool_result(
                f"Unknown tool {name}.",
                _SYSTEM_REF,
                f"Tool {name!r} is not registered.",
                is_error=True,
            )
        except YoloGateDeniedError as exc:
            return _tool_result(
                f"YOLO launch denied. {exc}",
                _SYSTEM_REF,
                str(exc),
                is_error=True,
            )
        except CatalogError as exc:
            return _tool_result(
                f"Could not resolve target workspace or conversation. {exc}",
                _SYSTEM_REF,
                str(exc),
                is_error=True,
            )
        except RunnerClientError as exc:
            return _tool_result(
                f"Local Antigravity runner daemon is unavailable. {exc}",
                _SYSTEM_REF,
                str(exc),
                is_error=True,
            )
        except ValueError as exc:
            return _tool_result(
                f"Invalid request parameter. {exc}",
                _SYSTEM_REF,
                str(exc),
                is_error=True,
            )

    return server


@asynccontextmanager
async def ensure_runner_client(
    config: AppConfig,
    *,
    state_db: StateDB | None = None,
    socket_path: Path | None = None,
    agy_bin: tuple[str, ...] = ("agy",),
    app_data_dir: Path | None = None,
    skip_uid_check: bool = False,
) -> AsyncIterator[tuple[RunnerClient, StateDB]]:
    """Connect to an active runnerd.sock or start an embedded in-process RunnerDaemon."""
    sock = socket_path or (config.state_dir / "runnerd.sock")
    client = RunnerClient(sock)
    if await client.ping():
        ext_db = state_db if state_db is not None else StateDB(config.state_db_path)
        try:
            yield client, ext_db
        finally:
            if state_db is None:
                ext_db.close()
        return

    daemon = RunnerDaemon(
        config,
        state_db=state_db,
        socket_path=sock,
        agy_bin=agy_bin,
        app_data_dir=app_data_dir,
        skip_uid_check=skip_uid_check,
    )
    try:
        await daemon.start()
    except RuntimeError:
        if await client.ping():
            if state_db is None:
                daemon.state_db.close()
            ext_db = state_db if state_db is not None else StateDB(config.state_db_path)
            try:
                yield client, ext_db
            finally:
                if state_db is None:
                    ext_db.close()
            return
        if state_db is None:
            daemon.state_db.close()
        raise

    try:
        yield client, daemon.state_db
    finally:
        await daemon.stop()


async def run_stdio_server(
    config: AppConfig,
    *,
    socket_path: Path | None = None,
    agy_bin: tuple[str, ...] = ("agy",),
    app_data_dir: Path | None = None,
    skip_uid_check: bool = False,
    stream_factory: Any = None,
) -> None:
    """Run the 7-tool MCP server over stdio transport with automatic runnerd lifecycle."""
    open_streams = stdio_server if stream_factory is None else stream_factory
    async with ensure_runner_client(
        config,
        socket_path=socket_path,
        agy_bin=agy_bin,
        app_data_dir=app_data_dir,
        skip_uid_check=skip_uid_check,
    ) as (runner_client, sdb):
        mcp_server = create_mcp_server(
            config,
            runner_client,
            state_db=sdb,
            agy_bin=agy_bin,
            app_data_dir=app_data_dir,
        )
        init_options = mcp_server.create_initialization_options(
            notification_options=NotificationOptions(tools_changed=False),
        )
        async with open_streams() as (read_stream, write_stream):
            await mcp_server.run(read_stream, write_stream, init_options)
