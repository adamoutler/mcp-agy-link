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
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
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
from mcp_agy_link.config import AppConfig, ensure_no_project_dir, no_project_dir_path
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.mcp_server.formatting import format_tts_reply
from mcp_agy_link.mcp_server.yolo_gate import (
    READ_SCOPE,
    YOLO_SCOPE,
    YoloGateDeniedError,
    _derive_oauth_token_family,
    _safe_log_token,
    build_yolo_approval_proof,
    enforce_yolo_launch_gate,
    is_yolo_visible,
    pin_directory_stat,
    resolve_client_auth_context,
    validate_slash_command,
)
from mcp_agy_link.models import (
    ClientAuthContext,
    ConversationRef,
    JobRecord,
    JobStatus,
    provisional_slug,
)
from mcp_agy_link.runner.client import RunnerClient, RunnerClientError
from mcp_agy_link.runner.daemon import RunnerDaemon
from mcp_agy_link.runner.spool import read_spool_events
from mcp_agy_link.security.redactor import (
    redact,
    redact_unclosed_secrets,
    redact_unclosed_secrets_async,
    scrub_orphan_pem,
)
from mcp_agy_link.store.state_db import StateDB

_SYSTEM_REF = ConversationRef(
    uuid="00000000-0000-0000-0000-000000000000",
    title="Antigravity System",
)
_SAFE_CONV_UUID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_EXACT_CONV_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_ALLOWED_CANCEL_STATUSES: frozenset[str] = frozenset(
    {
        JobStatus.QUEUED.value,
        JobStatus.RUNNING.value,
        JobStatus.COMPLETED.value,
        JobStatus.FAILED.value,
        JobStatus.CANCELLED.value,
        "NO_ACTIVE_TURN",
    }
)
_TRUNCATED_OVERSIZED_LINE = "[TRUNCATED_OVERSIZED_LINE]"
_MAX_TAIL_BYTES = 262_144  # 256 KiB tail window
_MAX_STEP_PAYLOAD_CHARS = 65_536  # 64 KiB per hydrated step/turn/spool slice
_MAX_RENDER_CHARS = 16_384
_ASYNC_OFFLOAD_CHARS = 4096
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
        "agent turn or runnerd job via ACP session/cancel and SIGTERM by exact 36-character "
        "conversation UUID. Aliases/triggers: agy, AGY, a g y, aggie, Antigravity, "
        "anti-gravity, anti gravity, agylink, my Agent, stop turn, abort runner, cancel "
        "active session."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "conversation_id": {
                "type": ["string", "null"],
                "maxLength": 256,
                "description": "Exact 36-character Antigravity conversation UUID to cancel.",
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
        readOnlyHint=False,
        destructiveHint=True,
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


async def _tool_result_async(
    lead: str,
    ref: ConversationRef,
    body: str | None = None,
    *,
    is_error: bool = False,
) -> types.CallToolResult:
    if (body is not None and len(body) > _ASYNC_OFFLOAD_CHARS) or len(lead) > _ASYNC_OFFLOAD_CHARS:
        text = await asyncio.to_thread(
            format_tts_reply,
            lead_summary=lead,
            ref=ref,
            untrusted_body=body,
        )
    else:
        text = format_tts_reply(lead_summary=lead, ref=ref, untrusted_body=body)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        isError=is_error,
    )


def _scrub_orphan_pem(text: str) -> str:
    """Delegate orphan PEM/PuTTY scrubbing strictly to canonical linear-time redactor."""
    return scrub_orphan_pem(text)


def _is_caller_authorized_for_job(job: JobRecord, auth_ctx: ClientAuthContext) -> bool:
    """Verify exact owner client_id, grant/token_family, and YOLO scope for *job*."""
    if not job.caller_client_id or not auth_ctx.client_id:
        return False
    if job.caller_client_id != auth_ctx.client_id:
        return False
    if job.caller_token_family != auth_ctx.token_family:
        return False
    return not (job.pathway == "yolo" and YOLO_SCOPE not in auth_ctx.scopes)


def _read_regular_head_bounded(
    path: Path,
    max_bytes: int = 32_768,
) -> str | None:
    """Open *path* with O_NOFOLLOW|O_NONBLOCK, verify S_ISREG, read *max_bytes* from offset 0."""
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
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw_bytes = b"".join(chunks)[:max_bytes]
        return raw_bytes.decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_regular_tail_bounded(
    path: Path,
    max_bytes: int = _MAX_TAIL_BYTES,
    *,
    scrub_orphans: bool = True,
) -> str | None:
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
        overread_tail = False
        read_limit = max_bytes
        if st.st_size > max_bytes:
            # Over-read a 4 KiB margin so trimming the partial first line keeps up to max_bytes.
            overread_tail = True
            margin = 4096
            seek_pos = max(0, st.st_size - (max_bytes + margin))
            os.lseek(fd, seek_pos, os.SEEK_SET)
            partial_first = seek_pos > 0
            read_limit = max_bytes + margin
        chunks: list[bytes] = []
        remaining = read_limit
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        decoded = b"".join(chunks).decode("utf-8", errors="replace")
        truncated_line = False
        if partial_first:
            if "\n" not in decoded:
                return _TRUNCATED_OVERSIZED_LINE
            decoded = decoded.split("\n", 1)[1]
            truncated_line = True
        if overread_tail and len(decoded.encode("utf-8")) > max_bytes:
            encoded = decoded.encode("utf-8")[-max_bytes:]
            decoded = encoded.decode("utf-8", errors="ignore")
            if "\n" not in decoded:
                return _TRUNCATED_OVERSIZED_LINE
            decoded = decoded.split("\n", 1)[1]
            truncated_line = True
        if truncated_line and not decoded:
            return _TRUNCATED_OVERSIZED_LINE
        return scrub_orphan_pem(decoded) if scrub_orphans else decoded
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
    bounded_preview = fallback_preview[:_MAX_STEP_PAYLOAD_CHARS]
    if not _SAFE_CONV_UUID_RE.fullmatch(conv_uuid):
        return redact_unclosed_secrets(bounded_preview)[:_MAX_RENDER_CHARS]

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
            raw_jsonl = _read_regular_tail_bounded(
                logs_dir / "transcript.jsonl", scrub_orphans=False
            )
            if raw_jsonl and raw_jsonl != _TRUNCATED_OVERSIZED_LINE:
                collected: list[str] = []
                for line in reversed(raw_jsonl.splitlines()):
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
                        redacted_content = redact_unclosed_secrets(content)
                        bounded_content = (
                            redacted_content[-_MAX_STEP_PAYLOAD_CHARS:]
                            if len(redacted_content) > _MAX_STEP_PAYLOAD_CHARS
                            else redacted_content
                        )
                        collected.append(f"[{role}] {bounded_content.strip()}")
                        if len(collected) >= max_turns:
                            break
                if collected:
                    collected.reverse()
                    turns.extend(collected)
        if turns:
            break

        md_snippets: list[str] = []
        for md_path in sorted(conv_dir.glob("*.md"))[:3]:
            md_text = _read_regular_head_bounded(md_path, max_bytes=32_768)
            if md_text and md_text.strip():
                md_snippets.append(
                    f"[{md_path.name}] {redact_unclosed_secrets(md_text).strip()[:2000]}"
                )
        if md_snippets:
            turns.extend(md_snippets)
            break

    # Source B: conversations/<uuid>.db (read-only SQLite steps table, bounded per row in SQL)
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
                        "SELECT substr(payload, 1, ?) FROM steps "
                        "WHERE payload IS NOT NULL ORDER BY idx DESC LIMIT ?",
                        (_MAX_STEP_PAYLOAD_CHARS, max_turns),
                    ).fetchall()
                    for row in reversed(rows):
                        val = row[0]
                        if isinstance(val, str) and val.strip():
                            scrubbed_step = scrub_orphan_pem(val).strip()
                            if scrubbed_step:
                                turns.append(scrubbed_step)
            finally:
                conn.close()
            if turns:
                break

    if spooled_output.strip():
        redacted_spool = redact_unclosed_secrets(spooled_output)
        bounded_spool = (
            redacted_spool[-_MAX_STEP_PAYLOAD_CHARS:]
            if len(redacted_spool) > _MAX_STEP_PAYLOAD_CHARS
            else redacted_spool
        )
        turns.append(f"[live_spool] {bounded_spool.strip()}")

    if not turns and bounded_preview.strip():
        turns.append(scrub_orphan_pem(bounded_preview).strip())

    selected = turns[-max_turns:] if turns else ["No recorded turns yet."]
    return redact_unclosed_secrets("\n\n".join(selected))[:_MAX_RENDER_CHARS]


def _prepare_dispatch_reply(
    payload: dict[str, Any],
    *,
    fallback_title: str,
) -> tuple[str, ConversationRef, str, bool]:
    if not payload.get("ok", False):
        err = redact(
            str(payload.get("error") or payload.get("error_message") or "Runner dispatch failed.")
        )
        return (
            "Antigravity turn failed to start. See the spotlighted error details below.",
            _SYSTEM_REF,
            err,
            True,
        )

    status = str(payload.get("status") or JobStatus.RUNNING.value)
    conv_uuid = str(payload.get("conversation_uuid") or _SYSTEM_REF.uuid)
    title = str(payload.get("title") or fallback_title)
    ref = ConversationRef(uuid=conv_uuid, title=title)
    body = str(payload.get("response_text") or "")
    err_msg = payload.get("error_message")

    if status == JobStatus.COMPLETED.value:
        return (
            "Completed Antigravity turn.",
            ref,
            body or "Turn completed with no text output.",
            False,
        )
    if status == JobStatus.QUEUED.value:
        return (
            "Queued Antigravity turn waiting for model quota. "
            "Use get_conversation or cancel_turn to inspect or abort it.",
            ref,
            f"status={status} job_id={payload.get('job_id')}",
            False,
        )
    if status == JobStatus.RUNNING.value:
        return (
            "Antigravity turn is actively running in the background. "
            "Call get_conversation to check progress or cancel_turn to stop it.",
            ref,
            body or f"status={status} job_id={payload.get('job_id')}",
            False,
        )
    if status == JobStatus.CANCELLED.value:
        return (
            "Antigravity turn was cancelled cleanly.",
            ref,
            body or "Turn cancelled.",
            False,
        )
    fail_detail = redact(str(err_msg or "Turn failed."))
    if "already locked" in fail_detail or "presence lock held" in fail_detail:
        return (
            "Could not submit message because the conversation is locked by another Antigravity "
            "session. Omit conversation_id to start a new chat, or close it in Antigravity first.",
            ref,
            f"{fail_detail}\n{body}".strip(),
            True,
        )
    return (
        "Antigravity turn failed during execution. See the spotlighted error details below.",
        ref,
        f"{fail_detail}\n{body}".strip(),
        True,
    )


def _render_dispatch_result(
    payload: dict[str, Any],
    *,
    fallback_title: str,
) -> types.CallToolResult:
    lead, ref, body_text, is_err = _prepare_dispatch_reply(payload, fallback_title=fallback_title)
    return _tool_result(lead, ref, body_text, is_error=is_err)


async def _render_dispatch_result_async(
    payload: dict[str, Any],
    *,
    fallback_title: str,
) -> types.CallToolResult:
    resp_len = len(payload["response_text"]) if isinstance(payload.get("response_text"), str) else 0
    title_len = len(payload["title"]) if isinstance(payload.get("title"), str) else 0
    err_len = len(payload["error_message"]) if isinstance(payload.get("error_message"), str) else 0
    if resp_len + title_len + err_len > _ASYNC_OFFLOAD_CHARS:
        lead, ref, body_text, is_err = await asyncio.to_thread(
            _prepare_dispatch_reply, payload, fallback_title=fallback_title
        )
    else:
        lead, ref, body_text, is_err = _prepare_dispatch_reply(
            payload, fallback_title=fallback_title
        )
    return await _tool_result_async(lead, ref, body_text, is_error=is_err)


def _canonicalize_target_project(
    target: ExistingConversationTarget | NewConversationTarget,
    raw_project: str | None,
) -> str | None:
    """Return canonical project identifier for runnerd without raw fuzzy/whitespace drift."""
    if target.project_id == OUTSIDE_OF_PROJECT_ID:
        return OUTSIDE_OF_PROJECT_ID
    if raw_project is None:
        return None
    if (
        isinstance(target, NewConversationTarget)
        and target.project_id == DEFAULT_CLI_PROJECT_ID
        and target.project_name
    ):
        return target.project_name
    if target.project_id:
        return target.project_id
    return None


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
    token_revalidator: Callable[[str], Awaitable[Any]] | None = None,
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
    eff_home = config.home_dir if config.home_dir is not None else Path.home()
    cli_home = app_data_dir or (eff_home / ".gemini" / "antigravity-cli")
    desk_home = desktop_data_dir or (eff_home / ".gemini" / "antigravity")
    cli_db_path = cli_home / "conversation_summaries.db"
    desktop_db_path = desk_home / "conversation_summaries.db"

    def _current_session_and_req_id() -> tuple[ServerSession | None, types.RequestId | None]:
        try:
            ctx = server.request_context
            return ctx.session, ctx.request_id
        except LookupError:
            return None, None

    def _current_http_bearer_token() -> str | None:
        try:
            req_obj = server.request_context.request
        except LookupError:
            return None
        if req_obj is None:
            return None
        headers = getattr(req_obj, "headers", None)
        if headers is None:
            return None
        auth_hdr = str(headers.get("authorization", ""))
        if auth_hdr.lower().startswith("bearer "):
            tok = auth_hdr[7:].strip()
            return tok or None
        return None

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
        auth_ctx = resolve_client_auth_context(
            config, server=server, fallback=default_auth_ctx, state_db=state_db
        )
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
        auth_ctx = resolve_client_auth_context(
            config, server=server, fallback=default_auth_ctx, state_db=state_db
        )
        log_tool = _safe_log_token(name)
        log_cid = _safe_log_token(auth_ctx.client_id)
        logger.info(
            "mcp.tool.call tool=%r client_id=%r project=%r conversation_id=%r",
            log_tool,
            log_cid,
            _safe_log_token(str(args["project"])) if args.get("project") is not None else None,
            (
                _safe_log_token(str(args["conversation_id"]))
                if args.get("conversation_id") is not None
                else None
            ),
        )
        if READ_SCOPE not in auth_ctx.scopes:
            logger.warning("mcp.tool.denied_scope tool=%r client_id=%r", log_tool, log_cid)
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
                        "mcp.tool.rejected_empty_message tool=%r conversation_id=%r",
                        log_tool,
                        _safe_log_token(str(args.get("conversation_id") or "")),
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
                        pathway="low",
                    )
                pinned_conv = (
                    target.ref.uuid if isinstance(target, ExistingConversationTarget) else None
                )
                pinned_project = _canonicalize_target_project(target, project)
                pinned_ws = (
                    no_project_dir_path(config, pathway="low")
                    if target.project_id == OUTSIDE_OF_PROJECT_ID
                    else target.workspace_root
                )
                payload = await runner_client.dispatch_turn(
                    message=msg,
                    pathway="low",
                    project=pinned_project,
                    conversation_id=pinned_conv,
                    wait_seconds=wait_s,
                    when_quota_ready=when_ready,
                    pinned_workspace_root=str(pinned_ws.resolve()),
                    pinned_project_id=target.project_id,
                    caller_client_id=auth_ctx.client_id,
                    caller_token_family=auth_ctx.token_family,
                )
                return await _render_dispatch_result_async(
                    payload, fallback_title=provisional_slug(msg)
                )

            if name == "send_msg_yolo":
                # 1. Fail-closed config & scope check BEFORE target resolution or elicitation
                if not config.allow_yolo or not is_yolo_visible(config, auth_ctx):
                    logger.warning(
                        "mcp.yolo.denied reason=precheck_disabled_or_scope client_id=%r",
                        log_cid,
                    )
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
                enable_browser = bool(args.get("enable_browser", False))
                try:
                    clean_slash = validate_slash_command(
                        (
                            str(args["slash_command"])
                            if args.get("slash_command") is not None
                            else None
                        ),
                        enable_browser=enable_browser,
                    )
                except YoloGateDeniedError:
                    logger.warning(
                        "mcp.yolo.denied reason=invalid_slash_command client_id=%r",
                        log_cid,
                    )
                    raise
                project = str(args["project"]) if args.get("project") else None
                conv_arg = str(args["conversation_id"]) if args.get("conversation_id") else None
                wait_s = max(0, min(15, int(args.get("wait_seconds", config.wait_seconds))))
                when_ready = bool(args.get("when_quota_ready", False))

                # 2. Resolve & pin workspace/conversation BEFORE elicitation (no TOCTOU)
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
                        pathway="yolo",
                    )
                pinned_conv = (
                    target.ref.uuid if isinstance(target, ExistingConversationTarget) else None
                )
                pinned_project = _canonicalize_target_project(target, project)
                pinned_project_id = target.project_id
                log_pid = _safe_log_token(pinned_project_id)
                if target.project_id == OUTSIDE_OF_PROJECT_ID:
                    pinned_ws = ensure_no_project_dir(config, pathway="yolo", clean_contents=False)
                else:
                    pinned_ws = target.workspace_root
                pinned_ws_str = str(pinned_ws.resolve())
                pinned_stat = pin_directory_stat(Path(pinned_ws_str))
                if pinned_stat is None:
                    logger.warning(
                        "mcp.yolo.denied reason=invalid_workspace_stat client_id=%r project_id=%r",
                        log_cid,
                        log_pid,
                    )
                    raise YoloGateDeniedError(
                        "Target workspace directory does not exist or is not a safe directory."
                    )
                chat_label = (
                    target.ref.format_canonical()
                    if isinstance(target, ExistingConversationTarget)
                    else "New Chat"
                )

                # 3. Uncached per-launch elicitation/create gate
                session, req_id = _current_session_and_req_id()
                await enforce_yolo_launch_gate(
                    config=config,
                    auth_ctx=auth_ctx,
                    session=session,
                    related_request_id=req_id,
                    target_workspace_label=pinned_ws_str,
                    target_chat_label=chat_label,
                    message=msg,
                    enable_browser=enable_browser,
                    slash_command=clean_slash,
                    wait_seconds=wait_s,
                    when_quota_ready=when_ready,
                    pinned_project_id=pinned_project_id,
                )

                # 4. Revalidate token/scope/allow_yolo/inode AFTER elicitation wait
                if not config.allow_yolo or not is_yolo_visible(config, auth_ctx):
                    logger.warning(
                        "mcp.yolo.denied reason=postcheck_disabled_or_scope "
                        "client_id=%r project_id=%r",
                        log_cid,
                        log_pid,
                    )
                    raise YoloGateDeniedError(
                        "send_msg_yolo is disabled or client scope is no longer authorized."
                    )
                post_stat = pin_directory_stat(Path(pinned_ws_str))
                if post_stat is None or post_stat != pinned_stat:
                    logger.warning(
                        "mcp.yolo.denied reason=workspace_stat_changed client_id=%r project_id=%r",
                        log_cid,
                        log_pid,
                    )
                    raise YoloGateDeniedError(
                        "Pinned workspace directory changed or became a symlink during approval."
                    )
                if token_revalidator is not None:
                    bearer_tok = _current_http_bearer_token()
                    if bearer_tok is not None:
                        refreshed = await token_revalidator(bearer_tok)
                        refreshed_fam = (
                            _derive_oauth_token_family(refreshed, state_db=state_db)
                            if refreshed is not None
                            else None
                        )
                        if (
                            refreshed is None
                            or getattr(refreshed, "client_id", None) != auth_ctx.client_id
                            or READ_SCOPE not in getattr(refreshed, "scopes", ())
                            or YOLO_SCOPE not in getattr(refreshed, "scopes", ())
                            or (
                                auth_ctx.token_family is not None
                                and refreshed_fam is not None
                                and refreshed_fam != auth_ctx.token_family
                            )
                        ):
                            logger.warning(
                                "mcp.yolo.denied reason=token_revoked_or_downgraded "
                                "client_id=%r project_id=%r",
                                log_cid,
                                log_pid,
                            )
                            raise YoloGateDeniedError(
                                "Access token was revoked, expired, or downgraded "
                                "during YOLO approval."
                            )

                with _borrow_state_db() as sdb:
                    hmac_key = getattr(sdb, "hmac_key", None)
                    if not isinstance(hmac_key, bytes) or len(hmac_key) < 32:
                        logger.warning(
                            "mcp.yolo.denied reason=missing_hmac_key client_id=%r project_id=%r",
                            log_cid,
                            log_pid,
                        )
                        raise YoloGateDeniedError(
                            "Server HMAC key is unavailable; refusing YOLO dispatch."
                        )
                    approval_proof = build_yolo_approval_proof(
                        hmac_key,
                        message=msg,
                        workspace_root=pinned_ws_str,
                        st_dev=pinned_stat[0],
                        st_ino=pinned_stat[1],
                        conversation_id=pinned_conv,
                        enable_browser=enable_browser,
                        slash_command=clean_slash,
                        caller_client_id=auth_ctx.client_id,
                        caller_token_family=auth_ctx.token_family,
                        pinned_project_id=pinned_project_id,
                        when_quota_ready=when_ready,
                        wait_seconds=wait_s,
                    )

                # 5. Dispatch pinned target (conversation_id, project, workspace_root, stat, proof)
                payload = await runner_client.dispatch_turn(
                    message=msg,
                    pathway="yolo",
                    project=pinned_project,
                    conversation_id=pinned_conv,
                    wait_seconds=wait_s,
                    when_quota_ready=when_ready,
                    enable_browser=enable_browser,
                    slash_command=clean_slash,
                    pinned_workspace_root=pinned_ws_str,
                    pinned_project_id=pinned_project_id,
                    pinned_workspace_stat=pinned_stat,
                    approval_proof=approval_proof,
                    caller_client_id=auth_ctx.client_id,
                    caller_token_family=auth_ctx.token_family,
                )
                return await _render_dispatch_result_async(
                    payload, fallback_title=provisional_slug(msg)
                )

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
                            require_workspace_exists=False,
                        ),
                    )
                    active_job = sdb.find_active_or_queued_job_for_conversation(target.ref.uuid)

                job_status = "IDLE"
                spooled_text = ""
                if active_job is not None:
                    log_jid = _safe_log_token(active_job.job_id)
                    if not _is_caller_authorized_for_job(active_job, auth_ctx):
                        logger.warning(
                            "mcp.tool.get_conversation_denied client_id=%r job_id=%r",
                            log_cid,
                            log_jid,
                        )
                    else:
                        job_status = active_job.status.value
                        caller_scopes_list = sorted(auth_ctx.scopes)
                        transport_failed = False
                        poll_denied = False
                        polled_once = False
                        deadline = time.monotonic() + wait_s
                        while job_status == JobStatus.RUNNING.value and time.monotonic() < deadline:
                            try:
                                polled = await runner_client.get_job(
                                    active_job.job_id,
                                    caller_client_id=auth_ctx.client_id,
                                    caller_token_family=auth_ctx.token_family,
                                    caller_scopes=caller_scopes_list,
                                )
                                polled_once = True
                            except RunnerClientError:
                                transport_failed = True
                                break
                            if not polled.get("ok", False):
                                logger.warning(
                                    "mcp.tool.get_conversation_denied client_id=%r job_id=%r",
                                    log_cid,
                                    log_jid,
                                )
                                poll_denied = True
                                job_status = "IDLE"
                                spooled_text = ""
                                break
                            job_status = str(polled.get("status") or job_status)
                            spooled_text = str(polled.get("response_text") or spooled_text)
                            if job_status != JobStatus.RUNNING.value:
                                break
                            await asyncio.sleep(min(0.25, max(0.01, deadline - time.monotonic())))

                        if not polled_once and not transport_failed and not poll_denied:
                            try:
                                polled = await runner_client.get_job(
                                    active_job.job_id,
                                    caller_client_id=auth_ctx.client_id,
                                    caller_token_family=auth_ctx.token_family,
                                    caller_scopes=caller_scopes_list,
                                )
                            except RunnerClientError:
                                transport_failed = True
                            else:
                                if not polled.get("ok", False):
                                    logger.warning(
                                        "mcp.tool.get_conversation_denied client_id=%r job_id=%r",
                                        log_cid,
                                        log_jid,
                                    )
                                    poll_denied = True
                                    job_status = "IDLE"
                                    spooled_text = ""
                                else:
                                    job_status = str(polled.get("status") or job_status)
                                    spooled_text = str(polled.get("response_text") or "")

                        if (
                            transport_failed
                            and not poll_denied
                            and not spooled_text
                            and _is_caller_authorized_for_job(active_job, auth_ctx)
                        ):
                            evs = await asyncio.to_thread(
                                read_spool_events,
                                config.state_dir,
                                active_job.job_id,
                                max_bytes=_MAX_TAIL_BYTES,
                            )
                            joined_chunks = "".join(
                                str(ev.get("text", ""))
                                for ev in evs
                                if ev.get("type") == "chunk" and ev.get("text")
                            )
                            redacted_chunks = await redact_unclosed_secrets_async(joined_chunks)
                            spooled_text = (
                                redacted_chunks[-_MAX_STEP_PAYLOAD_CHARS:]
                                if len(redacted_chunks) > _MAX_STEP_PAYLOAD_CHARS
                                else redacted_chunks
                            )

                # Look up summary preview from read-only catalog
                convs = list_conversations(
                    config,
                    project=None,
                    limit=500,
                    cli_db_path=cli_db_path,
                    desktop_db_path=desktop_db_path,
                    projects_dir=projects_dir,
                    require_workspace_exists=False,
                )
                preview = next(
                    (c.preview for c in convs if c.conversation_id == target.ref.uuid),
                    "",
                )
                hydrated = await asyncio.to_thread(
                    _hydrate_conversation_turns,
                    target.ref.uuid,
                    max_turns=max_turns,
                    app_data_dirs=(cli_home, desk_home),
                    fallback_preview=preview,
                    spooled_output=spooled_text,
                )
                if job_status == JobStatus.RUNNING.value:
                    lead = "Conversation is currently running. Showing the latest live output."
                elif job_status == JobStatus.QUEUED.value:
                    lead = "Conversation has a turn queued waiting for quota."
                else:
                    lead = f"Retrieved up to {max_turns} recent conversation turns."
                return await _tool_result_async(lead, target.ref, hydrated)

            if name == "cancel_turn":
                raw_conv_arg = args.get("conversation_id")
                conv_arg = str(raw_conv_arg).strip() if raw_conv_arg is not None else ""
                if not conv_arg:
                    return _tool_result(
                        "conversation_id is required to cancel a turn.",
                        _SYSTEM_REF,
                        "Provide an explicit 36-character conversation UUID.",
                        is_error=True,
                    )
                if conv_arg.lower() == "latest" or not _EXACT_CONV_UUID_RE.fullmatch(conv_arg):
                    return _tool_result(
                        "cancel_turn requires an exact 36-character conversation UUID.",
                        _SYSTEM_REF,
                        "Fuzzy queries and 'latest' are forbidden on cancel_turn.",
                        is_error=True,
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
                            require_workspace_exists=False,
                        ),
                    )
                    active_job = sdb.find_active_or_queued_job_for_conversation(target.ref.uuid)
                if active_job is not None and not _is_caller_authorized_for_job(
                    active_job, auth_ctx
                ):
                    return _tool_result(
                        "No active turn is running for this conversation.",
                        target.ref,
                        "status=NO_ACTIVE_TURN",
                    )
                pinned_project = _canonicalize_target_project(target, project)
                resp = await runner_client.cancel_turn(
                    conversation_id=target.ref.uuid,
                    project=pinned_project,
                    caller_scopes=sorted(auth_ctx.scopes),
                    caller_client_id=auth_ctx.client_id,
                    caller_token_family=auth_ctx.token_family,
                )
                if not resp.get("ok", False):
                    raw_err = str(resp.get("error") or "")
                    low_err = raw_err.lower()
                    if (
                        "access denied" in low_err
                        or "job not found" in low_err
                        or "no matching active" in low_err
                    ):
                        return _tool_result(
                            "No active turn is running for this conversation.",
                            target.ref,
                            "status=NO_ACTIVE_TURN",
                        )
                    err = redact(raw_err or "Cancel failed.")
                    return _tool_result("Cancel failed.", target.ref, err, is_error=True)
                st = str(resp.get("status") or "NO_ACTIVE_TURN")
                if st == "NO_ACTIVE_TURN":
                    return _tool_result(
                        "No active turn is running for this conversation.",
                        target.ref,
                        "status=NO_ACTIVE_TURN",
                    )
                safe_st = st if st in _ALLOWED_CANCEL_STATUSES else "UPDATED"
                return _tool_result(
                    f"Turn status is now {safe_st}.",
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
                    else eff_home / ".gemini" / "config" / "projects"
                )

                def _list_and_format_conversations() -> tuple[list[Any], list[Any], str]:
                    projs = discover_projects(
                        target_proj_dir,
                        default_dir=config.default_dir,
                        home_dir=config.home_dir,
                        state_dir=config.state_dir,
                        cache_dir=config.cache_dir,
                    )
                    temp_sdb = (
                        StateDB(config.state_db_path) if config.state_db_path.exists() else None
                    )
                    try:
                        convs_local = list_conversations(
                            config,
                            project=project,
                            limit=limit,
                            cli_db_path=cli_db_path,
                            desktop_db_path=desktop_db_path,
                            state_db=temp_sdb,
                            projects_dir=projects_dir,
                            require_workspace_exists=False,
                        )
                    finally:
                        if temp_sdb is not None:
                            temp_sdb.close()
                    p_lines = [f"- {p.name}: {p.path}" for p in projs]
                    p_lines.append("- Outside of Project (outside-of-project): (no workspace)")
                    p_lines.append(
                        f"- CLI Project (default-cli-project): {config.default_dir} (default CLI)"
                    )
                    c_lines = [
                        f"- {c.to_ref().format_canonical()} [{c.status}] {redact(c.preview)[:120]}"
                        for c in convs_local
                    ]
                    rendered = (
                        "Projects:\n"
                        + ("\n".join(p_lines) or "(none)")
                        + "\n\nConversations:\n"
                        + ("\n".join(c_lines) or "(none)")
                    )
                    return projs, convs_local, rendered

                projects, convs, body = await asyncio.to_thread(_list_and_format_conversations)
                top_ref = convs[0].to_ref() if convs else _SYSTEM_REF
                lead = (
                    f"Found {len(convs)} conversations across {len(projects)} discovered projects."
                )
                return await _tool_result_async(lead, top_ref, body)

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
                return await _tool_result_async(
                    lead, top_ref, "\n\n".join(hit_lines) or "No matches found."
                )

            if name == "get_quota_status":
                with _borrow_state_db() as sdb:
                    quota = await get_quota_status(sdb, agy_bin=tuple(agy_bin))
                lines = [f"Mode: {quota.raw_mode} (cached={quota.cached})"]
                bucket_pcts: list[float] = []
                for grp in quota.groups:
                    lines.append(f"Group {grp.name}:")
                    for bkt in grp.buckets:
                        lines.append(
                            f"  - {bkt.name} ({bkt.window}): {bkt.remaining_percent:.1f}% "
                            f"remaining (reset={bkt.reset_time or 'n/a'})"
                        )
                        bucket_pcts.append(float(bkt.remaining_percent))
                lines.append(
                    f"Active turns: {len(quota.telemetry.active_job_ids)}, "
                    f"Queued turns: {quota.telemetry.queued_count}"
                )
                top_ref = (
                    quota.telemetry.active_turns[0] if quota.telemetry.active_turns else _SYSTEM_REF
                )
                if bucket_pcts:
                    pct_summary = f" (lowest bucket {min(bucket_pcts):.1f}% remaining)"
                else:
                    pct_summary = ""
                lead = (
                    f"Retrieved Antigravity quota status{pct_summary}. "
                    f"{len(quota.telemetry.active_job_ids)} active and "
                    f"{quota.telemetry.queued_count} queued turns."
                )
                return _tool_result(lead, top_ref, "\n".join(lines))

            safe_unknown = redact(name[:256])
            return _tool_result(
                "Unknown tool requested.",
                _SYSTEM_REF,
                f"Tool {safe_unknown!r} is not registered.",
                is_error=True,
            )
        except YoloGateDeniedError as exc:
            return _tool_result(
                "YOLO launch denied. See the spotlighted reason below.",
                _SYSTEM_REF,
                redact(str(exc)),
                is_error=True,
            )
        except CatalogError as exc:
            return _tool_result(
                "Could not resolve target workspace or conversation.",
                _SYSTEM_REF,
                redact(str(exc)),
                is_error=True,
            )
        except RunnerClientError as exc:
            return _tool_result(
                "Local Antigravity runner daemon is unavailable.",
                _SYSTEM_REF,
                redact(str(exc)),
                is_error=True,
            )
        except ValueError as exc:
            return _tool_result(
                "Invalid request parameter.",
                _SYSTEM_REF,
                redact(str(exc)),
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
