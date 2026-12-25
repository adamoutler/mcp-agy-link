"""Single-turn JSON-RPC ACP worker for Antigravity with zero-SIGKILL graceful teardown."""

from __future__ import annotations

import asyncio
import contextlib
import json
import shlex
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_agy_link.agy.conv_service import (
    sync_new_conversation_to_daemon,
    sync_resumed_conversation_to_daemon,
)
from mcp_agy_link.agy.locks import ConversationBusyError, PresenceLock
from mcp_agy_link.agy.overlay import (
    OverlayContext,
    build_sanitized_child_env,
    stage_overlay,
)
from mcp_agy_link.agy.proc_safety import safe_terminate_async
from mcp_agy_link.agy.sandbox import (
    SandboxSpec,
    apply_landlock_in_child,
    build_bwrap_argv,
    build_default_sandbox_spec,
    build_seatbelt_profile,
    prepare_sandbox_write_targets,
    probe_bwrap,
    probe_landlock,
)
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.models import JobStatus, Pathway, provisional_slug
from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use

_MAX_DENIED_PERMS = 3
_MAX_RPC_LINE_BYTES = 4 * 1024 * 1024
_MAX_RESPONSE_BYTES = 12 * 1024 * 1024
logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class AcpTurnRequest:
    """Parameters for executing a single Antigravity ACP turn."""

    job_id: str
    workspace_root: Path
    message: str
    pathway: Pathway
    conversation_uuid: str | None
    existing_title: str | None
    log_file: Path
    agy_bin: tuple[str, ...] = ("agy",)
    presence_dir: Path | None = None
    app_data_dir: Path | None = None
    home_dir: Path | None = None
    state_dir: Path | None = None
    cache_dir: Path | None = None
    new_title_prefix: str = ""
    project_id: str | None = None
    enable_browser: bool = False
    slash_command: str | None = None
    eof_wait_seconds: float = 2.0
    term_wait_seconds: float = 3.0
    prefer_bwrap: bool = False


@dataclass(frozen=True, slots=True)
class AcpTurnResult:
    """Outcome of a single ACP turn execution."""

    job_id: str
    conversation_uuid: str | None
    title: str
    status: JobStatus
    response_text: str
    error_message: str | None = None
    denied_permissions: int = 0
    quarantined_proc: asyncio.subprocess.Process | None = None
    quarantined_lock: PresenceLock | None = None
    quarantined_overlay: OverlayContext | None = None


def escape_leading_slash_for_low(message: str) -> str:
    """Escape a leading ``/`` in Pathway 1 prompts so slash commands cannot run."""
    stripped = message.lstrip()
    if stripped.startswith("/"):
        lead_ws = message[: len(message) - len(stripped)]
        return f"{lead_ws}\\/{stripped[1:]}"
    return message


def prepare_prompt_text(
    message: str,
    *,
    pathway: Pathway,
    enable_browser: bool = False,
    slash_command: str | None = None,
) -> str:
    """Format the prompt text according to pathway slash-command policy."""
    if pathway == "low":
        return escape_leading_slash_for_low(message)
    if slash_command:
        clean_cmd = slash_command.strip().lstrip("/")
        if clean_cmd:
            return f"/{clean_cmd} {message}".strip()
    if enable_browser and not message.lstrip().startswith("/browser"):
        return f"/browser {message}"
    return message


def _format_new_title(raw_title: str, prefix: str) -> str:
    clean_prefix = prefix.strip()
    clean_title = raw_title.strip()
    if not clean_prefix or clean_title.startswith(clean_prefix):
        return clean_title
    return f"{clean_prefix} {clean_title}"


def _pick_option_id(params: dict[str, Any], desired: str) -> str | None:
    options = params.get("options")
    if isinstance(options, list):
        for opt in options:
            if not isinstance(opt, dict):
                continue
            kind = str(opt.get("kind", "")).lower()
            opt_id = opt.get("optionId")
            if isinstance(opt_id, str) and (kind == desired or opt_id == desired):
                return opt_id
    return None


def _evaluate_acp_permission(
    params: dict[str, Any],
    *,
    workspace_root: Path,
    pathway: Pathway,
    state_dir: Path | None,
) -> bool:
    """Map an ACP ``session/request_permission`` RPC onto ``evaluate_pre_tool_use``."""
    tool_call = params.get("toolCall")
    if not isinstance(tool_call, dict):
        return False
    raw_name = (
        tool_call.get("tool_name")
        or tool_call.get("name")
        or tool_call.get("kind")
        or tool_call.get("title")
        or ""
    )
    raw_input = tool_call.get("rawInput") or tool_call.get("tool_input") or {}
    if not isinstance(raw_input, dict):
        return False
    decision = evaluate_pre_tool_use(
        {"tool_name": str(raw_name), "tool_input": raw_input},
        workspace_root=workspace_root,
        pathway=pathway,
        state_dir=state_dir,
    )
    return decision.get("decision") == "allow"


def _extract_chunk_text(update: dict[str, Any]) -> str:
    content = update.get("content")
    if isinstance(content, dict) and content.get("type") == "text":
        text = content.get("text")
        return str(text) if isinstance(text, str) else ""
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if (
                isinstance(item, dict)
                and item.get("type") == "text"
                and isinstance(item.get("text"), str)
            ):
                parts.append(item["text"])
        return "".join(parts)
    if isinstance(update.get("text"), str):
        return str(update["text"])
    return ""


async def _send_json(proc: asyncio.subprocess.Process, payload: dict[str, Any]) -> None:
    if proc.stdin is None or proc.stdin.is_closing():
        return
    data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    proc.stdin.write(data)
    with contextlib.suppress(OSError, ConnectionError):
        await asyncio.wait_for(proc.stdin.drain(), timeout=2.0)


async def _send_cancel_notification(
    proc: asyncio.subprocess.Process,
    session_id: str | None,
) -> None:
    if not session_id:
        return
    with contextlib.suppress(OSError, ConnectionError, TimeoutError):
        await _send_json(
            proc,
            {
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": {"sessionId": session_id},
            },
        )


def _resolve_agy_cmd(agy_bin: tuple[str, ...]) -> list[str]:
    if len(agy_bin) == 1 and " " in agy_bin[0]:
        return shlex.split(agy_bin[0])
    return list(agy_bin)


def _build_low_spawn_spec(
    request: AcpTurnRequest,
    overlay_ctx: OverlayContext,
    inner_cmd: list[str],
) -> tuple[list[str], SandboxSpec, bool]:
    """Return ``(spawn_argv, sandbox_spec, use_landlock_preexec)`` for Pathway 1."""
    log_parent = request.log_file.parent
    if log_parent.is_symlink():
        raise PermissionError(f"Refusing symlinked ACP log directory: {log_parent}")
    extra_reads: list[Path] = []
    for tok in _resolve_agy_cmd(request.agy_bin):
        if tok.startswith("-"):
            continue
        p = Path(tok)
        if p.exists():
            extra_reads.append(p)
    spec = build_default_sandbox_spec(
        workspace_root=request.workspace_root,
        home_dir=request.home_dir,
        state_dir=request.state_dir,
        cache_dir=request.cache_dir,
        overlay_dir=overlay_ctx.overlay_dir,
        extra_read_paths=tuple(extra_reads),
        extra_write_paths=(log_parent,),
    )
    if sys.platform == "darwin":
        profile = build_seatbelt_profile(spec)
        return ["sandbox-exec", "-p", profile, *inner_cmd], spec, False
    landlock_abi = probe_landlock()
    if request.prefer_bwrap:
        bwrap_ok, _ = probe_bwrap()
        if bwrap_ok:
            prepare_sandbox_write_targets(spec)
            return build_bwrap_argv(spec, inner_cmd), spec, False
    if landlock_abi >= 1:
        prepare_sandbox_write_targets(spec)
        return inner_cmd, spec, True
    bwrap_ok, _ = probe_bwrap()
    if bwrap_ok:
        prepare_sandbox_write_targets(spec)
        return build_bwrap_argv(spec, inner_cmd), spec, False
    raise RuntimeError("No supported read-only sandbox (Landlock/bwrap/Seatbelt) available.")


def _default_presence_dir(app_data_dir: Path | None) -> Path:
    base = app_data_dir if app_data_dir is not None else Path.home() / ".gemini" / "antigravity-cli"
    return base / "presence"


async def run_acp_turn(
    request: AcpTurnRequest,
    *,
    cancel_event: asyncio.Event | None = None,
    on_session_bound: Callable[[str, str], Awaitable[None]] | None = None,
    on_title_update: Callable[[str], Awaitable[None]] | None = None,
    on_chunk: Callable[[str], Awaitable[None]] | None = None,
) -> AcpTurnResult:
    """Execute one ephemeral ``agy acp`` turn with zero-SIGKILL graceful teardown."""
    if request.pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway: {request.pathway!r}")

    request.log_file.parent.mkdir(parents=True, exist_ok=True)
    presence_dir = request.presence_dir or _default_presence_dir(request.app_data_dir)
    is_new_chat = not request.conversation_uuid
    default_slug_title = _format_new_title(
        provisional_slug(request.message), request.new_title_prefix
    )
    title = (
        default_slug_title if is_new_chat else (request.existing_title or "Existing Conversation")
    )
    active_uuid: str | None = request.conversation_uuid
    lock: PresenceLock | None = None
    overlay_ctx: OverlayContext | None = None
    proc: asyncio.subprocess.Process | None = None
    chunks: list[str] = []
    chunks_bytes = 0
    chunks_truncated = False
    denied_perms = 0
    prompt_in_flight = False
    quarantine_needed = False

    logger.info(
        "acp.turn.start job_id=%s pathway=%s is_new=%s workspace=%s project_id=%s",
        request.job_id,
        request.pathway,
        is_new_chat,
        request.workspace_root,
        request.project_id or "default-cli-project",
    )

    async def _abort_with_result(
        status: JobStatus,
        error_message: str | None = None,
    ) -> AcpTurnResult:
        nonlocal quarantine_needed, title
        if proc is not None and prompt_in_flight:
            await _send_cancel_notification(proc, active_uuid)
        if proc is not None:
            exited = await safe_terminate_async(
                proc,
                eof_wait_seconds=request.eof_wait_seconds,
                term_wait_seconds=request.term_wait_seconds,
            )
            if not exited:
                quarantine_needed = True
                logger.error("acp.turn.quarantined job_id=%s uuid=%s", request.job_id, active_uuid)
                return AcpTurnResult(
                    job_id=request.job_id,
                    conversation_uuid=active_uuid,
                    title=title,
                    status=JobStatus.FAILED,
                    response_text="".join(chunks),
                    error_message=error_message
                    or "ACP worker did not exit after SIGTERM; quarantined",
                    denied_permissions=denied_perms,
                    quarantined_proc=proc,
                    quarantined_lock=lock,
                    quarantined_overlay=overlay_ctx,
                )
        if is_new_chat and active_uuid is not None and status is JobStatus.COMPLETED:
            try:
                _synced, db_title = await sync_new_conversation_to_daemon(
                    active_uuid,
                    project_id=request.project_id,
                    fallback_title=title,
                    title_formatter=lambda raw: _format_new_title(raw, request.new_title_prefix),
                    app_data_dir=request.app_data_dir,
                )
                if db_title and title == default_slug_title:
                    title = _format_new_title(db_title, request.new_title_prefix)
                    if on_title_update is not None:
                        await on_title_update(title)
            except Exception as exc:
                logger.warning(
                    "acp.turn.daemon_sync_failed job_id=%s uuid=%s err=%s: %s",
                    request.job_id,
                    active_uuid,
                    type(exc).__name__,
                    exc,
                )
        elif not is_new_chat and active_uuid is not None and status is JobStatus.COMPLETED:
            try:
                await sync_resumed_conversation_to_daemon(
                    active_uuid,
                    app_data_dir=request.app_data_dir,
                )
            except Exception as exc:
                logger.warning(
                    "acp.turn.resume_sync_failed job_id=%s uuid=%s err=%s: %s",
                    request.job_id,
                    active_uuid,
                    type(exc).__name__,
                    exc,
                )
        logger.info(
            "acp.turn.done job_id=%s status=%s uuid=%s denied_perms=%d",
            request.job_id,
            status.value,
            active_uuid,
            denied_perms,
        )
        return AcpTurnResult(
            job_id=request.job_id,
            conversation_uuid=active_uuid,
            title=title,
            status=status,
            response_text="".join(chunks),
            error_message=error_message,
            denied_permissions=denied_perms,
        )

    try:
        # For existing chats, acquire exclusive presence.lock BEFORE spawning/loading.
        if not is_new_chat and active_uuid is not None:
            lock = PresenceLock.acquire(presence_dir, active_uuid)

        overlay_ctx = stage_overlay(
            request.pathway,
            request.workspace_root,
            app_data_dir=request.app_data_dir,
        )
        agy_cmd = _resolve_agy_cmd(request.agy_bin)
        inner_cmd = [
            *agy_cmd,
            "acp",
            "--process-per-session",
            "--log-file",
            str(request.log_file),
            *overlay_ctx.agy_flags,
        ]
        child_env = build_sanitized_child_env(
            pathway=request.pathway,
            workspace_root=request.workspace_root,
        )

        preexec_fn: Callable[[], None] | None = None
        spawn_argv = inner_cmd
        if request.pathway == "low":
            spawn_argv, spec, use_landlock = _build_low_spawn_spec(request, overlay_ctx, inner_cmd)
            if use_landlock:
                preexec_fn = lambda: apply_landlock_in_child(spec)  # noqa: E731

        proc = await asyncio.create_subprocess_exec(
            *spawn_argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(request.workspace_root),
            env=child_env,
            preexec_fn=preexec_fn,
            limit=_MAX_RPC_LINE_BYTES,
        )

        next_id = 1

        async def _next_msg() -> dict[str, Any] | None:
            if proc is None or proc.stdout is None:
                return None
            if cancel_event is not None:
                read_task = asyncio.create_task(proc.stdout.readline())
                cancel_task = asyncio.create_task(cancel_event.wait())
                done, pending = await asyncio.wait(
                    {read_task, cancel_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await p
                if cancel_task in done:
                    return {"_cancelled": True}
                raw = read_task.result()
            else:
                raw = await proc.stdout.readline()
            if not raw:
                return None
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                return {}
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                return {}
            return obj if isinstance(obj, dict) else {}

        async def _handle_notification_or_request(msg: dict[str, Any]) -> str | None:
            nonlocal title, denied_perms, chunks_bytes, chunks_truncated
            method = msg.get("method")
            raw_params = msg.get("params")
            params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
            if method == "session/update":
                event_sid = params.get("sessionId")
                if event_sid is not None and active_uuid is not None and event_sid != active_uuid:
                    return None
                raw_update = params.get("update")
                update: dict[str, Any] = raw_update if isinstance(raw_update, dict) else {}
                kind = update.get("sessionUpdate")
                if kind == "agent_message_chunk":
                    if not prompt_in_flight:
                        return None
                    chunk_text = _extract_chunk_text(update)
                    if chunk_text and not chunks_truncated:
                        encoded_len = len(chunk_text.encode("utf-8", errors="replace"))
                        if chunks_bytes + encoded_len <= _MAX_RESPONSE_BYTES:
                            chunks.append(chunk_text)
                            chunks_bytes += encoded_len
                            if on_chunk is not None:
                                await on_chunk(chunk_text)
                        else:
                            chunks_truncated = True
                            marker = "\n[TRUNCATED]"
                            chunks.append(marker)
                            if on_chunk is not None:
                                await on_chunk(marker)
                elif kind == "session_info_update" and is_new_chat:
                    new_title = update.get("title")
                    if isinstance(new_title, str) and new_title.strip():
                        title = _format_new_title(new_title, request.new_title_prefix)
                        if on_title_update is not None:
                            await on_title_update(title)
            elif method == "session/request_permission" and "id" in msg:
                allowed = (
                    _evaluate_acp_permission(
                        params,
                        workspace_root=request.workspace_root,
                        pathway=request.pathway,
                        state_dir=request.state_dir,
                    )
                    if prompt_in_flight
                    else False
                )
                if allowed:
                    opt_id = _pick_option_id(params, "allow_once") or "allow_once"
                    outcome: dict[str, Any] = {"outcome": "selected", "optionId": opt_id}
                else:
                    denied_perms += 1
                    opt_id = _pick_option_id(params, "reject_once") or "reject_once"
                    outcome = {"outcome": "selected", "optionId": opt_id}
                await _send_json(
                    proc,
                    {"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": outcome}},
                )
                if request.pathway == "low" and denied_perms >= _MAX_DENIED_PERMS:
                    return (
                        f"Aborted low-permission turn after {denied_perms} denied "
                        "session/request_permission attempts."
                    )
            return None

        async def _call_rpc(method: str, params: dict[str, Any]) -> dict[str, Any]:
            nonlocal next_id
            if proc is None:
                raise RuntimeError("ACP process not started")
            req_id = next_id
            next_id += 1
            await _send_json(
                proc,
                {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            )
            while True:
                msg = await _next_msg()
                if msg is None:
                    raise RuntimeError(f"ACP child closed stdout during {method}")
                if msg.get("_cancelled"):
                    raise asyncio.CancelledError("Turn cancelled")
                if not msg:
                    continue
                if "id" in msg and "method" not in msg and msg.get("id") == req_id:
                    return msg
                abort_reason = await _handle_notification_or_request(msg)
                if abort_reason is not None:
                    raise PermissionError(abort_reason)

        # 1. initialize
        init_resp = await _call_rpc(
            "initialize",
            {"protocolVersion": 1, "clientCapabilities": {}},
        )
        if "error" in init_resp:
            return await _abort_with_result(JobStatus.FAILED, f"initialize failed: {init_resp}")

        # 2. session/new (with immediate post-return PresenceLock) or session/load
        if is_new_chat:
            new_resp = await _call_rpc(
                "session/new",
                {"cwd": str(request.workspace_root), "mcpServers": []},
            )
            result_obj = new_resp.get("result")
            sid = result_obj.get("sessionId") if isinstance(result_obj, dict) else None
            if not isinstance(sid, str) or not sid:
                return await _abort_with_result(JobStatus.FAILED, f"session/new failed: {new_resp}")
            active_uuid = sid
            lock = PresenceLock.acquire(presence_dir, active_uuid)
            if on_session_bound is not None:
                await on_session_bound(active_uuid, title)
        else:
            if active_uuid is None:
                return await _abort_with_result(JobStatus.FAILED, "Missing conversation_uuid")
            load_resp = await _call_rpc(
                "session/load",
                {
                    "sessionId": active_uuid,
                    "cwd": str(request.workspace_root),
                    "mcpServers": [],
                },
            )
            if "error" in load_resp:
                return await _abort_with_result(
                    JobStatus.FAILED, f"session/load failed: {load_resp}"
                )
            if on_session_bound is not None:
                await on_session_bound(active_uuid, title)

        # 3. Enforce plan mode in Pathway 1
        if request.pathway == "low":
            mode_resp = await _call_rpc(
                "session/set_mode",
                {"sessionId": active_uuid, "modeId": "plan"},
            )
            if "error" in mode_resp:
                return await _abort_with_result(
                    JobStatus.FAILED, f"session/set_mode(plan) failed: {mode_resp}"
                )

        # 4. session/prompt
        prompt_text = prepare_prompt_text(
            request.message,
            pathway=request.pathway,
            enable_browser=request.enable_browser,
            slash_command=request.slash_command,
        )
        chunks.clear()
        chunks_bytes = 0
        chunks_truncated = False
        prompt_in_flight = True
        prompt_resp = await _call_rpc(
            "session/prompt",
            {
                "sessionId": active_uuid,
                "prompt": [{"type": "text", "text": prompt_text}],
            },
        )
        prompt_in_flight = False
        if "error" in prompt_resp:
            return await _abort_with_result(
                JobStatus.FAILED, f"session/prompt failed: {prompt_resp['error']}"
            )
        return await _abort_with_result(JobStatus.COMPLETED)

    except asyncio.CancelledError:
        return await _abort_with_result(JobStatus.CANCELLED, "Cancelled by caller")
    except ConversationBusyError:
        raise
    except PermissionError as exc:
        return await _abort_with_result(JobStatus.FAILED, str(exc))
    except Exception as exc:
        return await _abort_with_result(JobStatus.FAILED, f"{type(exc).__name__}: {exc}")
    finally:
        if not quarantine_needed:
            if lock is not None:
                lock.release()
            if overlay_ctx is not None:
                overlay_ctx.cleanup()
