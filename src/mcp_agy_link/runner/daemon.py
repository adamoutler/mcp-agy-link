"""0600 Unix domain socket runnerd supervisor with SO_PEERCRED and detached quarantine."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import json
import os
import socket
import stat
import struct
import sys
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, cast

from mcp_agy_link.agy.acp_worker import AcpTurnRequest, AcpTurnResult, run_acp_turn
from mcp_agy_link.agy.catalog import (
    OUTSIDE_OF_PROJECT_ID,
    ExistingConversationTarget,
    NewConversationTarget,
    resolve_conversation,
    resolve_workspace,
)
from mcp_agy_link.agy.locks import (
    ConversationBusyError,
    PresenceLock,
    verify_uid_and_db_inode,
)
from mcp_agy_link.agy.overlay import OverlayContext
from mcp_agy_link.agy.quota import QuotaStatus, get_quota_status
from mcp_agy_link.config import AppConfig, ensure_no_project_dir
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.models import (
    ConversationRef,
    JobRecord,
    JobStatus,
    Pathway,
    provisional_slug,
)
from mcp_agy_link.runner.scheduler import QuotaScheduler
from mcp_agy_link.runner.spool import append_spool_event, ensure_spool_dir, read_spool_events
from mcp_agy_link.runner.webhook import send_completion_webhook
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.store.state_db import StateDB

_MAX_FRAME_BYTES = 1_048_576  # 1 MiB NDJSON cap
_READ_TIMEOUT_SECONDS = 10.0
logger = get_logger(__name__)


def _read_peer_uid(sock: socket.socket) -> int | None:
    """Extract peer effective UID using SO_PEERCRED (Linux) or LOCAL_PEERCRED (macOS/BSD)."""
    if sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return int(uid)
    getpeereid = getattr(socket, "getpeereid", None)
    if callable(getpeereid):
        uid, _gid = getpeereid(sock.fileno())
        return int(uid)
    return None


def _ensure_socket_parent(sock_path: Path) -> None:
    parent = sock_path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(parent)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing symlinked or non-directory socket parent: {parent}")
    if st.st_uid != os.geteuid():
        raise PermissionError(f"Socket parent owned by uid={st.st_uid}, expected {os.geteuid()}")
    os.chmod(parent, 0o700)


def _remove_stale_socket(sock_path: Path) -> None:
    """Unlink *sock_path* ONLY when it is a non-symlink socket refusing connections."""
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise PermissionError(f"Refusing to remove non-socket path: {sock_path}")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.2)
        probe.connect(str(sock_path))
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ENOENT):
            sock_path.unlink(missing_ok=True)
            return
        raise
    else:
        raise RuntimeError(f"Active runnerd already listening on {sock_path}")
    finally:
        probe.close()


class RunnerDaemon:
    """Local async supervisor managing ephemeral ACP turns, locks, spools, and webhooks."""

    def __init__(
        self,
        config: AppConfig,
        *,
        state_db: StateDB | None = None,
        socket_path: Path | None = None,
        agy_bin: tuple[str, ...] = ("agy",),
        cli_db_path: Path | None = None,
        app_data_dir: Path | None = None,
        home_dir: Path | None = None,
        presence_dir: Path | None = None,
        projects_dir: Path | None = None,
        quota_poll_seconds: float = 60.0,
        eof_wait_seconds: float = 2.0,
        term_wait_seconds: float = 3.0,
        webhook_sender: Callable[[str, dict[str, Any]], Awaitable[int]] | None = None,
        quota_provider: Callable[[], Awaitable[QuotaStatus]] | None = None,
        skip_uid_check: bool = False,
    ) -> None:
        self.config = config
        self.socket_path = socket_path or (config.state_dir / "runnerd.sock")
        self.agy_bin = agy_bin
        self.app_data_dir = app_data_dir or (Path.home() / ".gemini" / "antigravity-cli")
        self.home_dir = home_dir
        self.cli_db_path = cli_db_path or (self.app_data_dir / "conversation_summaries.db")
        self.presence_dir = presence_dir or (self.app_data_dir / "presence")
        self.projects_dir = projects_dir
        self.eof_wait_seconds = eof_wait_seconds
        self.term_wait_seconds = term_wait_seconds
        self.skip_uid_check = skip_uid_check
        self._webhook_sender = webhook_sender
        self._quota_provider = quota_provider
        self._owns_state_db = state_db is None
        self._state_db = state_db if state_db is not None else StateDB(config.state_db_path)
        ensure_spool_dir(config.state_dir)

        self._server: asyncio.AbstractServer | None = None
        self._active_tasks: dict[str, asyncio.Task[None]] = {}
        self._cancel_events: dict[str, asyncio.Event] = {}
        self._done_events: dict[str, asyncio.Event] = {}
        self._job_outputs: dict[str, str] = {}
        self._job_to_conv: dict[str, str] = {}
        self._quarantine_tasks: set[asyncio.Task[None]] = set()
        self._quarantined_handles: list[asyncio.subprocess.Process] = []
        self._scheduler = QuotaScheduler(
            state_db=self._state_db,
            quota_provider=self._get_quota,
            dispatcher=self._dispatch_queued_row,
            poll_interval_seconds=quota_poll_seconds,
        )

    @property
    def state_db(self) -> StateDB:
        """Expose the daemon's StateDB instance."""
        return self._state_db

    async def _get_quota(self) -> QuotaStatus:
        if self._quota_provider is not None:
            return await self._quota_provider()
        return await get_quota_status(agy_bin=self.agy_bin, state_db=self._state_db)

    async def _fire_webhook(self, payload: dict[str, Any]) -> None:
        if not self.config.webhook_url:
            return
        with contextlib.suppress(Exception):
            if self._webhook_sender is not None:
                await self._webhook_sender(self.config.webhook_url, payload)
            else:
                await send_completion_webhook(self.config.webhook_url, payload)

    async def _quarantine_wait_and_release(
        self,
        proc: asyncio.subprocess.Process,
        lock: PresenceLock | None,
        overlay_ctx: OverlayContext | None,
    ) -> None:
        """Detached task holding presence.lock until an unresponsive child exits naturally."""
        try:
            await proc.wait()
        except asyncio.CancelledError:
            return
        finally:
            if lock is not None:
                lock.release()
            if overlay_ctx is not None:
                overlay_ctx.cleanup()

    def _spawn_quarantine(self, result: AcpTurnResult) -> None:
        if result.quarantined_proc is None:
            return
        proc = result.quarantined_proc
        self._quarantined_handles.append(proc)
        task = asyncio.create_task(
            self._quarantine_wait_and_release(
                proc,
                result.quarantined_lock,
                result.quarantined_overlay,
            )
        )
        self._quarantine_tasks.add(task)

        def _cleanup_done(done_task: asyncio.Task[None]) -> None:
            self._quarantine_tasks.discard(done_task)
            if proc.returncode is not None and proc in self._quarantined_handles:
                self._quarantined_handles.remove(proc)

        task.add_done_callback(_cleanup_done)

    async def _run_job_task(
        self,
        *,
        job_id: str,
        workspace_root: Path,
        message: str,
        pathway: Pathway,
        conversation_uuid: str | None,
        existing_title: str | None,
        project: str | None,
        enable_browser: bool,
        slash_command: str | None,
        project_id: str | None = None,
    ) -> None:
        cancel_event = self._cancel_events[job_id]
        done_event = self._done_events[job_id]
        log_file = self.config.cache_dir / f"{job_id}.log"

        async def _on_bound(sid: str, bound_title: str) -> None:
            safe_title = redact(bound_title)
            self._job_to_conv[job_id] = sid
            self._state_db.update_job_status(job_id, JobStatus.RUNNING, conversation_uuid=sid)
            self._state_db.update_job_title(job_id, safe_title)
            append_spool_event(
                self.config.state_dir,
                job_id,
                {"type": "session_bound", "conversation_uuid": sid, "title": safe_title},
            )

        async def _on_title(updated_title: str) -> None:
            safe_title = redact(updated_title)
            self._state_db.update_job_title(job_id, safe_title)
            append_spool_event(
                self.config.state_dir,
                job_id,
                {"type": "title_update", "title": safe_title},
            )

        async def _on_chunk(chunk_text: str) -> None:
            append_spool_event(
                self.config.state_dir,
                job_id,
                {"type": "chunk", "text": redact(chunk_text)},
            )

        try:
            result = await run_acp_turn(
                AcpTurnRequest(
                    job_id=job_id,
                    workspace_root=workspace_root,
                    message=message,
                    pathway=pathway,
                    conversation_uuid=conversation_uuid,
                    existing_title=existing_title,
                    log_file=log_file,
                    agy_bin=self.agy_bin,
                    presence_dir=self.presence_dir,
                    app_data_dir=self.app_data_dir,
                    home_dir=self.home_dir,
                    state_dir=self.config.state_dir,
                    cache_dir=self.config.cache_dir,
                    new_title_prefix=self.config.new_title_prefix,
                    project_id=project_id,
                    enable_browser=enable_browser,
                    slash_command=slash_command,
                    eof_wait_seconds=self.eof_wait_seconds,
                    term_wait_seconds=self.term_wait_seconds,
                ),
                cancel_event=cancel_event,
                on_session_bound=_on_bound,
                on_title_update=_on_title,
                on_chunk=_on_chunk,
            )
            self._spawn_quarantine(result)
            self._job_outputs[job_id] = result.response_text
            if result.conversation_uuid:
                self._job_to_conv[job_id] = result.conversation_uuid
            safe_final_title = redact(result.title)
            self._state_db.update_job_title(job_id, safe_final_title)
            self._state_db.update_job_status(
                job_id,
                result.status,
                conversation_uuid=result.conversation_uuid,
                error_message=redact(result.error_message) if result.error_message else None,
            )
            append_spool_event(
                self.config.state_dir,
                job_id,
                {
                    "type": "completed",
                    "status": result.status.value,
                    "conversation_uuid": result.conversation_uuid,
                    "title": safe_final_title,
                    "error_message": redact(result.error_message) if result.error_message else None,
                },
            )
            await self._fire_webhook(
                {
                    "job_id": job_id,
                    "status": result.status.value,
                    "pathway": pathway,
                    "project": project,
                    "conversation_uuid": result.conversation_uuid,
                    "title": safe_final_title,
                    "summary": redact(result.response_text[:280]),
                    "error_message": redact(result.error_message) if result.error_message else None,
                }
            )
        except ConversationBusyError as exc:
            err_msg = redact(
                f"{exc}. Another Antigravity or remote-control session currently holds the "
                "presence lock; omit conversation_id to start a new chat or close it first."
            )
            logger.warning(
                "runner.job.busy_locked job_id=%s uuid=%s",
                job_id,
                conversation_uuid,
            )
            self._state_db.update_job_status(job_id, JobStatus.FAILED, error_message=err_msg)
            append_spool_event(
                self.config.state_dir,
                job_id,
                {"type": "completed", "status": JobStatus.FAILED.value, "error_message": err_msg},
            )
        except Exception as exc:
            err_msg = redact(f"{type(exc).__name__}: {exc}")
            self._state_db.update_job_status(job_id, JobStatus.FAILED, error_message=err_msg)
            append_spool_event(
                self.config.state_dir,
                job_id,
                {"type": "completed", "status": JobStatus.FAILED.value, "error_message": err_msg},
            )
        finally:
            self._active_tasks.pop(job_id, None)
            done_event.set()

    async def _dispatch_queued_row(self, row: dict[str, Any]) -> None:
        job_id = str(row["job_id"])
        project = row.get("project")
        proj_str = str(project) if project else None
        ws = resolve_workspace(proj_str, self.config, projects_dir=self.projects_dir)
        pathway = cast(Pathway, str(row["pathway"]))
        conv_uuid = str(row["conversation_uuid"]) if row.get("conversation_uuid") else None
        target_project_id: str | None = None
        if conv_uuid is None:
            new_target = resolve_conversation(
                None,
                self.config,
                project=proj_str,
                default_to_new=True,
                cli_db_path=self.cli_db_path,
                state_db=self._state_db,
                projects_dir=self.projects_dir,
            )
            if isinstance(new_target, NewConversationTarget):
                target_project_id = new_target.project_id
                ws = (
                    ensure_no_project_dir(self.config, pathway=pathway)
                    if target_project_id == OUTSIDE_OF_PROJECT_ID
                    else new_target.workspace_root
                )
        else:
            try:
                existing_target = resolve_conversation(
                    conv_uuid,
                    self.config,
                    project=proj_str,
                    default_to_new=False,
                    cli_db_path=self.cli_db_path,
                    state_db=self._state_db,
                    projects_dir=self.projects_dir,
                )
            except Exception as exc:
                err_msg = redact(f"Failed to resolve queued conversation {conv_uuid}: {exc}")
                self._state_db.update_job_status(job_id, JobStatus.FAILED, error_message=err_msg)
                append_spool_event(
                    self.config.state_dir,
                    job_id,
                    {
                        "type": "completed",
                        "status": JobStatus.FAILED.value,
                        "error_message": err_msg,
                    },
                )
                return
            if isinstance(existing_target, ExistingConversationTarget):
                ws = (
                    ensure_no_project_dir(self.config, pathway=pathway)
                    if existing_target.project_id == OUTSIDE_OF_PROJECT_ID
                    else existing_target.workspace_root
                )
        enable_browser = str(row.get("enable_browser") or "0") in ("1", "true", "True")
        slash_cmd = str(row["slash_command"]) if row.get("slash_command") else None
        job = self._state_db.get_job(job_id)
        title = job.title if job is not None else provisional_slug(str(row["message"]))
        self._cancel_events[job_id] = asyncio.Event()
        self._done_events[job_id] = asyncio.Event()
        task = asyncio.create_task(
            self._run_job_task(
                job_id=job_id,
                workspace_root=ws,
                message=str(row["message"]),
                pathway=pathway,
                conversation_uuid=conv_uuid,
                existing_title=title if conv_uuid else None,
                project=proj_str,
                project_id=target_project_id,
                enable_browser=enable_browser,
                slash_command=slash_cmd,
            )
        )
        self._active_tasks[job_id] = task

    async def dispatch_turn(
        self,
        *,
        message: str,
        pathway: Pathway = "low",
        project: str | None = None,
        conversation_id: str | None = None,
        wait_seconds: int | None = None,
        when_quota_ready: bool = False,
        enable_browser: bool = False,
        slash_command: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch a new or existing Antigravity turn and optionally wait up to *wait_seconds*."""
        if pathway == "yolo" and not self.config.allow_yolo:
            raise PermissionError("YOLO pathway is disabled (--no-yolo).")

        clamped_wait = (
            self.config.wait_seconds if wait_seconds is None else max(0, min(15, wait_seconds))
        )
        ws = resolve_workspace(project, self.config, projects_dir=self.projects_dir)
        target = resolve_conversation(
            conversation_id,
            self.config,
            project=project,
            default_to_new=True,
            cli_db_path=self.cli_db_path,
            state_db=self._state_db,
            projects_dir=self.projects_dir,
        )
        conv_uuid: str | None = None
        existing_title: str | None = None
        target_project_id: str | None = None
        if isinstance(target, ExistingConversationTarget):
            conv_uuid = target.ref.uuid
            existing_title = target.ref.title
            ws = (
                ensure_no_project_dir(self.config, pathway=pathway)
                if target.project_id == OUTSIDE_OF_PROJECT_ID
                else target.workspace_root
            )
        else:
            target_project_id = target.project_id
            ws = (
                ensure_no_project_dir(self.config, pathway=pathway)
                if target_project_id == OUTSIDE_OF_PROJECT_ID
                else target.workspace_root
            )

        job_id = f"job-{uuid.uuid4().hex[:16]}"
        initial_title = redact(
            existing_title
            or (
                (
                    f"{self.config.new_title_prefix.strip()} "
                    if self.config.new_title_prefix.strip()
                    else ""
                )
                + provisional_slug(message)
            )
        )
        if when_quota_ready:
            self._state_db.create_job(
                JobRecord(
                    job_id=job_id,
                    conversation_uuid=conv_uuid,
                    title=initial_title,
                    pathway=pathway,
                    status=JobStatus.QUEUED,
                    project=project,
                )
            )
            self._state_db.enqueue_turn(
                turn_id=f"turn-{uuid.uuid4().hex[:16]}",
                job_id=job_id,
                message=message,
                pathway=pathway,
                conversation_uuid=conv_uuid,
                project=project,
                enable_browser=enable_browser,
                slash_command=slash_command,
            )
            return {
                "ok": True,
                "job_id": job_id,
                "status": JobStatus.QUEUED.value,
                "conversation_uuid": conv_uuid,
                "title": initial_title,
                "pathway": pathway,
                "workspace_root": str(ws),
                "response_text": "",
            }

        self._state_db.create_job(
            JobRecord(
                job_id=job_id,
                conversation_uuid=conv_uuid,
                title=initial_title,
                pathway=pathway,
                status=JobStatus.RUNNING,
                project=project,
            )
        )
        self._cancel_events[job_id] = asyncio.Event()
        done_event = asyncio.Event()
        self._done_events[job_id] = done_event
        logger.info(
            "runner.job.dispatched job_id=%s pathway=%s ws=%s project_id=%s uuid=%s",
            job_id,
            pathway,
            ws,
            target_project_id or "existing",
            conv_uuid,
        )
        task = asyncio.create_task(
            self._run_job_task(
                job_id=job_id,
                workspace_root=ws,
                message=message,
                pathway=pathway,
                conversation_uuid=conv_uuid,
                existing_title=existing_title,
                project=project,
                project_id=target_project_id,
                enable_browser=enable_browser,
                slash_command=slash_command,
            )
        )
        self._active_tasks[job_id] = task

        if clamped_wait > 0:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(done_event.wait()), timeout=clamped_wait)

        return self.get_job_payload(job_id)

    def get_job_payload(self, job_id: str) -> dict[str, Any]:
        """Return serialized job record plus redacted spool output."""
        job = self._state_db.get_job(job_id)
        if job is None:
            return {"ok": False, "error": f"Job not found: {job_id}"}
        output = self._job_outputs.get(job_id)
        if output is None:
            events = read_spool_events(self.config.state_dir, job_id)
            output = "".join(str(ev.get("text", "")) for ev in events if ev.get("type") == "chunk")
        return {
            "ok": True,
            "job_id": job.job_id,
            "status": job.status.value,
            "conversation_uuid": job.conversation_uuid,
            "title": job.title,
            "pathway": job.pathway,
            "project": job.project,
            "error_message": job.error_message,
            "response_text": output,
        }

    async def cancel_turn(
        self,
        *,
        job_id: str | None = None,
        conversation_id: str | None = None,
        project: str | None = None,
    ) -> dict[str, Any]:
        """Cancel a queued or running runnerd-owned turn idempotently."""
        target_job_id = job_id
        if target_job_id is None:
            target = resolve_conversation(
                conversation_id or "latest",
                self.config,
                project=project,
                default_to_new=False,
                cli_db_path=self.cli_db_path,
                state_db=self._state_db,
                projects_dir=self.projects_dir,
            )
            if isinstance(target, ExistingConversationTarget):
                conv_uuid = target.ref.uuid
                found = self._state_db.find_active_or_queued_job_for_conversation(conv_uuid)
                if found is not None:
                    target_job_id = found.job_id
                else:
                    return {
                        "ok": True,
                        "status": "NO_ACTIVE_TURN",
                        "conversation_uuid": conv_uuid,
                        "title": target.ref.title,
                    }

        if target_job_id is None:
            return {"ok": False, "error": "No matching active or queued job found."}
        job = self._state_db.get_job(target_job_id)
        if job is None:
            return {"ok": False, "error": f"Job not found: {target_job_id}"}
        if job.status in (JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED):
            return {
                "ok": True,
                "job_id": job.job_id,
                "status": job.status.value,
                "conversation_uuid": job.conversation_uuid,
                "title": job.title,
            }
        if job.status == JobStatus.QUEUED:
            for row in self._state_db.list_queued_turns():
                if row.get("job_id") == target_job_id and row.get("turn_id"):
                    self._state_db.dequeue_turn(str(row["turn_id"]))
            self._state_db.update_job_status(target_job_id, JobStatus.CANCELLED)
            return {
                "ok": True,
                "job_id": target_job_id,
                "status": JobStatus.CANCELLED.value,
                "conversation_uuid": job.conversation_uuid,
                "title": job.title,
            }

        cancel_ev = self._cancel_events.get(target_job_id)
        done_ev = self._done_events.get(target_job_id)
        if cancel_ev is None and done_ev is None:
            # Orphaned RUNNING job from an earlier daemon instance: reconcile deterministically.
            self._state_db.update_job_status(
                target_job_id,
                JobStatus.CANCELLED,
                error_message="Orphaned running turn cancelled.",
            )
            return self.get_job_payload(target_job_id)
        if cancel_ev is not None:
            cancel_ev.set()
        if done_ev is not None:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(done_ev.wait()), timeout=6.0)
        return self.get_job_payload(target_job_id)

    async def handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a single decoded NDJSON RPC request."""
        action = req.get("action")
        try:
            if action == "ping":
                return {"ok": True, "status": "ok"}
            if action == "telemetry":
                tel = self._state_db.get_runner_telemetry()
                return {
                    "ok": True,
                    "active_turns": [{"uuid": r.uuid, "title": r.title} for r in tel.active_turns],
                    "queued_count": tel.queued_count,
                    "active_job_ids": list(tel.active_job_ids),
                    "quarantined_count": len(self._quarantine_tasks),
                }
            if action == "get_job":
                return self.get_job_payload(str(req.get("job_id", "")))
            if action == "dispatch_turn":
                pathway_raw = str(req.get("pathway", "low"))
                if pathway_raw not in ("low", "yolo"):
                    return {"ok": False, "error": f"Invalid pathway: {pathway_raw!r}"}
                wait_raw = req.get("wait_seconds")
                return await self.dispatch_turn(
                    message=str(req.get("message", "")),
                    pathway=cast(Pathway, pathway_raw),
                    project=(str(req["project"]) if req.get("project") else None),
                    conversation_id=(
                        str(req["conversation_id"]) if req.get("conversation_id") else None
                    ),
                    wait_seconds=int(wait_raw) if wait_raw is not None else None,
                    when_quota_ready=bool(req.get("when_quota_ready", False)),
                    enable_browser=bool(req.get("enable_browser", False)),
                    slash_command=(str(req["slash_command"]) if req.get("slash_command") else None),
                )
            if action == "cancel_turn":
                return await self.cancel_turn(
                    job_id=(str(req["job_id"]) if req.get("job_id") else None),
                    conversation_id=(
                        str(req["conversation_id"]) if req.get("conversation_id") else None
                    ),
                    project=(str(req["project"]) if req.get("project") else None),
                )
            return {"ok": False, "error": f"Unknown action: {action!r}"}
        except Exception as exc:
            return {"ok": False, "error": redact(f"{type(exc).__name__}: {exc}")}

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                peer_uid = _read_peer_uid(sock)
                if peer_uid is None or peer_uid != os.geteuid():
                    return
            try:
                raw = await asyncio.wait_for(reader.readline(), timeout=_READ_TIMEOUT_SECONDS)
            except (asyncio.LimitOverrunError, ValueError):
                err = {"ok": False, "error": "Request frame exceeds 1 MiB limit."}
                with contextlib.suppress(OSError, ConnectionError):
                    writer.write((json.dumps(err) + "\n").encode("utf-8"))
                    await writer.drain()
                return
            except TimeoutError:
                return
            if not raw:
                return
            try:
                req = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                err = {"ok": False, "error": f"Malformed JSON frame: {exc}"}
                writer.write((json.dumps(err) + "\n").encode("utf-8"))
                await writer.drain()
                return
            if not isinstance(req, dict):
                resp: dict[str, Any] = {
                    "ok": False,
                    "error": "Request frame must be a JSON object.",
                }
            else:
                resp = await self.handle_rpc(req)
            writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(OSError, ConnectionError):
                await writer.wait_closed()

    async def start(self) -> None:
        """Validate UID/inode, reconcile stale jobs, bind 0600 Unix socket, and start scheduler."""
        if not self.skip_uid_check and self.cli_db_path.exists():
            verify_uid_and_db_inode(self.cli_db_path)
        _ensure_socket_parent(self.socket_path)
        _remove_stale_socket(self.socket_path)
        self._state_db.fail_orphaned_running_jobs()

        old_umask = os.umask(0o077)
        try:
            self._server = await asyncio.start_unix_server(
                self._handle_connection,
                path=str(self.socket_path),
                limit=_MAX_FRAME_BYTES,
            )
            os.chmod(self.socket_path, 0o600)
        finally:
            os.umask(old_umask)
        self._scheduler.start()

    async def stop(self) -> None:
        """Stop accepting requests, cancel active turns gracefully, detach quarantine, cleanup."""
        await self._scheduler.stop()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for ev in list(self._cancel_events.values()):
            ev.set()
        if self._active_tasks:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    asyncio.gather(*list(self._active_tasks.values()), return_exceptions=True),
                    timeout=8.0,
                )
        # Cancel detached quarantine watchers without blocking indefinitely on wedged children.
        for qt in list(self._quarantine_tasks):
            qt.cancel()
        if self._quarantine_tasks:
            await asyncio.gather(*list(self._quarantine_tasks), return_exceptions=True)
        self.socket_path.unlink(missing_ok=True)
        if self._owns_state_db:
            self._state_db.close()

    async def serve_forever(self) -> None:
        """Start the daemon and serve until cancelled."""
        await self.start()
        if self._server is None:
            raise RuntimeError("runnerd server failed to initialize")
        try:
            async with self._server:
                await self._server.serve_forever()
        finally:
            await self.stop()

    def active_conversation_ref(self, job_id: str) -> ConversationRef | None:
        """Return canonical ConversationRef for *job_id* if bound."""
        job = self._state_db.get_job(job_id)
        if job is None or not job.conversation_uuid:
            return None
        return ConversationRef(uuid=job.conversation_uuid, title=job.title)
