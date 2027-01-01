"""0600 Unix domain socket runnerd supervisor with SO_PEERCRED and detached quarantine."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import json
import os
import re
import socket
import stat
import struct
import sys
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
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
from mcp_agy_link.runner.spool import (
    append_spool_event,
    ensure_spool_dir,
    read_spool_events,
    rewrite_job_spool,
    validate_job_id,
)
from mcp_agy_link.runner.webhook import WebhookBlockedError, send_completion_webhook
from mcp_agy_link.security.redactor import (
    StreamingRedactor,
    redact,
    redact_unclosed_secrets,
    redact_unclosed_secrets_async,
)
from mcp_agy_link.store.state_db import StateDB

_MAX_FRAME_BYTES = 1_048_576  # 1 MiB NDJSON cap
_MAX_JOB_PAYLOAD_SPOOL_BYTES = 524_288  # 512 KiB bounded spool read
_MAX_JOB_PAYLOAD_SPOOL_CHARS = 262_144  # 256 KiB bounded spool text
_ASYNC_REDACT_OFFLOAD_CHARS = 4096
_READ_TIMEOUT_SECONDS = 10.0
_WRITE_TIMEOUT_SECONDS = 5.0
_MAX_CONCURRENT_CONNECTIONS = 64
_MAX_CONCURRENT_SUBPROCESSES = 16
_MAX_CACHED_JOBS = 256
_MAX_CACHED_OUTPUT_BYTES = 32 * 1024 * 1024
_MAX_QUEUED_TURNS = 256
_MAX_PENDING_ACTIVE_TASKS = 64
_MAX_WEBHOOK_TASKS = 64
_MAX_LOG_FILES = 256
_QUEUED_TURN_TTL_HOURS = 24
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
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
    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    o_directory = getattr(os, "O_DIRECTORY", None)
    if o_nofollow is None or o_directory is None:
        raise RuntimeError("POSIX O_NOFOLLOW and O_DIRECTORY are required.")
    parent = sock_path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        dir_fd = os.open(parent, os.O_RDONLY | o_directory | o_nofollow | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PermissionError(
                f"Refusing symlinked or non-directory socket parent: {parent}"
            ) from exc
        raise
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Refusing symlinked or non-directory socket parent: {parent}")
        if st.st_uid != os.geteuid():
            raise PermissionError(
                f"Socket parent owned by uid={st.st_uid}, expected {os.geteuid()}"
            )
        os.fchmod(dir_fd, 0o700)
    finally:
        os.close(dir_fd)


def _remove_stale_socket(sock_path: Path) -> None:
    """Unlink *sock_path* ONLY when it is a non-symlink EUID-owned socket refusing connections."""
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise PermissionError(f"Refusing to remove non-socket path: {sock_path}")
    if st.st_uid != os.geteuid():
        raise PermissionError(
            f"Refusing to remove socket owned by uid={st.st_uid}, expected {os.geteuid()}"
        )
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.2)
        probe.connect(str(sock_path))
    except TimeoutError as exc:
        raise RuntimeError(f"Active runnerd timed out on {sock_path}") from exc
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ENOENT):
            sock_path.unlink(missing_ok=True)
            return
        if exc.errno == errno.EAGAIN:
            raise RuntimeError(f"Active runnerd busy on {sock_path}") from exc
        raise
    else:
        raise RuntimeError(f"Active runnerd already listening on {sock_path}")
    finally:
        probe.close()


def _ensure_secure_cache_and_log(cache_dir: Path, log_file: Path) -> None:
    """Ensure *cache_dir* is a non-symlink EUID-owned 0o700 dir and pre-create *log_file* 0o600."""
    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    o_directory = getattr(os, "O_DIRECTORY", None)
    o_nonblock = getattr(os, "O_NONBLOCK", None)
    if o_nofollow is None or o_directory is None or o_nonblock is None:
        raise RuntimeError("POSIX O_NOFOLLOW, O_DIRECTORY, and O_NONBLOCK are required.")
    cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        dir_fd = os.open(cache_dir, os.O_RDONLY | o_directory | o_nofollow | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PermissionError(
                f"Refusing symlinked or non-directory cache_dir: {cache_dir}"
            ) from exc
        raise
    try:
        st_dir = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != os.geteuid():
            raise PermissionError(f"Unsafe cache_dir ownership/type: {cache_dir}")
        os.fchmod(dir_fd, 0o700)
        log_fd = os.open(
            log_file.name,
            os.O_CREAT | os.O_WRONLY | o_nofollow | _O_CLOEXEC | o_nonblock,
            0o600,
            dir_fd=dir_fd,
        )
        try:
            st_log = os.fstat(log_fd)
            if not stat.S_ISREG(st_log.st_mode) or st_log.st_uid != os.geteuid():
                raise PermissionError(f"Unsafe log_file ownership/type: {log_file}")
            if st_log.st_nlink != 1:
                raise PermissionError(f"Refusing hardlinked log_file: {log_file}")
            os.fchmod(log_fd, 0o600)
        finally:
            os.close(log_fd)
        _prune_old_logs(dir_fd, keep_name=log_file.name, max_files=_MAX_LOG_FILES)
    finally:
        os.close(dir_fd)


def _prune_old_logs(dir_fd: int, *, keep_name: str, max_files: int) -> None:
    log_entries: list[tuple[float, str]] = []
    for name in os.listdir(dir_fd):
        if not name.endswith(".log") or name == keep_name:
            continue
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            log_entries.append((st.st_mtime, name))
    excess = len(log_entries) + 1 - max_files
    if excess <= 0:
        return
    log_entries.sort(key=lambda item: item[0])
    for _mtime, name in log_entries[:excess]:
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=dir_fd)


def _read_proc_start_time(pid: int) -> str | None:
    """Return Linux /proc/<pid>/stat start-time token (field 22), or None if unavailable."""
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) <= 19:
        return None
    return fields[19]


def _is_quarantined_child_alive(pid: int, proc_start_time: str) -> bool:
    """Return True iff *pid* is still alive with matching *proc_start_time*."""
    if pid <= 1:
        return False
    cur_start = _read_proc_start_time(pid)
    if cur_start is None:
        return False
    return cur_start == proc_start_time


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
        max_connections: int = _MAX_CONCURRENT_CONNECTIONS,
        max_subprocesses: int = _MAX_CONCURRENT_SUBPROCESSES,
        max_cached_jobs: int = _MAX_CACHED_JOBS,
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
        self._lock_fd: int | None = None
        self._bound_socket_stat: tuple[int, int] | None = None
        self._conn_sem = asyncio.Semaphore(max(1, max_connections))
        self._proc_sem = asyncio.Semaphore(max(1, max_subprocesses))
        self._max_cached_jobs = max(1, max_cached_jobs)
        self._max_cached_output_bytes = _MAX_CACHED_OUTPUT_BYTES
        self._active_tasks: dict[str, asyncio.Task[None]] = {}
        self._cancel_events: dict[str, asyncio.Event] = {}
        self._done_events: dict[str, asyncio.Event] = {}
        self._job_outputs: OrderedDict[str, str] = OrderedDict()
        self._job_output_bytes: int = 0
        self._finished_job_ids: OrderedDict[str, None] = OrderedDict()
        self._job_to_conv: dict[str, str] = {}
        self._quarantine_tasks: set[asyncio.Task[None]] = set()
        self._webhook_tasks: set[asyncio.Task[None]] = set()
        self._quarantined_handles: list[
            tuple[
                asyncio.subprocess.Process,
                PresenceLock | None,
                OverlayContext | None,
                str | None,
            ]
        ] = []
        self._used_approval_nonces: OrderedDict[str, None] = OrderedDict()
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
        try:
            if self._webhook_sender is not None:
                status_code = await self._webhook_sender(self.config.webhook_url, payload)
            else:
                status_code = await send_completion_webhook(
                    self.config.webhook_url,
                    payload,
                    allow_lan=self.config.allow_lan_webhook,
                    signing_secret=self.config.webhook_secret,
                )
            if 300 <= status_code < 400:
                logger.warning(
                    "runner.webhook.redirect_blocked job_id=%s status=%d",
                    payload.get("job_id"),
                    status_code,
                )
            elif status_code >= 400:
                logger.warning(
                    "runner.webhook.http_error job_id=%s status=%d",
                    payload.get("job_id"),
                    status_code,
                )
        except WebhookBlockedError as exc:
            logger.warning(
                "runner.webhook.blocked job_id=%s reason=%s",
                payload.get("job_id"),
                redact(str(exc)),
            )
        except Exception as exc:
            logger.warning(
                "runner.webhook.failed job_id=%s err=%s: %s",
                payload.get("job_id"),
                type(exc).__name__,
                redact(str(exc)),
            )

    def _schedule_webhook(self, payload: dict[str, Any]) -> None:
        if not self.config.webhook_url:
            return
        if len(self._webhook_tasks) >= _MAX_WEBHOOK_TASKS:
            logger.warning(
                "runner.webhook.dropped_capacity job_id=%s active=%d",
                payload.get("job_id"),
                len(self._webhook_tasks),
            )
            return
        task = asyncio.create_task(self._fire_webhook(payload))
        self._webhook_tasks.add(task)
        task.add_done_callback(self._webhook_tasks.discard)

    def _record_job_output(self, job_id: str, safe_response: str) -> None:
        old = self._job_outputs.pop(job_id, None)
        if old is not None:
            self._job_output_bytes -= len(old.encode("utf-8", errors="replace"))
        self._job_outputs[job_id] = safe_response
        self._job_output_bytes += len(safe_response.encode("utf-8", errors="replace"))

    def _pop_job_output(self, job_id: str) -> None:
        old = self._job_outputs.pop(job_id, None)
        if old is not None:
            self._job_output_bytes = max(
                0, self._job_output_bytes - len(old.encode("utf-8", errors="replace"))
            )

    def _mark_job_finished(self, job_id: str) -> None:
        self._cancel_events.pop(job_id, None)
        self._finished_job_ids[job_id] = None
        self._finished_job_ids.move_to_end(job_id)

    def _evict_completed_caches(self) -> None:
        """Bound in-memory job caches by entry count and total byte budget."""
        while (
            len(self._job_outputs) > self._max_cached_jobs
            or self._job_output_bytes > self._max_cached_output_bytes
        ):
            evict_id = next(
                (jid for jid in self._job_outputs if jid not in self._active_tasks),
                None,
            )
            if evict_id is None:
                break
            self._pop_job_output(evict_id)
        while len(self._finished_job_ids) > self._max_cached_jobs:
            evict_id, _ = self._finished_job_ids.popitem(last=False)
            if evict_id in self._active_tasks:
                continue
            self._pop_job_output(evict_id)
            self._job_to_conv.pop(evict_id, None)
            self._cancel_events.pop(evict_id, None)
            self._done_events.pop(evict_id, None)

    def _check_quarantine_for_conv(self, conv_uuid: str | None) -> None:
        if not conv_uuid:
            return
        rec = self._state_db.get_quarantined_child(conv_uuid)
        if rec is None:
            return
        pid = int(rec["pid"] or 0)
        start_time = str(rec["proc_start_time"] or "")
        if _is_quarantined_child_alive(pid, start_time):
            raise ConversationBusyError(
                f"Conversation {conv_uuid} is quarantined while wedged child "
                f"pid={pid} is still alive."
            )
        self._state_db.clear_quarantined_child(conv_uuid)

    def _reconcile_quarantined_children(self) -> None:
        for rec in self._state_db.list_quarantined_children():
            conv_uuid = str(rec["conversation_uuid"])
            pid = int(rec["pid"] or 0)
            start_time = str(rec["proc_start_time"] or "")
            if not _is_quarantined_child_alive(pid, start_time):
                self._state_db.clear_quarantined_child(conv_uuid)

    async def _quarantine_wait_and_release(
        self,
        proc: asyncio.subprocess.Process,
        lock: PresenceLock | None,
        overlay_ctx: OverlayContext | None,
        conv_uuid: str | None = None,
    ) -> None:
        """Detached task holding presence.lock until an unresponsive child exits naturally."""
        try:
            await proc.wait()
        except asyncio.CancelledError:
            if proc.returncode is None:
                logger.warning("runner.quarantine.cancelled_while_alive pid=%s", proc.pid)
                return
        finally:
            if proc.returncode is not None:
                try:
                    if lock is not None:
                        lock.release()
                finally:
                    if overlay_ctx is not None:
                        overlay_ctx.cleanup()
                if conv_uuid:
                    self._state_db.clear_quarantined_child(conv_uuid)

    def _spawn_quarantine(
        self, result: AcpTurnResult, *, fallback_conv_uuid: str | None = None
    ) -> None:
        if result.quarantined_proc is None:
            return
        proc = result.quarantined_proc
        conv_uuid = result.conversation_uuid or fallback_conv_uuid
        if conv_uuid and proc.pid:
            start_time = _read_proc_start_time(proc.pid) or "unknown"
            overlay_path = (
                str(result.quarantined_overlay.overlay_dir)
                if result.quarantined_overlay is not None
                and hasattr(result.quarantined_overlay, "overlay_dir")
                else None
            )
            self._state_db.record_quarantined_child(
                conversation_uuid=conv_uuid,
                pid=proc.pid,
                proc_start_time=start_time,
                overlay_path=overlay_path,
            )
        handle = (proc, result.quarantined_lock, result.quarantined_overlay, conv_uuid)
        self._quarantined_handles.append(handle)
        task = asyncio.create_task(
            self._quarantine_wait_and_release(
                proc,
                result.quarantined_lock,
                result.quarantined_overlay,
                conv_uuid=conv_uuid,
            )
        )
        self._quarantine_tasks.add(task)

        def _cleanup_done(done_task: asyncio.Task[None]) -> None:
            self._quarantine_tasks.discard(done_task)
            if proc.returncode is not None and handle in self._quarantined_handles:
                self._quarantined_handles.remove(handle)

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
        pinned_workspace_stat: tuple[int, int] | None = None,
    ) -> None:
        cancel_event = self._cancel_events[job_id]
        done_event = self._done_events[job_id]
        log_file = self.config.cache_dir / f"{job_id}.log"
        stream_redactor = StreamingRedactor()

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
            emitted = (
                await asyncio.to_thread(stream_redactor.feed, chunk_text)
                if len(chunk_text) + len(stream_redactor._buf) > _ASYNC_REDACT_OFFLOAD_CHARS
                else stream_redactor.feed(chunk_text)
            )
            if emitted:
                append_spool_event(
                    self.config.state_dir,
                    job_id,
                    {"type": "chunk", "text": emitted},
                    active_job_ids=frozenset(self._active_tasks.keys()),
                )

        try:
            _ensure_secure_cache_and_log(self.config.cache_dir, log_file)
            async with self._proc_sem:
                if cancel_event.is_set():
                    self._state_db.update_job_status(
                        job_id,
                        JobStatus.CANCELLED,
                        conversation_uuid=conversation_uuid,
                        error_message="Cancelled before subprocess spawn.",
                    )
                    with contextlib.suppress(ValueError, OSError):
                        append_spool_event(
                            self.config.state_dir,
                            job_id,
                            {
                                "type": "completed",
                                "status": JobStatus.CANCELLED.value,
                                "conversation_uuid": conversation_uuid,
                                "error_message": "Cancelled before subprocess spawn.",
                            },
                            active_job_ids=frozenset(self._active_tasks.keys()),
                        )
                    return
                self._check_quarantine_for_conv(conversation_uuid)
                if pinned_workspace_stat is not None:
                    from mcp_agy_link.mcp_server.yolo_gate import pin_directory_stat

                    if pin_directory_stat(workspace_root) != tuple(pinned_workspace_stat):
                        self._state_db.update_job_status(
                            job_id,
                            JobStatus.FAILED,
                            conversation_uuid=conversation_uuid,
                            error_message="Pinned workspace inode changed before subprocess spawn.",
                        )
                        with contextlib.suppress(ValueError, OSError):
                            append_spool_event(
                                self.config.state_dir,
                                job_id,
                                {
                                    "type": "completed",
                                    "status": JobStatus.FAILED.value,
                                    "conversation_uuid": conversation_uuid,
                                    "error_message": (
                                        "Pinned workspace inode changed before subprocess spawn."
                                    ),
                                },
                                active_job_ids=frozenset(self._active_tasks.keys()),
                            )
                        return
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
            self._spawn_quarantine(result, fallback_conv_uuid=conversation_uuid)
            flushed = (
                await asyncio.to_thread(stream_redactor.flush)
                if len(stream_redactor._buf) > _ASYNC_REDACT_OFFLOAD_CHARS
                else stream_redactor.flush()
            )
            if flushed:
                with contextlib.suppress(ValueError, OSError):
                    append_spool_event(
                        self.config.state_dir,
                        job_id,
                        {"type": "chunk", "text": flushed},
                        active_job_ids=frozenset(self._active_tasks.keys()),
                    )
            safe_response = await redact_unclosed_secrets_async(result.response_text)
            self._record_job_output(job_id, safe_response)
            if result.conversation_uuid:
                self._job_to_conv[job_id] = result.conversation_uuid
            safe_final_title = await redact_unclosed_secrets_async(result.title)
            safe_err = (
                await redact_unclosed_secrets_async(result.error_message)
                if result.error_message
                else None
            )
            self._state_db.update_job_title(job_id, safe_final_title)
            self._state_db.update_job_status(
                job_id,
                result.status,
                conversation_uuid=result.conversation_uuid,
                error_message=safe_err,
            )
            completed_ev = {
                "type": "completed",
                "status": result.status.value,
                "conversation_uuid": result.conversation_uuid,
                "title": safe_final_title,
                "error_message": safe_err,
            }
            try:
                rewrite_job_spool(
                    self.config.state_dir,
                    job_id,
                    safe_response=safe_response,
                    completed_event=completed_ev,
                    active_job_ids=frozenset(self._active_tasks.keys()),
                )
            except (ValueError, OSError) as spool_exc:
                logger.warning(
                    "runner.spool.completed_write_failed job_id=%s err=%s",
                    job_id,
                    spool_exc,
                )
            self._schedule_webhook(
                {
                    "job_id": job_id,
                    "status": result.status.value,
                    "pathway": pathway,
                    "project": redact(project) if project is not None else None,
                    "conversation_uuid": result.conversation_uuid,
                    "title": safe_final_title,
                    "summary": safe_response[:280],
                    "error_message": safe_err,
                }
            )
        except ConversationBusyError as exc:
            flushed_err = (
                await asyncio.to_thread(stream_redactor.flush)
                if len(stream_redactor._buf) > _ASYNC_REDACT_OFFLOAD_CHARS
                else stream_redactor.flush()
            )
            if flushed_err:
                with contextlib.suppress(ValueError, OSError):
                    append_spool_event(
                        self.config.state_dir,
                        job_id,
                        {"type": "chunk", "text": flushed_err},
                    )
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
            with contextlib.suppress(ValueError, OSError):
                append_spool_event(
                    self.config.state_dir,
                    job_id,
                    {
                        "type": "completed",
                        "status": JobStatus.FAILED.value,
                        "error_message": err_msg,
                    },
                )
        except Exception as exc:
            flushed_exc = (
                await asyncio.to_thread(stream_redactor.flush)
                if len(stream_redactor._buf) > _ASYNC_REDACT_OFFLOAD_CHARS
                else stream_redactor.flush()
            )
            if flushed_exc:
                with contextlib.suppress(ValueError, OSError):
                    append_spool_event(
                        self.config.state_dir,
                        job_id,
                        {"type": "chunk", "text": flushed_exc},
                    )
            err_msg = redact(f"{type(exc).__name__}: {exc}")
            self._state_db.update_job_status(job_id, JobStatus.FAILED, error_message=err_msg)
            with contextlib.suppress(ValueError, OSError):
                append_spool_event(
                    self.config.state_dir,
                    job_id,
                    {
                        "type": "completed",
                        "status": JobStatus.FAILED.value,
                        "error_message": err_msg,
                    },
                )
        finally:
            self._active_tasks.pop(job_id, None)
            self._mark_job_finished(job_id)
            self._evict_completed_caches()
            done_event.set()

    def _fail_queued_job(self, job_id: str, reason: str) -> None:
        err_msg = redact(reason)
        self._state_db.update_job_status(job_id, JobStatus.FAILED, error_message=err_msg)
        with contextlib.suppress(ValueError, OSError):
            append_spool_event(
                self.config.state_dir,
                job_id,
                {"type": "completed", "status": JobStatus.FAILED.value, "error_message": err_msg},
            )

    async def _dispatch_queued_row(self, row: dict[str, Any]) -> None:
        job_id = str(row["job_id"])
        raw_pathway = str(row.get("pathway", ""))
        if raw_pathway not in ("low", "yolo"):
            self._fail_queued_job(job_id, f"Invalid queued pathway: {raw_pathway!r}")
            return
        pathway = cast(Pathway, raw_pathway)
        if pathway == "yolo" and (
            not self.config.allow_yolo or not self.config.allow_unattended_yolo
        ):
            self._fail_queued_job(
                job_id,
                "Queued YOLO turn rejected: allow_yolo or allow_unattended_yolo is disabled.",
            )
            return

        raw_exp = row.get("expires_at")
        if not isinstance(raw_exp, str) or not raw_exp.strip():
            self._fail_queued_job(job_id, "Queued turn missing expires_at timestamp.")
            return
        try:
            exp_dt = datetime.fromisoformat(raw_exp.strip())
            if exp_dt.tzinfo is None or exp_dt.utcoffset() is None:
                self._fail_queued_job(job_id, "Queued turn has naive expires_at timestamp.")
                return
            if exp_dt.astimezone(UTC) <= datetime.now(UTC):
                self._fail_queued_job(job_id, "Queued turn expired before dispatch.")
                return
        except (ValueError, TypeError):
            self._fail_queued_job(job_id, "Queued turn has invalid expires_at timestamp.")
            return

        project = row.get("project")
        proj_str = str(project) if project else None
        conv_uuid = str(row["conversation_uuid"]) if row.get("conversation_uuid") else None
        target_project_id: str | None = None
        resolved_proj_id: str | None = None
        try:
            ws = resolve_workspace(
                proj_str, self.config, projects_dir=self.projects_dir, pathway=pathway
            )
            if conv_uuid is None:
                new_target = resolve_conversation(
                    None,
                    self.config,
                    project=proj_str,
                    default_to_new=True,
                    cli_db_path=self.cli_db_path,
                    state_db=self._state_db,
                    projects_dir=self.projects_dir,
                    pathway=pathway,
                )
                if isinstance(new_target, NewConversationTarget):
                    target_project_id = new_target.project_id
                    resolved_proj_id = target_project_id
                    ws = (
                        ensure_no_project_dir(self.config, pathway=pathway)
                        if target_project_id == OUTSIDE_OF_PROJECT_ID
                        else new_target.workspace_root
                    )
            else:
                existing_target = resolve_conversation(
                    conv_uuid,
                    self.config,
                    project=proj_str,
                    default_to_new=False,
                    cli_db_path=self.cli_db_path,
                    state_db=self._state_db,
                    projects_dir=self.projects_dir,
                    pathway=pathway,
                )
                if isinstance(existing_target, ExistingConversationTarget):
                    resolved_proj_id = existing_target.project_id
                    ws = (
                        ensure_no_project_dir(self.config, pathway=pathway)
                        if existing_target.project_id == OUTSIDE_OF_PROJECT_ID
                        else existing_target.workspace_root
                    )
        except Exception as exc:
            self._fail_queued_job(job_id, f"Failed to resolve queued turn: {exc}")
            return

        pinned_ws = row.get("workspace_root")
        if (
            not isinstance(pinned_ws, str)
            or not pinned_ws.strip()
            or not Path(pinned_ws).is_absolute()
        ):
            self._fail_queued_job(
                job_id,
                "Queued turn missing valid absolute workspace_root; aborting.",
            )
            return
        if str(ws.resolve()) != pinned_ws:
            self._fail_queued_job(
                job_id,
                "Queued turn workspace_root drifted before dispatch; aborting.",
            )
            return

        row_pinned_pid = row.get("pinned_project_id")
        if row_pinned_pid is not None and resolved_proj_id != str(row_pinned_pid):
            self._fail_queued_job(
                job_id,
                "Queued turn pinned_project_id drifted before dispatch; aborting.",
            )
            return

        from mcp_agy_link.mcp_server.yolo_gate import (
            YoloGateDeniedError,
            pin_directory_stat,
            validate_slash_command,
        )

        raw_dev = row.get("pinned_st_dev")
        raw_ino = row.get("pinned_st_ino")
        queued_stat: tuple[int, int] | None = None
        if raw_dev is not None and raw_ino is not None:
            try:
                queued_stat = (int(raw_dev), int(raw_ino))
            except (TypeError, ValueError):
                self._fail_queued_job(
                    job_id,
                    "Queued turn has malformed pinned workspace stat; aborting.",
                )
                return
        if pathway == "yolo" and queued_stat is None:
            self._fail_queued_job(
                job_id,
                "Queued YOLO turn missing pinned workspace stat; aborting.",
            )
            return
        if queued_stat is not None and pin_directory_stat(ws) != queued_stat:
            self._fail_queued_job(
                job_id,
                "Queued turn workspace inode changed or became a symlink; aborting.",
            )
            return

        enable_browser = str(row.get("enable_browser") or "0") in ("1", "true", "True")
        raw_slash = str(row["slash_command"]) if row.get("slash_command") else None

        try:
            slash_cmd = validate_slash_command(raw_slash, enable_browser=enable_browser)
        except YoloGateDeniedError as exc:
            self._fail_queued_job(job_id, f"Queued slash_command rejected: {exc}")
            return
        job = self._state_db.get_job(job_id)
        if job is None or job.status != JobStatus.RUNNING:
            return
        if pathway == "yolo" and not self._state_db.is_oauth_grant_authorized_for_yolo(
            job.caller_client_id,
            job.caller_token_family,
        ):
            self._fail_queued_job(
                job_id,
                "Queued YOLO turn rejected: OAuth grant was revoked, expired, or downgraded.",
            )
            return
        title = job.title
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
                pinned_workspace_stat=queued_stat,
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
        pinned_workspace_root: str | None = None,
        pinned_project_id: str | None = None,
        pinned_workspace_stat: tuple[int, int] | None = None,
        approval_proof: str | None = None,
        caller_client_id: str | None = None,
        caller_token_family: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch a new or existing Antigravity turn and optionally wait up to *wait_seconds*."""
        if pathway == "yolo" and not self.config.allow_yolo:
            raise PermissionError("YOLO pathway is disabled (--no-yolo).")
        if when_quota_ready and pathway == "yolo" and not self.config.allow_unattended_yolo:
            raise PermissionError("Queued YOLO turns require allow_unattended_yolo to be enabled.")
        from mcp_agy_link.mcp_server.yolo_gate import (
            YoloGateDeniedError,
            pin_directory_stat,
            validate_slash_command,
            verify_yolo_approval_proof_with_exp,
        )

        if slash_command is not None:
            try:
                slash_command = validate_slash_command(slash_command, enable_browser=enable_browser)
            except YoloGateDeniedError as exc:
                return {"ok": False, "error": str(exc)}

        clamped_wait = (
            self.config.wait_seconds if wait_seconds is None else max(0, min(15, wait_seconds))
        )
        ws = resolve_workspace(
            project, self.config, projects_dir=self.projects_dir, pathway=pathway
        )
        target = resolve_conversation(
            conversation_id,
            self.config,
            project=project,
            default_to_new=True,
            cli_db_path=self.cli_db_path,
            state_db=self._state_db,
            projects_dir=self.projects_dir,
            pathway=pathway,
        )
        conv_uuid: str | None = None
        existing_title: str | None = None
        target_project_id: str | None = None
        resolved_proj_id: str | None = None
        if isinstance(target, ExistingConversationTarget):
            conv_uuid = target.ref.uuid
            existing_title = target.ref.title
            ws = (
                ensure_no_project_dir(self.config, pathway=pathway)
                if target.project_id == OUTSIDE_OF_PROJECT_ID
                else target.workspace_root
            )
            resolved_proj_id = target.project_id
        else:
            target_project_id = target.project_id
            ws = (
                ensure_no_project_dir(self.config, pathway=pathway)
                if target_project_id == OUTSIDE_OF_PROJECT_ID
                else target.workspace_root
            )
            resolved_proj_id = target_project_id

        if pinned_workspace_root is not None:
            if (
                not isinstance(pinned_workspace_root, str)
                or not pinned_workspace_root.strip()
                or not Path(pinned_workspace_root).is_absolute()
            ):
                return {
                    "ok": False,
                    "error": "pinned_workspace_root must be a non-empty absolute path.",
                }
            if str(ws.resolve()) != pinned_workspace_root:
                return {
                    "ok": False,
                    "error": "Pinned workspace_root drifted before dispatch; aborting turn.",
                }
        if pinned_workspace_stat is not None:
            if (
                not isinstance(pinned_workspace_stat, (tuple, list))
                or len(pinned_workspace_stat) != 2
                or any(type(x) is not int or x < 0 for x in pinned_workspace_stat)
            ):
                return {
                    "ok": False,
                    "error": "pinned_workspace_stat must be a 2-tuple of non-negative integers.",
                }
            actual_stat = pin_directory_stat(ws)
            if actual_stat != (pinned_workspace_stat[0], pinned_workspace_stat[1]):
                return {
                    "ok": False,
                    "error": "Pinned workspace inode changed or became a symlink; aborting turn.",
                }
        if pinned_project_id is not None:
            if not isinstance(pinned_project_id, str) or (
                pinned_project_id != "" and not pinned_project_id.strip()
            ):
                return {
                    "ok": False,
                    "error": "pinned_project_id must be a valid string.",
                }
            if resolved_proj_id != pinned_project_id:
                return {
                    "ok": False,
                    "error": "Pinned project_id drifted before dispatch; aborting turn.",
                }
        if conv_uuid is not None:
            self._check_quarantine_for_conv(conv_uuid)

        if pathway == "yolo":
            if pinned_workspace_stat is None:
                return {
                    "ok": False,
                    "error": "YOLO dispatch requires a valid pinned_workspace_stat.",
                }
            if not isinstance(approval_proof, str) or not approval_proof.strip():
                return {
                    "ok": False,
                    "error": "YOLO dispatch requires a non-empty approval_proof.",
                }

        if approval_proof is not None:
            if pinned_workspace_stat is None:
                return {
                    "ok": False,
                    "error": "Invalid or replayed YOLO approval proof; aborting turn.",
                }
            verified_proof = verify_yolo_approval_proof_with_exp(
                self._state_db.hmac_key,
                approval_proof,
                message=message,
                workspace_root=str(ws.resolve()),
                st_dev=pinned_workspace_stat[0],
                st_ino=pinned_workspace_stat[1],
                conversation_id=conv_uuid,
                enable_browser=enable_browser,
                slash_command=slash_command,
                caller_client_id=caller_client_id,
                caller_token_family=caller_token_family,
                pinned_project_id=(
                    pinned_project_id if pinned_project_id is not None else resolved_proj_id
                ),
                when_quota_ready=when_quota_ready,
                wait_seconds=clamped_wait,
            )
            if verified_proof is None:
                return {
                    "ok": False,
                    "error": "Invalid or replayed YOLO approval proof; aborting turn.",
                }
            nonce, proof_exp = verified_proof
            consumed = self._state_db.consume_yolo_approval_nonce(nonce, expires_at=proof_exp)
            if nonce in self._used_approval_nonces or not consumed:
                return {
                    "ok": False,
                    "error": "Invalid or replayed YOLO approval proof; aborting turn.",
                }
            self._used_approval_nonces[nonce] = None
            while len(self._used_approval_nonces) > 4096:
                self._used_approval_nonces.popitem(last=False)

        effective_owner = caller_client_id or "local-ipc"
        job_id = f"job-{uuid.uuid4().hex[:16]}"
        if existing_title:
            initial_title = await redact_unclosed_secrets_async(existing_title)
        else:
            pfx = self.config.new_title_prefix.strip()
            red_msg = await redact_unclosed_secrets_async(message)
            initial_title = redact((f"{pfx} " if pfx else "") + provisional_slug(red_msg))
        if when_quota_ready:
            if self._state_db.get_runner_telemetry().queued_count >= _MAX_QUEUED_TURNS:
                return {
                    "ok": False,
                    "error": "Queued turn capacity exceeded; try again later.",
                }
            expires_at = (datetime.now(UTC) + timedelta(hours=_QUEUED_TURN_TTL_HOURS)).isoformat()
            self._state_db.create_and_enqueue_turn(
                job=JobRecord(
                    job_id=job_id,
                    conversation_uuid=conv_uuid,
                    title=initial_title,
                    pathway=pathway,
                    status=JobStatus.QUEUED,
                    project=project,
                    caller_client_id=effective_owner,
                    caller_token_family=caller_token_family,
                ),
                turn_id=f"turn-{uuid.uuid4().hex[:16]}",
                message=message,
                enable_browser=enable_browser,
                slash_command=slash_command,
                workspace_root=str(ws.resolve()),
                pinned_project_id=(
                    pinned_project_id if pinned_project_id is not None else resolved_proj_id
                ),
                pinned_st_dev=(
                    pinned_workspace_stat[0] if pinned_workspace_stat is not None else None
                ),
                pinned_st_ino=(
                    pinned_workspace_stat[1] if pinned_workspace_stat is not None else None
                ),
                expires_at=expires_at,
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

        if len(self._active_tasks) >= _MAX_PENDING_ACTIVE_TASKS:
            return {
                "ok": False,
                "error": "Runner active task capacity exceeded; try again later.",
            }
        self._state_db.create_job(
            JobRecord(
                job_id=job_id,
                conversation_uuid=conv_uuid,
                title=initial_title,
                pathway=pathway,
                status=JobStatus.RUNNING,
                project=project,
                caller_client_id=effective_owner,
                caller_token_family=caller_token_family,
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
                pinned_workspace_stat=pinned_workspace_stat,
            )
        )
        self._active_tasks[job_id] = task

        if clamped_wait > 0:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(done_event.wait()), timeout=clamped_wait)

        return await self.get_job_payload_async(
            job_id,
            caller_client_id=effective_owner,
            caller_token_family=caller_token_family,
            _internal=True,
        )

    @staticmethod
    def _read_and_redact_spool(state_dir: Path, job_id: str) -> str:
        events = read_spool_events(
            state_dir,
            job_id,
            max_bytes=_MAX_JOB_PAYLOAD_SPOOL_BYTES,
        )
        joined_spool = "".join(
            str(ev.get("text", "")) for ev in events if ev.get("type") == "chunk" and ev.get("text")
        )
        redacted_spool = redact_unclosed_secrets(joined_spool)
        return (
            redacted_spool[-_MAX_JOB_PAYLOAD_SPOOL_CHARS:]
            if len(redacted_spool) > _MAX_JOB_PAYLOAD_SPOOL_CHARS
            else redacted_spool
        )

    def _authorize_job_payload(
        self,
        job_id: str,
        *,
        caller_client_id: str | None = None,
        caller_token_family: str | None = None,
        caller_scopes: Sequence[str] | None = None,
        _internal: bool = False,
    ) -> JobRecord | dict[str, Any]:
        job = self._state_db.get_job(job_id)
        if job is None:
            return {"ok": False, "error": f"Job not found: {job_id}"}
        if not _internal:
            if (
                not job.caller_client_id
                or not caller_client_id
                or caller_client_id != job.caller_client_id
            ):
                return {
                    "ok": False,
                    "error": "Access denied: caller_client_id does not own this job.",
                }
            if job.caller_token_family != caller_token_family:
                return {
                    "ok": False,
                    "error": "Access denied: caller grant does not own this job.",
                }
            if (
                job.pathway == "yolo"
                and caller_scopes is not None
                and "agy:yolo" not in caller_scopes
            ):
                return {
                    "ok": False,
                    "error": "Access denied: inspecting a YOLO job requires 'agy:yolo' scope.",
                }
        return job

    def get_job_payload(
        self,
        job_id: str,
        *,
        caller_client_id: str | None = None,
        caller_token_family: str | None = None,
        caller_scopes: Sequence[str] | None = None,
        _internal: bool = False,
    ) -> dict[str, Any]:
        """Return serialized job record plus redacted spool output."""
        checked = self._authorize_job_payload(
            job_id,
            caller_client_id=caller_client_id,
            caller_token_family=caller_token_family,
            caller_scopes=caller_scopes,
            _internal=_internal,
        )
        if isinstance(checked, dict):
            return checked
        job = checked
        output = self._job_outputs.get(job_id)
        if output is None:
            safe_output = self._read_and_redact_spool(self.config.state_dir, job_id)
        else:
            if len(output) > _MAX_FRAME_BYTES + 4096:
                output = output[: _MAX_FRAME_BYTES + 4096]
            safe_output = redact_unclosed_secrets(output)
        return {
            "ok": True,
            "job_id": job.job_id,
            "status": job.status.value,
            "conversation_uuid": job.conversation_uuid,
            "title": job.title,
            "pathway": job.pathway,
            "project": job.project,
            "error_message": job.error_message,
            "response_text": safe_output,
        }

    async def get_job_payload_async(
        self,
        job_id: str,
        *,
        caller_client_id: str | None = None,
        caller_token_family: str | None = None,
        caller_scopes: Sequence[str] | None = None,
        _internal: bool = False,
    ) -> dict[str, Any]:
        """Async variant offloading >4 KiB spool read and redaction to a worker thread."""
        checked = self._authorize_job_payload(
            job_id,
            caller_client_id=caller_client_id,
            caller_token_family=caller_token_family,
            caller_scopes=caller_scopes,
            _internal=_internal,
        )
        if isinstance(checked, dict):
            return checked
        job = checked
        output = self._job_outputs.get(job_id)
        if output is None:
            spool_size: int | None = None
            with contextlib.suppress(OSError):
                spool_file = self.config.state_dir / "jobs" / f"{job.job_id}.ndjson"
                spool_size = os.lstat(spool_file).st_size
            if spool_size is None or spool_size > _ASYNC_REDACT_OFFLOAD_CHARS:
                safe_output = await asyncio.to_thread(
                    self._read_and_redact_spool, self.config.state_dir, job.job_id
                )
            else:
                events = read_spool_events(
                    self.config.state_dir,
                    job.job_id,
                    max_bytes=_MAX_JOB_PAYLOAD_SPOOL_BYTES,
                )
                joined_spool = "".join(
                    str(ev.get("text", ""))
                    for ev in events
                    if ev.get("type") == "chunk" and ev.get("text")
                )
                redacted_spool = await redact_unclosed_secrets_async(joined_spool)
                safe_output = (
                    redacted_spool[-_MAX_JOB_PAYLOAD_SPOOL_CHARS:]
                    if len(redacted_spool) > _MAX_JOB_PAYLOAD_SPOOL_CHARS
                    else redacted_spool
                )
        else:
            if len(output) > _MAX_FRAME_BYTES + 4096:
                output = output[: _MAX_FRAME_BYTES + 4096]
            safe_output = await redact_unclosed_secrets_async(output)
        return {
            "ok": True,
            "job_id": job.job_id,
            "status": job.status.value,
            "conversation_uuid": job.conversation_uuid,
            "title": job.title,
            "pathway": job.pathway,
            "project": job.project,
            "error_message": job.error_message,
            "response_text": safe_output,
        }

    async def cancel_turn(
        self,
        *,
        job_id: str | None = None,
        conversation_id: str | None = None,
        project: str | None = None,
        caller_scopes: Sequence[str] | None = None,
        caller_client_id: str | None = None,
        caller_token_family: str | None = None,
    ) -> dict[str, Any]:
        """Cancel a queued or running runnerd-owned turn idempotently."""
        if (
            caller_scopes is None
            or not isinstance(caller_scopes, Sequence)
            or isinstance(caller_scopes, (str, bytes))
        ):
            return {"ok": False, "error": "caller_scopes must be a list of strings."}
        target_job_id = job_id
        if target_job_id is not None:
            if not isinstance(target_job_id, str) or not target_job_id.strip():
                return {"ok": False, "error": "job_id must be a non-empty string."}
            try:
                target_job_id = validate_job_id(target_job_id)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
        if target_job_id is None:
            if (
                conversation_id is None
                or not isinstance(conversation_id, str)
                or not conversation_id.strip()
            ):
                return {"ok": False, "error": "job_id or conversation_id is required."}
            clean_cid = conversation_id.strip()
            if clean_cid.lower() == "latest" or not re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                clean_cid,
            ):
                return {
                    "ok": False,
                    "error": "cancel_turn requires an exact 36-character conversation UUID.",
                }
            target = resolve_conversation(
                clean_cid,
                self.config,
                project=project,
                default_to_new=False,
                cli_db_path=self.cli_db_path,
                state_db=self._state_db,
                projects_dir=self.projects_dir,
                require_workspace_exists=False,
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
        if (
            not job.caller_client_id
            or not caller_client_id
            or caller_client_id != job.caller_client_id
        ):
            return {
                "ok": False,
                "error": "Access denied: caller_client_id does not own this job.",
            }
        if job.caller_token_family != caller_token_family:
            return {
                "ok": False,
                "error": "Access denied: caller grant does not own this job.",
            }
        if (
            job.pathway == "yolo"
            and job.status in (JobStatus.RUNNING, JobStatus.QUEUED)
            and "agy:yolo" not in caller_scopes
        ):
            return {
                "ok": False,
                "error": "Access denied: cancelling a YOLO turn requires 'agy:yolo' scope.",
            }
        if job.status in (JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED):
            return {
                "ok": True,
                "job_id": job.job_id,
                "status": job.status.value,
                "conversation_uuid": job.conversation_uuid,
                "title": job.title,
            }
        if job.status == JobStatus.QUEUED:
            if self._state_db.cancel_queued_job(target_job_id):
                return {
                    "ok": True,
                    "job_id": target_job_id,
                    "status": JobStatus.CANCELLED.value,
                    "conversation_uuid": job.conversation_uuid,
                    "title": job.title,
                }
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

        cancel_ev = self._cancel_events.get(target_job_id)
        done_ev = self._done_events.get(target_job_id)
        if cancel_ev is None and done_ev is None:
            # Orphaned RUNNING job from an earlier daemon instance: reconcile conditionally.
            self._state_db.cancel_running_job_if_active(
                target_job_id,
                error_message="Orphaned running turn cancelled.",
            )
            return await self.get_job_payload_async(
                target_job_id,
                caller_client_id=caller_client_id,
                caller_token_family=caller_token_family,
                _internal=True,
            )
        if cancel_ev is not None:
            cancel_ev.set()
        if done_ev is not None:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(done_ev.wait()), timeout=6.0)
        return await self.get_job_payload_async(
            target_job_id,
            caller_client_id=caller_client_id,
            caller_token_family=caller_token_family,
            _internal=True,
        )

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
                raw_get_scopes = req.get("caller_scopes")
                get_scopes_arg: list[str] | None = None
                if raw_get_scopes is not None:
                    if not isinstance(raw_get_scopes, list) or not all(
                        isinstance(s, str) for s in raw_get_scopes
                    ):
                        return {"ok": False, "error": "caller_scopes must be a list of strings."}
                    get_scopes_arg = list(raw_get_scopes)
                return await self.get_job_payload_async(
                    str(req.get("job_id", "")),
                    caller_client_id=(
                        str(req["caller_client_id"]) if req.get("caller_client_id") else None
                    ),
                    caller_token_family=(
                        str(req["caller_token_family"]) if req.get("caller_token_family") else None
                    ),
                    caller_scopes=get_scopes_arg,
                )
            if action == "dispatch_turn":
                pathway_raw = str(req.get("pathway", "low"))
                if pathway_raw not in ("low", "yolo"):
                    return {"ok": False, "error": f"Invalid pathway: {pathway_raw!r}"}
                pinned_ws_arg: str | None = None
                if "pinned_workspace_root" in req and req["pinned_workspace_root"] is not None:
                    raw_pws = req["pinned_workspace_root"]
                    if (
                        not isinstance(raw_pws, str)
                        or not raw_pws.strip()
                        or not Path(raw_pws).is_absolute()
                    ):
                        return {
                            "ok": False,
                            "error": "pinned_workspace_root must be a non-empty absolute path.",
                        }
                    pinned_ws_arg = raw_pws
                pinned_proj_arg: str | None = None
                if "pinned_project_id" in req and req["pinned_project_id"] is not None:
                    raw_ppid = req["pinned_project_id"]
                    if not isinstance(raw_ppid, str) or (raw_ppid != "" and not raw_ppid.strip()):
                        return {
                            "ok": False,
                            "error": "pinned_project_id must be a valid string.",
                        }
                    pinned_proj_arg = raw_ppid
                wait_raw = req.get("wait_seconds")
                stat_tuple: tuple[int, int] | None = None
                if "pinned_workspace_stat" in req and req["pinned_workspace_stat"] is not None:
                    raw_stat = req["pinned_workspace_stat"]
                    if (
                        not isinstance(raw_stat, list)
                        or len(raw_stat) != 2
                        or any(type(x) is not int or x < 0 for x in raw_stat)
                    ):
                        return {
                            "ok": False,
                            "error": (
                                "pinned_workspace_stat must be a 2-element list of "
                                "non-negative integers."
                            ),
                        }
                    stat_tuple = (raw_stat[0], raw_stat[1])
                proof_arg: str | None = None
                if "approval_proof" in req and req["approval_proof"] is not None:
                    raw_proof = req["approval_proof"]
                    if not isinstance(raw_proof, str) or not raw_proof.strip():
                        return {
                            "ok": False,
                            "error": "approval_proof must be a non-empty string.",
                        }
                    proof_arg = raw_proof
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
                    pinned_workspace_root=pinned_ws_arg,
                    pinned_project_id=pinned_proj_arg,
                    pinned_workspace_stat=stat_tuple,
                    approval_proof=proof_arg,
                    caller_client_id=(
                        str(req["caller_client_id"]) if req.get("caller_client_id") else None
                    ),
                    caller_token_family=(
                        str(req["caller_token_family"]) if req.get("caller_token_family") else None
                    ),
                )
            if action == "cancel_turn":
                if "job_id" in req and req["job_id"] is not None:
                    raw_jid = req["job_id"]
                    if not isinstance(raw_jid, str) or not raw_jid.strip():
                        return {"ok": False, "error": "job_id must be a non-empty string."}
                    try:
                        job_id_arg: str | None = validate_job_id(raw_jid)
                    except ValueError as exc:
                        return {"ok": False, "error": str(exc)}
                else:
                    job_id_arg = None
                if "conversation_id" in req and req["conversation_id"] is not None:
                    raw_cid = req["conversation_id"]
                    if not isinstance(raw_cid, str) or not raw_cid.strip():
                        return {
                            "ok": False,
                            "error": "conversation_id must be a non-empty string.",
                        }
                    conv_id_arg: str | None = raw_cid
                else:
                    conv_id_arg = None
                if job_id_arg is None and conv_id_arg is None:
                    return {"ok": False, "error": "job_id or conversation_id is required."}
                if "caller_scopes" not in req:
                    return {"ok": False, "error": "caller_scopes is required."}
                raw_scopes = req.get("caller_scopes")
                if not isinstance(raw_scopes, list) or not all(
                    isinstance(s, str) for s in raw_scopes
                ):
                    return {"ok": False, "error": "caller_scopes must be a list of strings."}
                caller_scopes_arg = list(raw_scopes)
                return await self.cancel_turn(
                    job_id=job_id_arg,
                    conversation_id=conv_id_arg,
                    project=(str(req["project"]) if req.get("project") else None),
                    caller_scopes=caller_scopes_arg,
                    caller_client_id=(
                        str(req["caller_client_id"]) if req.get("caller_client_id") else None
                    ),
                    caller_token_family=(
                        str(req["caller_token_family"]) if req.get("caller_token_family") else None
                    ),
                )
            return {"ok": False, "error": f"Unknown action: {action!r}"}
        except Exception as exc:
            return {"ok": False, "error": redact(f"{type(exc).__name__}: {exc}")}

    @staticmethod
    def _encode_bounded_response(resp: dict[str, Any]) -> bytes:
        encoded = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8", errors="replace")
        if len(encoded) <= _MAX_FRAME_BYTES:
            return encoded
        trimmed = dict(resp)
        if "response_text" in trimmed and isinstance(trimmed["response_text"], str):
            trimmed["truncated"] = True
            text = trimmed["response_text"]
            trimmed["response_text"] = ""
            trimmed["next_cursor"] = len(text)
            overhead = len(
                (json.dumps(trimmed, ensure_ascii=False) + "\n").encode("utf-8", errors="replace")
            )
            budget = max(0, _MAX_FRAME_BYTES - overhead - 32)
            # Slice to byte budget first to avoid O(log N) full-string json.dumps on 12 MiB.
            hi = min(len(text), budget)
            lo = 0
            best = ""
            while lo <= hi:
                mid = (lo + hi) // 2
                trimmed["response_text"] = text[:mid]
                trimmed["next_cursor"] = mid
                cand = (json.dumps(trimmed, ensure_ascii=False) + "\n").encode(
                    "utf-8", errors="replace"
                )
                if len(cand) <= _MAX_FRAME_BYTES:
                    best = text[:mid]
                    lo = mid + 1
                else:
                    hi = mid - 1
            trimmed["response_text"] = best
            trimmed["next_cursor"] = len(best)
            encoded = (json.dumps(trimmed, ensure_ascii=False) + "\n").encode(
                "utf-8", errors="replace"
            )
        if len(encoded) <= _MAX_FRAME_BYTES:
            return encoded
        fallback = {"ok": False, "error": "Response frame exceeds 1 MiB limit."}
        return (json.dumps(fallback) + "\n").encode("utf-8")

    async def _send_frame(self, writer: asyncio.StreamWriter, payload: bytes) -> None:
        with contextlib.suppress(OSError, ConnectionError, TimeoutError):
            writer.write(payload)
            await asyncio.wait_for(writer.drain(), timeout=_WRITE_TIMEOUT_SECONDS)

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            try:
                await asyncio.wait_for(self._conn_sem.acquire(), timeout=0.05)
            except TimeoutError:
                busy_err = {"ok": False, "error": "Server busy; too many concurrent connections."}
                await self._send_frame(writer, (json.dumps(busy_err) + "\n").encode("utf-8"))
                return
            try:
                sock = writer.get_extra_info("socket")
                if sock is None:
                    return
                peer_uid = _read_peer_uid(sock)
                if peer_uid is None or peer_uid != os.geteuid():
                    return
                try:
                    raw = await asyncio.wait_for(reader.readline(), timeout=_READ_TIMEOUT_SECONDS)
                except (asyncio.LimitOverrunError, ValueError):
                    err = {"ok": False, "error": "Request frame exceeds 1 MiB limit."}
                    await self._send_frame(writer, (json.dumps(err) + "\n").encode("utf-8"))
                    return
                except TimeoutError:
                    return
                if not raw:
                    return
                try:
                    req = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
                    err = {"ok": False, "error": f"Malformed JSON frame: {exc}"}
                    await self._send_frame(writer, (json.dumps(err) + "\n").encode("utf-8"))
                    return
                if not isinstance(req, dict):
                    resp: dict[str, Any] = {
                        "ok": False,
                        "error": "Request frame must be a JSON object.",
                    }
                else:
                    resp = await self.handle_rpc(req)
                raw_rt = resp.get("response_text")
                if isinstance(raw_rt, str) and len(raw_rt) > 65_536:
                    frame = await asyncio.to_thread(self._encode_bounded_response, resp)
                else:
                    frame = self._encode_bounded_response(resp)
                await self._send_frame(writer, frame)
            finally:
                self._conn_sem.release()
        finally:
            writer.close()
            with contextlib.suppress(OSError, ConnectionError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=_WRITE_TIMEOUT_SECONDS)

    async def start(self) -> None:
        """Validate UID/inode, acquire singleton lock, bind 0600 Unix socket, start scheduler."""
        if not self.skip_uid_check and os.path.lexists(self.cli_db_path):
            verify_uid_and_db_inode(self.cli_db_path)
        _ensure_socket_parent(self.socket_path)

        o_nofollow = getattr(os, "O_NOFOLLOW", None)
        o_nonblock = getattr(os, "O_NONBLOCK", None)
        if o_nofollow is None or o_nonblock is None:
            raise RuntimeError("POSIX O_NOFOLLOW and O_NONBLOCK are required.")
        lock_path = self.socket_path.with_name(f"{self.socket_path.stem}.lock")
        lock_fd = os.open(
            lock_path,
            os.O_CREAT | os.O_RDWR | o_nofollow | _O_CLOEXEC | o_nonblock,
            0o600,
        )
        try:
            st_lock = os.fstat(lock_fd)
            if not stat.S_ISREG(st_lock.st_mode) or st_lock.st_uid != os.geteuid():
                raise PermissionError(f"Unsafe runnerd lock file: {lock_path}")
            if st_lock.st_nlink != 1:
                raise PermissionError(f"Refusing hardlinked runnerd lock file: {lock_path}")
            os.fchmod(lock_fd, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise RuntimeError(
                    f"Active runnerd already holds lock for {self.socket_path}"
                ) from exc
            self._lock_fd = lock_fd
        except Exception:
            os.close(lock_fd)
            raise

        try:
            _remove_stale_socket(self.socket_path)
            srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                old_umask = os.umask(0o077)
                try:
                    srv_sock.bind(str(self.socket_path))
                finally:
                    os.umask(old_umask)
                os.chmod(self.socket_path, 0o600)
                srv_sock.listen(128)
                srv_sock.setblocking(False)
                st_sock = os.lstat(self.socket_path)
                self._bound_socket_stat = (st_sock.st_dev, st_sock.st_ino)
                self._server = await asyncio.start_unix_server(
                    self._handle_connection,
                    sock=srv_sock,
                    limit=_MAX_FRAME_BYTES,
                )
            except Exception:
                srv_sock.close()
                raise
            self._state_db.fail_orphaned_running_jobs()
            self._reconcile_quarantined_children()
            self._scheduler.start()
        except Exception:
            if self._server is not None:
                self._server.close()
                self._server = None
            self._release_lock_fd()
            raise

    def _release_lock_fd(self) -> None:
        if self._lock_fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(self._lock_fd)
            self._lock_fd = None

    async def stop(self) -> None:
        """Stop accepting requests, cancel active turns gracefully, detach quarantine, cleanup."""
        try:
            await self._scheduler.stop()
            if self._server is not None:
                self._server.close()
                with contextlib.suppress(TimeoutError, OSError):
                    await asyncio.wait_for(self._server.wait_closed(), timeout=3.0)
                self._server = None
            for ev in list(self._cancel_events.values()):
                ev.set()
            if self._active_tasks:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*list(self._active_tasks.values()), return_exceptions=True),
                        timeout=8.0,
                    )
                except TimeoutError:
                    for task in list(self._active_tasks.values()):
                        task.cancel()
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(
                            asyncio.gather(
                                *list(self._active_tasks.values()), return_exceptions=True
                            ),
                            timeout=2.0,
                        )
            if self._webhook_tasks:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*list(self._webhook_tasks), return_exceptions=True),
                        timeout=2.0,
                    )
                except TimeoutError:
                    for wt in list(self._webhook_tasks):
                        wt.cancel()
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(
                            asyncio.gather(*list(self._webhook_tasks), return_exceptions=True),
                            timeout=1.0,
                        )
            # Cancel detached quarantine watchers without blocking indefinitely on wedged children.
            for qt in list(self._quarantine_tasks):
                qt.cancel()
            if self._quarantine_tasks:
                await asyncio.gather(*list(self._quarantine_tasks), return_exceptions=True)
            if self._bound_socket_stat is not None:
                with contextlib.suppress(FileNotFoundError, OSError):
                    st_cur = os.lstat(self.socket_path)
                    if (st_cur.st_dev, st_cur.st_ino) == self._bound_socket_stat:
                        self.socket_path.unlink(missing_ok=True)
                self._bound_socket_stat = None
            if self._owns_state_db and not self._active_tasks:
                self._state_db.close()
        finally:
            self._release_lock_fd()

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
