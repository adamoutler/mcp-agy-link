"""Background scheduler dispatching queued when_quota_ready turns when quota returns."""

from __future__ import annotations

import asyncio
import contextlib
import math
from collections.abc import Awaitable, Callable
from typing import Any

from mcp_agy_link.agy.quota import QuotaStatus
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.models import JobStatus
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.store.state_db import StateDB

logger = get_logger(__name__)
_UNLIMITED_MODES = frozenset({"payg", "unlimited"})
_ERROR_MODES = frozenset({"error", "unavailable", "unknown"})
_DEFAULT_MAX_BATCH = 8


def has_available_quota(quota: QuotaStatus) -> bool:
    """Return True when at least one quota bucket is > 0% (or tier reports dynamic PAYG)."""
    mode = quota.raw_mode.strip().lower()
    if mode in _ERROR_MODES:
        return False
    if not quota.groups:
        return mode in _UNLIMITED_MODES
    for group in quota.groups:
        for bucket in group.buckets:
            if math.isfinite(bucket.remaining_percent) and bucket.remaining_percent > 0.0:
                return True
    return False


class QuotaScheduler:
    """Polls quota telemetry and dispatches ``StateDB.queued_turns`` FIFO."""

    def __init__(
        self,
        *,
        state_db: StateDB,
        quota_provider: Callable[[], Awaitable[QuotaStatus]],
        dispatcher: Callable[[dict[str, Any]], Awaitable[None]],
        poll_interval_seconds: float = 60.0,
        max_batch: int = _DEFAULT_MAX_BATCH,
    ) -> None:
        if (
            isinstance(poll_interval_seconds, bool)
            or not math.isfinite(poll_interval_seconds)
            or poll_interval_seconds <= 0.0
        ):
            raise ValueError(
                f"poll_interval_seconds must be finite and > 0, got {poll_interval_seconds!r}"
            )
        if isinstance(max_batch, bool) or not isinstance(max_batch, int) or max_batch < 1:
            raise ValueError(f"max_batch must be >= 1, got {max_batch!r}")
        self._state_db = state_db
        self._quota_provider = quota_provider
        self._dispatcher = dispatcher
        self._poll_interval = poll_interval_seconds
        self._max_batch = max_batch
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    async def tick_once(self) -> int:
        """Check quota once and dispatch ready queued turns. Returns dispatched count."""
        queued = self._state_db.list_queued_turns()
        if not queued:
            return 0
        quota = await self._quota_provider()
        if not has_available_quota(quota):
            return 0

        dispatched = 0
        attempts = 0
        tel = self._state_db.get_runner_telemetry()
        seen_convs: set[str] = {r.uuid for r in tel.active_turns if r.uuid}
        for row in queued:
            if dispatched >= self._max_batch or attempts >= self._max_batch:
                break
            turn_id = row.get("turn_id")
            job_id = row.get("job_id")
            if not turn_id or not job_id:
                continue
            conv_uuid = row.get("conversation_uuid")
            if conv_uuid and str(conv_uuid) in seen_convs:
                continue
            if not self._state_db.claim_queued_turn(str(turn_id), str(job_id)):
                continue
            attempts += 1
            if conv_uuid:
                seen_convs.add(str(conv_uuid))
            try:
                await self._dispatcher(row)
            except asyncio.CancelledError:
                self._state_db.update_job_status(
                    str(job_id),
                    JobStatus.FAILED,
                    error_message="Queued dispatch cancelled.",
                )
                raise
            except Exception as exc:
                logger.warning(
                    "scheduler.dispatch_failed job_id=%s err=%s: %s",
                    job_id,
                    type(exc).__name__,
                    redact(str(exc)),
                )
                self._state_db.update_job_status(
                    str(job_id),
                    JobStatus.FAILED,
                    error_message=f"Queued dispatch failed: {type(exc).__name__}",
                )
                continue
            dispatched += 1
        return dispatched

    async def _run_loop(self) -> None:
        consecutive_errors = 0
        while not self._stop_event.is_set():
            try:
                await self.tick_once()
                consecutive_errors = 0
                wait_for = self._poll_interval
            except Exception as exc:
                consecutive_errors += 1
                logger.warning(
                    "scheduler.tick_error attempt=%d err=%s: %s",
                    consecutive_errors,
                    type(exc).__name__,
                    redact(str(exc)),
                )
                wait_for = min(
                    max(self._poll_interval, 1.0) * (2 ** min(consecutive_errors - 1, 5)),
                    300.0,
                )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop_event.wait(), timeout=wait_for)

    def start(self) -> None:
        """Start the background polling task."""
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._run_loop())

    async def stop(self) -> None:
        """Stop the background polling task cleanly."""
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
