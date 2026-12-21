"""Background scheduler dispatching queued when_quota_ready turns when quota returns."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from typing import Any

from mcp_agy_link.agy.quota import QuotaStatus
from mcp_agy_link.models import JobStatus
from mcp_agy_link.store.state_db import StateDB


def has_available_quota(quota: QuotaStatus) -> bool:
    """Return True when at least one quota bucket is > 0% (or tier reports dynamic PAYG)."""
    if not quota.groups:
        return True
    for group in quota.groups:
        for bucket in group.buckets:
            if bucket.remaining_percent > 0.0:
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
    ) -> None:
        self._state_db = state_db
        self._quota_provider = quota_provider
        self._dispatcher = dispatcher
        self._poll_interval = poll_interval_seconds
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    async def tick_once(self) -> int:
        """Check quota once and dispatch all ready queued turns. Returns dispatched count."""
        queued = self._state_db.list_queued_turns()
        if not queued:
            return 0
        quota = await self._quota_provider()
        if not has_available_quota(quota):
            return 0

        dispatched = 0
        for row in queued:
            turn_id = row.get("turn_id")
            job_id = row.get("job_id")
            if not turn_id or not job_id:
                continue
            job = self._state_db.get_job(job_id)
            if job is None or job.status != JobStatus.QUEUED:
                self._state_db.dequeue_turn(turn_id)
                continue
            if not self._state_db.dequeue_turn(turn_id):
                continue
            self._state_db.update_job_status(job_id, JobStatus.RUNNING)
            await self._dispatcher(row)
            dispatched += 1
        return dispatched

    async def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            with contextlib.suppress(Exception):
                await self.tick_once()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._poll_interval)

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
