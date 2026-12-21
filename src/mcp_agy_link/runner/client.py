"""Async Unix domain socket client for communicating with local runnerd."""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

from mcp_agy_link.models import Pathway

_MAX_FRAME_BYTES = 1_048_576  # 1 MiB NDJSON cap


class RunnerClientError(RuntimeError):
    """Raised when runnerd communication fails or returns a malformed response."""


class RunnerClient:
    """Thin NDJSON RPC client over ``$XDG_STATE_HOME/mcp-agy-link/runnerd.sock``."""

    def __init__(self, socket_path: Path, *, timeout_seconds: float = 25.0) -> None:
        self.socket_path = socket_path
        self.timeout_seconds = timeout_seconds

    async def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Send a single NDJSON request (<= 1 MiB) and return the decoded response dict."""
        encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        if len(encoded) > _MAX_FRAME_BYTES:
            raise RunnerClientError("Outbound runnerd request exceeds 1 MiB limit.")

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.socket_path), limit=_MAX_FRAME_BYTES),
                timeout=self.timeout_seconds,
            )
        except (OSError, TimeoutError) as exc:
            raise RunnerClientError(
                f"Unable to connect to runnerd at {self.socket_path}: {exc}"
            ) from exc

        try:
            writer.write(encoded)
            await asyncio.wait_for(writer.drain(), timeout=self.timeout_seconds)
            raw = await asyncio.wait_for(reader.readline(), timeout=self.timeout_seconds)
        except (OSError, TimeoutError, asyncio.LimitOverrunError) as exc:
            raise RunnerClientError(f"runnerd RPC failed: {exc}") from exc
        finally:
            writer.close()
            with contextlib.suppress(OSError, ConnectionError):
                await writer.wait_closed()

        if not raw:
            raise RunnerClientError("runnerd closed connection without responding.")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RunnerClientError(f"runnerd returned malformed JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise RunnerClientError("runnerd response must be a JSON object.")
        return obj

    async def ping(self) -> bool:
        """Return True if runnerd responds cleanly to ``ping``."""
        try:
            resp = await self.request({"action": "ping"})
            return resp.get("ok") is True
        except RunnerClientError:
            return False

    async def dispatch_turn(
        self,
        *,
        message: str,
        pathway: Pathway = "low",
        project: str | None = None,
        conversation_id: str | None = None,
        wait_seconds: int = 8,
        when_quota_ready: bool = False,
        enable_browser: bool = False,
        slash_command: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch a turn to runnerd."""
        return await self.request(
            {
                "action": "dispatch_turn",
                "message": message,
                "pathway": pathway,
                "project": project,
                "conversation_id": conversation_id,
                "wait_seconds": wait_seconds,
                "when_quota_ready": when_quota_ready,
                "enable_browser": enable_browser,
                "slash_command": slash_command,
            }
        )

    async def get_job(self, job_id: str) -> dict[str, Any]:
        """Fetch job status and spooled output."""
        return await self.request({"action": "get_job", "job_id": job_id})

    async def cancel_turn(
        self,
        *,
        job_id: str | None = None,
        conversation_id: str | None = None,
        project: str | None = None,
    ) -> dict[str, Any]:
        """Request graceful cancellation of a queued or active turn."""
        return await self.request(
            {
                "action": "cancel_turn",
                "job_id": job_id,
                "conversation_id": conversation_id,
                "project": project,
            }
        )

    async def telemetry(self) -> dict[str, Any]:
        """Fetch active runner telemetry."""
        return await self.request({"action": "telemetry"})
