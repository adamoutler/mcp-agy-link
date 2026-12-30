"""Async Unix domain socket client for communicating with local runnerd."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Sequence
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
        except (OSError, TimeoutError, asyncio.LimitOverrunError, ValueError) as exc:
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
        pinned_workspace_root: str | None = None,
        pinned_project_id: str | None = None,
        pinned_workspace_stat: tuple[int, int] | None = None,
        approval_proof: str | None = None,
        caller_client_id: str | None = None,
        caller_token_family: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch a turn to runnerd."""
        payload: dict[str, Any] = {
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
        if pinned_workspace_root is not None:
            payload["pinned_workspace_root"] = pinned_workspace_root
        if pinned_project_id is not None:
            payload["pinned_project_id"] = pinned_project_id
        if pinned_workspace_stat is not None:
            payload["pinned_workspace_stat"] = list(pinned_workspace_stat)
        if approval_proof is not None:
            payload["approval_proof"] = approval_proof
        if caller_client_id is not None:
            payload["caller_client_id"] = caller_client_id
        if caller_token_family is not None:
            payload["caller_token_family"] = caller_token_family
        return await self.request(payload)

    async def get_job(
        self,
        job_id: str,
        *,
        caller_client_id: str | None = None,
        caller_token_family: str | None = None,
        caller_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Fetch job status and spooled output."""
        payload: dict[str, Any] = {"action": "get_job", "job_id": job_id}
        if caller_client_id is not None:
            payload["caller_client_id"] = caller_client_id
        if caller_token_family is not None:
            payload["caller_token_family"] = caller_token_family
        if caller_scopes is not None:
            payload["caller_scopes"] = list(caller_scopes)
        return await self.request(payload)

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
        """Request graceful cancellation of a queued or active turn."""
        payload: dict[str, Any] = {
            "action": "cancel_turn",
            "job_id": job_id,
            "conversation_id": conversation_id,
            "project": project,
        }
        if caller_scopes is not None:
            payload["caller_scopes"] = list(caller_scopes)
        if caller_client_id is not None:
            payload["caller_client_id"] = caller_client_id
        if caller_token_family is not None:
            payload["caller_token_family"] = caller_token_family
        return await self.request(payload)

    async def telemetry(self) -> dict[str, Any]:
        """Fetch active runner telemetry."""
        return await self.request({"action": "telemetry"})
