"""Async ``agy usage --json`` quota telemetry with bounded execution and caching."""

from __future__ import annotations

import asyncio
import json
import math
import time
from collections.abc import Sequence
from dataclasses import dataclass

from mcp_agy_link.agy.proc_safety import safe_terminate_async
from mcp_agy_link.models import RunnerTelemetry
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.store.state_db import StateDB


@dataclass(frozen=True, slots=True)
class QuotaBucket:
    """Single quota bucket within an Antigravity usage group."""

    bucket_id: str
    name: str
    window: str
    remaining_percent: float
    reset_time: str | None


@dataclass(frozen=True, slots=True)
class QuotaGroup:
    """Logical group of quota buckets (e.g., Pro, Ultra, Workspace)."""

    name: str
    buckets: tuple[QuotaBucket, ...]


@dataclass(frozen=True, slots=True)
class QuotaStatus:
    """Combined quota snapshot and live local runner telemetry."""

    groups: tuple[QuotaGroup, ...]
    telemetry: RunnerTelemetry
    raw_mode: str
    cached: bool


@dataclass(frozen=True, slots=True)
class _CachedQuota:
    groups: tuple[QuotaGroup, ...]
    raw_mode: str
    expires_at: float


_QUOTA_CACHE: dict[tuple[str, ...], _CachedQuota] = {}


def clear_quota_cache() -> None:
    """Clear the in-memory quota cache (primarily for deterministic testing)."""
    _QUOTA_CACHE.clear()


def _parse_quota_payload(payload: dict[str, object]) -> tuple[tuple[QuotaGroup, ...], str]:
    """Parse ``agy usage --json`` output across all billing/plan modes."""
    command_obj = payload.get("command")
    data_obj = command_obj.get("data") if isinstance(command_obj, dict) else payload.get("data")
    if not isinstance(data_obj, dict):
        data_obj = payload

    raw_mode = str(data_obj.get("mode") or data_obj.get("plan") or "unknown")
    raw_groups = data_obj.get("groups")
    if not isinstance(raw_groups, list):
        return (), raw_mode

    parsed_groups: list[QuotaGroup] = []
    for grp in raw_groups:
        if not isinstance(grp, dict):
            continue
        grp_name = str(grp.get("name") or grp.get("id") or "default")
        raw_buckets = grp.get("buckets")
        if not isinstance(raw_buckets, list):
            parsed_groups.append(QuotaGroup(name=grp_name, buckets=()))
            continue

        buckets: list[QuotaBucket] = []
        for bkt in raw_buckets:
            if not isinstance(bkt, dict):
                continue
            raw_frac = bkt.get("remaining_fraction", 0.0)
            if isinstance(raw_frac, bool) or not isinstance(raw_frac, (int, float, str)):
                frac = 0.0
            else:
                try:
                    frac = float(raw_frac)
                except ValueError:
                    frac = 0.0
                if not math.isfinite(frac):
                    frac = 0.0
            frac = max(0.0, min(1.0, frac))
            remaining_percent = round(frac * 100.0, 1)
            raw_reset = bkt.get("reset_time")
            reset_time = str(raw_reset) if raw_reset is not None else None
            buckets.append(
                QuotaBucket(
                    bucket_id=str(bkt.get("id") or ""),
                    name=str(bkt.get("name") or ""),
                    window=str(bkt.get("window") or ""),
                    remaining_percent=remaining_percent,
                    reset_time=reset_time,
                )
            )
        parsed_groups.append(QuotaGroup(name=grp_name, buckets=tuple(buckets)))

    return tuple(parsed_groups), raw_mode


async def get_quota_status(
    state_db: StateDB,
    *,
    agy_bin: Sequence[str] = ("agy",),
    timeout_seconds: float = 20.0,
    cache_ttl_seconds: float = 30.0,
) -> QuotaStatus:
    """Fetch ``agy usage --json`` with timeout, SIGTERM-only termination, and TTL caching."""
    cache_key = tuple(agy_bin)
    now = time.monotonic()
    cached_entry = _QUOTA_CACHE.get(cache_key)
    if cached_entry is not None and cache_ttl_seconds > 0 and now < cached_entry.expires_at:
        return QuotaStatus(
            groups=cached_entry.groups,
            telemetry=state_db.get_runner_telemetry(),
            raw_mode=cached_entry.raw_mode,
            cached=True,
        )

    proc = await asyncio.create_subprocess_exec(
        *agy_bin,
        "usage",
        "--json",
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout_seconds,
        )
    except BaseException:
        if proc.returncode is None:
            await asyncio.shield(
                safe_terminate_async(proc, eof_wait_seconds=0.0, term_wait_seconds=3.0)
            )
        raise

    if proc.returncode != 0:
        err_msg = redact(stderr_bytes.decode("utf-8", errors="replace").strip())
        raise RuntimeError(f"agy usage --json failed (exit {proc.returncode}): {err_msg}")

    raw_text = stdout_bytes.decode("utf-8", errors="replace").strip()
    if raw_text:
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            safe_preview = redact(raw_text[:200])
            raise RuntimeError(f"agy usage --json returned invalid JSON: {safe_preview}") from exc
    else:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}

    groups, raw_mode = _parse_quota_payload(payload)
    if cache_ttl_seconds > 0:
        _QUOTA_CACHE[cache_key] = _CachedQuota(
            groups=groups,
            raw_mode=raw_mode,
            expires_at=time.monotonic() + cache_ttl_seconds,
        )

    return QuotaStatus(
        groups=groups,
        telemetry=state_db.get_runner_telemetry(),
        raw_mode=raw_mode,
        cached=False,
    )
