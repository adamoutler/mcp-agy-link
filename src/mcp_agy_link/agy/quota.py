"""Async ``agy usage --json`` quota telemetry with bounded execution and caching."""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from weakref import WeakKeyDictionary

from mcp_agy_link.agy.overlay import (
    _ALLOWED_LOW_ENV_VARS,
    _sanitize_path_env,
    fake_agy_test_hooks_enabled,
)
from mcp_agy_link.agy.proc_safety import safe_terminate_async
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.models import RunnerTelemetry
from mcp_agy_link.security.redactor import (
    _ANSI_ESCAPE_RE,
    has_ansi_escape,
    redact_unclosed_secrets,
)
from mcp_agy_link.security.spotlight import (
    _SPOOFED_NONCE_COMMENT_RE,
    _SPOOFED_TAG_RE,
    _neutralize_tag,
    _strip_invisibles,
)
from mcp_agy_link.store.state_db import StateDB

_MAX_QUOTA_STDOUT_BYTES = 256 * 1024
_MAX_QUOTA_STDERR_BYTES = 64 * 1024
_MAX_QUOTA_CACHE_ENTRIES = 32
_MAX_QUOTA_STRING_LEN = 256
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_QUOTA_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = WeakKeyDictionary()
_ACTIVE_QUOTA_TEARDOWN_TASKS: set[asyncio.Task[bool]] = set()
logger = get_logger(__name__)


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


def _build_sanitized_quota_env() -> dict[str, str]:
    """Build a minimal allowlisted environment for ``agy usage --json``."""
    allowed = _ALLOWED_LOW_ENV_VARS | {"XDG_CACHE_HOME", "TMPDIR"}
    allow_fake = fake_agy_test_hooks_enabled()
    env = {
        key: val
        for key, val in os.environ.items()
        if key in allowed or (allow_fake and key.startswith("FAKE_AGY_"))
    }
    env["PATH"] = _sanitize_path_env(os.environ.get("PATH"))
    return env


def _safe_quota_str(
    val: object,
    default: str = "",
    *,
    max_len: int = _MAX_QUOTA_STRING_LEN,
) -> str:
    raw = val if isinstance(val, str) else (str(val) if val is not None else default)
    redacted = redact_unclosed_secrets(raw)
    no_ansi = _ANSI_ESCAPE_RE.sub(" ", redacted) if has_ansi_escape(redacted) else redacted
    no_invis = _strip_invisibles(no_ansi)
    no_ctrl = _CTRL_RE.sub(" ", no_invis)
    cleaned = " ".join(no_ctrl.split())
    neutralized = _SPOOFED_TAG_RE.sub(_neutralize_tag, cleaned)
    neutralized = _SPOOFED_NONCE_COMMENT_RE.sub("&lt;!-- nonce=", neutralized)
    return neutralized[:max_len] if neutralized else default


async def _shielded_quota_terminate(proc: asyncio.subprocess.Process) -> bool:
    task = asyncio.create_task(
        safe_terminate_async(proc, eof_wait_seconds=0.0, term_wait_seconds=3.0)
    )
    _ACTIVE_QUOTA_TEARDOWN_TASKS.add(task)
    task.add_done_callback(_ACTIVE_QUOTA_TEARDOWN_TASKS.discard)
    return await asyncio.shield(task)


async def _read_stream_bounded(stream: asyncio.StreamReader | None, max_bytes: int) -> bytes:
    if stream is None:
        return b""
    buf = bytearray()
    while True:
        chunk = await stream.read(16_384)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise ValueError(f"Subprocess output exceeded {max_bytes} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _get_loop_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _QUOTA_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _QUOTA_LOCKS[loop] = lock
    return lock


def _parse_quota_payload(payload: dict[str, object]) -> tuple[tuple[QuotaGroup, ...], str]:
    """Parse ``agy usage --json`` output across all billing/plan modes."""
    command_obj = payload.get("command")
    data_obj = command_obj.get("data") if isinstance(command_obj, dict) else payload.get("data")
    if not isinstance(data_obj, dict):
        data_obj = payload

    raw_mode = _safe_quota_str(data_obj.get("mode") or data_obj.get("plan") or "unknown", "unknown")
    raw_groups = data_obj.get("groups")
    if not isinstance(raw_groups, list):
        return (), raw_mode

    parsed_groups: list[QuotaGroup] = []
    for grp in raw_groups:
        if not isinstance(grp, dict):
            continue
        grp_name = _safe_quota_str(grp.get("name") or grp.get("id") or "default", "default")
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
                except (ValueError, OverflowError):
                    frac = 0.0
                if not math.isfinite(frac):
                    frac = 0.0
            frac = max(0.0, min(1.0, frac))
            remaining_percent = round(frac * 100.0, 1)
            raw_reset = bkt.get("reset_time")
            reset_time = _safe_quota_str(raw_reset) if raw_reset is not None else None
            buckets.append(
                QuotaBucket(
                    bucket_id=_safe_quota_str(bkt.get("id") or ""),
                    name=_safe_quota_str(bkt.get("name") or ""),
                    window=_safe_quota_str(bkt.get("window") or ""),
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
    if (
        not agy_bin
        or not all(isinstance(arg, str) and arg.strip() and "\x00" not in arg for arg in agy_bin)
        or agy_bin[0].startswith("-")
    ):
        raise ValueError("agy_bin must be a non-empty sequence of valid non-empty strings")
    if (
        isinstance(timeout_seconds, bool)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError(f"timeout_seconds must be finite and > 0, got {timeout_seconds!r}")
    if (
        isinstance(cache_ttl_seconds, bool)
        or not math.isfinite(cache_ttl_seconds)
        or cache_ttl_seconds < 0
    ):
        raise ValueError(f"cache_ttl_seconds must be finite and >= 0, got {cache_ttl_seconds!r}")

    cache_key = tuple(agy_bin)
    now = time.monotonic()
    cached_entry = _QUOTA_CACHE.get(cache_key)
    if cached_entry is not None and cache_ttl_seconds > 0 and now < cached_entry.expires_at:
        return QuotaStatus(
            groups=cached_entry.groups,
            telemetry=await asyncio.to_thread(state_db.get_runner_telemetry),
            raw_mode=cached_entry.raw_mode,
            cached=True,
        )

    async with _get_loop_lock():
        now = time.monotonic()
        cached_entry = _QUOTA_CACHE.get(cache_key)
        if cached_entry is not None and cache_ttl_seconds > 0 and now < cached_entry.expires_at:
            return QuotaStatus(
                groups=cached_entry.groups,
                telemetry=await asyncio.to_thread(state_db.get_runner_telemetry),
                raw_mode=cached_entry.raw_mode,
                cached=True,
            )

        home_dir = Path.home()
        safe_cwd = str(home_dir) if home_dir.is_dir() else "/"
        proc = await asyncio.create_subprocess_exec(
            *agy_bin,
            "usage",
            "--json",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_build_sanitized_quota_env(),
            cwd=safe_cwd,
        )
        try:
            stdout_bytes, stderr_bytes, _ = await asyncio.wait_for(
                asyncio.gather(
                    _read_stream_bounded(proc.stdout, _MAX_QUOTA_STDOUT_BYTES),
                    _read_stream_bounded(proc.stderr, _MAX_QUOTA_STDERR_BYTES),
                    proc.wait(),
                ),
                timeout=timeout_seconds,
            )
        except BaseException:
            if proc.returncode is None:
                exited = await _shielded_quota_terminate(proc)
                if not exited:
                    logger.warning("quota.subprocess.orphan_after_sigterm pid=%s", proc.pid)
            raise

        if proc.returncode != 0:
            err_msg = _safe_quota_str(
                stderr_bytes.decode("utf-8", errors="replace"),
                max_len=512,
            )
            raise RuntimeError(f"agy usage --json failed (exit {proc.returncode}): {err_msg}")

        raw_text = stdout_bytes.decode("utf-8", errors="replace").strip()
        if raw_text:
            try:
                payload = json.loads(raw_text)
            except (json.JSONDecodeError, RecursionError) as exc:
                safe_preview = _safe_quota_str(raw_text, max_len=200)
                raise RuntimeError(
                    f"agy usage --json returned invalid JSON: {safe_preview}"
                ) from exc
        else:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}

        groups, raw_mode = _parse_quota_payload(payload)
        if cache_ttl_seconds > 0:
            if len(_QUOTA_CACHE) >= _MAX_QUOTA_CACHE_ENTRIES:
                now_evict = time.monotonic()
                expired_keys = [k for k, v in _QUOTA_CACHE.items() if now_evict >= v.expires_at]
                for k in expired_keys:
                    _QUOTA_CACHE.pop(k, None)
                while len(_QUOTA_CACHE) >= _MAX_QUOTA_CACHE_ENTRIES:
                    oldest_key = next(iter(_QUOTA_CACHE))
                    _QUOTA_CACHE.pop(oldest_key, None)
            _QUOTA_CACHE[cache_key] = _CachedQuota(
                groups=groups,
                raw_mode=raw_mode,
                expires_at=time.monotonic() + cache_ttl_seconds,
            )

        return QuotaStatus(
            groups=groups,
            telemetry=await asyncio.to_thread(state_db.get_runner_telemetry),
            raw_mode=raw_mode,
            cached=False,
        )
