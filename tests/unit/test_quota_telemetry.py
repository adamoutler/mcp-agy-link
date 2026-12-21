"""Unit tests for async ``agy usage --json`` quota telemetry and caching."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from mcp_agy_link.agy.quota import QuotaStatus, clear_quota_cache, get_quota_status
from mcp_agy_link.store.state_db import StateDB


def _fake_agy_cmd() -> tuple[str, ...]:
    cli_path = Path(__file__).resolve().parents[1] / "fake_agy" / "cli.py"
    return (sys.executable, str(cli_path))


@pytest.mark.asyncio
async def test_get_quota_status_pro_and_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_quota_cache()
    monkeypatch.setenv("FAKE_AGY_USAGE_MODE", "pro")
    monkeypatch.delenv("FAKE_AGY_USAGE_SLEEP_SECONDS", raising=False)

    db = StateDB(tmp_path / "state.db")
    try:
        status1 = await get_quota_status(
            db,
            agy_bin=_fake_agy_cmd(),
            timeout_seconds=5.0,
            cache_ttl_seconds=30.0,
        )
        assert isinstance(status1, QuotaStatus)
        assert status1.cached is False
        assert status1.raw_mode == "pro"
        assert len(status1.groups) == 1
        assert len(status1.groups[0].buckets) == 4
        assert status1.groups[0].buckets[0].remaining_percent == 100.0
        assert status1.groups[0].buckets[0].reset_time is None
        assert status1.groups[0].buckets[1].remaining_percent == 82.5

        status2 = await get_quota_status(
            db,
            agy_bin=_fake_agy_cmd(),
            timeout_seconds=5.0,
            cache_ttl_seconds=30.0,
        )
        assert status2.cached is True
        assert status2.groups == status1.groups
    finally:
        db.close()


@pytest.mark.asyncio
async def test_get_quota_status_modes_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = StateDB(tmp_path / "state.db")
    try:
        for mode, expected_buckets in (("free", 1), ("payg", 0), ("gemini_api_key", 0)):
            clear_quota_cache()
            monkeypatch.setenv("FAKE_AGY_USAGE_MODE", mode)
            status = await get_quota_status(
                db,
                agy_bin=_fake_agy_cmd(),
                timeout_seconds=5.0,
                cache_ttl_seconds=0.0,
            )
            assert status.raw_mode == mode
            total = sum(len(g.buckets) for g in status.groups)
            assert total == expected_buckets

        # Hung subprocess must be killed & reaped on timeout
        clear_quota_cache()
        monkeypatch.setenv("FAKE_AGY_USAGE_SLEEP_SECONDS", "5")
        with pytest.raises(TimeoutError):
            await get_quota_status(
                db,
                agy_bin=_fake_agy_cmd(),
                timeout_seconds=0.1,
                cache_ttl_seconds=0.0,
            )

        # Non-zero exit code raises RuntimeError
        clear_quota_cache()
        monkeypatch.delenv("FAKE_AGY_USAGE_SLEEP_SECONDS", raising=False)
        with pytest.raises(RuntimeError):
            await get_quota_status(
                db,
                agy_bin=(sys.executable, "-c", "import sys; sys.exit(2)"),
                timeout_seconds=5.0,
                cache_ttl_seconds=0.0,
            )

        # Non-dict JSON stdout and empty stdout
        clear_quota_cache()
        status_list = await get_quota_status(
            db,
            agy_bin=(sys.executable, "-c", "print('[]')"),
            timeout_seconds=5.0,
            cache_ttl_seconds=0.0,
        )
        assert status_list.groups == ()
        assert status_list.raw_mode == "unknown"

        clear_quota_cache()
        status_empty = await get_quota_status(
            db,
            agy_bin=(sys.executable, "-c", "pass"),
            timeout_seconds=5.0,
            cache_ttl_seconds=0.0,
        )
        assert status_empty.groups == ()
    finally:
        db.close()


def test_parse_quota_payload_malformed_entries() -> None:
    from mcp_agy_link.agy.quota import _parse_quota_payload

    groups, mode = _parse_quota_payload(
        {
            "groups": [
                "not-a-dict",
                {"name": "NoBuckets", "buckets": "bad"},
                {
                    "name": "Mixed",
                    "buckets": [
                        "not-a-dict",
                        {"id": "b1", "name": "B1", "window": "1h", "remaining_fraction": "bad"},
                    ],
                },
            ]
        }
    )
    assert mode == "unknown"
    assert len(groups) == 2
    assert groups[0].buckets == ()
    assert groups[1].buckets[0].remaining_percent == 0.0
