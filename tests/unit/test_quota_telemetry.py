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
    from mcp_agy_link.models import JobRecord, JobStatus

    clear_quota_cache()
    monkeypatch.setenv("FAKE_AGY_USAGE_MODE", "pro")
    monkeypatch.delenv("FAKE_AGY_USAGE_SLEEP_SECONDS", raising=False)

    db = StateDB(tmp_path / "state.db")
    try:
        db.create_job(
            JobRecord(
                job_id="job-run-1",
                conversation_uuid="11111111-2222-4333-8444-555555555555",
                title="Active Refactor",
                pathway="low",
                status=JobStatus.RUNNING,
            )
        )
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
        assert len(status1.telemetry.active_turns) == 1
        assert (
            status1.telemetry.active_turns[0].format_canonical()
            == '"Active Refactor" (UUID: 11111111-2222-4333-8444-555555555555)'
        )
        assert status1.telemetry.queued_count == 0

        # Mutate StateDB while quota cache is still hot -> telemetry refreshes live!
        db.create_job(
            JobRecord(
                job_id="job-q-1",
                conversation_uuid=None,
                title="Queued Task",
                pathway="low",
                status=JobStatus.QUEUED,
            )
        )
        status2 = await get_quota_status(
            db,
            agy_bin=_fake_agy_cmd(),
            timeout_seconds=5.0,
            cache_ttl_seconds=30.0,
        )
        assert status2.cached is True
        assert status2.groups == status1.groups
        assert status2.telemetry.queued_count == 1
    finally:
        db.close()


@pytest.mark.asyncio
async def test_get_quota_status_modes_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = StateDB(tmp_path / "state.db")
    try:
        for mode, expected_buckets in (
            ("free", 1),
            ("workspace", 2),
            ("payg", 0),
            ("gemini_api_key", 0),
        ):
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

        # Hung subprocess must be terminated via SIGTERM & reaped on timeout (zero orphan PID)
        clear_quota_cache()
        pid_file = tmp_path / "slow_quota.pid"
        slow_script = (
            f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(10)"
        )
        with pytest.raises(TimeoutError):
            await get_quota_status(
                db,
                agy_bin=(sys.executable, "-c", slow_script),
                timeout_seconds=0.15,
                cache_ttl_seconds=0.0,
            )
        if pid_file.exists():
            reaped_pid = int(pid_file.read_text(encoding="utf-8").strip())
            assert not Path(f"/proc/{reaped_pid}").exists()

        # Non-zero exit code raises RuntimeError with outbound secret redaction applied
        clear_quota_cache()
        monkeypatch.delenv("FAKE_AGY_USAGE_SLEEP_SECONDS", raising=False)
        fake_tok = "gh" + "p_" + "Q" * 36
        with pytest.raises(RuntimeError) as exc_err:
            await get_quota_status(
                db,
                agy_bin=(
                    sys.executable,
                    "-c",
                    f"import sys; sys.stderr.write('err {fake_tok}'); sys.exit(2)",
                ),
                timeout_seconds=5.0,
                cache_ttl_seconds=0.0,
            )
        assert fake_tok not in str(exc_err.value)
        assert "[REDACTED]" in str(exc_err.value)

        # Invalid non-JSON stdout on exit 0 raises clean redacted RuntimeError
        clear_quota_cache()
        with pytest.raises(RuntimeError, match="invalid JSON") as exc_json:
            await get_quota_status(
                db,
                agy_bin=(sys.executable, "-c", f"print('not-json {fake_tok}')"),
                timeout_seconds=5.0,
                cache_ttl_seconds=0.0,
            )
        assert fake_tok not in str(exc_json.value)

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

        # Task cancellation (CancelledError) must also terminate & reap child PID (stdin=DEVNULL)
        import asyncio as _asyncio

        clear_quota_cache()
        cancel_pid_file = tmp_path / "cancel_quota.pid"
        cancel_script = (
            "import os, sys, time; "
            "assert sys.stdin.read() == ''; "
            f"open({str(cancel_pid_file)!r}, 'w').write(str(os.getpid())); "
            "time.sleep(10)"
        )
        task = _asyncio.create_task(
            get_quota_status(
                db,
                agy_bin=(sys.executable, "-c", cancel_script),
                timeout_seconds=10.0,
                cache_ttl_seconds=0.0,
            )
        )
        for _ in range(50):
            if cancel_pid_file.exists() and cancel_pid_file.read_text(encoding="utf-8").strip():
                break
            await _asyncio.sleep(0.02)
        assert cancel_pid_file.exists()
        cancel_pid = int(cancel_pid_file.read_text(encoding="utf-8").strip())
        task.cancel()
        with pytest.raises(_asyncio.CancelledError):
            await task
        assert not Path(f"/proc/{cancel_pid}").exists()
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
                        {"id": "b2", "name": "B2", "window": "1h", "remaining_fraction": "NaN"},
                        {"id": "b3", "name": "B3", "window": "1h", "remaining_fraction": True},
                        {
                            "id": "b4",
                            "name": "B4",
                            "window": "1h",
                            "remaining_fraction": float("inf"),
                        },
                        {"id": "b5", "name": "B5", "window": "1h", "remaining_fraction": None},
                    ],
                },
            ]
        }
    )
    assert mode == "unknown"
    assert len(groups) == 2
    assert groups[0].buckets == ()
    assert [b.remaining_percent for b in groups[1].buckets] == [0.0, 0.0, 0.0, 0.0, 0.0]
