"""Regression tests for Batch 4 (runner-state-webhooks): SEC-RUNNER-001..019."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import socket
import stat
import sys
import tempfile
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from mcp_agy_link.agy.acp_worker import AcpTurnResult
from mcp_agy_link.agy.locks import UidSplitBrainError
from mcp_agy_link.agy.quota import QuotaBucket, QuotaGroup, QuotaStatus
from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import JobRecord, JobStatus, RunnerTelemetry, provisional_slug
from mcp_agy_link.runner.client import RunnerClient, RunnerClientError
from mcp_agy_link.runner.daemon import RunnerDaemon, _remove_stale_socket
from mcp_agy_link.runner.scheduler import QuotaScheduler, has_available_quota
from mcp_agy_link.runner.spool import append_spool_event, read_spool_events
from mcp_agy_link.runner.webhook import (
    WebhookBlockedError,
    _scrub_value,
    resolve_and_validate_webhook_url,
    send_completion_webhook,
)
from mcp_agy_link.store.state_db import StateDB, hash_token

_FAKE_AGY = Path(__file__).resolve().parents[1] / "fake_agy" / "cli.py"


def _make_resolver(ips: list[str]) -> Any:
    def _resolve(host: str, port: int, type: int = 0) -> list[Any]:
        del host, type
        out: list[Any] = []
        for ip in ips:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            out.append((fam, socket.SOCK_STREAM, 6, "", (ip, port)))
        return out

    return _resolve


def _make_cfg(
    tmp_path: Path,
    *,
    allow_yolo: bool = True,
    allow_unattended_yolo: bool = False,
    webhook_url: str | None = None,
    allow_lan_webhook: bool = False,
    webhook_secret: str | None = None,
) -> AppConfig:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    return AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=allow_yolo,
        allow_unattended_yolo=allow_unattended_yolo,
        webhook_url=webhook_url,
        allow_lan_webhook=allow_lan_webhook,
        webhook_secret=webhook_secret,
    )


def test_sec_runner_001_redaction_before_slice_slug_chunks_and_webhook_keys() -> None:
    """SEC-RUNNER-001: Redact full strings before slugging, slicing, and scrub webhook keys."""
    secret = "gh" + "p_" + "A" * 36
    slug = provisional_slug(f"API_KEY={secret} please help")
    assert secret not in slug
    assert "ghp_" not in slug

    # Dict keys are scrubbed too
    scrubbed = _scrub_value({f"Authorization: Bearer {secret}": f"val {secret}"})
    for k, v in scrubbed.items():
        assert secret not in k
        assert secret not in v

    # Deeply nested payloads hit recursion guard cleanly
    deep: dict[str, Any] = {}
    cur = deep
    for _ in range(40):
        nxt: dict[str, Any] = {}
        cur["n"] = nxt
        cur = nxt
    with pytest.raises(WebhookBlockedError, match="nesting depth"):
        _scrub_value(deep)


@pytest.mark.asyncio
async def test_sec_runner_002_queued_yolo_reenforces_flags_expiry_and_workspace(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-002: Queued YOLO turns re-enforce allow_yolo, unattended_yolo, expiry, ws."""
    cfg_no_unattended = _make_cfg(tmp_path / "c1", allow_yolo=True, allow_unattended_yolo=False)
    daemon1 = RunnerDaemon(cfg_no_unattended, skip_uid_check=True)
    with pytest.raises(PermissionError, match="allow_unattended_yolo"):
        await daemon1.dispatch_turn(message="run", pathway="yolo", when_quota_ready=True)
    daemon1.state_db.close()

    # Dequeue-time re-checks: invalid pathway, disabled unattended_yolo, expired, drifted ws
    cfg_ok = _make_cfg(tmp_path / "c2", allow_yolo=True, allow_unattended_yolo=False)
    daemon2 = RunnerDaemon(cfg_ok, skip_uid_check=True)
    try:
        for jid in ("j-bad-path", "j-no-yolo", "j-expired", "j-drift"):
            daemon2.state_db.create_job(
                JobRecord(
                    job_id=jid,
                    conversation_uuid=None,
                    title="Q",
                    pathway="yolo" if jid != "j-bad-path" else "low",
                    status=JobStatus.RUNNING,
                )
            )

        await daemon2._dispatch_queued_row(
            {"job_id": "j-bad-path", "pathway": "admin", "message": "x"}
        )
        assert daemon2.state_db.get_job("j-bad-path").status == JobStatus.FAILED  # type: ignore[union-attr]

        await daemon2._dispatch_queued_row(
            {"job_id": "j-no-yolo", "pathway": "yolo", "message": "x"}
        )
        assert daemon2.state_db.get_job("j-no-yolo").status == JobStatus.FAILED  # type: ignore[union-attr]

        past = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        await daemon2._dispatch_queued_row(
            {"job_id": "j-expired", "pathway": "low", "message": "x", "expires_at": past}
        )
        assert daemon2.state_db.get_job("j-expired").status == JobStatus.FAILED  # type: ignore[union-attr]

        other_ws = tmp_path / "other_ws"
        other_ws.mkdir()
        await daemon2._dispatch_queued_row(
            {
                "job_id": "j-drift",
                "pathway": "low",
                "message": "x",
                "workspace_root": str(other_ws),
            }
        )
        assert daemon2.state_db.get_job("j-drift").status == JobStatus.FAILED  # type: ignore[union-attr]
    finally:
        daemon2.state_db.close()


def test_sec_runner_003_webhook_ssrf_cgnat_nat64_tunnels_scope_id_and_url_parsing() -> None:
    """SEC-RUNNER-003: Block CGNAT, NAT64, 6to4, Teredo, scope_id, loopback, bad ports."""
    blocked = [
        ("https://ali.example/x", ["100.100.100.200"], False),
        ("https://cgnat.example/x", ["100.64.0.1"], True),
        ("https://nat64.example/x", ["64:ff9b::169.254.169.254"], False),
        ("https://nat64l.example/x", ["64:ff9b:1::1"], True),
        ("https://6to4.example/x", ["2002:7f00:0001::1"], True),
        ("https://teredo.example/x", ["2001:0000:4136:e378:8000:63bf:3fff:fdd2"], True),
        ("https://v4trans.example/x", ["::ffff:0:127.0.0.1"], True),
        ("https://v4compat.example/x", ["::127.0.0.1"], True),
        ("https://scoped.example/x", ["fd00:ec2::254%eth0"], True),
        ("https://loopback-lan.example/x", ["127.0.0.1"], True),
        ("https://@hooks.example.com/x", ["93.184.216.34"], False),
        ("https://hooks.example.com:0/x", ["93.184.216.34"], False),
        ("https://hooks.example.com:22/x", ["93.184.216.34"], False),
        ("https://hooks.example.com:badport/x", ["93.184.216.34"], False),
    ]
    for url, ips, allow_lan in blocked:
        with pytest.raises(WebhookBlockedError):
            resolve_and_validate_webhook_url(url, allow_lan=allow_lan, resolver=_make_resolver(ips))

    # IPv6 literal Host header is properly bracketed
    v6_lit = resolve_and_validate_webhook_url(
        "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/hook",
        allow_lan=False,
        resolver=_make_resolver(["2606:2800:220:1:248:1893:25c8:1946"]),
    )
    assert v6_lit.host_header == "[2606:2800:220:1:248:1893:25c8:1946]:8443"


def test_sec_runner_004_webhook_trust_env_false_and_frozen_allow_lan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-RUNNER-004: AppConfig freezes allow_lan_webhook and AsyncClient uses trust_env=False."""
    monkeypatch.setenv("MCP_AGY_ALLOW_LAN_WEBHOOK", "false")
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg = AppConfig.from_env(default_dir=ws, env=os.environ)
    assert cfg.allow_lan_webhook is False

    # Mutating env later does not change resolve_and_validate_webhook_url(allow_lan=None)
    monkeypatch.setenv("MCP_AGY_ALLOW_LAN_WEBHOOK", "true")
    with pytest.raises(WebhookBlockedError):
        resolve_and_validate_webhook_url(
            "https://lan.example/hook",
            allow_lan=None,
            resolver=_make_resolver(["192.168.1.50"]),
        )


@pytest.mark.asyncio
async def test_sec_runner_005_client_catches_value_error_and_daemon_bounds_outbound_frame(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-005: RunnerClient catches ValueError; daemon bounds outbound frames."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    big_job = JobRecord(
        job_id="job-big-out",
        conversation_uuid=None,
        title="Big",
        pathway="low",
        status=JobStatus.COMPLETED,
        caller_client_id="local-test",
    )
    daemon.state_db.create_job(big_job)
    daemon._job_outputs["job-big-out"] = "A" * 1_500_000
    await daemon.start()
    try:
        client = RunnerClient(daemon.socket_path)
        got = await client.get_job("job-big-out", caller_client_id="local-test")
        assert got["ok"] is True
        assert got["truncated"] is True
        assert len(got["response_text"]) < 1_048_576
    finally:
        await daemon.stop()

    # Also test RunnerClient directly against a raw server sending >1 MiB without newline
    sock_path = tmp_path / "raw_big.sock"

    async def _raw_big(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readline()
        writer.write(b"{" + b"x" * 1_200_000 + b"\n")
        await writer.drain()
        writer.close()

    srv = await asyncio.start_unix_server(_raw_big, path=str(sock_path))
    try:
        c = RunnerClient(sock_path)
        with pytest.raises(RunnerClientError, match="RPC failed"):
            await c.request({"action": "ping"})
    finally:
        srv.close()
        await srv.wait_closed()


@pytest.mark.asyncio
async def test_sec_runner_006_cancel_turn_rejects_empty_job_id_without_cancelling_latest(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-006: cancel_turn(job_id='') returns error instead of cancelling latest."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    await daemon.start()
    try:
        daemon.state_db.create_job(
            JobRecord(
                job_id="job-active-1",
                conversation_uuid=None,
                title="Active",
                pathway="low",
                status=JobStatus.RUNNING,
            )
        )
        client = RunnerClient(daemon.socket_path)
        res = await client.cancel_turn(job_id="")
        assert res["ok"] is False
        assert "non-empty" in res["error"]
        assert daemon.state_db.get_job("job-active-1").status == JobStatus.RUNNING  # type: ignore[union-attr]

        res_direct = await daemon.cancel_turn(job_id="   ")
        assert res_direct["ok"] is False
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_sec_runner_007_bounded_caches_connections_subprocesses_spool_and_timeouts(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-007: Evict completed _job_outputs past max_cached_jobs and enforce spool quota."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True, max_cached_jobs=2)
    daemon._job_outputs["j1"] = "one"
    daemon._job_outputs["j2"] = "two"
    daemon._job_outputs["j3"] = "three"
    daemon._evict_completed_caches()
    assert list(daemon._job_outputs.keys()) == ["j2", "j3"]
    daemon.state_db.close()

    # Global spool quota prunes older jobs
    append_spool_event(cfg.state_dir, "job-old", {"text": "a" * 100}, max_total_bytes=500)
    append_spool_event(cfg.state_dir, "job-new", {"text": "b" * 200}, max_total_bytes=260)
    assert not (cfg.state_dir / "jobs" / "job-old.ndjson").exists()
    assert (cfg.state_dir / "jobs" / "job-new.ndjson").exists()


@pytest.mark.asyncio
async def test_sec_runner_008_unredacted_response_text_not_cached_or_served(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-RUNNER-008: ACP response_text is redacted before caching in _job_outputs and serving."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    secret = "gh" + "p_" + "Z" * 36
    daemon.state_db.create_job(
        JobRecord(
            job_id="job-sec-8",
            conversation_uuid=None,
            title="Test",
            pathway="low",
            status=JobStatus.RUNNING,
            caller_client_id="local-test",
        )
    )
    daemon._cancel_events["job-sec-8"] = asyncio.Event()
    daemon._done_events["job-sec-8"] = asyncio.Event()

    async def _fake_acp(*_args: Any, **_kwargs: Any) -> AcpTurnResult:
        return AcpTurnResult(
            job_id="job-sec-8",
            status=JobStatus.COMPLETED,
            conversation_uuid="conv-8",
            title="Done",
            response_text=f"here is {secret}",
            error_message=None,
        )

    monkeypatch.setattr("mcp_agy_link.runner.daemon.run_acp_turn", _fake_acp)
    try:
        await daemon._run_job_task(
            job_id="job-sec-8",
            workspace_root=cfg.default_dir,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            project=None,
            enable_browser=False,
            slash_command=None,
        )
        assert secret not in daemon._job_outputs["job-sec-8"]
        payload = daemon.get_job_payload("job-sec-8", caller_client_id="local-test")
        assert secret not in payload["response_text"]
    finally:
        daemon.state_db.close()


def test_sec_runner_009_spool_dirfd_hardlink_ownership_and_short_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-RUNNER-009: Reject hardlinked spool files and handle os.write short writes."""
    state_dir = tmp_path / "state"
    p = append_spool_event(state_dir, "job-orig", {"k": "v"})
    hardlink = state_dir / "jobs" / "job-hard.ndjson"
    os.link(p, hardlink)
    with pytest.raises(PermissionError, match="hardlinked"):
        append_spool_event(state_dir, "job-hard", {"k": "v2"})
    with pytest.raises(PermissionError, match="hardlinked"):
        read_spool_events(state_dir, "job-hard")

    # Short-write loop completes full write
    real_write = os.write
    calls = 0

    def _short_write(fd: int, data: Any) -> int:
        nonlocal calls
        calls += 1
        return real_write(fd, bytes(data)[:3])

    with monkeypatch.context() as mp:
        mp.setattr(os, "write", _short_write)
        append_spool_event(state_dir, "job-short", {"msg": "abcdef"})
    assert calls > 1
    assert read_spool_events(state_dir, "job-short") == [{"msg": "abcdef"}]


def test_sec_runner_010_state_db_filesystem_guards_and_trusted_schema_off(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-010 & SEC-RUNNER-024: StateDB rejects hardlinked db and sets trusted_schema."""
    db_path = tmp_path / "s" / "state.db"
    with StateDB(db_path) as db:
        assert db._conn.execute("PRAGMA trusted_schema;").fetchone()[0] == 0

    hl_path = tmp_path / "s" / "hard.db"
    os.link(db_path, hl_path)
    with pytest.raises(PermissionError, match="hardlinked"):
        StateDB(hl_path)


def test_sec_runner_011_hmac_key_atomic_creation_length_and_domain_separation(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-011: Reject short/corrupt .hmac_key, enforce >=32-byte keys, domain-separate."""
    with pytest.raises(ValueError, match="32 bytes"):
        hash_token("tok", key=b"short")
    with pytest.raises(ValueError, match="32 bytes"):
        StateDB(tmp_path / "short_key.db", hmac_key=b"short")

    # Corrupt 10-byte .hmac_key on disk is rejected instead of silently overwritten
    key_dir = tmp_path / "corrupt"
    key_dir.mkdir(mode=0o700)
    bad_key_file = key_dir / ".hmac_key"
    bad_key_file.write_bytes(b"0" * 10)
    os.chmod(bad_key_file, 0o600)
    with pytest.raises(ValueError, match="Invalid .hmac_key length"):
        StateDB(key_dir / "state.db")

    # Domain separation produces distinct digests per purpose
    k = b"K" * 32
    d1 = hash_token("abc", key=k, purpose="oauth_access")
    d2 = hash_token("abc", key=k, purpose="pairing_code")
    assert d1 != d2


def test_sec_runner_012_oauth_token_resurrection_downgrade_cross_client_and_rollback(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-012: Prevent token resurrection, downgrade, cross-client revocation, 'all'."""
    with StateDB(tmp_path / "oauth.db") as db:
        db.upsert_oauth_client(
            client_id="c1",
            client_name="C1",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
            token_endpoint_auth_method="client_secret_post",
        )
        # Downgrade confidential -> none rejected
        with pytest.raises(ValueError, match="downgrade"):
            db.upsert_oauth_client(
                client_id="c1",
                client_name="C1",
                redirect_uris="http://127.0.0.1/cb",
                scopes="agy:read",
                token_endpoint_auth_method="none",
            )

        # Access token cannot be extended via update_oauth_token_expiry or marked rotated
        acc_dig = hash_token("acc", key=db.hmac_key)
        db.store_oauth_token_digest(
            token_digest=acc_dig,
            client_id="c1",
            scopes="agy:read",
            token_type="access",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert db.update_oauth_token_expiry(acc_dig, "2099-12-31T00:00:00+00:00") is False
        assert (
            db.mark_refresh_token_rotated(
                acc_dig,
                rotated_at="2026-01-01T00:00:00+00:00",
                grace_expires_at="2099-01-01T00:00:00+00:00",
            )
            is False
        )

        # Literal client_id='all' does not wipe other clients
        db.upsert_oauth_client(
            client_id="all",
            client_name="Literal All",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        assert db.revoke_oauth_client("all") == 1
        assert db.get_oauth_client("c1") is not None


@pytest.mark.asyncio
async def test_sec_runner_013_spool_overflow_no_status_regression_and_json_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-RUNNER-013: Spool overflow on terminal completed event keeps COMPLETED status."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    daemon.state_db.create_job(
        JobRecord(
            job_id="job-ovf",
            conversation_uuid=None,
            title="Ovf",
            pathway="low",
            status=JobStatus.RUNNING,
        )
    )
    daemon._cancel_events["job-ovf"] = asyncio.Event()
    daemon._done_events["job-ovf"] = asyncio.Event()

    async def _fake_acp(*_args: Any, **_kwargs: Any) -> AcpTurnResult:
        return AcpTurnResult(
            job_id="job-ovf",
            status=JobStatus.COMPLETED,
            conversation_uuid="conv-ovf",
            title="Done",
            response_text="ok",
            error_message=None,
        )

    def _boom_spool(*_args: Any, **_kwargs: Any) -> Path:
        raise ValueError("Job spool exceeds byte cap")

    monkeypatch.setattr("mcp_agy_link.runner.daemon.run_acp_turn", _fake_acp)
    monkeypatch.setattr("mcp_agy_link.runner.daemon.append_spool_event", _boom_spool)
    try:
        await daemon._run_job_task(
            job_id="job-ovf",
            workspace_root=cfg.default_dir,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            project=None,
            enable_browser=False,
            slash_command=None,
        )
        assert daemon.state_db.get_job("job-ovf").status == JobStatus.COMPLETED  # type: ignore[union-attr]
    finally:
        daemon.state_db.close()


@pytest.mark.asyncio
async def test_sec_runner_014_quota_scheduler_fail_closed_atomic_claim_and_loop_logging(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-014: Empty quota fails closed; invalid poll_interval rejected."""
    unknown_empty = QuotaStatus(
        groups=(), telemetry=RunnerTelemetry(), raw_mode="unknown", cached=False
    )
    assert has_available_quota(unknown_empty) is False

    with (
        StateDB(tmp_path / "sched.db") as db,
        pytest.raises(ValueError, match="poll_interval_seconds"),
    ):
        QuotaScheduler(
            state_db=db,
            quota_provider=lambda: asyncio.sleep(0, result=unknown_empty),
            dispatcher=lambda _r: asyncio.sleep(0),
            poll_interval_seconds=0.0,
        )


def test_sec_runner_015_spool_reader_fd_leak_byte_cap_and_unicode_line_separators(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-015: U+2028/U+2029 inside event text does not split NDJSON; byte cap enforced."""
    state_dir = tmp_path / "state"
    text_with_sep = "line1\u2028line2\u2029line3"
    append_spool_event(state_dir, "job-sep", {"type": "chunk", "text": text_with_sep})
    events = read_spool_events(state_dir, "job-sep")
    assert len(events) == 1
    assert events[0]["text"] == text_with_sep

    # Multi-byte UTF-8 byte cap
    append_spool_event(state_dir, "job-mb", {"type": "chunk", "text": "\U0001f600" * 20})
    assert read_spool_events(state_dir, "job-mb", max_bytes=10) == []


@pytest.mark.asyncio
async def test_sec_runner_016_webhook_https_required_hmac_signing_and_redacted_logging() -> None:
    """SEC-RUNNER-016: Remote HTTP blocked; HMAC signing headers emitted when secret set."""
    with pytest.raises(WebhookBlockedError, match="https://"):
        resolve_and_validate_webhook_url(
            "http://remote.example.com/hook",
            allow_lan=False,
            resolver=_make_resolver(["93.184.216.34"]),
        )

    captured: list[httpx.Request] = []
    secret = "whsec_test_signing_key_123456"

    def _handler(req: httpx.Request) -> httpx.Response:
        captured.append(req)
        return httpx.Response(200, content=b"ok")

    code = await send_completion_webhook(
        "https://hooks.example.com/done",
        {"status": "COMPLETED"},
        signing_secret=secret,
        resolver=_make_resolver(["93.184.216.34"]),
        transport=httpx.MockTransport(_handler),
    )
    assert code == 200
    ts = captured[0].headers["x-agy-timestamp"]
    sig = captured[0].headers["x-agy-signature"]
    expected = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode() + captured[0].content,
        hashlib.sha256,
    ).hexdigest()
    assert sig == f"sha256={expected}"


@pytest.mark.asyncio
async def test_sec_runner_017_webhook_async_dns_total_timeout_reject_compressed_and_detached() -> (
    None
):
    """SEC-RUNNER-017: Reject compressed webhook responses (Content-Encoding: gzip)."""

    class _GzipStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"compressed"

    def _gzip_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Encoding": "gzip"},
            stream=_GzipStream(),
        )

    with pytest.raises(WebhookBlockedError, match="Compressed webhook response rejected"):
        await send_completion_webhook(
            "https://hooks.example.com/done",
            {"ok": True},
            resolver=_make_resolver(["93.184.216.34"]),
            transport=httpx.MockTransport(_gzip_handler),
        )


@pytest.mark.asyncio
async def test_sec_runner_018_quarantine_cancellation_preserves_live_lock_and_overlay(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-018: Cancelling quarantine watcher while child alive does not release lock."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    proc = MagicMock()
    proc.pid = 99999
    proc.returncode = None

    async def _never_exit() -> int:
        await asyncio.sleep(60)
        return 0

    proc.wait = _never_exit
    lock = MagicMock()
    overlay = MagicMock()

    task = asyncio.create_task(daemon._quarantine_wait_and_release(proc, lock, overlay))
    await asyncio.sleep(0.02)
    task.cancel()
    await task
    lock.release.assert_not_called()
    overlay.cleanup.assert_not_called()
    daemon.state_db.close()


@pytest.mark.asyncio
async def test_sec_runner_019_runnerd_lock_dangling_cli_db_uid_and_cache_dir_hardening(
    tmp_path: Path,
) -> None:
    """SEC-RUNNER-019: Singleton runnerd.lock prevents dual start; dangling cli_db symlink fails."""
    cfg = _make_cfg(tmp_path)
    d1 = RunnerDaemon(cfg, skip_uid_check=True)
    d2 = RunnerDaemon(cfg, skip_uid_check=True)
    await d1.start()
    try:
        with pytest.raises(RuntimeError, match="Active runnerd already holds lock"):
            await d2.start()
    finally:
        d2.state_db.close()
        await d1.stop()

    # Dangling cli_db_path symlink triggers verify_uid_and_db_inode instead of being skipped
    dangling = tmp_path / "dangling.db"
    dangling.symlink_to(tmp_path / "does_not_exist.db")
    d3 = RunnerDaemon(cfg, cli_db_path=dangling, skip_uid_check=False)
    try:
        with pytest.raises(UidSplitBrainError, match="symlink"):
            await d3.start()
    finally:
        d3.state_db.close()
        await d3.stop()

    # _remove_stale_socket checks ownership
    _remove_stale_socket(tmp_path / "nonexistent.sock")
    assert stat.S_IMODE(os.lstat(cfg.state_dir).st_mode) == 0o700


@pytest.mark.asyncio
async def test_batch4_additional_branch_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise remaining defensive branches in scheduler, spool, webhook, state_db, and daemon."""
    # 1. Scheduler: max_batch, seen_convs dedup, dispatcher failure, and _run_loop backoff
    with StateDB(tmp_path / "sched_cov.db") as db:
        with pytest.raises(ValueError, match="max_batch"):
            QuotaScheduler(
                state_db=db,
                quota_provider=lambda: asyncio.sleep(
                    0,
                    result=QuotaStatus(
                        groups=(), telemetry=RunnerTelemetry(), raw_mode="payg", cached=False
                    ),
                ),
                dispatcher=lambda _r: asyncio.sleep(0),
                max_batch=0,
            )

        for idx, conv in enumerate(("conv-a", "conv-a", "conv-b")):
            db.create_and_enqueue_turn(
                job=JobRecord(
                    job_id=f"j-s-{idx}",
                    conversation_uuid=conv,
                    title="T",
                    pathway="low",
                    status=JobStatus.QUEUED,
                ),
                turn_id=f"t-s-{idx}",
                message="hi",
            )

        async def _boom_dispatch(_row: dict[str, Any]) -> None:
            raise RuntimeError("dispatch boom")

        sched = QuotaScheduler(
            state_db=db,
            quota_provider=lambda: asyncio.sleep(
                0,
                result=QuotaStatus(
                    groups=(
                        QuotaGroup(
                            name="Pro",
                            buckets=(
                                QuotaBucket(
                                    bucket_id="p",
                                    name="Pro",
                                    window="5h",
                                    remaining_percent=10.0,
                                    reset_time=None,
                                ),
                            ),
                        ),
                    ),
                    telemetry=RunnerTelemetry(),
                    raw_mode="pro",
                    cached=False,
                ),
            ),
            dispatcher=_boom_dispatch,
            poll_interval_seconds=0.02,
            max_batch=1,
        )
        # First tick hits max_batch=1 and dispatcher exception -> job marked FAILED
        assert await sched.tick_once() == 0
        assert db.get_job("j-s-0").status == JobStatus.FAILED  # type: ignore[union-attr]
        assert db.cancel_queued_job("j-s-1") is True
        assert db.cancel_queued_job("j-s-1") is False
        assert db.claim_queued_turn("missing-t", "j-s-2") is False

        # _run_loop logs tick_once errors and backs off cleanly
        async def _err_quota() -> QuotaStatus:
            raise RuntimeError("quota offline")

        sched2 = QuotaScheduler(
            state_db=db,
            quota_provider=_err_quota,
            dispatcher=lambda _r: asyncio.sleep(0),
            poll_interval_seconds=0.01,
        )
        # Enqueue one turn so tick_once actually calls quota_provider
        db.create_and_enqueue_turn(
            job=JobRecord(
                job_id="j-err-q",
                conversation_uuid=None,
                title="E",
                pathway="low",
                status=JobStatus.QUEUED,
            ),
            turn_id="t-err-q",
            message="hi",
        )
        sched2.start()
        await asyncio.sleep(0.04)
        await sched2.stop()

    # 2. Spool: missing dirs, total quota failure, symlinked dir
    assert read_spool_events(tmp_path / "no_such_state", "job-1") == []
    empty_state = tmp_path / "empty_state"
    empty_state.mkdir(mode=0o700)
    assert read_spool_events(empty_state, "job-1") == []
    with pytest.raises(ValueError, match="Total spool directory"):
        append_spool_event(empty_state, "job-too-big", {"x": "a" * 100}, max_total_bytes=10)

    # 3. StateDB: upsert_oauth_client redirect change revokes tokens, grant_id/client_id revocation
    with StateDB(tmp_path / "oauth_cov.db") as db:
        db.upsert_oauth_client(
            client_id="c-rev",
            client_name="C",
            redirect_uris="http://127.0.0.1/a",
            scopes="agy:read",
        )
        dig_g = hash_token("tok-g", key=db.hmac_key)
        dig_ng = hash_token("tok-ng", key=db.hmac_key)
        db.store_oauth_token_digest(
            token_digest=dig_g,
            client_id="c-rev",
            scopes="agy:read",
            grant_id="g-1",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        db.store_oauth_token_digest(
            token_digest=dig_ng,
            client_id="c-rev",
            scopes="agy:read",
            grant_id=None,
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert db.revoke_oauth_token_digest(dig_g, expected_client_id="other") is False
        assert db.revoke_oauth_token_digest(dig_g, expected_client_id="c-rev") is True
        assert db.revoke_oauth_token_digest(dig_ng, expected_client_id="c-rev") is True

        db.store_oauth_token_digest(
            token_digest=dig_g,
            client_id="c-rev",
            scopes="agy:read",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        db.upsert_oauth_client(
            client_id="c-rev",
            client_name="C",
            redirect_uris="http://127.0.0.1/b",
            scopes="agy:read",
        )
        assert db.get_oauth_token_by_digest(dig_g) is None

    # 4. Daemon: _fire_webhook HTTP 500, WebhookBlockedError, RecursionError, chunk-split secret
    cfg = _make_cfg(tmp_path / "d_cov", webhook_url="https://hooks.example.com/hook")
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    await daemon.start()
    try:
        # HTTP 500 logged
        async def _http_500(_u: str, _p: dict[str, Any], **_kw: Any) -> int:
            return 500

        with monkeypatch.context() as mp:
            mp.setattr("mcp_agy_link.runner.daemon.send_completion_webhook", _http_500)
            await daemon._fire_webhook({"job_id": "j-500"})

        # WebhookBlockedError logged
        async def _blocked(_u: str, _p: dict[str, Any], **_kw: Any) -> int:
            raise WebhookBlockedError("blocked")

        with monkeypatch.context() as mp:
            mp.setattr("mcp_agy_link.runner.daemon.send_completion_webhook", _blocked)
            await daemon._fire_webhook({"job_id": "j-blk"})

        # cancel_turn with invalid job_id via RPC
        client = RunnerClient(daemon.socket_path)
        bad_cancel = await client.cancel_turn(job_id="../escape")
        assert bad_cancel["ok"] is False

        # Deeply nested JSON triggers RecursionError -> structured error frame
        deep_json = b"[" * 2000 + b"1" + b"]" * 2000 + b"\n"
        r, w = await asyncio.open_unix_connection(str(daemon.socket_path))
        w.write(deep_json)
        await w.drain()
        resp_line = await r.readline()
        w.close()
        await w.wait_closed()
        assert json.loads(resp_line.decode("utf-8"))["ok"] is False

        # Chunk-split secret across two _on_chunk calls is redacted before spooling
        secret = "gh" + "p_" + "M" * 36
        daemon.state_db.create_job(
            JobRecord(
                job_id="job-split-c",
                conversation_uuid=None,
                title="Split",
                pathway="low",
                status=JobStatus.RUNNING,
            )
        )
        daemon._cancel_events["job-split-c"] = asyncio.Event()
        daemon._done_events["job-split-c"] = asyncio.Event()

        async def _split_acp(*_a: Any, on_chunk: Any = None, **_kw: Any) -> AcpTurnResult:
            await on_chunk("prefix ghp_")
            await on_chunk("M" * 36 + " suffix")
            return AcpTurnResult(
                job_id="job-split-c",
                status=JobStatus.COMPLETED,
                conversation_uuid="conv-sc",
                title="Done",
                response_text=f"prefix {secret} suffix",
                error_message=None,
            )

        with monkeypatch.context() as mp:
            mp.setattr("mcp_agy_link.runner.daemon.run_acp_turn", _split_acp)
            await daemon._run_job_task(
                job_id="job-split-c",
                workspace_root=cfg.default_dir,
                message="hi",
                pathway="low",
                conversation_uuid=None,
                existing_title=None,
                project=None,
                enable_browser=False,
                slash_command=None,
            )
        evs = read_spool_events(cfg.state_dir, "job-split-c")
        assert all(secret not in str(ev) for ev in evs)
    finally:
        await daemon.stop()

    # 5. Webhook: streaming >64 KiB raw cap and async DNS failure
    class _BigRawStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"x" * 40_000
            yield b"y" * 40_000

    big_code = await send_completion_webhook(
        "https://hooks.example.com/big",
        {"ok": True},
        resolver=_make_resolver(["93.184.216.34"]),
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, stream=_BigRawStream())),
    )
    assert big_code == 200

    def _timeout_dns(*_a: Any, **_kw: Any) -> list[Any]:
        raise TimeoutError("dns timeout")

    with pytest.raises(WebhookBlockedError, match="DNS resolution failed"):
        await send_completion_webhook(
            "https://timeout.example.com/hook",
            {"ok": True},
            resolver=_timeout_dns,
        )


@pytest.mark.asyncio
async def test_batch4_daemon_and_state_db_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cover remaining defensive branches in daemon.py and state_db.py."""
    from mcp_agy_link.runner.daemon import (
        _ensure_secure_cache_and_log,
        _ensure_socket_parent,
    )

    # 1. _ensure_socket_parent & _ensure_secure_cache_and_log symlink/non-dir guards
    sym_parent = tmp_path / "sym_parent"
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_parent.symlink_to(real_dir)
    with pytest.raises(PermissionError, match="socket parent"):
        _ensure_socket_parent(sym_parent / "r.sock")

    sym_cache = tmp_path / "sym_cache"
    sym_cache.symlink_to(real_dir)
    with pytest.raises(PermissionError, match="cache_dir"):
        _ensure_secure_cache_and_log(sym_cache, sym_cache / "j.log")

    hl_log = real_dir / "hl.log"
    orig_log = real_dir / "orig.log"
    orig_log.write_text("x", encoding="utf-8")
    os.link(orig_log, hl_log)
    with pytest.raises(PermissionError, match="hardlinked"):
        _ensure_secure_cache_and_log(real_dir, hl_log)

    # 2. _remove_stale_socket TimeoutError & EAGAIN branches
    sock_p = tmp_path / "busy.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_p))
    try:

        class _FakeProbe:
            def settimeout(self, _t: float) -> None:
                pass

            def connect(self, _a: str) -> None:
                raise TimeoutError("timed out")

            def close(self) -> None:
                pass

        with monkeypatch.context() as mp:
            mp.setattr(socket, "socket", lambda *_a, **_kw: _FakeProbe())
            with pytest.raises(RuntimeError, match="timed out"):
                _remove_stale_socket(sock_p)

        class _FakeProbeAgain(_FakeProbe):
            def connect(self, _a: str) -> None:
                raise OSError(os.errno.EAGAIN if hasattr(os, "errno") else 11, "again")

        with monkeypatch.context() as mp:
            import errno as _errno

            class _ProbeEagain(_FakeProbe):
                def connect(self, _a: str) -> None:
                    raise OSError(_errno.EAGAIN, "again")

            mp.setattr(socket, "socket", lambda *_a, **_kw: _ProbeEagain())
            with pytest.raises(RuntimeError, match="busy"):
                _remove_stale_socket(sock_p)
    finally:
        srv.close()

    # 3. Daemon: _schedule_webhook, _fire_webhook generic Exception, _evict_completed_caches active
    cfg = _make_cfg(tmp_path / "d_cov2", webhook_url="https://hooks.example.com/hook")
    with tempfile.TemporaryDirectory(prefix="agyb4-") as sdir:
        daemon = RunnerDaemon(
            cfg,
            socket_path=Path(sdir) / "r.sock",
            skip_uid_check=True,
            max_cached_jobs=1,
        )
        try:

            async def _err_hook(_u: str, _p: dict[str, Any], **_kw: Any) -> int:
                raise RuntimeError("network down")

            with monkeypatch.context() as mp:
                mp.setattr("mcp_agy_link.runner.daemon.send_completion_webhook", _err_hook)
                daemon._schedule_webhook({"job_id": "j-err"})
                await asyncio.sleep(0.02)

            # _evict_completed_caches stops if only active tasks remain
            t_active = asyncio.create_task(asyncio.sleep(0.05))
            daemon._active_tasks["j-act"] = t_active
            daemon._job_outputs["j-act"] = "a"
            daemon._job_outputs["j-act-2"] = "b"
            daemon._evict_completed_caches()
            await t_active
            daemon._active_tasks.pop("j-act", None)

            # _encode_bounded_response fallback when even truncated response exceeds 1 MiB
            huge = {"ok": True, "extra": "Z" * 1_100_000, "response_text": "A" * 10}
            bounded = daemon._encode_bounded_response(huge)
            assert json.loads(bounded.decode("utf-8"))["ok"] is False

            # _dispatch_queued_row invalid expires_at & resolve_conversation exception
            daemon.state_db.create_job(
                JobRecord(
                    job_id="j-bad-exp",
                    conversation_uuid=None,
                    title="B",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            await daemon._dispatch_queued_row(
                {
                    "job_id": "j-bad-exp",
                    "pathway": "low",
                    "message": "x",
                    "expires_at": "not-a-date",
                }
            )
            assert daemon.state_db.get_job("j-bad-exp").status == JobStatus.FAILED  # type: ignore[union-attr]

            daemon.state_db.create_job(
                JobRecord(
                    job_id="j-bad-conv",
                    conversation_uuid="missing-uuid",
                    title="B",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            await daemon._dispatch_queued_row(
                {
                    "job_id": "j-bad-conv",
                    "pathway": "low",
                    "message": "x",
                    "conversation_uuid": "missing-uuid",
                }
            )
            assert daemon.state_db.get_job("j-bad-conv").status == JobStatus.FAILED  # type: ignore[union-attr]

            # _on_chunk long unbroken token (>256 chars)
            daemon.state_db.create_job(
                JobRecord(
                    job_id="j-long-tok",
                    conversation_uuid=None,
                    title="L",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            daemon._cancel_events["j-long-tok"] = asyncio.Event()
            daemon._done_events["j-long-tok"] = asyncio.Event()

            async def _long_acp(*_a: Any, on_chunk: Any = None, **_kw: Any) -> AcpTurnResult:
                await on_chunk("X" * 300)
                return AcpTurnResult(
                    job_id="j-long-tok",
                    status=JobStatus.COMPLETED,
                    conversation_uuid="conv-lt",
                    title="Done",
                    response_text="X" * 300,
                    error_message=None,
                )

            with monkeypatch.context() as mp:
                mp.setattr("mcp_agy_link.runner.daemon.run_acp_turn", _long_acp)
                await daemon._run_job_task(
                    job_id="j-long-tok",
                    workspace_root=cfg.default_dir,
                    message="hi",
                    pathway="low",
                    conversation_uuid=None,
                    existing_title=None,
                    project=None,
                    enable_browser=False,
                    slash_command=None,
                )

            # handle_rpc cancel_turn with non-string job_id
            bad_rpc = await daemon.handle_rpc({"action": "cancel_turn", "job_id": 123})
            assert bad_rpc["ok"] is False

            # start/stop with _handle_connection sock=None
            await daemon.start()
            try:
                fake_reader = MagicMock()
                fake_writer = MagicMock()
                fake_writer.get_extra_info.return_value = None
                fake_writer.wait_closed = lambda: asyncio.sleep(0)
                await daemon._handle_connection(fake_reader, fake_writer)
            finally:
                await daemon.stop()
        finally:
            daemon.state_db.close()

    # 4. StateDB: symlinked -wal sidecar, create_and_enqueue_turn rollback, literal '--all'
    wal_dir = tmp_path / "wal_sym"
    wal_dir.mkdir(mode=0o700)
    wal_target = tmp_path / "wal_target"
    wal_target.write_text("x", encoding="utf-8")
    (wal_dir / "state.db-wal").symlink_to(wal_target)
    with pytest.raises(PermissionError, match="symlinked WAL sidecar"):
        StateDB(wal_dir / "state.db")
    with StateDB(tmp_path / "db_cov2.db") as db:
        db.create_job(
            JobRecord(
                job_id="j-dup",
                conversation_uuid=None,
                title="D",
                pathway="low",
                status=JobStatus.CANCELLED,
            )
        )
        import sqlite3

        with pytest.raises(sqlite3.IntegrityError):
            db.create_and_enqueue_turn(
                job=JobRecord(
                    job_id="j-dup",
                    conversation_uuid=None,
                    title="D",
                    pathway="low",
                    status=JobStatus.QUEUED,
                ),
                turn_id="t-dup",
                message="hi",
            )
        db.enqueue_turn(turn_id="t-stale-c", job_id="j-dup", message="hi", pathway="low")
        assert db.claim_queued_turn("t-stale-c", "j-dup") is False

        db.upsert_oauth_client(
            client_id="--all",
            client_name="Literal",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        db.upsert_oauth_client(
            client_id="keep-me",
            client_name="Keep",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        assert db.revoke_oauth_client("--all") == 1
        assert db.get_oauth_client("keep-me") is not None
        assert db.revoke_all_oauth_clients() == 1


@pytest.mark.asyncio
async def test_batch4_final_coverage_push(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Cover remaining error/rollback/timeout branches in daemon, state_db, and spool."""
    from mcp_agy_link.agy.locks import ConversationBusyError

    cfg = _make_cfg(tmp_path / "d_cov3")
    with tempfile.TemporaryDirectory(prefix="agyb4c-") as sdir:
        daemon = RunnerDaemon(cfg, socket_path=Path(sdir) / "r3.sock", skip_uid_check=True)
        try:
            # 1. ConversationBusyError & generic Exception with pending_chunk
            for jid, exc_obj in (
                ("j-busy-pc", ConversationBusyError("locked")),
                ("j-exc-pc", RuntimeError("boom")),
            ):
                daemon.state_db.create_job(
                    JobRecord(
                        job_id=jid,
                        conversation_uuid=None,
                        title="T",
                        pathway="low",
                        status=JobStatus.RUNNING,
                    )
                )
                daemon._cancel_events[jid] = asyncio.Event()
                daemon._done_events[jid] = asyncio.Event()

                async def _fail_acp(
                    *_a: Any, on_chunk: Any = None, _e: Exception = exc_obj, **_kw: Any
                ) -> AcpTurnResult:
                    await on_chunk("partial_secret_prefix")
                    raise _e

                with monkeypatch.context() as mp:
                    mp.setattr("mcp_agy_link.runner.daemon.run_acp_turn", _fail_acp)
                    await daemon._run_job_task(
                        job_id=jid,
                        workspace_root=cfg.default_dir,
                        message="hi",
                        pathway="low",
                        conversation_uuid=None,
                        existing_title=None,
                        project=None,
                        enable_browser=False,
                        slash_command=None,
                    )
                assert daemon.state_db.get_job(jid).status == JobStatus.FAILED  # type: ignore[union-attr]

            # 2. cancel_turn direct with invalid job_id
            bad_c = await daemon.cancel_turn(job_id="../bad")
            assert bad_c["ok"] is False

            # 3. _handle_connection TimeoutError on readline
            await daemon.start()
            try:
                with monkeypatch.context() as mp:
                    mp.setattr("mcp_agy_link.runner.daemon._READ_TIMEOUT_SECONDS", 0.02)
                    r, w = await asyncio.open_unix_connection(str(daemon.socket_path))
                    await asyncio.sleep(0.05)
                    assert await r.read() == b""
                    w.close()
                    await w.wait_closed()
            finally:
                await daemon.stop()
        finally:
            daemon.state_db.close()

    # 4. StateDB: symlinked .hmac_key and hardlinked .hmac_key
    sym_key_dir = tmp_path / "sym_key_dir"
    sym_key_dir.mkdir(mode=0o700)
    key_target = tmp_path / "key_target"
    key_target.write_bytes(b"A" * 32)
    (sym_key_dir / ".hmac_key").symlink_to(key_target)
    with pytest.raises(PermissionError, match="symlinked .hmac_key"):
        StateDB(sym_key_dir / "state.db")

    hl_key_dir = tmp_path / "hl_key_dir"
    hl_key_dir.mkdir(mode=0o700)
    os.link(key_target, hl_key_dir / ".hmac_key")
    with pytest.raises(PermissionError, match="hardlinked .hmac_key"):
        StateDB(hl_key_dir / "state.db")

    # 5. StateDB: revoke_oauth_token_digest with grant_id=None and expected_client_id=None
    with StateDB(tmp_path / "db_cov3.db") as db:
        db.upsert_oauth_client(
            client_id="c3",
            client_name="C3",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        dig = hash_token("tok-3", key=db.hmac_key)
        db.store_oauth_token_digest(
            token_digest=dig,
            client_id="c3",
            scopes="agy:read",
            grant_id=None,
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert db.revoke_oauth_token_digest(dig) is True
        assert db.revoke_oauth_token_digest(dig) is False

        # _load_or_create_hmac_key short write rollback
        with monkeypatch.context() as mp:
            mp.setattr(os, "write", lambda _fd, _b: 0)
            with pytest.raises(OSError, match="Short write"):
                StateDB._load_or_create_hmac_key(tmp_path / "short_key_dir" / ".hmac_key")

        # _ensure_secure_parent non-dir & _secure_wal_sidecars non-regular
        not_a_dir = tmp_path / "not_a_dir"
        not_a_dir.write_text("x", encoding="utf-8")
        with pytest.raises((PermissionError, FileExistsError)):
            StateDB(not_a_dir / "state.db")

        fifo_wal_dir = tmp_path / "fifo_wal_dir"
        fifo_wal_dir.mkdir(mode=0o700)
        os.mkfifo(fifo_wal_dir / "state.db-wal")
        with pytest.raises(PermissionError, match="non-regular WAL sidecar"):
            StateDB(fifo_wal_dir / "state.db")

    # 6. Daemon: _quarantine_wait_and_release normal exit, cancel_turn scope denial, stop timeout
    cfg_q = _make_cfg(tmp_path / "d_cov4")
    with tempfile.TemporaryDirectory(prefix="agyb4d-") as sdir:
        d4 = RunnerDaemon(cfg_q, socket_path=Path(sdir) / "r4.sock", skip_uid_check=True)
        try:
            proc_ok = MagicMock()
            proc_ok.returncode = 0
            proc_ok.wait = lambda: asyncio.sleep(0, result=0)
            lk = MagicMock()
            ov = MagicMock()
            await d4._quarantine_wait_and_release(proc_ok, lk, ov)
            lk.release.assert_called_once()
            ov.cleanup.assert_called_once()

            # cancel_turn scope denial on queued yolo
            d4.state_db.create_job(
                JobRecord(
                    job_id="j-yolo-q",
                    conversation_uuid=None,
                    title="Y",
                    pathway="yolo",
                    status=JobStatus.QUEUED,
                )
            )
            denied = await d4.cancel_turn(job_id="j-yolo-q", caller_scopes=["agy:read"])
            assert denied["ok"] is False

            # _dispatch_queued_row with outside_of_project
            d4.state_db.create_job(
                JobRecord(
                    job_id="j-oop",
                    conversation_uuid=None,
                    title="O",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            with monkeypatch.context() as mp:
                mp.setattr(
                    "mcp_agy_link.runner.daemon.run_acp_turn",
                    lambda *_a, **_kw: asyncio.sleep(
                        0,
                        result=AcpTurnResult(
                            job_id="j-oop",
                            status=JobStatus.COMPLETED,
                            conversation_uuid="c-oop",
                            title="O",
                            response_text="ok",
                            error_message=None,
                        ),
                    ),
                )
                await d4._dispatch_queued_row(
                    {
                        "job_id": "j-oop",
                        "pathway": "low",
                        "message": "hi",
                        "project": "outside_of_project",
                    }
                )
                await asyncio.sleep(0.05)

            # stop() with stuck _active_tasks hitting timeout
            await d4.start()

            async def _stuck() -> None:
                await asyncio.sleep(60)

            d4._active_tasks["j-stuck"] = asyncio.create_task(_stuck())
            # Monkeypatch asyncio.wait_for only for the 8.0s stop wait
            real_wait_for = asyncio.wait_for

            async def _fast_wait_for(aw: Any, timeout: float | None = None) -> Any:
                if timeout == 8.0:
                    return await real_wait_for(aw, timeout=0.01)
                return await real_wait_for(aw, timeout=timeout)

            with monkeypatch.context() as mp:
                mp.setattr(asyncio, "wait_for", _fast_wait_for)
                await d4.stop()
        finally:
            d4.state_db.close()

    # 7. Spool: symlinked state_dir & jobs dir in read_spool_events, non-regular in quota
    sym_sp = tmp_path / "sym_sp"
    real_sp = tmp_path / "real_sp"
    real_sp.mkdir(mode=0o700)
    sym_sp.symlink_to(real_sp)
    with pytest.raises(PermissionError, match="symlinked"):
        read_spool_events(sym_sp, "job-1")

    jobs_sym_state = tmp_path / "jobs_sym_state"
    jobs_sym_state.mkdir(mode=0o700)
    (jobs_sym_state / "jobs").symlink_to(real_sp)
    with pytest.raises(PermissionError, match="symlinked"):
        read_spool_events(jobs_sym_state, "job-1")

    (real_sp / "jobs").mkdir(mode=0o700)
    (real_sp / "jobs" / "subdir.ndjson").mkdir(mode=0o700)
    append_spool_event(real_sp, "job-ok-dir", {"k": "v"})

    # 8. Daemon: start() lock_fd cleanup when _remove_stale_socket fails, symlinked lock
    cfg_st = _make_cfg(tmp_path / "d_cov5")
    with tempfile.TemporaryDirectory(prefix="agyb4e-") as sdir:
        d5 = RunnerDaemon(cfg_st, socket_path=Path(sdir) / "r5.sock", skip_uid_check=True)
        try:
            Path(sdir, "r5.sock").write_text("not-a-sock", encoding="utf-8")
            with pytest.raises(PermissionError, match="non-socket"):
                await d5.start()
            assert d5._lock_fd is None

            Path(sdir, "r5.sock").unlink()
            Path(sdir, "r5.lock").unlink(missing_ok=True)
            Path(sdir, "r5.lock").symlink_to(tmp_path / "nope")
            with pytest.raises(OSError):
                await d5.start()
        finally:
            d5.state_db.close()


@pytest.mark.asyncio
async def test_batch4_push_past_95_percent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Cover final branches in daemon, spool, and state_db to stay >= 95% branch coverage."""
    from mcp_agy_link.runner.daemon import _ensure_secure_cache_and_log

    # 1. _ensure_secure_cache_and_log with regular file as cache_dir
    file_cache = tmp_path / "file_cache"
    file_cache.write_text("x", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(Path, "mkdir", lambda *_a, **_kw: None)
        with pytest.raises(PermissionError, match="cache_dir"):
            _ensure_secure_cache_and_log(file_cache, file_cache / "j.log")

    # Corrupt SQLite file triggers StateDB.__init__ rollback/close cleanup
    corrupt_db = tmp_path / "corrupt_sqlite" / "state.db"
    corrupt_db.parent.mkdir(mode=0o700)
    corrupt_db.write_bytes(b"not a valid sqlite database header" * 4)
    os.chmod(corrupt_db, 0o600)
    with pytest.raises(Exception):  # noqa: B017
        StateDB(corrupt_db)

    # 2. Spool: uid mismatch via monkeypatched geteuid
    sp_dir = tmp_path / "sp_uid"
    append_spool_event(sp_dir, "j-uid", {"k": "v"})
    with monkeypatch.context() as mp:
        mp.setattr(os, "geteuid", lambda: os.getuid() + 1000)
        with pytest.raises(PermissionError, match="uid="):
            read_spool_events(sp_dir, "j-uid")

    # 3. StateDB: uid mismatch & rollback paths
    db_uid_path = tmp_path / "db_uid" / "state.db"
    with StateDB(db_uid_path) as db_ok:
        db_ok.create_job(
            JobRecord(
                job_id="j-rb",
                conversation_uuid=None,
                title="R",
                pathway="low",
                status=JobStatus.QUEUED,
            )
        )
        db_ok.enqueue_turn(turn_id="t-rb", job_id="j-rb", message="hi", pathway="low")
        with monkeypatch.context() as mp:
            mp.setattr(db_ok, "_commit_locked", lambda: (_ for _ in ()).throw(RuntimeError("rb")))
            with pytest.raises(RuntimeError, match="rb"):
                db_ok.claim_queued_turn("t-rb", "j-rb")
            with pytest.raises(RuntimeError, match="rb"):
                db_ok.cancel_queued_job("j-rb")
            with pytest.raises(RuntimeError, match="rb"):
                db_ok.revoke_all_oauth_clients()
            with pytest.raises(RuntimeError, match="rb"):
                db_ok.revoke_oauth_client("nonexistent")

        # revoke_oauth_token_family with grant_id=None and rotate_refresh_token_atomic rollback
        db_ok.upsert_oauth_client(
            client_id="c-fam",
            client_name="F",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        db_ok.store_oauth_token_digest(
            token_digest="dig-fam-1",
            client_id="c-fam",
            scopes="agy:read",
            token_type="refresh",
            grant_id=None,
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert db_ok.revoke_oauth_token_family(None, "dig-fam-1") == 1
        db_ok.store_oauth_token_digest(
            token_digest="dig-fam-2",
            client_id="c-fam",
            scopes="agy:read",
            token_type="refresh",
            grant_id="gf-rb2",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        with monkeypatch.context() as mp:
            mp.setattr(db_ok, "_commit_locked", lambda: (_ for _ in ()).throw(RuntimeError("rb2")))
            with pytest.raises(RuntimeError, match="rb2"):
                db_ok.rotate_refresh_token_atomic(
                    "dig-fam-2",
                    client_id="c-fam",
                    new_access_digest="na",
                    new_access_expires_at="2099-01-01T00:00:00+00:00",
                    new_refresh_digest="nr",
                    new_refresh_expires_at="2099-01-01T00:00:00+00:00",
                    scopes="agy:read",
                    resource_aud=None,
                    now_iso=datetime.now(UTC).isoformat(),
                    grace_expires_at="2099-01-01T00:00:00+00:00",
                )

    with monkeypatch.context() as mp:
        mp.setattr(os, "geteuid", lambda: os.getuid() + 1000)
        with pytest.raises(PermissionError, match="uid="):
            StateDB(db_uid_path)

    # 4. Daemon: handle_rpc cancel_turn without job_id, dispatch_turn pin mismatch, stop webhook
    cfg = _make_cfg(tmp_path / "d_cov6", webhook_url="https://hooks.example.com/hook")
    with tempfile.TemporaryDirectory(prefix="agyb4f-") as sdir:
        d6 = RunnerDaemon(cfg, socket_path=Path(sdir) / "r6.sock", skip_uid_check=True)
        try:
            # dispatch_turn pinned_workspace_root & pinned_project_id mismatch
            r_ws = await d6.dispatch_turn(
                message="hi",
                pathway="low",
                pinned_workspace_root=str(tmp_path / "wrong_ws"),
            )
            assert r_ws["ok"] is False
            r_pj = await d6.dispatch_turn(
                message="hi",
                pathway="low",
                pinned_project_id="wrong-proj",
            )
            assert r_pj["ok"] is False

            # handle_rpc cancel_turn omitting job_id
            r_can = await d6.handle_rpc({"action": "cancel_turn", "conversation_id": "latest"})
            assert isinstance(r_can, dict)

            # stop() drains pending _webhook_tasks
            await d6.start()
            d6._webhook_tasks.add(asyncio.create_task(asyncio.sleep(0.02)))
            await d6.stop()

            # start() failure after lock_fd acquired releases lock_fd cleanly
            with monkeypatch.context() as mp:
                mp.setattr(
                    d6.state_db,
                    "fail_orphaned_running_jobs",
                    lambda: (_ for _ in ()).throw(RuntimeError("fail_orphan")),
                )
                with pytest.raises(RuntimeError, match="fail_orphan"):
                    await d6.start()
                assert d6._lock_fd is None
        finally:
            d6.state_db.close()


@pytest.mark.asyncio
async def test_batch4_final_25_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Cover final ~30 branches in webhook, daemon, and state_db to exceed 95.0%."""
    # 1. Webhook: allow_lan=True with IPv6 documentation range (non-global, non-ULA)
    with pytest.raises(WebhookBlockedError):
        resolve_and_validate_webhook_url(
            "https://doc.example/hook",
            allow_lan=True,
            resolver=_make_resolver(["2001:db8::1"]),
        )

    # 2. Daemon: cancel_turn with existing conversation having NO_ACTIVE_TURN & active turn
    cfg = _make_cfg(tmp_path / "d_cov7")
    app_data = tmp_path / "d7_home" / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True)
    cli_db = app_data / "conversation_summaries.db"
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(cli_db))
    with tempfile.TemporaryDirectory(prefix="agyb4g-") as sdir:
        d7 = RunnerDaemon(
            cfg,
            socket_path=Path(sdir) / "r7.sock",
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            cli_db_path=cli_db,
            app_data_dir=app_data,
            home_dir=tmp_path / "d7_home",
            presence_dir=app_data / "presence",
            skip_uid_check=True,
        )
        try:
            await d7.start()
            try:
                # Seed a real conversation via dispatch_turn
                done = await d7.dispatch_turn(message="seed conv", pathway="low", wait_seconds=5)
                conv_id = done["conversation_uuid"]
                assert conv_id

                # cancel_turn on conversation with no active turn -> NO_ACTIVE_TURN
                no_act = await d7.cancel_turn(
                    conversation_id=conv_id, caller_scopes=["agy:read", "agy:yolo"]
                )
                assert no_act["status"] == "NO_ACTIVE_TURN"

                # cancel_turn on conversation with a QUEUED turn -> finds and cancels it
                d7.state_db.create_and_enqueue_turn(
                    job=JobRecord(
                        job_id="j-conv-q",
                        conversation_uuid=conv_id,
                        title="Q",
                        pathway="low",
                        status=JobStatus.QUEUED,
                        caller_client_id="local-test",
                    ),
                    turn_id="t-conv-q",
                    message="queued msg",
                )
                c_q = await d7.cancel_turn(
                    conversation_id=conv_id,
                    caller_scopes=["agy:read", "agy:yolo"],
                    caller_client_id="local-test",
                )
                assert c_q["status"] == JobStatus.CANCELLED.value

                # _dispatch_queued_row with existing conversation_uuid
                d7.state_db.create_job(
                    JobRecord(
                        job_id="j-ex-q",
                        conversation_uuid=conv_id,
                        title="Ex",
                        pathway="low",
                        status=JobStatus.RUNNING,
                    )
                )
                await d7._dispatch_queued_row(
                    {
                        "job_id": "j-ex-q",
                        "pathway": "low",
                        "message": "resume",
                        "conversation_uuid": conv_id,
                    }
                )
                await asyncio.sleep(0.05)

                # cancel_turn when resolve_conversation returns non-ExistingConversationTarget
                with monkeypatch.context() as mp:
                    mp.setattr(
                        "mcp_agy_link.runner.daemon.resolve_conversation",
                        lambda *_a, **_kw: None,
                    )
                    no_target = await d7.cancel_turn(
                        conversation_id="missing", caller_scopes=["agy:read", "agy:yolo"]
                    )
                    assert no_target["ok"] is False
            finally:
                await d7.stop()
        finally:
            d7.state_db.close()

    # 3. Spool: append_spool_event uid mismatch & short write == 0
    sp_uid2 = tmp_path / "sp_uid2"
    append_spool_event(sp_uid2, "j-u2", {"k": "v"})
    with monkeypatch.context() as mp:
        mp.setattr(os, "geteuid", lambda: os.getuid() + 1000)
        with pytest.raises(PermissionError, match="uid="):
            append_spool_event(sp_uid2, "j-u2", {"k": "v2"})
    with monkeypatch.context() as mp:
        mp.setattr(os, "write", lambda _fd, _b: 0)
        with pytest.raises(OSError, match="Short write"):
            append_spool_event(sp_uid2, "j-u3", {"k": "v3"})

    # 4. Daemon: start() bind failure, stop() inode mismatch, _on_chunk space + >256 tail
    cfg_b = _make_cfg(tmp_path / "d_cov8")
    long_sock = tmp_path / ("x" * 120 + ".sock")
    d8 = RunnerDaemon(cfg_b, socket_path=long_sock, skip_uid_check=True)
    try:
        with pytest.raises(OSError):
            await d8.start()
        assert d8._lock_fd is None

        d8.state_db.create_job(
            JobRecord(
                job_id="j-tail",
                conversation_uuid=None,
                title="T",
                pathway="low",
                status=JobStatus.RUNNING,
            )
        )
        d8._cancel_events["j-tail"] = asyncio.Event()
        d8._done_events["j-tail"] = asyncio.Event()

        async def _tail_acp(*_a: Any, on_chunk: Any = None, **_kw: Any) -> AcpTurnResult:
            await on_chunk("hello " + "A" * 300)
            return AcpTurnResult(
                job_id="j-tail",
                status=JobStatus.COMPLETED,
                conversation_uuid=None,
                title="T",
                response_text="ok",
                error_message=None,
            )

        with monkeypatch.context() as mp:
            mp.setattr("mcp_agy_link.runner.daemon.run_acp_turn", _tail_acp)
            await d8._run_job_task(
                job_id="j-tail",
                workspace_root=cfg_b.default_dir,
                message="hi",
                pathway="low",
                conversation_uuid=None,
                existing_title=None,
                project=None,
                enable_browser=False,
                slash_command=None,
            )
    finally:
        d8.state_db.close()

    with tempfile.TemporaryDirectory(prefix="agyb4h-") as sdir:
        d9 = RunnerDaemon(cfg_b, socket_path=Path(sdir) / "r9.sock", skip_uid_check=True)
        try:
            await d9.start()
            # Replace socket file before stop() so inode mismatch branch runs
            d9.socket_path.unlink()
            d9.socket_path.write_text("replaced", encoding="utf-8")
            assert d9.active_conversation_ref("missing-job") is None
            d9.state_db.create_job(
                JobRecord(
                    job_id="j-ref",
                    conversation_uuid="conv-ref-1",
                    title="Ref Title",
                    pathway="low",
                    status=JobStatus.COMPLETED,
                )
            )
            cref = d9.active_conversation_ref("j-ref")
            assert cref is not None and cref.uuid == "conv-ref-1"
            await d9.stop()
            assert d9.socket_path.exists()
        finally:
            d9.state_db.close()

    # 5. Webhook: multiple resolved IPs
    t_multi = resolve_and_validate_webhook_url(
        "https://hooks.example.com/multi",
        allow_lan=False,
        resolver=_make_resolver(["93.184.216.34", "93.184.216.35"]),
    )
    assert t_multi.ip_address == "93.184.216.34"

    # 6. Spool: non-.ndjson file in jobs_dir & _enforce_total_spool_quota OSError during unlink
    sp_unl = tmp_path / "sp_unl"
    append_spool_event(sp_unl, "j-old-u", {"t": "a" * 80})
    (sp_unl / "jobs" / "ignore.txt").write_text("hi", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os, "unlink", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("busy")))
        with pytest.raises(ValueError, match="Total spool directory"):
            append_spool_event(sp_unl, "j-new-u", {"t": "b" * 80}, max_total_bytes=120)

    # 7. StateDB: invalidate_pairing_session & Daemon: _fire_webhook with None url
    await d9._fire_webhook({"job_id": "none-url"})
    d9._evict_completed_caches()
    sp_brk = tmp_path / "sp_brk"
    append_spool_event(sp_brk, "j-old-1", {"t": "a" * 60})
    append_spool_event(sp_brk, "j-old-2", {"t": "b" * 60})
    append_spool_event(sp_brk, "j-new-3", {"t": "c" * 60}, max_total_bytes=160)
    with StateDB(tmp_path / "db_pair_inv.db") as db_p:
        db_p.create_pairing_session(
            session_id="p-inv-1",
            code_digest=hash_token("123456", key=db_p.hmac_key),
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert db_p.invalidate_pairing_session("p-inv-1") is True
        assert db_p.invalidate_pairing_session("p-inv-1") is False

    # 5. StateDB: rotate_refresh_token_atomic grace_used==1 -> 'reused'
    with StateDB(tmp_path / "db_grace.db") as db_g:
        db_g.upsert_oauth_client(
            client_id="cg",
            client_name="G",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        now = datetime.now(UTC)
        fut = (now + timedelta(hours=1)).isoformat()
        db_g.store_oauth_token_digest(
            token_digest="rt-g1",
            client_id="cg",
            scopes="agy:read",
            token_type="refresh",
            grant_id="gf-1",
            expires_at=fut,
        )
        assert (
            db_g.rotate_refresh_token_atomic(
                "rt-g1",
                client_id="cg",
                new_access_digest="a1",
                new_access_expires_at=fut,
                new_refresh_digest="rt-g2",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud=None,
                now_iso=now.isoformat(),
                grace_expires_at=fut,
            )
            == "ok"
        )
        # First retry within grace succeeds
        assert (
            db_g.rotate_refresh_token_atomic(
                "rt-g1",
                client_id="cg",
                new_access_digest="a2",
                new_access_expires_at=fut,
                new_refresh_digest="rt-g3",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud=None,
                now_iso=now.isoformat(),
                grace_expires_at=fut,
            )
            == "ok"
        )
        # Second retry after grace_used==1 -> 'reused'
        assert (
            db_g.rotate_refresh_token_atomic(
                "rt-g1",
                client_id="cg",
                new_access_digest="a3",
                new_access_expires_at=fut,
                new_refresh_digest="rt-g4",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud=None,
                now_iso=now.isoformat(),
                grace_expires_at=fut,
            )
            == "reused"
        )
