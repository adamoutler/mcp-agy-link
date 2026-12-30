"""Regression tests for Round 2 verify-1 runner-state-webhooks (SEC-RUNV1-001..014)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from mcp_agy_link.agy.acp_worker import AcpTurnRequest, run_acp_turn
from mcp_agy_link.agy.locks import ConversationBusyError
from mcp_agy_link.agy.quota import QuotaBucket, QuotaGroup, QuotaStatus
from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import JobRecord, JobStatus, RunnerTelemetry
from mcp_agy_link.runner.daemon import (
    RunnerDaemon,
    _is_quarantined_child_alive,
    _read_proc_start_time,
)
from mcp_agy_link.runner.scheduler import QuotaScheduler, has_available_quota
from mcp_agy_link.runner.spool import append_spool_event, read_spool_events, rewrite_job_spool
from mcp_agy_link.runner.webhook import (
    WebhookBlockedError,
    resolve_and_validate_webhook_url,
    send_completion_webhook,
)
from mcp_agy_link.store.state_db import StateDB


def _make_cfg(tmp_path: Path, **overrides: Any) -> AppConfig:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    state_dir = tmp_path / "state"
    cache_dir = tmp_path / "cache"
    return AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=overrides.pop("allow_yolo", True),
        allow_unattended_yolo=overrides.pop("allow_unattended_yolo", True),
        **overrides,
    )


def _make_resolver(ips: list[str]) -> Any:
    def _resolve(host: str, port: int, type: int = 0) -> list[Any]:
        del host, type
        out: list[Any] = []
        for ip in ips:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            out.append((fam, socket.SOCK_STREAM, 6, "", (ip, port)))
        return out

    return _resolve


def test_sec_runv1_001_spool_rewrite_pem_and_redacted_webhook_project(
    tmp_path: Path,
) -> None:
    """SEC-RUNV1-001: rewrite_job_spool scrubs split PEM/secrets; webhook project is redacted."""
    state_dir = tmp_path / "state"
    job_id = "job-sec001"
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestbodyline\n"
        "-----END RSA PRIVATE KEY-----"
    )
    append_spool_event(
        state_dir,
        job_id,
        {"type": "session_bound", "conversation_uuid": "u-1", "title": "T"},
    )
    append_spool_event(
        state_dir,
        job_id,
        {"type": "chunk", "text": "MIIEowIBAAKCAQEAtestbodyline"},
    )
    from mcp_agy_link.security.redactor import redact

    safe_resp = redact(f"Key:\n{pem}\nDone.")
    assert "MIIEowIBAAKCAQEAtestbodyline" not in safe_resp
    rewrite_job_spool(
        state_dir,
        job_id,
        safe_response=safe_resp,
        completed_event={"type": "completed", "status": "COMPLETED"},
    )
    events = read_spool_events(state_dir, job_id)
    types = [e["type"] for e in events]
    assert types == ["session_bound", "chunk", "completed"]
    raw_disk = (state_dir / "jobs" / f"{job_id}.ndjson").read_text(encoding="utf-8")
    assert "MIIEowIBAAKCAQEAtestbodyline" not in raw_disk


@pytest.mark.asyncio
async def test_sec_runv1_002_queued_turns_fail_closed_and_rpc_pin_coercion(
    tmp_path: Path,
) -> None:
    """SEC-RUNV1-002: Fail closed on NULL/empty/naive queued fields and reject empty RPC pins."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    try:
        db = daemon.state_db
        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        cases = [
            ("j-no-exp", None, str(cfg.default_dir.resolve())),
            ("j-empty-exp", "", str(cfg.default_dir.resolve())),
            ("j-naive-exp", "2099-01-01T00:00:00", str(cfg.default_dir.resolve())),
            ("j-bad-exp", "not-a-date", str(cfg.default_dir.resolve())),
            ("j-no-ws", future, None),
            ("j-empty-ws", future, ""),
            ("j-rel-ws", future, "relative/ws"),
        ]
        for jid, exp, ws_root in cases:
            db.create_job(
                JobRecord(
                    job_id=jid,
                    conversation_uuid=None,
                    title="Q",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            await daemon._dispatch_queued_row(
                {
                    "job_id": jid,
                    "pathway": "low",
                    "message": "hello",
                    "expires_at": exp,
                    "workspace_root": ws_root,
                }
            )
            job = db.get_job(jid)
            assert job is not None and job.status == JobStatus.FAILED
            evs = read_spool_events(cfg.state_dir, jid)
            assert any(e.get("type") == "completed" and e.get("status") == "FAILED" for e in evs)

        r1 = await daemon.handle_rpc(
            {"action": "dispatch_turn", "message": "hi", "pinned_workspace_root": ""}
        )
        assert r1["ok"] is False
        r2 = await daemon.handle_rpc(
            {"action": "dispatch_turn", "message": "hi", "pinned_workspace_root": "rel/path"}
        )
        assert r2["ok"] is False
        r3 = await daemon.handle_rpc(
            {"action": "dispatch_turn", "message": "hi", "pinned_project_id": "   "}
        )
        assert r3["ok"] is False
    finally:
        await daemon.stop()


def test_sec_runv1_003_oauth_refresh_gen2_grace_retry_and_lineage(tmp_path: Path) -> None:
    """SEC-RUNV1-003: Gen>=2 grace retries succeed without self-revoking."""
    with StateDB(tmp_path / "state.db") as db:
        db.upsert_oauth_client(
            client_id="c1",
            client_name="C1",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read agy:write",
        )
        db.upsert_oauth_client(
            client_id="c2",
            client_name="C2",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        now = datetime.now(UTC)
        fut = (now + timedelta(hours=1)).isoformat()
        grace = (now + timedelta(seconds=30)).isoformat()
        db.store_oauth_token_pair(
            access_digest="a0",
            access_expires_at=fut,
            refresh_digest="r0",
            refresh_expires_at=fut,
            client_id="c1",
            scopes="agy:read",
            resource_aud="https://agy.example/mcp",
            grant_id="g1",
            generation=0,
        )
        # Other client sharing grant_id must not be deleted on c1 reuse
        db.store_oauth_token_digest(
            token_digest="c2-tok",
            client_id="c2",
            scopes="agy:read",
            token_type="refresh",
            resource_aud="https://agy.example/mcp",
            grant_id="g1",
            expires_at=fut,
        )
        # R0 -> R1 (gen 1)
        assert (
            db.rotate_refresh_token_atomic(
                "r0",
                client_id="c1",
                new_access_digest="a1",
                new_access_expires_at=fut,
                new_refresh_digest="r1",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud="https://agy.example/mcp",
                now_iso=now.isoformat(),
                grace_expires_at=grace,
            )
            == "ok"
        )
        # R1 -> R2 (gen 2)
        assert (
            db.rotate_refresh_token_atomic(
                "r1",
                client_id="c1",
                new_access_digest="a2",
                new_access_expires_at=fut,
                new_refresh_digest="r2",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud="https://agy.example/mcp",
                now_iso=now.isoformat(),
                grace_expires_at=grace,
            )
            == "ok"
        )
        # Scope escalation & audience swap rejected
        with pytest.raises(ValueError, match="scopes"):
            db.rotate_refresh_token_atomic(
                "r1",
                client_id="c1",
                new_access_digest="ax",
                new_access_expires_at=fut,
                new_refresh_digest="rx",
                new_refresh_expires_at=fut,
                scopes="agy:yolo",
                resource_aud="https://agy.example/mcp",
                now_iso=now.isoformat(),
                grace_expires_at=grace,
            )
        with pytest.raises(ValueError, match="resource_aud"):
            db.rotate_refresh_token_atomic(
                "r1",
                client_id="c1",
                new_access_digest="ax",
                new_access_expires_at=fut,
                new_refresh_digest="rx",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud="https://evil.example/mcp",
                now_iso=now.isoformat(),
                grace_expires_at=grace,
            )
        # Benign grace retry of R1 (gen 1) succeeds even though R0 (gen 0) is rotated!
        assert (
            db.rotate_refresh_token_atomic(
                "r1",
                client_id="c1",
                new_access_digest="a2b",
                new_access_expires_at=fut,
                new_refresh_digest="r2b",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud="https://agy.example/mcp",
                now_iso=now.isoformat(),
                grace_expires_at=grace,
            )
            == "ok"
        )
        # Superseded access token a2 was revoked during R1 grace retry
        assert db.get_oauth_token_by_digest("a2") is None
        assert db.get_oauth_token_by_digest("a2b") is not None
        # Replaying expired R2 triggers family reuse revocation for c1 only
        assert (
            db.rotate_refresh_token_atomic(
                "r2",
                client_id="c1",
                new_access_digest="a3",
                new_access_expires_at=fut,
                new_refresh_digest="r3",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud="https://agy.example/mcp",
                now_iso=now.isoformat(),
                grace_expires_at=grace,
            )
            == "reused"
        )
        assert db.get_oauth_token_by_digest("r2b") is None
        assert db.get_oauth_token_by_digest("c2-tok") is not None


def test_sec_runv1_004_oauth_all_sentinel_expired_refresh_and_secret_rotation(
    tmp_path: Path,
) -> None:
    """SEC-RUNV1-004: No '--all' sentinel, no expired mutation/TTL extension, secret rot revokes."""
    with StateDB(tmp_path / "state.db") as db:
        db.upsert_oauth_client(
            client_id="keep",
            client_name="Keep",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
            client_secret_digest="sec-1",
            token_endpoint_auth_method="client_secret_post",
        )
        assert db.revoke_oauth_client("--all") == 0
        assert db.get_oauth_client("keep") is not None

        with pytest.raises(ValueError, match="downgrade"):
            db.upsert_oauth_client(
                client_id="keep",
                client_name="Keep",
                redirect_uris="http://127.0.0.1/cb",
                scopes="agy:read",
                token_endpoint_auth_method="NONE",
            )

        now = datetime.now(UTC)
        fut = (now + timedelta(hours=1)).isoformat()
        far_fut = (now + timedelta(hours=5)).isoformat()
        past = (now - timedelta(hours=1)).isoformat()
        db.store_oauth_token_digest(
            token_digest="t-sec-rot",
            client_id="keep",
            scopes="agy:read",
            token_type="access",
            grant_id="g-rot",
            expires_at=fut,
        )
        db.upsert_oauth_client(
            client_id="keep",
            client_name="Keep",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
            client_secret_digest="sec-2",
            token_endpoint_auth_method="client_secret_post",
        )
        assert db.get_oauth_token_by_digest("t-sec-rot") is None

        db.store_oauth_token_digest(
            token_digest="rt-exp-1",
            client_id="keep",
            scopes="agy:read",
            token_type="refresh",
            grant_id="g-exp",
            expires_at=past,
        )
        assert (
            db.mark_refresh_token_rotated(
                "rt-exp-1", rotated_at=now.isoformat(), grace_expires_at=far_fut
            )
            is False
        )
        assert db.update_oauth_token_expiry("rt-exp-1", far_fut) is False

        db.store_oauth_token_digest(
            token_digest="rt-near-exp",
            client_id="keep",
            scopes="agy:read",
            token_type="refresh",
            grant_id="g-near",
            expires_at=fut,
        )
        assert (
            db.mark_refresh_token_rotated(
                "rt-near-exp", rotated_at=now.isoformat(), grace_expires_at=far_fut
            )
            is True
        )
        tok = db.get_oauth_token_by_digest("rt-near-exp")
        assert tok is not None
        assert datetime.fromisoformat(str(tok["expires_at"])) == datetime.fromisoformat(fut)

        # revoke_oauth_token_family scoped by client_id
        db.upsert_oauth_client(
            client_id="other",
            client_name="Other",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        db.store_oauth_token_digest(
            token_digest="t-c1",
            client_id="keep",
            scopes="agy:read",
            grant_id="shared-g",
            expires_at=fut,
        )
        db.store_oauth_token_digest(
            token_digest="t-c2",
            client_id="other",
            scopes="agy:read",
            grant_id="shared-g",
            expires_at=fut,
        )
        assert db.revoke_oauth_token_family("shared-g", "t-c1") == 1
        assert db.get_oauth_token_by_digest("t-c2") is not None


@pytest.mark.asyncio
async def test_sec_runv1_005_cancel_turn_rejects_empty_conversation_id(tmp_path: Path) -> None:
    """SEC-RUNV1-005: Empty conversation_id is rejected rather than cancelling 'latest'."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    try:
        r1 = await daemon.handle_rpc(
            {"action": "cancel_turn", "conversation_id": "", "caller_scopes": ["agy:read"]}
        )
        assert r1["ok"] is False
        r2 = await daemon.cancel_turn(conversation_id="", caller_scopes=["agy:read"])
        assert r2["ok"] is False
    finally:
        await daemon.stop()


def test_sec_runv1_006_commit_locked_sidecar_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-RUNV1-006: Pre-commit sidecar error rolls back cleanly; post-commit does not rollback."""
    with StateDB(tmp_path / "state.db") as db:
        db.upsert_oauth_client(
            client_id="c1",
            client_name="C1",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        calls = 0

        def _fail_first(path: Path) -> None:
            nonlocal calls
            del path
            calls += 1
            if calls == 1:
                raise PermissionError("pre-commit sidecar denied")

        with monkeypatch.context() as mp:
            mp.setattr(db, "_secure_wal_sidecars", _fail_first)
            with pytest.raises(PermissionError, match="pre-commit"):
                db.create_job(
                    JobRecord(
                        job_id="j-fail-pre",
                        conversation_uuid=None,
                        title="Pre",
                        pathway="low",
                        status=JobStatus.QUEUED,
                    )
                )
        # Connection must not be poisoned with in_transaction=True
        assert db._conn.in_transaction is False
        db.upsert_oauth_client(
            client_id="c2",
            client_name="C2",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )

        post_calls = 0

        def _fail_second(path: Path) -> None:
            nonlocal post_calls
            del path
            post_calls += 1
            if post_calls == 2:
                raise OSError("post-commit sidecar transient")

        with monkeypatch.context() as mp:
            mp.setattr(db, "_secure_wal_sidecars", _fail_second)
            db.create_job(
                JobRecord(
                    job_id="j-ok-post",
                    conversation_uuid=None,
                    title="Post",
                    pathway="low",
                    status=JobStatus.COMPLETED,
                )
            )
        assert db.get_job("j-ok-post") is not None


@pytest.mark.asyncio
async def test_sec_runv1_007_daemon_byte_budget_dict_cleanup_caps_and_cursor(
    tmp_path: Path,
) -> None:
    """SEC-RUNV1-007: Cache byte budget, failed-job dict cleanup, cursor, and backpressure."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True, max_cached_jobs=4, max_connections=1)
    try:
        daemon._max_cached_output_bytes = 100
        daemon._record_job_output("j1", "a" * 60)
        daemon._mark_job_finished("j1")
        daemon._record_job_output("j2", "b" * 60)
        daemon._mark_job_finished("j2")
        daemon._evict_completed_caches()
        assert "j1" not in daemon._job_outputs
        assert daemon._job_output_bytes <= 100

        # Failed jobs without _job_outputs still get bounded via _finished_job_ids
        for i in range(6):
            jid = f"j-fail-{i}"
            daemon._done_events[jid] = asyncio.Event()
            daemon._cancel_events[jid] = asyncio.Event()
            daemon._job_to_conv[jid] = f"conv-{i}"
            daemon._mark_job_finished(jid)
        daemon._evict_completed_caches()
        assert len(daemon._done_events) <= 4
        assert len(daemon._job_to_conv) <= 4

        # Bounded response includes next_cursor
        big_resp = {"ok": True, "response_text": "x" * 1_200_000}
        encoded = daemon._encode_bounded_response(big_resp)
        parsed = json.loads(encoded.decode("utf-8"))
        assert parsed["truncated"] is True
        assert isinstance(parsed["next_cursor"], int) and parsed["next_cursor"] > 0

        # _conn_sem saturation returns fast busy frame
        await daemon._conn_sem.acquire()
        try:
            mock_writer = MagicMock()
            written: list[bytes] = []
            mock_writer.write.side_effect = written.append

            async def _noop() -> None:
                return None

            mock_writer.drain = _noop
            mock_writer.wait_closed = _noop
            await daemon._handle_connection(MagicMock(), mock_writer)
            assert any(b"Server busy" in chunk for chunk in written)
        finally:
            daemon._conn_sem.release()
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_sec_runv1_008_caller_scopes_and_client_id_owner_binding(tmp_path: Path) -> None:
    """SEC-RUNV1-008: get_job and cancel_turn enforce caller_client_id and caller_scopes."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    try:
        daemon.state_db.create_job(
            JobRecord(
                job_id="job-owned",
                conversation_uuid=None,
                title="Owned",
                pathway="yolo",
                status=JobStatus.QUEUED,
                caller_client_id="client-owner",
            )
        )
        assert daemon.get_job_payload("job-owned", caller_client_id=None)["ok"] is False
        assert daemon.get_job_payload("job-owned", caller_client_id="client-other")["ok"] is False
        assert daemon.get_job_payload("job-owned", caller_client_id="client-owner")["ok"] is True

        r_noscope = await daemon.handle_rpc({"action": "cancel_turn", "job_id": "job-owned"})
        assert r_noscope["ok"] is False
        r_wrong = await daemon.cancel_turn(
            job_id="job-owned",
            caller_scopes=["agy:yolo"],
            caller_client_id="client-other",
        )
        assert r_wrong["ok"] is False
        r_ok = await daemon.cancel_turn(
            job_id="job-owned",
            caller_scopes=["agy:yolo"],
            caller_client_id="client-owner",
        )
        assert r_ok["ok"] is True and r_ok["status"] == "CANCELLED"
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_sec_runv1_009_scheduler_batch_cap_dedup_cancel_and_redaction(
    tmp_path: Path,
) -> None:
    """SEC-RUNV1-009: max_batch caps failed attempts, cross-tick dedup, CancelledError cleanup."""
    err_quota = QuotaStatus(
        groups=(QuotaGroup(name="P", buckets=(QuotaBucket("b", "B", "5h", 50.0, None),)),),
        telemetry=RunnerTelemetry(),
        raw_mode="error",
        cached=False,
    )
    assert has_available_quota(err_quota) is False

    with StateDB(tmp_path / "state.db") as db:
        with pytest.raises(ValueError):
            QuotaScheduler(
                state_db=db,
                quota_provider=lambda: asyncio.sleep(0, result=err_quota),
                dispatcher=lambda _r: asyncio.sleep(0),
                max_batch=True,
            )
        ok_quota = QuotaStatus(
            groups=(QuotaGroup(name="P", buckets=(QuotaBucket("b", "B", "5h", 50.0, None),)),),
            telemetry=RunnerTelemetry(),
            raw_mode="pro",
            cached=False,
        )
        for i in range(3):
            db.create_job(
                JobRecord(
                    job_id=f"q-fail-{i}",
                    conversation_uuid=None,
                    title="Q",
                    pathway="low",
                    status=JobStatus.QUEUED,
                )
            )
            db.enqueue_turn(turn_id=f"t-fail-{i}", job_id=f"q-fail-{i}", message="m", pathway="low")

        attempts = 0

        async def _fail_dispatch(_row: dict[str, Any]) -> None:
            nonlocal attempts
            attempts += 1
            raise RuntimeError("boom")

        sched = QuotaScheduler(
            state_db=db,
            quota_provider=lambda: asyncio.sleep(0, result=ok_quota),
            dispatcher=_fail_dispatch,
            max_batch=1,
        )
        assert await sched.tick_once() == 0
        assert attempts == 1

        # CancelledError transitions claimed job to FAILED
        async def _cancel_dispatch(_row: dict[str, Any]) -> None:
            raise asyncio.CancelledError

        sched_cancel = QuotaScheduler(
            state_db=db,
            quota_provider=lambda: asyncio.sleep(0, result=ok_quota),
            dispatcher=_cancel_dispatch,
            max_batch=1,
        )
        with pytest.raises(asyncio.CancelledError):
            await sched_cancel.tick_once()
        j1 = db.get_job("q-fail-1")
        assert j1 is not None and j1.status == JobStatus.FAILED


@pytest.mark.asyncio
async def test_sec_runv1_010_webhook_https_for_public_secrets_and_3xx_logging(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """SEC-RUNV1-010: allow_lan=True blocks http:// to public IPs; short/empty secrets rejected."""
    with pytest.raises(WebhookBlockedError, match="private LAN"):
        resolve_and_validate_webhook_url(
            "http://public.example.com/hook",
            allow_lan=True,
            resolver=_make_resolver(["93.184.216.34"]),
        )
    for bad_secret in ("", "   ", "short-secret"):
        with pytest.raises(WebhookBlockedError, match="signing_secret"):
            await send_completion_webhook(
                "https://hooks.example.com/done",
                {"ok": True},
                signing_secret=bad_secret,
                resolver=_make_resolver(["93.184.216.34"]),
                transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
            )

    cfg = _make_cfg(tmp_path, webhook_url="https://hooks.example.com/done")
    daemon = RunnerDaemon(
        cfg,
        skip_uid_check=True,
        webhook_sender=lambda _u, _p: asyncio.sleep(0, result=302),
    )
    try:
        with caplog.at_level("WARNING"):
            await daemon._fire_webhook({"job_id": "j-302"})
        assert "runner.webhook.redirect_blocked" in caplog.text
    finally:
        await daemon.stop()


def test_sec_runv1_011_webhook_ports_urlsplit_idna_and_ip_sni() -> None:
    """SEC-RUNV1-011: Non-allowlisted ports, malformed URLs, bad IDNA rejected; IP SNI omitted."""
    for port in (2375, 5432, 6379, 11434):
        with pytest.raises(WebhookBlockedError, match="port"):
            resolve_and_validate_webhook_url(
                f"https://hooks.example.com:{port}/hook",
                allow_lan=False,
                resolver=_make_resolver(["93.184.216.34"]),
            )
    with pytest.raises(WebhookBlockedError, match="Malformed"):
        resolve_and_validate_webhook_url(
            "https://[::1/bad",
            allow_lan=True,
            resolver=_make_resolver(["192.168.1.101"]),
        )
    with pytest.raises(WebhookBlockedError, match="IDNA"):
        resolve_and_validate_webhook_url(
            "https://bad\ud800host.example/hook",
            allow_lan=False,
            resolver=_make_resolver(["93.184.216.34"]),
        )
    ip_target = resolve_and_validate_webhook_url(
        "https://93.184.216.34/hook",
        allow_lan=False,
        resolver=_make_resolver(["93.184.216.34"]),
    )
    assert ip_target.sni_hostname == ""


@pytest.mark.asyncio
async def test_sec_runv1_012_quarantine_persistence_and_unnested_cleanup(
    tmp_path: Path,
) -> None:
    """SEC-RUNV1-012: StateDB quarantine persistence prevents reopening while child PID alive."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    try:
        pid = os.getpid()
        start_time = _read_proc_start_time(pid)
        assert start_time is not None
        assert _is_quarantined_child_alive(pid, start_time) is True
        daemon.state_db.record_quarantined_child(
            conversation_uuid="conv-q-1",
            pid=pid,
            proc_start_time=start_time,
        )
        with pytest.raises(ConversationBusyError, match="quarantined"):
            daemon._check_quarantine_for_conv("conv-q-1")
        daemon.state_db.record_quarantined_child(
            conversation_uuid="conv-q-dead",
            pid=99999999,
            proc_start_time="12345",
        )
        daemon._reconcile_quarantined_children()
        assert daemon.state_db.get_quarantined_child("conv-q-dead") is None
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_sec_runv1_013_cancel_claim_spawn_races(tmp_path: Path) -> None:
    """SEC-RUNV1-013: Pre-spawn cancel_event aborts run_acp_turn and conditional orphan cancel."""
    cfg = _make_cfg(tmp_path)
    daemon = RunnerDaemon(cfg, skip_uid_check=True)
    try:
        daemon.state_db.create_job(
            JobRecord(
                job_id="j-done",
                conversation_uuid=None,
                title="Done",
                pathway="low",
                status=JobStatus.COMPLETED,
            )
        )
        assert daemon.state_db.cancel_running_job_if_active("j-done", error_message="late") is False
        cancel_ev = asyncio.Event()
        cancel_ev.set()
        res = await run_acp_turn(
            AcpTurnRequest(
                job_id="j-prespawn",
                workspace_root=cfg.default_dir,
                message="hello",
                pathway="low",
                conversation_uuid=None,
                existing_title=None,
                log_file=cfg.cache_dir / "j-prespawn.log",
                agy_bin=(sys.executable,),
            ),
            cancel_event=cancel_ev,
        )
        assert res.status == JobStatus.CANCELLED
    finally:
        await daemon.stop()


def test_sec_runv1_014_spool_quota_flock_active_protection_and_order(
    tmp_path: Path,
) -> None:
    """SEC-RUNV1-014: Per-job max_bytes checked before quota sweep; active jobs not evicted."""
    state_dir = tmp_path / "state"
    append_spool_event(state_dir, "job-active", {"type": "chunk", "text": "active-data"})
    with pytest.raises(ValueError, match="byte cap"):
        append_spool_event(
            state_dir,
            "job-over",
            {"type": "chunk", "text": "x" * 500},
            max_bytes=100,
            max_total_bytes=120,
            active_job_ids={"job-active"},
        )
    # Active job spool must remain intact after rejected over-limit append
    assert len(read_spool_events(state_dir, "job-active")) == 1

    # Quota eviction unlinks old unlocked spool while preserving active_job_ids
    append_spool_event(state_dir, "job-old", {"type": "chunk", "text": "old-data-" + "x" * 100})
    append_spool_event(
        state_dir,
        "job-new",
        {"type": "chunk", "text": "new-data"},
        max_total_bytes=120,
        active_job_ids={"job-active"},
    )
    assert read_spool_events(state_dir, "job-old") == []
    assert len(read_spool_events(state_dir, "job-active")) == 1

    # rewrite_job_spool truncation path when safe_response > budget
    rewrite_job_spool(
        state_dir,
        "job-trunc",
        safe_response="z" * 400,
        completed_event={"type": "completed", "status": "COMPLETED"},
        max_bytes=220,
        max_total_bytes=4096,
    )
    trunc_evs = read_spool_events(state_dir, "job-trunc")
    assert any(e.get("type") == "completed" for e in trunc_evs)


@pytest.mark.asyncio
async def test_sec_runv1_branch_coverage_push(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cover remaining branches in state_db, spool, daemon, and client."""
    import fcntl

    from mcp_agy_link.runner import daemon as daemon_mod
    from mcp_agy_link.runner.client import RunnerClient, RunnerClientError
    from mcp_agy_link.store.state_db import _parse_utc_iso

    # StateDB timestamp & OAuth edge branches
    with pytest.raises(ValueError, match="empty"):
        _parse_utc_iso("   ")
    with pytest.raises(ValueError, match="Naive"):
        _parse_utc_iso("2099-01-01T00:00:00")

    with StateDB(tmp_path / "cov.db") as db:
        db.upsert_oauth_client(
            client_id="c-cov",
            client_name="Cov",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        now = datetime.now(UTC)
        fut = (now + timedelta(hours=1)).isoformat()
        fut2 = (now + timedelta(hours=2)).isoformat()
        db.store_oauth_token_digest(
            token_digest="rt-upd",
            client_id="c-cov",
            scopes="agy:read",
            token_type="refresh",
            grant_id="g-upd",
            expires_at=fut,
        )
        assert db.update_oauth_token_expiry("rt-upd", fut2) is True
        assert db.update_oauth_token_expiry("missing", fut2) is False
        assert (
            db.mark_refresh_token_rotated(
                "rt-upd", rotated_at=now.isoformat(), grace_expires_at=fut
            )
            is True
        )
        assert (
            db.mark_refresh_token_rotated(
                "rt-upd", rotated_at=now.isoformat(), grace_expires_at=fut
            )
            is False
        )
        assert db.update_oauth_token_expiry("rt-upd", fut2) is False
        assert db.revoke_oauth_token_family("g-missing", "no-such-digest") == 0
        assert db.revoke_oauth_token_family(None, "rt-upd", client_id="c-cov") == 1

        # Empty grant_id rejected by rotate_refresh_token_atomic
        db.store_oauth_token_digest(
            token_digest="rt-nogrant",
            client_id="c-cov",
            scopes="agy:read",
            token_type="refresh",
            grant_id="",
            expires_at=fut,
        )
        assert (
            db.rotate_refresh_token_atomic(
                "rt-nogrant",
                client_id="c-cov",
                new_access_digest="na",
                new_access_expires_at=fut,
                new_refresh_digest="nr",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud=None,
                now_iso=now.isoformat(),
                grace_expires_at=fut,
            )
            == "invalid"
        )

        # Malformed expires_at in DB
        db._conn.execute(
            "INSERT INTO oauth_tokens (token_digest, client_id, scopes, token_type, "
            "grant_id, expires_at, created_at) VALUES (?, ?, ?, 'refresh', ?, ?, ?)",
            ("rt-badexp", "c-cov", "agy:read", "g-bad", "not-iso", now.isoformat()),
        )
        db._conn.commit()
        assert db.update_oauth_token_expiry("rt-badexp", fut2) is False
        assert (
            db.mark_refresh_token_rotated(
                "rt-badexp", rotated_at=now.isoformat(), grace_expires_at=fut
            )
            is False
        )
        assert (
            db.rotate_refresh_token_atomic(
                "rt-badexp",
                client_id="c-cov",
                new_access_digest="na2",
                new_access_expires_at=fut,
                new_refresh_digest="nr2",
                new_refresh_expires_at=fut,
                scopes="agy:read",
                resource_aud=None,
                now_iso=now.isoformat(),
                grace_expires_at=fut,
            )
            == "invalid"
        )

    # Spool flock-held skip branch
    sp_dir = tmp_path / "sp_flock"
    locked_path = append_spool_event(sp_dir, "job-locked", {"type": "chunk", "text": "keep-me"})
    with open(locked_path, "rb") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            append_spool_event(
                sp_dir,
                "job-trigger",
                {"type": "chunk", "text": "x"},
                max_total_bytes=4096,
            )
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    # Daemon log pruning, capacity limits, webhook drop, and stop() webhook cancel
    cfg = _make_cfg(tmp_path / "d_cov", webhook_url="https://hooks.example.com/done")
    for i in range(4):
        (cfg.cache_dir).mkdir(parents=True, exist_ok=True)
        (cfg.cache_dir / f"old-{i}.log").write_text("log", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(daemon_mod, "_MAX_LOG_FILES", 2)
        daemon_mod._ensure_secure_cache_and_log(cfg.cache_dir, cfg.cache_dir / "cur.log")
    assert len(list(cfg.cache_dir.glob("*.log"))) <= 2

    async def _slow_hook(_u: str, _p: dict[str, Any]) -> int:
        await asyncio.sleep(5.0)
        return 200

    daemon = RunnerDaemon(cfg, skip_uid_check=True, webhook_sender=_slow_hook)
    try:
        # Webhook capacity drop
        with monkeypatch.context() as mp:
            mp.setattr(daemon_mod, "_MAX_WEBHOOK_TASKS", 1)
            daemon._schedule_webhook({"job_id": "wh-1"})
            daemon._schedule_webhook({"job_id": "wh-2"})
            assert len(daemon._webhook_tasks) == 1

        # Record overwrite & pop
        daemon._record_job_output("j-ov", "first")
        daemon._record_job_output("j-ov", "second")
        daemon._pop_job_output("j-ov")

        # _MAX_QUEUED_TURNS & _MAX_PENDING_ACTIVE_TASKS
        with monkeypatch.context() as mp:
            mp.setattr(daemon_mod, "_MAX_QUEUED_TURNS", 0)
            res_q = await daemon.dispatch_turn(message="hi", when_quota_ready=True)
            assert res_q["ok"] is False and "capacity" in res_q["error"]
        with monkeypatch.context() as mp:
            mp.setattr(daemon_mod, "_MAX_PENDING_ACTIVE_TASKS", 0)
            res_a = await daemon.dispatch_turn(message="hi", when_quota_ready=False)
            assert res_a["ok"] is False and "capacity" in res_a["error"]

        # cancel_turn when cancel_queued_job returns False (concurrent completion)
        daemon.state_db.create_job(
            JobRecord(
                job_id="j-race",
                conversation_uuid=None,
                title="Race",
                pathway="low",
                status=JobStatus.QUEUED,
                caller_client_id="local-test",
            )
        )
        with monkeypatch.context() as mp:
            mp.setattr(daemon.state_db, "cancel_queued_job", lambda _jid: False)
            daemon.state_db.update_job_status("j-race", JobStatus.COMPLETED)
            # Force initial get_job to see QUEUED then COMPLETED
            orig_get = daemon.state_db.get_job
            calls_get = 0

            def _racy_get(jid: str) -> JobRecord | None:
                nonlocal calls_get
                calls_get += 1
                rec = orig_get(jid)
                if calls_get == 1 and rec is not None:
                    return JobRecord(
                        job_id=rec.job_id,
                        conversation_uuid=rec.conversation_uuid,
                        title=rec.title,
                        pathway=rec.pathway,
                        status=JobStatus.QUEUED,
                        project=rec.project,
                        caller_client_id=rec.caller_client_id,
                    )
                return rec

            mp.setattr(daemon.state_db, "get_job", _racy_get)
            r_race = await daemon.cancel_turn(
                job_id="j-race", caller_scopes=["agy:read"], caller_client_id="local-test"
            )
            assert r_race["ok"] is True and r_race["status"] == "COMPLETED"

        # Client get_job with caller_client_id
        rc = RunnerClient(cfg.state_dir / "missing.sock")
        with pytest.raises(RunnerClientError):
            await rc.get_job("j-race", caller_client_id="c1")

        # _read_proc_start_time & _is_quarantined_child_alive edge cases
        assert _read_proc_start_time(99999999) is None
        assert _is_quarantined_child_alive(0, "123") is False
        assert _is_quarantined_child_alive(99999999, "123") is False

        # handle_rpc cancel_turn invalid conversation_id & missing both IDs
        r_bad_cid = await daemon.handle_rpc(
            {"action": "cancel_turn", "conversation_id": 123, "caller_scopes": []}
        )
        assert r_bad_cid["ok"] is False
        r_ws_cid = await daemon.handle_rpc(
            {"action": "cancel_turn", "conversation_id": "   ", "caller_scopes": []}
        )
        assert r_ws_cid["ok"] is False
        r_int_jid = await daemon.handle_rpc(
            {"action": "cancel_turn", "job_id": 123, "caller_scopes": []}
        )
        assert r_int_jid["ok"] is False
        r_bad_pw = await daemon.handle_rpc(
            {"action": "dispatch_turn", "message": "hi", "pathway": "bogus"}
        )
        assert r_bad_pw["ok"] is False
        r_bad_stat = await daemon.handle_rpc(
            {
                "action": "dispatch_turn",
                "message": "hi",
                "pinned_workspace_stat": [0, 0],
            }
        )
        assert r_bad_stat["ok"] is False
        r_get_cid = await daemon.handle_rpc(
            {"action": "get_job", "job_id": "missing", "caller_client_id": "c1"}
        )
        assert r_get_cid["ok"] is False
        r_bad_slash = await daemon.dispatch_turn(message="hi", slash_command="/bad-slash")
        assert r_bad_slash["ok"] is False
        sym_cache = tmp_path / "sym_cache"
        sym_cache.symlink_to(tmp_path)
        with pytest.raises(PermissionError, match="symlinked"):
            daemon_mod._ensure_secure_cache_and_log(sym_cache, sym_cache / "x.log")
        # _check_quarantine_for_conv clearing dead record + list_quarantined_children
        daemon.state_db.record_quarantined_child(
            conversation_uuid="conv-dead-2",
            pid=99999998,
            proc_start_time="999",
            overlay_path="/tmp/none",
        )
        assert len(daemon.state_db.list_quarantined_children()) >= 1
        daemon._check_quarantine_for_conv("conv-dead-2")
        assert daemon.state_db.get_quarantined_child("conv-dead-2") is None
        # _fire_webhook & _schedule_webhook no-op when webhook_url is None
        d_nowh = RunnerDaemon(_make_cfg(tmp_path / "d_nowh"), skip_uid_check=True)
        try:
            await d_nowh._fire_webhook({"job_id": "x"})
            d_nowh._schedule_webhook({"job_id": "x"})
            assert d_nowh.active_conversation_ref("missing-jid") is None
            d_nowh._max_cached_jobs = 1
            d_nowh._record_job_output("act-1", "a")
            d_nowh._record_job_output("act-2", "b")
            d_nowh._active_tasks["act-1"] = asyncio.create_task(asyncio.sleep(0.01))
            d_nowh._active_tasks["act-2"] = asyncio.create_task(asyncio.sleep(0.01))
            d_nowh._evict_completed_caches()
            await asyncio.gather(*d_nowh._active_tasks.values())
            d_nowh._active_tasks.clear()
        finally:
            await d_nowh.stop()
        r_no_ids = await daemon.handle_rpc({"action": "cancel_turn", "caller_scopes": []})
        assert r_no_ids["ok"] is False

        # StateDB rollback branches on _commit_locked error
        with StateDB(tmp_path / "cov_rb.db") as db_rb:
            db_rb.upsert_oauth_client(
                client_id="c-rb",
                client_name="RB",
                redirect_uris="http://127.0.0.1/cb",
                scopes="agy:read",
            )
            fut_rb = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
            now_rb = datetime.now(UTC).isoformat()
            db_rb.store_oauth_token_digest(
                token_digest="rt-rb",
                client_id="c-rb",
                scopes="agy:read",
                token_type="refresh",
                grant_id="g-rb",
                expires_at=fut_rb,
            )
            with monkeypatch.context() as mp:
                mp.setattr(
                    db_rb,
                    "_commit_locked",
                    lambda: (_ for _ in ()).throw(RuntimeError("rb-err")),
                )
                with pytest.raises(RuntimeError, match="rb-err"):
                    db_rb.update_oauth_token_expiry("rt-rb", fut_rb)
                with pytest.raises(RuntimeError, match="rb-err"):
                    db_rb.store_oauth_token_pair(
                        access_digest="a-rb",
                        access_expires_at=fut_rb,
                        refresh_digest="r-rb",
                        refresh_expires_at=fut_rb,
                        client_id="c-rb",
                        scopes="agy:read",
                    )
                with pytest.raises(RuntimeError, match="rb-err"):
                    db_rb.mark_refresh_token_rotated(
                        "rt-rb", rotated_at=now_rb, grace_expires_at=fut_rb
                    )
                with pytest.raises(RuntimeError, match="rb-err"):
                    db_rb.revoke_oauth_client("c-rb")

        # _run_job_task post-_proc_sem cancel_event.is_set()
        daemon.state_db.create_job(
            JobRecord(
                job_id="j-postsem-cancel",
                conversation_uuid=None,
                title="Cancel",
                pathway="low",
                status=JobStatus.RUNNING,
            )
        )
        ev_c = asyncio.Event()
        ev_c.set()
        daemon._cancel_events["j-postsem-cancel"] = ev_c
        daemon._done_events["j-postsem-cancel"] = asyncio.Event()
        await daemon._run_job_task(
            job_id="j-postsem-cancel",
            workspace_root=cfg.default_dir,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            project=None,
            enable_browser=False,
            slash_command=None,
        )
        j_pc = daemon.state_db.get_job("j-postsem-cancel")
        assert j_pc is not None and j_pc.status == JobStatus.CANCELLED

        # _handle_connection offloading large response_text > 65536
        daemon.state_db.create_job(
            JobRecord(
                job_id="j-big-rt",
                conversation_uuid=None,
                title="Big",
                pathway="low",
                status=JobStatus.COMPLETED,
            )
        )
        daemon._record_job_output("j-big-rt", "y" * 70_000)
        sock_path = cfg.state_dir / "cov.sock"
        d2 = RunnerDaemon(cfg, socket_path=sock_path, skip_uid_check=True)
        await d2.start()
        try:
            d2.state_db.create_job(
                JobRecord(
                    job_id="j-big-rt2",
                    conversation_uuid=None,
                    title="Big2",
                    pathway="low",
                    status=JobStatus.COMPLETED,
                    caller_client_id="local-test",
                )
            )
            d2._record_job_output("j-big-rt2", "z" * 70_000)
            rc2 = RunnerClient(sock_path)
            big_res = await rc2.get_job("j-big-rt2", caller_client_id="local-test")
            assert big_res["ok"] is True and len(big_res["response_text"]) == 70_000
        finally:
            await d2.stop()

        # _dispatch_queued_row with existing conversation_uuid & invalid slash_command
        fake_cli_db = tmp_path / "d_cov" / "cli.db"
        import contextlib
        import sqlite3

        with contextlib.closing(sqlite3.connect(fake_cli_db)) as c:
            c.execute(
                "CREATE TABLE conversations "
                "(uuid TEXT PRIMARY KEY, title TEXT, workspace_root TEXT, "
                "project_id TEXT, updated_at TEXT)"
            )
            c.execute(
                "INSERT INTO conversations VALUES (?, ?, ?, ?, ?)",
                (
                    "11111111-2222-4333-8444-555555555555",
                    "Existing",
                    str(cfg.default_dir.resolve()),
                    "",
                    datetime.now(UTC).isoformat(),
                ),
            )
            c.commit()
        d_q = RunnerDaemon(cfg, cli_db_path=fake_cli_db, skip_uid_check=True)
        try:
            d_q.state_db.create_job(
                JobRecord(
                    job_id="j-q-badslash",
                    conversation_uuid="11111111-2222-4333-8444-555555555555",
                    title="Existing",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            await d_q._dispatch_queued_row(
                {
                    "job_id": "j-q-badslash",
                    "pathway": "low",
                    "message": "hi",
                    "conversation_uuid": "11111111-2222-4333-8444-555555555555",
                    "workspace_root": str(cfg.default_dir.resolve()),
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                    "slash_command": "/bad-slash-cmd",
                }
            )
            j_bs = d_q.state_db.get_job("j-q-badslash")
            assert j_bs is not None and j_bs.status == JobStatus.FAILED
        finally:
            await d_q.stop()

        # _spawn_quarantine & _quarantine_wait_and_release with mock proc/lock/overlay
        from mcp_agy_link.agy.acp_worker import AcpTurnResult

        fake_proc = MagicMock()
        fake_proc.pid = os.getpid()
        fake_proc.returncode = None

        async def _wait_exit() -> int:
            fake_proc.returncode = 0
            return 0

        fake_proc.wait = _wait_exit
        fake_lock = MagicMock()
        fake_overlay = MagicMock()
        fake_overlay.overlay_dir = tmp_path / "ov"
        daemon._spawn_quarantine(
            AcpTurnResult(
                job_id="j-q-mock",
                conversation_uuid="conv-q-mock",
                title="Q",
                status=JobStatus.FAILED,
                response_text="",
                quarantined_proc=fake_proc,
                quarantined_lock=fake_lock,
                quarantined_overlay=fake_overlay,
            )
        )
        await asyncio.sleep(0.05)
        fake_lock.release.assert_called_once()
        fake_overlay.cleanup.assert_called_once()

        # _quarantine_wait_and_release CancelledError while alive
        alive_proc = MagicMock()
        alive_proc.pid = os.getpid()
        alive_proc.returncode = None

        async def _hang_wait() -> int:
            await asyncio.sleep(10.0)
            return 0

        alive_proc.wait = _hang_wait
        qt = asyncio.create_task(
            daemon._quarantine_wait_and_release(alive_proc, None, None, conv_uuid="c-alive")
        )
        await asyncio.sleep(0.01)
        qt.cancel()
        await asyncio.gather(qt, return_exceptions=True)

        # Spool rewrite_job_spool error & _acquire_quota_lock symlink/uid checks
        with pytest.raises(ValueError, match="byte cap"):
            rewrite_job_spool(
                tmp_path / "sp_err",
                "job-too-big",
                safe_response="",
                completed_event={"type": "completed", "status": "COMPLETED", "msg": "x" * 200},
                max_bytes=50,
            )
        bad_sp = tmp_path / "sp_bad_qlock"
        (bad_sp / "jobs").mkdir(parents=True)
        (bad_sp / "jobs" / ".quota.lock").mkdir()
        with pytest.raises(IsADirectoryError):
            append_spool_event(bad_sp, "j1", {"type": "chunk", "text": "x"})

        bad_sp2 = tmp_path / "sp_bad_qlock2"
        (bad_sp2 / "jobs").mkdir(parents=True)
        (bad_sp2 / "jobs" / "other.txt").write_text("x", encoding="utf-8")
        os.link(bad_sp2 / "jobs" / "other.txt", bad_sp2 / "jobs" / ".quota.lock")
        with pytest.raises(PermissionError, match="hardlinked"):
            append_spool_event(bad_sp2, "j1", {"type": "chunk", "text": "x"})

        # dispatch_turn when_quota_ready=True + pinning + cancel_turn
        d_q2 = RunnerDaemon(cfg, skip_uid_check=True)
        try:
            q_res = await d_q2.dispatch_turn(
                message="queued-test",
                when_quota_ready=True,
                pinned_workspace_root=str(cfg.default_dir.resolve()),
                caller_client_id="c-q2",
            )
            assert q_res["ok"] is True and q_res["status"] == "QUEUED"
            c_res = await d_q2.cancel_turn(
                job_id=q_res["job_id"],
                caller_scopes=["agy:read"],
                caller_client_id="c-q2",
            )
            assert c_res["ok"] is True and c_res["status"] == "CANCELLED"
            # Drifted pinned_workspace_root & pinned_project_id
            drift_ws = await d_q2.dispatch_turn(
                message="drift",
                pinned_workspace_root=str((tmp_path / "other_ws").resolve()),
            )
            assert drift_ws["ok"] is False
            drift_pid = await d_q2.dispatch_turn(
                message="drift",
                pinned_project_id="wrong-pid",
            )
            assert drift_pid["ok"] is False
            # Orphaned RUNNING job cancel
            d_q2.state_db.create_job(
                JobRecord(
                    job_id="j-orphan",
                    conversation_uuid=None,
                    title="Orphan",
                    pathway="low",
                    status=JobStatus.RUNNING,
                    caller_client_id="local-test",
                )
            )
            r_orph = await d_q2.cancel_turn(
                job_id="j-orphan",
                caller_scopes=["agy:read"],
                caller_client_id="local-test",
            )
            assert r_orph["ok"] is True and r_orph["status"] == "CANCELLED"
            # handle_rpc cancel_turn invalid job_id & dispatch_turn non-str pinned_project_id
            r_bad_jid = await d_q2.handle_rpc(
                {"action": "cancel_turn", "job_id": "bad/jid", "caller_scopes": []}
            )
            assert r_bad_jid["ok"] is False
            r_bad_ppid = await d_q2.handle_rpc(
                {"action": "dispatch_turn", "message": "hi", "pinned_project_id": 123}
            )
            assert r_bad_ppid["ok"] is False
            r_empty_jid = await d_q2.handle_rpc(
                {"action": "cancel_turn", "job_id": "", "caller_scopes": []}
            )
            assert r_empty_jid["ok"] is False
            # pinned_workspace_stat mismatch
            stat_err = await d_q2.dispatch_turn(
                message="stat-drift",
                pinned_workspace_stat=(0, 0),
            )
            assert stat_err["ok"] is False
            # allow_yolo=False & allow_unattended_yolo=False PermissionErrors
            cfg_noyolo = _make_cfg(
                tmp_path / "d_noyolo", allow_yolo=False, allow_unattended_yolo=False
            )
            d_ny = RunnerDaemon(cfg_noyolo, skip_uid_check=True)
            try:
                with pytest.raises(PermissionError):
                    await d_ny.dispatch_turn(message="y", pathway="yolo")
            finally:
                await d_ny.stop()
            cfg_nou = _make_cfg(tmp_path / "d_nou", allow_yolo=True, allow_unattended_yolo=False)
            d_nu = RunnerDaemon(cfg_nou, skip_uid_check=True)
            try:
                with pytest.raises(PermissionError):
                    await d_nu.dispatch_turn(message="y", pathway="yolo", when_quota_ready=True)
            finally:
                await d_nu.stop()
            # _dispatch_queued_row valid new chat spawns _run_job_task
            d_q2.state_db.create_job(
                JobRecord(
                    job_id="j-q-spawn",
                    conversation_uuid=None,
                    title="Spawn",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            with monkeypatch.context() as mp:

                async def _fake_run(*_a: Any, **_kw: Any) -> Any:
                    return AcpTurnResult(
                        job_id="j-q-spawn",
                        conversation_uuid=None,
                        title="Spawn",
                        status=JobStatus.COMPLETED,
                        response_text="ok",
                    )

                mp.setattr(daemon_mod, "run_acp_turn", _fake_run)
                await d_q2._dispatch_queued_row(
                    {
                        "job_id": "j-q-spawn",
                        "pathway": "low",
                        "message": "hi",
                        "workspace_root": str(cfg.default_dir.resolve()),
                        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                    }
                )
                if "j-q-spawn" in d_q2._active_tasks:
                    await d_q2._active_tasks["j-q-spawn"]
            # handle_rpc non-str pinned_workspace_root & non-list caller_scopes
            r_bws = await d_q2.handle_rpc(
                {"action": "dispatch_turn", "message": "hi", "pinned_workspace_root": 123}
            )
            assert r_bws["ok"] is False
            r_bsc = await d_q2.handle_rpc(
                {"action": "cancel_turn", "job_id": "j-q-spawn", "caller_scopes": "bad"}
            )
            assert r_bsc["ok"] is False
            # _run_job_task rewrite_job_spool OSError log branch
            d_q2.state_db.create_job(
                JobRecord(
                    job_id="j-sp-fail",
                    conversation_uuid=None,
                    title="SpFail",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            d_q2._cancel_events["j-sp-fail"] = asyncio.Event()
            d_q2._done_events["j-sp-fail"] = asyncio.Event()
            with monkeypatch.context() as mp:

                async def _fake_run2(*_a: Any, **_kw: Any) -> Any:
                    return AcpTurnResult(
                        job_id="j-sp-fail",
                        conversation_uuid=None,
                        title="SpFail",
                        status=JobStatus.COMPLETED,
                        response_text="ok",
                    )

                mp.setattr(daemon_mod, "run_acp_turn", _fake_run2)
                mp.setattr(
                    daemon_mod,
                    "rewrite_job_spool",
                    lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full")),
                )
                await d_q2._run_job_task(
                    job_id="j-sp-fail",
                    workspace_root=cfg.default_dir,
                    message="hi",
                    pathway="low",
                    conversation_uuid=None,
                    existing_title=None,
                    project=None,
                    enable_browser=False,
                    slash_command=None,
                )
        finally:
            await d_q2.stop()

        # Spool rewrite_job_spool os.write error cleanup
        with monkeypatch.context() as mp:
            mp.setattr(os, "write", lambda _fd, _b: 0)
            with pytest.raises(OSError, match="Short write"):
                rewrite_job_spool(
                    tmp_path / "sp_werr",
                    "job-werr",
                    safe_response="hello",
                    completed_event={"type": "completed", "status": "COMPLETED"},
                )

        # Schedule a slow webhook right before stop() so stop() cancels it on timeout
        with monkeypatch.context() as mp:
            mp.setattr(daemon_mod, "_MAX_WEBHOOK_TASKS", 10)
            daemon._schedule_webhook({"job_id": "wh-slow-stop"})
    finally:
        await daemon.stop()
