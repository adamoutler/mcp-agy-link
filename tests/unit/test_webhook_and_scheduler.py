"""Unit tests for SSRF-safe DNS-pinned webhooks and QuotaScheduler."""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_agy_link.agy.quota import QuotaBucket, QuotaGroup, QuotaStatus
from mcp_agy_link.models import JobRecord, JobStatus, RunnerTelemetry
from mcp_agy_link.runner.scheduler import QuotaScheduler, has_available_quota
from mcp_agy_link.runner.webhook import (
    WebhookBlockedError,
    resolve_and_validate_webhook_url,
    send_completion_webhook,
)
from mcp_agy_link.store.state_db import StateDB


def _make_resolver(ips: list[str]) -> Any:
    def _resolve(host: str, port: int, type: int = 0) -> list[Any]:
        del host, type
        out: list[Any] = []
        for ip in ips:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            out.append((fam, socket.SOCK_STREAM, 6, "", (ip, port)))
        return out

    return _resolve


def test_webhook_ssrf_blocking_and_dns_pinning() -> None:
    # Public IP succeeds and pins IP literal while keeping Host header & SNI
    target = resolve_and_validate_webhook_url(
        "https://hooks.example.com/notify?a=1",
        allow_lan=False,
        resolver=_make_resolver(["93.184.216.34"]),
    )
    assert target.pinned_url == "https://93.184.216.34:443/notify?a=1"
    assert target.host_header == "hooks.example.com"
    assert target.sni_hostname == "hooks.example.com"

    # IPv6 public literal
    v6_target = resolve_and_validate_webhook_url(
        "https://hooks.example.com:8443/v6",
        allow_lan=False,
        resolver=_make_resolver(["2606:2800:220:1:248:1893:25c8:1946"]),
    )
    assert "[2606:2800:220:1:248:1893:25c8:1946]:8443" in v6_target.pinned_url
    assert v6_target.host_header == "hooks.example.com:8443"

    # Always-blocked metadata, loopback, RFC1918, IPv4-mapped metadata, bad schemes/userinfo
    blocked_cases = [
        ("http://169.254.169.254/latest/meta-data", ["169.254.169.254"], True),
        ("http://[fd00:ec2::254]/meta", ["fd00:ec2::254"], True),
        ("http://mapped.example/x", ["::ffff:169.254.169.254"], True),
        ("https://loopback.example/x", ["127.0.0.1"], False),
        ("https://lan.example/x", ["192.168.1.50"], False),
        ("https://rfc1918.example/x", ["10.0.0.5"], False),
        ("ftp://hooks.example.com/x", ["93.184.216.34"], False),
        ("https://user:pass@hooks.example.com/x", ["93.184.216.34"], False),
        ("https:///nohost", ["93.184.216.34"], False),
        ("https://empty.example/x", [], False),
    ]
    for url, ips, allow_lan in blocked_cases:
        with pytest.raises(WebhookBlockedError):
            resolve_and_validate_webhook_url(
                url,
                allow_lan=allow_lan,
                resolver=_make_resolver(ips),
            )

    # LAN allowed when explicitly opted in (still blocks metadata above)
    lan_ok = resolve_and_validate_webhook_url(
        "http://home.lan:8090/hook",
        allow_lan=True,
        resolver=_make_resolver(["192.168.1.101"]),
    )
    assert lan_ok.pinned_url == "http://192.168.1.101:8090/hook"

    def _fail_dns(host: str, port: int, type: int = 0) -> list[Any]:
        del host, port, type
        raise socket.gaierror("NXDOMAIN")

    with pytest.raises(WebhookBlockedError, match="DNS resolution failed"):
        resolve_and_validate_webhook_url("https://bad.example/x", resolver=_fail_dns)


@pytest.mark.asyncio
async def test_send_completion_webhook_redacts_and_caps_and_no_redirects() -> None:
    captured: list[httpx.Request] = []
    secret = "gh" + "p_" + "Q" * 36

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        if request.url.path == "/redir":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/secret"})
        return httpx.Response(200, content=b"x" * 70_000)

    transport = httpx.MockTransport(_handler)
    code = await send_completion_webhook(
        "https://hooks.example.com/done",
        {"summary": f"token {secret}", "items": [f"nested {secret}"]},
        resolver=_make_resolver(["93.184.216.34"]),
        transport=transport,
    )
    assert code == 200
    assert len(captured) == 1
    assert captured[0].headers["host"] == "hooks.example.com"
    assert secret.encode("utf-8") not in captured[0].content
    assert b"[REDACTED]" in captured[0].content

    # Redirect is NOT followed
    redir_code = await send_completion_webhook(
        "https://hooks.example.com/redir",
        {"ok": True},
        resolver=_make_resolver(["93.184.216.34"]),
        transport=transport,
    )
    assert redir_code == 302
    assert len(captured) == 2

    # Payload > 64 KiB rejected before network send
    with pytest.raises(WebhookBlockedError, match="65536"):
        await send_completion_webhook(
            "https://hooks.example.com/done",
            {"blob": "z" * 70_000},
            resolver=_make_resolver(["93.184.216.34"]),
            transport=transport,
        )


@pytest.mark.asyncio
async def test_quota_scheduler_dispatches_on_available_quota(tmp_path: Path) -> None:
    empty_status = QuotaStatus(
        groups=(), telemetry=RunnerTelemetry(), raw_mode="payg", cached=False
    )
    exhausted = QuotaStatus(
        groups=(
            QuotaGroup(
                name="Pro",
                buckets=(
                    QuotaBucket(
                        bucket_id="pro",
                        name="Pro",
                        window="5h",
                        remaining_percent=0.0,
                        reset_time=None,
                    ),
                ),
            ),
        ),
        telemetry=RunnerTelemetry(),
        raw_mode="pro",
        cached=False,
    )
    available = QuotaStatus(
        groups=(
            QuotaGroup(
                name="Pro",
                buckets=(
                    QuotaBucket(
                        bucket_id="pro",
                        name="Pro",
                        window="5h",
                        remaining_percent=50.0,
                        reset_time=None,
                    ),
                ),
            ),
        ),
        telemetry=RunnerTelemetry(),
        raw_mode="pro",
        cached=False,
    )
    assert has_available_quota(empty_status) is True
    assert has_available_quota(exhausted) is False
    assert has_available_quota(available) is True

    dispatched: list[dict[str, Any]] = []
    current_quota = exhausted

    async def _quota() -> QuotaStatus:
        return current_quota

    async def _dispatch(row: dict[str, Any]) -> None:
        dispatched.append(row)

    with StateDB(tmp_path / "state.db") as db:
        sched = QuotaScheduler(
            state_db=db,
            quota_provider=_quota,
            dispatcher=_dispatch,
            poll_interval_seconds=0.05,
        )
        assert await sched.tick_once() == 0
        db.create_job(
            JobRecord(
                job_id="q-1",
                conversation_uuid=None,
                title="Queued Turn",
                pathway="low",
                status=JobStatus.QUEUED,
            )
        )
        db.enqueue_turn(turn_id="t-1", job_id="q-1", message="run when ready", pathway="low")
        # Stale cancelled turn gets cleaned up
        db.create_job(
            JobRecord(
                job_id="q-stale",
                conversation_uuid=None,
                title="Stale",
                pathway="low",
                status=JobStatus.CANCELLED,
            )
        )
        db.enqueue_turn(turn_id="t-stale", job_id="q-stale", message="skip", pathway="low")

        assert await sched.tick_once() == 0
        current_quota = available
        assert await sched.tick_once() == 1
        assert len(dispatched) == 1
        assert dispatched[0]["job_id"] == "q-1"
        job = db.get_job("q-1")
        assert job is not None and job.status == JobStatus.RUNNING

        sched.start()
        # Calling start() twice while active is a no-op
        sched.start()
        await asyncio.sleep(0.08)
        await sched.stop()
        # Calling stop() again is idempotent
        await sched.stop()

        # Malformed row without turn_id / race where dequeue_turn returns False
        assert await sched.tick_once() == 0
        monkeypatch_list: list[dict[str, str | None]] = [
            {"turn_id": "", "job_id": "q-x"},
            {"turn_id": "t-ghost", "job_id": "q-1"},
        ]
        orig_list = db.list_queued_turns
        db.list_queued_turns = lambda: monkeypatch_list  # type: ignore[method-assign]
        try:
            db.update_job_status("q-1", JobStatus.QUEUED)
            assert await sched.tick_once() == 0
        finally:
            db.list_queued_turns = orig_list  # type: ignore[method-assign]

    # Cover plain int/bool scrub + HTTP non-TLS branch under explicit allow_lan=True
    target_env = resolve_and_validate_webhook_url(
        "http://home.lan/hook",
        allow_lan=True,
        resolver=_make_resolver(["192.168.1.101"]),
    )
    assert target_env.pinned_url == "http://192.168.1.101:80/hook"
    http_code = await send_completion_webhook(
        "http://home.lan/hook",
        {"count": 3, "flag": True},
        allow_lan=True,
        resolver=_make_resolver(["192.168.1.101"]),
        transport=httpx.MockTransport(lambda req: httpx.Response(204, content=b"")),
    )
    assert http_code == 204
