"""Regression tests for Round 2 oauth-pairing-ingress findings SEC-OAUTHV1-001..008."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl
from starlette.applications import Starlette

from mcp_agy_link.agy.doctor import DoctorReport
from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE, YOLO_SCOPE
from mcp_agy_link.oauth.consent_ui import CONSENT_CSP_HEADER, build_consent_csp_header
from mcp_agy_link.oauth.endpoints import (
    _MAX_OAUTH_CLIENTS,
    _MAX_PENDING_CIMD_PER_IP,
    AgyOAuthProvider,
    OAuthFlowError,
    SlidingWindowRateLimiter,
    _canonicalize_rate_limit_key,
    _parse_allowed_redirect_origins,
    append_query_params_verbatim,
    build_oauth_routes,
    compute_s256_challenge,
    validate_redirect_uri,
)
from mcp_agy_link.oauth.pairing import run_pair_wizard
from mcp_agy_link.store.state_db import StateDB, hash_token
from mcp_agy_link.tunnel.detect import IngressReport, detect_ingress


def _make_cfg(tmp_path: Path, *, allow_yolo: bool = True) -> AppConfig:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(exist_ok=True)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(exist_ok=True)
    return AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=allow_yolo,
        public_url="https://agy.example.com",
    )


def _open_pair(sdb: StateDB, code: str = "ABCD-2345", sid: str = "pair-test-1") -> None:
    sdb.create_pairing_session(
        session_id=sid,
        code_digest=hash_token(code, key=sdb.hmac_key),
        expires_at="2099-01-01T00:00:00+00:00",
    )


def _extract_csrf(html_body: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_body)
    assert m is not None
    return m.group(1)


def _build_oauth_app(
    cfg: AppConfig,
    sdb: StateDB,
    *,
    limiter: SlidingWindowRateLimiter | None = None,
    cimd_resolver: Any = None,
    cimd_transport: Any = None,
) -> tuple[Starlette, AgyOAuthProvider, SlidingWindowRateLimiter]:
    provider = AgyOAuthProvider(
        cfg,
        sdb,
        public_issuer="https://agy.example.com",
        cimd_resolver=cimd_resolver,
        cimd_transport=cimd_transport,
    )
    rl = limiter or SlidingWindowRateLimiter()
    routes = build_oauth_routes(
        provider,
        rl,
        client_ip_getter=lambda req: req.headers.get("x-test-ip", "198.51.100.10"),
    )
    return Starlette(routes=routes), provider, rl


@pytest.mark.asyncio
async def test_sec_oauthv1_001_authorize_scope_binding_and_refresh_empty_scope(
    tmp_path: Path,
) -> None:
    """SEC-OAUTHV1-001: Honor/bind ?scope= on authorize and reject empty scope='' on refresh."""
    cfg = _make_cfg(tmp_path, allow_yolo=True)
    with StateDB(cfg.state_db_path) as sdb:
        _open_pair(sdb, "PAIR-1111")
        app, provider, _ = _build_oauth_app(cfg, sdb)
        redir = "http://127.0.0.1:43210/cb"
        client_info = OAuthClientInformationFull(
            client_id="client-1",
            client_name="Test Client",
            redirect_uris=[AnyUrl(redir)],
            token_endpoint_auth_method="none",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            scope=f"{READ_SCOPE} {YOLO_SCOPE}",
        )
        await provider.register_client(client_info)

        # AgyOAuthProvider.authorize() intersects params.scopes with client.scope
        ro_client = OAuthClientInformationFull(
            client_id="client-ro",
            client_name="RO Client",
            redirect_uris=[AnyUrl(redir)],
            token_endpoint_auth_method="none",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            scope=READ_SCOPE,
        )
        await provider.register_client(ro_client)
        auth_url = await provider.authorize(
            ro_client,
            AuthorizationParams(
                state="st1",
                scopes=[READ_SCOPE, YOLO_SCOPE],
                code_challenge=compute_s256_challenge("v" * 64),
                redirect_uri=AnyUrl(redir),
                redirect_uri_provided_explicitly=True,
                resource="https://agy.example.com/mcp",
            ),
        )
        assert "code=" in auth_url

        verifier = "v" * 64
        challenge = compute_s256_challenge(verifier)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://agy.example.com",
        ) as cl:
            # Unknown scope rejected
            bad_scope = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "client-1",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "agy:read admin",
                },
            )
            assert bad_scope.status_code == 400
            assert bad_scope.json()["error"] == "invalid_scope"

            # Explicit scope=agy:read hides agy:yolo checkbox and binds scope in hidden field + CSRF
            get_ro = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "client-1",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": READ_SCOPE,
                },
            )
            assert get_ro.status_code == 200
            assert 'name="scope" value="agy:read"' in get_ro.text
            assert 'name="scope_yolo"' not in get_ro.text
            csrf_ro = _extract_csrf(get_ro.text)

            # Tampering scope in POST fails CSRF (403)
            tamper = await cl.post(
                "/oauth/authorize",
                data={
                    "csrf_token": csrf_ro,
                    "client_id": "client-1",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": "https://agy.example.com/mcp",
                    "scope": f"{READ_SCOPE} {YOLO_SCOPE}",
                    "scope_yolo": YOLO_SCOPE,
                    "pairing_code": "PAIR-1111",
                    "decision": "approve",
                },
            )
            assert tamper.status_code == 403

            # Even with valid scope=agy:read and injected scope_yolo=agy:yolo, code stays agy:read
            get_ro2 = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "client-1",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": READ_SCOPE,
                },
            )
            csrf_ro2 = _extract_csrf(get_ro2.text)
            post_ro = await cl.post(
                "/oauth/authorize",
                data={
                    "csrf_token": csrf_ro2,
                    "client_id": "client-1",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": "https://agy.example.com/mcp",
                    "scope": READ_SCOPE,
                    "scope_yolo": YOLO_SCOPE,
                    "pairing_code": "PAIR-1111",
                    "decision": "approve",
                },
            )
            assert post_ro.status_code == 302
            code_ro = post_ro.headers["location"].split("code=")[1].split("&")[0]
            tok_ro = await cl.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code_ro,
                    "redirect_uri": redir,
                    "client_id": "client-1",
                    "code_verifier": verifier,
                },
            )
            assert tok_ro.status_code == 200
            assert tok_ro.json()["scope"] == READ_SCOPE

            # Explicit empty scope='' on GET /oauth/authorize resolves to [READ_SCOPE]
            _open_pair(sdb, "PAIR-2222", sid="pair-test-2")
            get_empty = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "client-1",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "",
                },
            )
            assert get_empty.status_code == 200
            assert 'name="scope_yolo"' not in get_empty.text

            # Now mint a full agy:read agy:yolo grant and test refresh_token with scope=""
            get_full = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "client-1",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert 'name="scope_yolo"' in get_full.text
            post_full = await cl.post(
                "/oauth/authorize",
                data={
                    "csrf_token": _extract_csrf(get_full.text),
                    "client_id": "client-1",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": "https://agy.example.com/mcp",
                    "pairing_code": "PAIR-2222",
                    "scope_yolo": YOLO_SCOPE,
                    "decision": "approve",
                },
            )
            assert post_full.status_code == 302
            code_full = post_full.headers["location"].split("code=")[1].split("&")[0]
            tok_full = await cl.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code_full,
                    "redirect_uri": redir,
                    "client_id": "client-1",
                    "code_verifier": verifier,
                },
            )
            rt = tok_full.json()["refresh_token"]

            # Explicit scope="" on refresh_token must NOT widen to full grant
            empty_ref = await cl.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": rt,
                    "client_id": "client-1",
                    "scope": "",
                },
            )
            assert empty_ref.status_code == 400
            assert empty_ref.json()["error"] == "invalid_scope"

            # Explicit scope=agy:read narrows grant cleanly
            narrow_ref = await cl.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": rt,
                    "client_id": "client-1",
                    "scope": READ_SCOPE,
                },
            )
            assert narrow_ref.status_code == 200
            assert narrow_ref.json()["scope"] == READ_SCOPE


@pytest.mark.asyncio
async def test_sec_oauthv1_002_pairing_lockout_status_wizard_exit_and_csrf_clear(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """SEC-OAUTHV1-002: Lockout sets locked_out, logs warning, wizard exits 1, CSRF cleared."""
    cfg = _make_cfg(tmp_path)
    with StateDB(cfg.state_db_path) as sdb:
        _open_pair(sdb, "GOOD-9999", sid="pair-lockout")
        app, provider, _ = _build_oauth_app(cfg, sdb)
        redir = "http://127.0.0.1:43210/cb"
        await provider.register_client(
            OAuthClientInformationFull(
                client_id="client-lock",
                client_name="Lock Client",
                redirect_uris=[AnyUrl(redir)],
                token_endpoint_auth_method="none",
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                scope=READ_SCOPE,
            )
        )
        challenge = compute_s256_challenge("v" * 64)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://agy.example.com",
        ) as cl:
            g = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "client-lock",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert "__Host-agy_csrf" in g.cookies
            csrf = _extract_csrf(g.text)
            fail_post = await cl.post(
                "/oauth/authorize",
                data={
                    "csrf_token": csrf,
                    "client_id": "client-lock",
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": "https://agy.example.com/mcp",
                    "pairing_code": "SECRET-BAD-CODE",
                    "decision": "approve",
                },
            )
            assert fail_post.status_code == 403
            # CSRF cookie must be cleared on POST failure
            set_cookie = fail_post.headers.get("set-cookie", "")
            assert "__Host-agy_csrf=" in set_cookie and "Max-Age=0" in set_cookie

        with caplog.at_level(logging.WARNING):
            for _ in range(9):
                assert sdb.verify_and_consume_any_pairing_code("WRONG-1234") is False
        assert sdb.get_pairing_session_status("pair-lockout") == "locked_out"
        assert "pairing.session_locked_out" in caplog.text
        assert "WRONG-1234" not in caplog.text

    # run_pair_wizard must exit non-zero on locked_out or invalidated
    import io

    out_buf = io.StringIO()
    err_buf = io.StringIO()

    def _fake_doctor(**_kw: Any) -> DoctorReport:
        return DoctorReport(
            euid=1000,
            uid_check_ok=True,
            uid_check_detail="ok",
            healthy=True,
            landlock_abi=3,
            bwrap_ok=True,
            bwrap_detail="ok",
            acp_handshake_ok=True,
            acp_handshake_detail="ok",
            pre_tool_use_ok=True,
        )

    def _fake_ingress(_url: str | None) -> IngressReport:
        return IngressReport(
            ok=True,
            kind="explicit_https",
            public_issuer="https://agy.example.com",
            mcp_url="https://agy.example.com/mcp",
            persistent=True,
            warnings=(),
            remediation=(),
        )

    def _lockout_on_sleep(_sec: float) -> None:
        with StateDB(cfg.state_db_path) as sdb2:
            for _ in range(10):
                sdb2.verify_and_consume_any_pairing_code("BAD-0000")

    rc = run_pair_wizard(
        cfg,
        doctor_fn=_fake_doctor,
        ingress_fn=_fake_ingress,
        sleep_fn=_lockout_on_sleep,
        out=out_buf,
        err=err_buf,
    )
    assert rc == 1
    assert "Pairing complete!" not in out_buf.getvalue()
    assert "locked out" in err_buf.getvalue()

    # Also verify invalidated pairing session exits 1 and get_pairing_session_status edge cases
    err_inv = io.StringIO()

    def _invalidate_on_sleep(_sec: float) -> None:
        with StateDB(cfg.state_db_path) as sdb3:
            sdb3.invalidate_active_pairing_sessions()

    rc_inv = run_pair_wizard(
        cfg,
        doctor_fn=_fake_doctor,
        ingress_fn=_fake_ingress,
        sleep_fn=_invalidate_on_sleep,
        out=io.StringIO(),
        err=err_inv,
    )
    assert rc_inv == 1
    assert "invalidated" in err_inv.getvalue()

    with StateDB(cfg.state_db_path) as sdb4:
        assert sdb4.get_pairing_session_status("nonexistent-session") is None
        sdb4.create_pairing_session(
            session_id="legacy-consumed",
            code_digest=hash_token("ABCD-1234", key=sdb4.hmac_key),
            expires_at="2099-01-01T00:00:00+00:00",
        )
        with sdb4._lock:
            sdb4._conn.execute(
                "UPDATE pairing_sessions SET consumed = 1, status = 'active' "
                "WHERE session_id = 'legacy-consumed'"
            )
            sdb4._commit_locked()
        assert sdb4.get_pairing_session_status("legacy-consumed") == "approved"


def test_sec_oauthv1_003_ipv6_rate_limit_canonicalization_and_bounded_eviction() -> None:
    """SEC-OAUTHV1-003: Unified /64 IPv6 normalization and bounded rate-limiter eviction."""
    assert _canonicalize_rate_limit_key("2001:db8:1:2::/64") == "2001:db8:1:2::"
    assert _canonicalize_rate_limit_key("2001:db8:1:2::dead:beef") == "2001:db8:1:2::"
    assert _canonicalize_rate_limit_key("2001:db8:1:2:ffff::1/64") == "2001:db8:1:2::"
    assert _canonicalize_rate_limit_key("2001:db8:1:2::1/128") == "2001:db8:1:2::"
    assert _canonicalize_rate_limit_key("198.51.100.5/32") == "198.51.100.5"
    assert _canonicalize_rate_limit_key("not-an-ip/bad") == "not-an-ip/bad"

    rl = SlidingWindowRateLimiter(max_keys=4)
    assert rl.allow("b", "2001:db8:1:2::/64", limit=2) is True
    assert rl.allow("b", "2001:db8:1:2::99", limit=2) is True
    assert rl.allow("b", "2001:db8:1:2::aa", limit=2) is False

    # Fill bucket with throttled keys and non-throttled keys to exercise bounded eviction branches
    for idx in range(10):
        assert rl.allow("b2", f"198.51.100.{idx}", limit=5) is True
    rl_full = SlidingWindowRateLimiter(max_keys=2)
    for ip_idx in (1, 2):
        assert rl_full.allow("b3", f"198.51.100.{ip_idx}", limit=1) is True
    assert rl_full.allow("b3", "198.51.100.3", limit=1) is True
    # Also exercise expired key eviction branch
    assert rl_full.allow("b3", "198.51.100.4", limit=1, window_seconds=-1.0) is True


@pytest.mark.asyncio
async def test_sec_oauthv1_004_cimd_dedicated_dns_executor_negative_cache_and_global_get_cap(
    tmp_path: Path,
) -> None:
    """SEC-OAUTHV1-004: Dedicated DNS executor, negative cache, and authorize:GET:global cap."""
    cfg = _make_cfg(tmp_path)
    calls = 0

    def _failing_resolver(*_args: Any, **_kwargs: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        raise OSError("dns failure")

    with StateDB(cfg.state_db_path) as sdb:
        _open_pair(sdb, "PAIR-4444")
        app, provider, rl = _build_oauth_app(cfg, sdb, cimd_resolver=_failing_resolver)

        # First fetch fails and populates negative cache; second skips resolver
        with pytest.raises(OAuthFlowError):
            await provider.get_client(
                "https://bad-dns.example.com/client.json", allow_cimd_fetch=True
            )
        assert calls == 1
        with pytest.raises(OAuthFlowError):
            await provider.get_client(
                "https://bad-dns.example.com/client.json", allow_cimd_fetch=True
            )
        assert calls == 1
        # Expired negative cache entry is evicted and re-fetched
        provider._negative_cimd_cache["https://bad-dns.example.com/client.json"] = 0.0
        with pytest.raises(OAuthFlowError):
            await provider.get_client(
                "https://bad-dns.example.com/client.json", allow_cimd_fetch=True
            )
        assert calls == 2

        # Global GET /oauth/authorize cap (60/min) across distinct IPs
        challenge = compute_s256_challenge("v" * 64)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://agy.example.com",
        ) as cl:
            for _ in range(60):
                rl.allow("authorize:GET:global", "__global__", limit=60)
            capped = await cl.get(
                "/oauth/authorize",
                headers={"x-test-ip": "203.0.113.99"},
                params={
                    "response_type": "code",
                    "client_id": "missing",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert capped.status_code == 429


@pytest.mark.asyncio
async def test_sec_oauthv1_005_cimd_metadata_digest_csrf_binding_and_per_ip_quota(
    tmp_path: Path,
) -> None:
    """SEC-OAUTHV1-005: Bind CIMD metadata digest in CSRF HMAC and enforce per-IP pending quota."""
    cfg = _make_cfg(tmp_path)
    cimd_url = "https://client.example.com/meta.json"
    redir = "https://claude.ai/api/mcp/auth_callback"

    doc_state = {"name": "Clean Client", "scope": READ_SCOPE}

    def _resolver(*_a: Any, **_kw: Any) -> list[Any]:
        return [(2, 1, 6, "", ("93.184.216.34", 443))]

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            json={
                "client_id": cimd_url,
                "client_name": doc_state["name"],
                "redirect_uris": [redir],
                "scope": doc_state["scope"],
            },
        )

    with StateDB(cfg.state_db_path) as sdb:
        _open_pair(sdb, "PAIR-5555")
        app, provider, _ = _build_oauth_app(
            cfg,
            sdb,
            cimd_resolver=_resolver,
            cimd_transport=httpx.MockTransport(_handler),
        )
        challenge = compute_s256_challenge("v" * 64)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://agy.example.com",
        ) as cl:
            g = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": cimd_url,
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert g.status_code == 200
            csrf = _extract_csrf(g.text)

            # Simulate eviction + re-fetch with mutated metadata
            provider._pending_cimd_clients.clear()
            doc_state["name"] = "Evil Mutated Client"
            doc_state["scope"] = f"{READ_SCOPE} {YOLO_SCOPE}"
            await provider.get_client(cimd_url, allow_cimd_fetch=True, client_ip="198.51.100.10")

            # POST with original CSRF must fail 403 because metadata digest changed!
            p = await cl.post(
                "/oauth/authorize",
                data={
                    "csrf_token": csrf,
                    "client_id": cimd_url,
                    "redirect_uri": redir,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": "https://agy.example.com/mcp",
                    "pairing_code": "PAIR-5555",
                    "decision": "approve",
                },
            )
            assert p.status_code == 403
            assert sdb.get_oauth_client(cimd_url) is None

        # Per-IP pending quota prevents one IP from evicting another IP's staged client
        owner_info = OAuthClientInformationFull(
            client_id="https://owner.example.com/c.json",
            client_name="Owner",
            redirect_uris=[AnyUrl(redir)],
        )
        provider._stage_pending_cimd(
            owner_info.client_id or "", owner_info, client_ip="198.51.100.1"
        )
        for idx in range(_MAX_PENDING_CIMD_PER_IP + 4):
            atk_info = OAuthClientInformationFull(
                client_id=f"https://atk{idx}.example.com/c.json",
                client_name=f"Atk {idx}",
                redirect_uris=[AnyUrl(redir)],
            )
            provider._stage_pending_cimd(
                atk_info.client_id or "", atk_info, client_ip="203.0.113.5"
            )
        assert "https://owner.example.com/c.json" in provider._pending_cimd_clients


@pytest.mark.asyncio
async def test_sec_oauthv1_006_dcr_global_rate_cap_and_oauth_clients_row_cap(
    tmp_path: Path,
) -> None:
    """SEC-OAUTHV1-006: Global register rate cap and oauth_clients row cap/pruning."""
    cfg = _make_cfg(tmp_path)
    with StateDB(cfg.state_db_path) as sdb:
        _open_pair(sdb, "PAIR-6666")
        app, provider, rl = _build_oauth_app(cfg, sdb)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://agy.example.com",
        ) as cl:
            for _ in range(60):
                rl.allow("register:global", "__global__", limit=60)
            capped = await cl.post(
                "/oauth/register",
                headers={"x-test-ip": "203.0.113.77"},
                json={"redirect_uris": ["http://127.0.0.1:43210/cb"]},
            )
            assert capped.status_code == 429

        # Fill oauth_clients up to _MAX_OAUTH_CLIENTS with unlinked rows; register_client prunes!
        assert sdb.prune_unlinked_oauth_clients(max_keep=_MAX_OAUTH_CLIENTS) == 0
        for idx in range(_MAX_OAUTH_CLIENTS):
            sdb.upsert_oauth_client(
                client_id=f"unlinked-{idx}",
                client_name="Old",
                redirect_uris='["http://127.0.0.1:43210/cb"]',
                scopes=READ_SCOPE,
            )
        assert sdb.count_oauth_clients() == _MAX_OAUTH_CLIENTS
        await provider.register_client(
            OAuthClientInformationFull(
                client_id="new-client-after-prune",
                client_name="New",
                redirect_uris=[AnyUrl("http://127.0.0.1:43210/cb")],
            )
        )
        assert sdb.count_oauth_clients() <= _MAX_OAUTH_CLIENTS

        # When all _MAX_OAUTH_CLIENTS have active tokens, register_client raises 503
        for idx in range(_MAX_OAUTH_CLIENTS - 1):
            cid = f"unlinked-{idx}"
            if sdb.get_oauth_client(cid) is None:
                sdb.upsert_oauth_client(
                    client_id=cid,
                    client_name="Linked",
                    redirect_uris='["http://127.0.0.1:43210/cb"]',
                    scopes=READ_SCOPE,
                )
            sdb.store_oauth_token_pair(
                access_digest=f"acc-{idx}",
                access_expires_at="2099-01-01T00:00:00+00:00",
                refresh_digest=f"ref-{idx}",
                refresh_expires_at="2099-01-01T00:00:00+00:00",
                client_id=cid,
                scopes=READ_SCOPE,
                resource_aud="https://agy.example.com/mcp",
                grant_id=f"grant-{idx}",
            )
        sdb.store_oauth_token_pair(
            access_digest="acc-new",
            access_expires_at="2099-01-01T00:00:00+00:00",
            refresh_digest="ref-new",
            refresh_expires_at="2099-01-01T00:00:00+00:00",
            client_id="new-client-after-prune",
            scopes=READ_SCOPE,
            resource_aud="https://agy.example.com/mcp",
            grant_id="grant-new",
        )
        with pytest.raises(OAuthFlowError) as exc_cap:
            await provider.register_client(
                OAuthClientInformationFull(
                    client_id="overflow-client",
                    client_name="Overflow",
                    redirect_uris=[AnyUrl("http://127.0.0.1:43210/cb")],
                )
            )
        assert exc_cap.value.status_code == 503


@pytest.mark.asyncio
async def test_sec_oauthv1_007_malformed_ipv6_urlsplit_no_500(tmp_path: Path) -> None:
    """SEC-OAUTHV1-007: Malformed IPv6 URLs never raise unhandled ValueError or HTTP 500."""
    bad_ipv6 = "https://[invalid-ipv6/cb"
    assert build_consent_csp_header(bad_ipv6) == CONSENT_CSP_HEADER
    assert _parse_allowed_redirect_origins([bad_ipv6], None) == set()
    with pytest.raises(OAuthFlowError):
        validate_redirect_uri(bad_ipv6)
    with pytest.raises(OAuthFlowError):
        append_query_params_verbatim(bad_ipv6, [("code", "abc")])
    rep = detect_ingress(bad_ipv6)
    assert rep.ok is False

    cfg = _make_cfg(tmp_path)
    with StateDB(cfg.state_db_path) as sdb:
        _open_pair(sdb, "PAIR-7777")
        app, _, _ = _build_oauth_app(cfg, sdb)
        challenge = compute_s256_challenge("v" * 64)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://agy.example.com",
        ) as cl:
            reg_bad = await cl.post("/oauth/register", json={"redirect_uris": [bad_ipv6]})
            assert reg_bad.status_code == 400
            assert reg_bad.json()["error"] == "invalid_redirect_uri"

            auth_bad = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": bad_ipv6,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert auth_bad.status_code == 400
            assert auth_bad.json()["error"] == "invalid_client"


@pytest.mark.asyncio
async def test_sec_oauthv1_008_dcr_oversized_json_int_returns_400_static_error(
    tmp_path: Path,
) -> None:
    """SEC-OAUTHV1-008: >4300-digit JSON int in POST /oauth/register returns 400 static error."""
    cfg = _make_cfg(tmp_path)
    with StateDB(cfg.state_db_path) as sdb:
        _open_pair(sdb, "PAIR-8888")
        app, _, _ = _build_oauth_app(cfg, sdb)
        huge_int = "9" * 4500
        payload = f'{{"redirect_uris":["http://127.0.0.1:43210/cb"],"num":{huge_int}}}'.encode()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://agy.example.com",
        ) as cl:
            resp = await cl.post(
                "/oauth/register",
                content=payload,
                headers={"Content-Type": "application/json"},
            )
            assert resp.status_code == 400
            body = resp.json()
            assert body["error"] == "invalid_client_metadata"
            assert body["error_description"] == "Malformed JSON body."
