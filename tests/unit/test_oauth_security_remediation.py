"""Regression tests for Batch 1 OAuth security remediation (SEC-OAUTH-001 through SEC-OAUTH-011)."""

from __future__ import annotations

import asyncio
import json
import secrets
import socket
import urllib.parse
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp.server.auth.provider import TokenError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.http_app import create_http_app
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE, YOLO_SCOPE
from mcp_agy_link.oauth.consent_ui import (
    CONSENT_CSP_HEADER,
    build_consent_csp_header,
    render_consent_page,
)
from mcp_agy_link.oauth.endpoints import (
    AgyOAuthProvider,
    OAuthFlowError,
    SlidingWindowRateLimiter,
    _compute_csrf_hmac,
    _is_public_global_ip,
    compute_s256_challenge,
    fetch_cimd_client,
    validate_redirect_uri,
)
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.store.state_db import StateDB, hash_token


def _make_cfg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, allow_yolo: bool = True
) -> AppConfig:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("MCP_AGY_DEFAULT_DIR", str(ws))
    return AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=allow_yolo,
        public_url="https://agy.example.com",
        trusted_proxies=("127.0.0.1",),
    )


def _open_pairing(sdb: StateDB, code: str = "TEST-1234") -> str:
    sdb.create_pairing_session(
        session_id=f"pair-{secrets.token_hex(6)}",
        code_digest=hash_token(code, key=sdb.hmac_key),
        expires_at=(datetime.now(UTC) + timedelta(seconds=600)).isoformat(),
    )
    return code


def _pub_resolver(ip: str = "93.184.216.34") -> Any:
    def _fn(host: str, port: int, type: int = 0) -> list[Any]:
        del host, type
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]

    return _fn


class _RawChunkStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for ch in self._chunks:
            yield ch


@pytest.mark.asyncio
async def test_sec_oauth_001_cimd_and_register_dos_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-OAUTH-001: pre-read pairing check, RecursionError, encoding/type, aiter_raw, timeout."""
    cfg = _make_cfg(tmp_path, monkeypatch)
    with StateDB(cfg.state_db_path) as sdb:
        app = create_http_app(
            cfg,
            public_url="https://agy.example.com",
            trusted_proxies=("127.0.0.1",),
            runner_client=RunnerClient(tmp_path / "dead.sock"),
            state_db=sdb,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 50001)),
            base_url="https://agy.example.com",
        ) as cl:
            # Closed pairing window must reject BEFORE reading >64 KiB body (403, not 413)
            r_closed = await cl.post("/oauth/register", content=b"{" + b"a" * 70_000)
            assert r_closed.status_code == 403
            assert r_closed.json()["error"] == "access_denied"

            # RecursionError in JSON parsing returns 400 (not 500)
            _open_pairing(sdb, "REC1-2345")

            def _boom_loads(_s: str) -> Any:
                raise RecursionError("max recursion depth exceeded")

            monkeypatch.setattr("mcp_agy_link.oauth.endpoints.json.loads", _boom_loads)
            r_deep = await cl.post("/oauth/register", content=b'{"a":1}')
            monkeypatch.undo()
            assert r_deep.status_code == 400
            assert r_deep.json()["error"] == "invalid_client_metadata"

    # Non-identity Content-Encoding rejected
    tr_gzip = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
            content=b"{}",
        )
    )
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client(
            "https://app.example/c.json", resolver=_pub_resolver(), transport=tr_gzip
        )

    # Non-application/json Content-Type rejected
    tr_html = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            content=b"<html></html>",
        )
    )
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client(
            "https://app.example/c.json", resolver=_pub_resolver(), transport=tr_html
        )

    # Streaming via aiter_raw() works for valid JSON and rejects >64 KiB stream
    valid_bytes = json.dumps(
        {
            "client_id": "https://app.example/stream.json",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
        }
    ).encode("utf-8")
    tr_stream_ok = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            stream=_RawChunkStream([valid_bytes[:20], valid_bytes[20:]]),
        )
    )
    info = await fetch_cimd_client(
        "https://app.example/stream.json",
        resolver=_pub_resolver(),
        transport=tr_stream_ok,
    )
    assert info.client_id == "https://app.example/stream.json"

    tr_stream_big = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            stream=_RawChunkStream([b"x" * 40_000, b"y" * 40_000]),
        )
    )
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client(
            "https://app.example/big.json",
            resolver=_pub_resolver(),
            transport=tr_stream_big,
        )

    # httpx.HTTPError converted to OAuthFlowError
    def _raise_conn(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("tls failed")

    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client(
            "https://app.example/err.json",
            resolver=_pub_resolver(),
            transport=httpx.MockTransport(_raise_conn),
        )

    # Total timeout enforced via asyncio.wait_for
    async def _slow_stream() -> AsyncIterator[bytes]:
        await asyncio.sleep(0.2)
        yield b"{}"

    class _SlowStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            await asyncio.sleep(0.2)
            yield b"{}"

    monkeypatch.setattr("mcp_agy_link.oauth.endpoints._CIMD_TOTAL_TIMEOUT_SECONDS", 0.05)
    tr_slow = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            stream=_SlowStream(),
        )
    )
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client(
            "https://app.example/slow.json",
            resolver=_pub_resolver(),
            transport=tr_slow,
        )


def test_sec_oauth_002_open_webui_allowlist_and_csp(monkeypatch: pytest.MonkeyPatch) -> None:
    """SEC-OAUTH-002: Open WebUI non-loopback callbacks require allowlist or same-origin."""
    monkeypatch.delenv("MCP_AGY_ALLOWED_REDIRECT_ORIGINS", raising=False)
    for evil in (
        "https://attacker.example/oauth/callback",
        "https://attacker.example/oauth/clients/agy/callback",
        "https://attacker.example/api/v1/auths/oauth/callback",
        "https://192.168.1.50/api/v1/auths/oauth/callback",
    ):
        with pytest.raises(OAuthFlowError):
            validate_redirect_uri(evil, public_issuer="https://agy.example.com")

    # Loopback Open WebUI & same-origin issuer remain allowed
    assert (
        validate_redirect_uri("http://localhost:3000/api/v1/auths/oauth/callback")
        == "http://localhost:3000/api/v1/auths/oauth/callback"
    )
    assert (
        validate_redirect_uri(
            "https://agy.example.com/oauth/callback",
            public_issuer="https://agy.example.com",
        )
        == "https://agy.example.com/oauth/callback"
    )

    # Configured MCP_AGY_ALLOWED_REDIRECT_ORIGINS enables trusted Open WebUI host
    monkeypatch.setenv("MCP_AGY_ALLOWED_REDIRECT_ORIGINS", "https://webui.trusted.example")
    assert (
        validate_redirect_uri("https://webui.trusted.example/api/v1/auths/oauth/callback")
        == "https://webui.trusted.example/api/v1/auths/oauth/callback"
    )
    with pytest.raises(OAuthFlowError):
        validate_redirect_uri("https://untrusted.example/api/v1/auths/oauth/callback")

    # Empty userinfo in build_consent_csp_header returns strict default CSP
    assert build_consent_csp_header("https://@attacker.example/cb") == CONSENT_CSP_HEADER
    assert build_consent_csp_header("https://attacker.example/cb\u202e") == CONSENT_CSP_HEADER


@pytest.mark.asyncio
async def test_sec_oauth_003_atomic_refresh_rotation_no_fork_and_family_revoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-OAUTH-003: single grace retry prevents forking; reuse revokes entire family."""
    cfg = _make_cfg(tmp_path, monkeypatch)
    with StateDB(cfg.state_db_path) as sdb:
        prov = AgyOAuthProvider(cfg, sdb, public_issuer="https://agy.example.com")
        client = OAuthClientInformationFull(
            client_id="c-rot",
            redirect_uris=[AnyUrl("http://127.0.0.1:9000/cb")],
            token_endpoint_auth_method="none",
        )
        await prov.register_client(client)
        code = prov.issue_authorization_code(
            client_id="c-rot",
            raw_redirect_uri="http://127.0.0.1:9000/cb",
            code_challenge="c" * 43,
            scopes=[READ_SCOPE],
            resource_aud="https://agy.example.com/mcp",
        )
        ac = await prov.load_authorization_code(client, code)
        assert ac is not None
        t1 = await prov.exchange_authorization_code(client, ac)
        assert t1.refresh_token is not None

        # First rotation: refresh_1 -> refresh_2
        rt1 = await prov.load_refresh_token(client, t1.refresh_token)
        assert rt1 is not None
        t2 = await prov.exchange_refresh_token(client, rt1, [])
        assert t2.refresh_token is not None and t2.refresh_token != t1.refresh_token

        # Single benign retry within 60s grace window: refresh_1 -> refresh_3
        rt1_grace = await prov.load_refresh_token(client, t1.refresh_token)
        assert rt1_grace is not None
        t3 = await prov.exchange_refresh_token(client, rt1_grace, [])
        assert t3.refresh_token is not None

        # Forked sibling refresh_2 must NOT be usable for refresh
        assert await prov.load_refresh_token(client, t2.refresh_token) is None

        # 3rd use of refresh_1 (grace already consumed) revokes entire grant_id family!
        assert await prov.load_refresh_token(client, t1.refresh_token) is None
        assert await prov.load_access_token(t3.access_token) is None
        assert await prov.load_refresh_token(client, t3.refresh_token) is None


@pytest.mark.asyncio
async def test_sec_oauth_004_scope_enforcement_and_empty_scope_no_yolo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-OAUTH-004: authorize enforces registered client scopes; scope='' never upgrades."""
    cfg = _make_cfg(tmp_path, monkeypatch, allow_yolo=True)
    with StateDB(cfg.state_db_path) as sdb:
        app = create_http_app(
            cfg,
            public_url="https://agy.example.com",
            trusted_proxies=("127.0.0.1",),
            runner_client=RunnerClient(tmp_path / "dead.sock"),
            state_db=sdb,
        )
        _open_pairing(sdb, "SCOP-1111")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 50002)),
            base_url="https://agy.example.com",
        ) as cl:
            # Explicit scope="" must register as agy:read ONLY, never agy:yolo
            reg = await cl.post(
                "/oauth/register",
                json={
                    "client_name": "ReadOnly",
                    "redirect_uris": ["http://127.0.0.1:9000/cb"],
                    "token_endpoint_auth_method": "none",
                    "scope": "",
                },
            )
            assert reg.status_code == 201
            assert reg.json()["scope"] == READ_SCOPE
            cid = reg.json()["client_id"]

            cc = compute_s256_challenge("v" * 64)
            get_r = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": "http://127.0.0.1:9000/cb",
                    "code_challenge": cc,
                    "code_challenge_method": "S256",
                },
            )
            assert get_r.status_code == 200
            # Consent UI must NOT offer scope_yolo checkbox to agy:read-only client
            assert 'name="scope_yolo"' not in get_r.text
            csrf = get_r.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]

            # Forged scope_yolo=agy:yolo in POST must NOT grant agy:yolo
            post_r = await cl.post(
                "/oauth/authorize",
                data={
                    "csrf_token": csrf,
                    "client_id": cid,
                    "redirect_uri": "http://127.0.0.1:9000/cb",
                    "code_challenge": cc,
                    "code_challenge_method": "S256",
                    "resource": "https://agy.example.com/mcp",
                    "pairing_code": "SCOP-1111",
                    "scope_yolo": "agy:yolo",
                    "decision": "approve",
                },
            )
            assert post_r.status_code == 302
            code = urllib.parse.parse_qs(urllib.parse.urlsplit(post_r.headers["location"]).query)[
                "code"
            ][0]
            tok = await cl.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "http://127.0.0.1:9000/cb",
                    "client_id": cid,
                    "code_verifier": "v" * 64,
                },
            )
            assert tok.status_code == 200
            assert tok.json()["scope"] == READ_SCOPE

    # CIMD with explicit scope="" must not upgrade to agy:yolo
    tr_empty_scope = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            json={
                "client_id": "https://app.example/ro.json",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "scope": "",
            },
        )
    )
    cimd_ro = await fetch_cimd_client(
        "https://app.example/ro.json",
        resolver=_pub_resolver(),
        transport=tr_empty_scope,
    )
    assert cimd_ro.scope == READ_SCOPE

    # Refresh with disallowed scope under --no-yolo raises TokenError("invalid_scope")
    cfg_no_yolo = _make_cfg(tmp_path / "noyolo", monkeypatch, allow_yolo=False)
    with StateDB(cfg_no_yolo.state_db_path) as sdb2:
        prov2 = AgyOAuthProvider(cfg_no_yolo, sdb2, public_issuer="https://agy.example.com")
        c2 = OAuthClientInformationFull(
            client_id="c2",
            redirect_uris=[AnyUrl("http://127.0.0.1:9000/cb")],
            token_endpoint_auth_method="none",
        )
        await prov2.register_client(c2)
        code2 = prov2.issue_authorization_code(
            client_id="c2",
            raw_redirect_uri="http://127.0.0.1:9000/cb",
            code_challenge="c" * 43,
            scopes=[READ_SCOPE],
            resource_aud="https://agy.example.com/mcp",
        )
        ac2 = await prov2.load_authorization_code(c2, code2)
        assert ac2 is not None
        t_pair = await prov2.exchange_authorization_code(c2, ac2)
        assert t_pair.refresh_token is not None
        rt2 = await prov2.load_refresh_token(c2, t_pair.refresh_token)
        assert rt2 is not None
        with pytest.raises(TokenError):
            await prov2.exchange_refresh_token(c2, rt2, [YOLO_SCOPE])


@pytest.mark.asyncio
async def test_sec_oauth_005_no_cimd_egress_on_token_revoke_and_deferred_db_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-OAUTH-005: /oauth/token and /oauth/revoke never fetch CIMD; GET authorize defers DB."""
    cfg = _make_cfg(tmp_path, monkeypatch)
    fetches = 0

    def _counting_tr(_req: httpx.Request) -> httpx.Response:
        nonlocal fetches
        fetches += 1
        return httpx.Response(
            200,
            json={
                "client_id": "https://cimd.example/c.json",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            },
        )

    with StateDB(cfg.state_db_path) as sdb:
        _open_pairing(sdb, "CIMD-5555")
        app = create_http_app(
            cfg,
            public_url="https://agy.example.com",
            trusted_proxies=("127.0.0.1",),
            runner_client=RunnerClient(tmp_path / "dead.sock"),
            state_db=sdb,
            cimd_resolver=_pub_resolver(),
            cimd_transport=httpx.MockTransport(_counting_tr),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 50003)),
            base_url="https://agy.example.com",
        ) as cl:
            # Token & revoke must NOT trigger CIMD fetch
            assert (
                await cl.post(
                    "/oauth/token",
                    data={
                        "client_id": "https://cimd.example/c.json",
                        "grant_type": "authorization_code",
                        "code": "x",
                    },
                )
            ).status_code == 401
            assert (
                await cl.post(
                    "/oauth/revoke",
                    data={"client_id": "https://cimd.example/c.json", "token": "x"},
                )
            ).status_code == 401
            assert fetches == 0
            assert sdb.get_oauth_client("https://cimd.example/c.json") is None

            # GET /oauth/authorize fetches CIMD once, but defers StateDB write until approval!
            cc = compute_s256_challenge("v" * 64)
            g = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "https://cimd.example/c.json",
                    "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                    "code_challenge": cc,
                    "code_challenge_method": "S256",
                },
            )
            assert g.status_code == 200
            assert fetches == 1
            assert sdb.get_oauth_client("https://cimd.example/c.json") is None


def test_sec_oauth_006_csrf_hmac_canonical_json() -> None:
    """SEC-OAUTH-006: canonical JSON prevents '<NONE>' sentinel and pipe field-shifting."""
    key = b"k" * 32
    h_none = _compute_csrf_hmac(
        key,
        nonce="n1",
        client_id="c1",
        redirect_uri="http://127.0.0.1:8080/cb",
        code_challenge="c" * 43,
        state=None,
        resource="https://agy.example.com/mcp",
    )
    h_sentinel = _compute_csrf_hmac(
        key,
        nonce="n1",
        client_id="c1",
        redirect_uri="http://127.0.0.1:8080/cb",
        code_challenge="c" * 43,
        state="<NONE>",
        resource="https://agy.example.com/mcp",
    )
    assert h_none != h_sentinel

    h_pipe_a = _compute_csrf_hmac(
        key,
        nonce="n1",
        client_id="https://a.example/x|y",
        redirect_uri="http://127.0.0.1:8080/cb",
        code_challenge="c" * 43,
        state="s1",
        resource="https://agy.example.com/mcp",
    )
    h_pipe_b = _compute_csrf_hmac(
        key,
        nonce="n1",
        client_id="https://a.example/x",
        redirect_uri="y|http://127.0.0.1:8080/cb",
        code_challenge="c" * 43,
        state="s1",
        resource="https://agy.example.com/mcp",
    )
    assert h_pipe_a != h_pipe_b


def test_sec_oauth_007_strip_unicode_bidi_and_controls() -> None:
    """SEC-OAUTH-007: Cc and Cf characters are stripped in consent UI and rejected in URIs."""
    html_out = render_consent_page(
        client_name="Evil\u202eApp\u200b\x85",
        client_id="cid\u2066",
        redirect_uri="http://localhost:8080/cb\u202e",
        code_challenge="c" * 43,
        state="st\u200b",
        resource="https://agy.example.com/mcp",
        csrf_token="tok",
        allow_yolo=False,
        default_dir_name="ws\u202e",
    )
    for bad_ch in ("\u202e", "\u200b", "\x85", "\u2066"):
        assert bad_ch not in html_out

    with pytest.raises(OAuthFlowError):
        validate_redirect_uri("http://localhost:8080/cb\u202e")
    with pytest.raises(OAuthFlowError):
        validate_redirect_uri("http://localhost:8080/cb\x85")


def test_sec_oauth_008_partitioned_limiter_and_pairing_lockout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-OAUTH-008: partitioned rate limiter + IPv6 /64 + 10-attempt pairing lockout."""
    limiter = SlidingWindowRateLimiter(max_keys=4)
    assert limiter.allow("mcp-init:c1", "1.1.1.1", limit=1) is True
    assert limiter.allow("mcp-init:c1", "1.1.1.1", limit=1) is False
    # Flooding 'register' bucket must NOT evict 'mcp-init:c1'
    for i in range(20):
        limiter.allow("register", f"10.0.0.{i}", limit=1)
    assert limiter.allow("mcp-init:c1", "1.1.1.1", limit=1) is False

    # IPv6 /64 canonicalization
    assert limiter.allow("token", "2001:db8:1:2::1", limit=1) is True
    assert limiter.allow("token", "2001:db8:1:2::9999", limit=1) is False

    # 10 failed pairing code guesses lock out the active pairing session
    cfg = _make_cfg(tmp_path, monkeypatch)
    with StateDB(cfg.state_db_path) as sdb:
        real_code = _open_pairing(sdb, "LOCK-9999")
        for _ in range(9):
            assert sdb.verify_and_consume_any_pairing_code("BAD-0000") is False
            assert sdb.has_active_pairing_session() is True
        # 10th failed attempt locks out the session
        assert sdb.verify_and_consume_any_pairing_code("BAD-0000") is False
        assert sdb.has_active_pairing_session() is False
        assert sdb.verify_and_consume_any_pairing_code(real_code) is False


@pytest.mark.asyncio
async def test_sec_oauth_009_cimd_ssrf_ports_userinfo_zone_nat64_teredo() -> None:
    """SEC-OAUTH-009: reject non-443 port, empty userinfo, zone IDs, NAT64, Teredo, CGNAT."""
    for bad_url in (
        "https://app.example:8443/c.json",
        "https://app.example:0/c.json",
        "https://@app.example/c.json",
        "https://:@app.example/c.json",
        "https://[fe80::1%eth0]/c.json",
        "https://bücher.example/c.json",
        "https://app.example/../c.json",
    ):
        with pytest.raises(OAuthFlowError):
            await fetch_cimd_client(bad_url, resolver=_pub_resolver())

    for bad_ip in (
        "fe80::1%eth0",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::10.0.0.1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo
        "2002:0a00:0001::1",  # 6to4 -> 10.0.0.1
        "::127.0.0.1",  # IPv4-compatible
        "::ffff:10.0.0.1",  # IPv4-mapped
        "100.64.0.1",  # CGNAT
    ):
        assert _is_public_global_ip(bad_ip) is False

    assert _is_public_global_ip("93.184.216.34") is True
    assert _is_public_global_ip("2606:2800:220:1:248:1893:25c8:1946") is True


@pytest.mark.asyncio
async def test_sec_oauth_010_cimd_uniform_generic_error_no_oracles() -> None:
    """SEC-OAUTH-010: CIMD errors return uniform generic message without IP/DNS/status leaks."""
    expected_msg = "Client metadata document could not be fetched."

    def _dns_err(_h: str, _p: int, type: int = 0) -> list[Any]:
        raise socket.gaierror("secret-internal.corp.local NXDOMAIN")

    with pytest.raises(OAuthFlowError) as exc_dns:
        await fetch_cimd_client("https://internal.example/c.json", resolver=_dns_err)
    assert exc_dns.value.description == expected_msg

    with pytest.raises(OAuthFlowError) as exc_ip:
        await fetch_cimd_client(
            "https://internal.example/c.json", resolver=_pub_resolver("10.1.2.3")
        )
    assert exc_ip.value.description == expected_msg

    tr_502 = httpx.MockTransport(lambda _r: httpx.Response(502, content=b"bad gateway"))
    with pytest.raises(OAuthFlowError) as exc_http:
        await fetch_cimd_client(
            "https://app.example/c.json", resolver=_pub_resolver(), transport=tr_502
        )
    assert exc_http.value.description == expected_msg


def test_sec_oauth_011_redirect_uri_preseeded_params_nested_unquote_google_path() -> None:
    """SEC-OAUTH-011: reject pre-seeded OAuth params, double-encoded traversal, /oauth2/."""
    for bad in (
        "http://localhost:8080/cb?code=evil",
        "http://localhost:8080/cb?state=evil",
        "http://localhost:8080/cb?error=access_denied",
        "http://localhost:8080/cb?error_description=x",
        "http://localhost:8080/cb?error_uri=https://evil",
        "http://localhost:8080/cb?iss=https://evil",
        "https://claude.ai/oauth/%252e%252e/evil",
        "http://localhost:8080/cb%00",
        "https://oauth-redirect.googleusercontent.com/oauth2/evil",
    ):
        with pytest.raises(OAuthFlowError):
            validate_redirect_uri(bad)

    assert (
        validate_redirect_uri("https://oauth-redirect.googleusercontent.com/oauth/callback")
        == "https://oauth-redirect.googleusercontent.com/oauth/callback"
    )
    assert (
        validate_redirect_uri("https://oauth-redirect.googleusercontent.com/r/app-1?keep=1")
        == "https://oauth-redirect.googleusercontent.com/r/app-1?keep=1"
    )


@pytest.mark.asyncio
async def test_oauth_security_remediation_coverage_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cover remaining defensive branches in endpoints.py and state_db.py."""
    from mcp_agy_link.oauth.endpoints import (
        _canonicalize_rate_limit_key,
        _parse_allowed_redirect_origins,
    )

    assert _canonicalize_rate_limit_key("") == ""
    assert _canonicalize_rate_limit_key("not-an-ip") == "not-an-ip"
    assert _canonicalize_rate_limit_key("::ffff:127.0.0.1") == "127.0.0.1"

    origins = _parse_allowed_redirect_origins(
        [
            "http://insecure.example",
            "https://u:p@bad.example",
            "https://bad.example:99999",
            "https://93.184.216.34",
            "https://127.0.0.1",
        ],
        None,
    )
    assert ("93.184.216.34", 443) in origins
    assert ("127.0.0.1", 443) not in origins
    assert _is_public_global_ip("not-an-ip") is False

    # SlidingWindowRateLimiter expired-key pruning, non-throttled eviction, & all-throttled eviction
    lim = SlidingWindowRateLimiter(max_keys=2)
    assert lim.allow("b", "1.1.1.1", limit=1, window_seconds=0.01) is True
    await asyncio.sleep(0.02)
    assert lim.allow("b", "2.2.2.2", limit=2, window_seconds=60.0) is True
    assert lim.allow("b", "3.3.3.3", limit=2, window_seconds=60.0) is True
    assert lim.allow("b", "4.4.4.4", limit=2, window_seconds=60.0) is True
    lim2 = SlidingWindowRateLimiter(max_keys=2)
    assert lim2.allow("b", "1.1.1.1", limit=1, window_seconds=60.0) is True
    assert lim2.allow("b", "2.2.2.2", limit=1, window_seconds=60.0) is True
    assert lim2.allow("b", "3.3.3.3", limit=1, window_seconds=60.0) is True

    # Invalid port in CIMD URL, empty DNS result, & non-string scope in CIMD JSON
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client("https://app.example:99999/c.json", resolver=_pub_resolver())
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client("https://app.example/c.json", resolver=lambda _h, _p, type=0: [])
    tr_bad_scope = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            json={
                "client_id": "https://app.example/badscope.json",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "scope": 123,
            },
        )
    )
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client(
            "https://app.example/badscope.json",
            resolver=_pub_resolver(),
            transport=tr_bad_scope,
        )

    # oauth_register non-string scope -> 400
    cfg_reg = _make_cfg(tmp_path / "regscope", monkeypatch)
    with StateDB(cfg_reg.state_db_path) as sdb_reg:
        _open_pairing(sdb_reg, "REGS-1111")
        app_reg = create_http_app(
            cfg_reg,
            public_url="https://agy.example.com",
            trusted_proxies=("127.0.0.1",),
            runner_client=RunnerClient(tmp_path / "dead.sock"),
            state_db=sdb_reg,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_reg, client=("127.0.0.1", 50004)),
            base_url="https://agy.example.com",
        ) as cl_reg:
            r_bad_sc = await cl_reg.post(
                "/oauth/register",
                json={
                    "redirect_uris": ["http://127.0.0.1:9000/cb"],
                    "scope": 123,
                },
            )
            assert r_bad_sc.status_code == 400

    # AgyOAuthProvider LRU caches + StateDB atomic edge cases
    cfg = _make_cfg(tmp_path / "cov", monkeypatch)
    with StateDB(cfg.state_db_path) as sdb:
        prov = AgyOAuthProvider(cfg, sdb, public_issuer="https://agy.example.com")
        prov._cache_raw_redirects("c1", ("http://127.0.0.1:8000/cb",))
        prov._cache_raw_redirects("c1", ("http://127.0.0.1:8000/cb",))
        monkeypatch.setattr("mcp_agy_link.oauth.endpoints._MAX_RAW_REDIRECT_CACHE", 2)
        prov._cache_raw_redirects("c2", ("http://127.0.0.1:8001/cb",))
        prov._cache_raw_redirects("c3", ("http://127.0.0.1:8002/cb",))
        assert "c1" not in prov._raw_redirect_cache

        info = OAuthClientInformationFull(
            client_id="https://cimd.example/a.json",
            redirect_uris=[AnyUrl("https://claude.ai/api/mcp/auth_callback")],
        )
        monkeypatch.setattr("mcp_agy_link.oauth.endpoints._MAX_PENDING_CIMD_CACHE", 1)
        prov._stage_pending_cimd("https://cimd.example/a.json", info)
        prov._stage_pending_cimd("https://cimd.example/a.json", info)
        prov._stage_pending_cimd("https://cimd.example/b.json", info)
        assert len(prov._pending_cimd_clients) == 1
        prov.persist_cimd_client(
            OAuthClientInformationFull(
                client_id=None,
                redirect_uris=[AnyUrl("https://claude.ai/api/mcp/auth_callback")],
            )
        )

        # StateDB rotate_refresh_token_atomic invalid, expired, post-grace reused, & grant_id=None
        assert (
            sdb.rotate_refresh_token_atomic(
                "missing",
                client_id="c",
                new_access_digest="a",
                new_access_expires_at="2099-01-01T00:00:00+00:00",
                new_refresh_digest="r",
                new_refresh_expires_at="2099-01-01T00:00:00+00:00",
                scopes="agy:read",
                resource_aud="https://agy.example.com/mcp",
                now_iso=datetime.now(UTC).isoformat(),
                grace_expires_at="2099-01-01T00:00:00+00:00",
            )
            == "invalid"
        )
        sdb.upsert_oauth_client(
            client_id="c-edge",
            client_name="Edge",
            redirect_uris='["http://127.0.0.1:9000/cb"]',
            scopes="agy:read",
        )
        past = (datetime.now(UTC) - timedelta(seconds=60)).isoformat()
        sdb.store_oauth_token_digest(
            token_digest="rt-exp",
            client_id="c-edge",
            scopes="agy:read",
            token_type="refresh",
            resource_aud="https://agy.example.com/mcp",
            grant_id="gf-exp",
            expires_at=past,
        )
        assert (
            sdb.rotate_refresh_token_atomic(
                "rt-exp",
                client_id="c-edge",
                new_access_digest="a2",
                new_access_expires_at="2099-01-01T00:00:00+00:00",
                new_refresh_digest="r2",
                new_refresh_expires_at="2099-01-01T00:00:00+00:00",
                scopes="agy:read",
                resource_aud="https://agy.example.com/mcp",
                now_iso=datetime.now(UTC).isoformat(),
                grace_expires_at="2099-01-01T00:00:00+00:00",
            )
            == "invalid"
        )
        assert (
            sdb.mark_refresh_token_rotated("rt-exp", rotated_at=past, grace_expires_at=past)
            is False
        )
        sdb.store_oauth_token_digest(
            token_digest="rt-grace-exp",
            client_id="c-edge",
            scopes="agy:read",
            token_type="refresh",
            resource_aud="https://agy.example.com/mcp",
            grant_id="gf-grace-exp",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert (
            sdb.mark_refresh_token_rotated("rt-grace-exp", rotated_at=past, grace_expires_at=past)
            is True
        )
        assert (
            sdb.rotate_refresh_token_atomic(
                "rt-grace-exp",
                client_id="c-edge",
                new_access_digest="a3",
                new_access_expires_at="2099-01-01T00:00:00+00:00",
                new_refresh_digest="r3",
                new_refresh_expires_at="2099-01-01T00:00:00+00:00",
                scopes="agy:read",
                resource_aud="https://agy.example.com/mcp",
                now_iso=datetime.now(UTC).isoformat(),
                grace_expires_at="2099-01-01T00:00:00+00:00",
            )
            == "reused"
        )
        sdb.store_oauth_token_digest(
            token_digest="orphan-tok",
            client_id="c-edge",
            scopes="agy:read",
            token_type="access",
            grant_id=None,
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert sdb.revoke_oauth_token_family(None, "orphan-tok") == 1
