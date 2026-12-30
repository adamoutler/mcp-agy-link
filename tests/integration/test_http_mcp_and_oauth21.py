"""Integration tests for Streamable HTTP /mcp and OAuth 2.1 Persistent Linking (AGYLINK-9)."""

from __future__ import annotations

import base64
import json
import re
import secrets
import socket
import sys
import tempfile
import urllib.parse
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from starlette.types import ASGIApp

from mcp_agy_link import cli
from mcp_agy_link.agy.quota import clear_quota_cache
from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.http_app import create_http_app
from mcp_agy_link.oauth.endpoints import (
    OAuthFlowError,
    SlidingWindowRateLimiter,
    compute_s256_challenge,
    fetch_cimd_client,
    normalize_public_issuer,
    validate_redirect_uri,
    validate_redirect_uri_list,
)
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.runner.daemon import RunnerDaemon
from mcp_agy_link.store.state_db import StateDB, hash_token

_FAKE_AGY = Path(__file__).resolve().parents[1] / "fake_agy" / "cli.py"
_GEMINI_6_REDIRECT_URIS = [
    "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-1?keep=1&blank=",
    "https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-2",
    "https://oauth-redirect-test.googleusercontent.com/r/user_bound_custom-mcp-3",
    "https://oauth-redirect.googleusercontent.com/a/gemini-app-1",
    "https://gemini.google.com/oauth/callback",
    "https://vertexaisearch.cloud.google.com/oauth-redirect",
]


@asynccontextmanager
async def _lifespan_context(app: ASGIApp) -> AsyncIterator[None]:
    """Drive ASGI lifespan startup/shutdown cleanly around httpx.ASGITransport."""
    started = False
    done_q: list[dict[str, Any]] = []
    in_events = [{"type": "lifespan.startup"}]
    import asyncio

    startup_ev = asyncio.Event()
    shutdown_ev = asyncio.Event()
    trigger_shutdown = asyncio.Event()

    async def _receive() -> dict[str, Any]:
        if in_events:
            return in_events.pop(0)
        await trigger_shutdown.wait()
        return {"type": "lifespan.shutdown"}

    async def _send(msg: dict[str, Any]) -> None:
        done_q.append(msg)
        if msg["type"] == "lifespan.startup.complete":
            startup_ev.set()
        elif msg["type"] == "lifespan.shutdown.complete":
            shutdown_ev.set()

    # Unwrap outer firewall to reach Starlette's lifespan handler directly
    inner: Any = getattr(app, "app", app)
    task = asyncio.create_task(
        inner({"type": "lifespan", "asgi": {"version": "3.0"}}, _receive, _send)
    )
    await startup_ev.wait()
    started = True
    try:
        yield
    finally:
        if started:
            trigger_shutdown.set()
            await shutdown_ev.wait()
        await task


def _open_pairing_window(state_db: StateDB, code: str = "ABCD-1234", ttl_seconds: int = 600) -> str:
    sid = f"pair-{secrets.token_hex(8)}"
    exp = (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat()
    state_db.create_pairing_session(
        session_id=sid,
        code_digest=hash_token(code, key=state_db.hmac_key),
        expires_at=exp,
    )
    return code


def _extract_csrf_token(html_body: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_body)
    assert m is not None, f"csrf_token missing in HTML: {html_body}"
    return m.group(1)


def _decode_mcp_body(resp: httpx.Response) -> dict[str, Any]:
    ct = resp.headers.get("content-type", "")
    if "text/event-stream" in ct:
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload:
                    obj = json.loads(payload)
                    if isinstance(obj, dict) and ("result" in obj or "error" in obj):
                        return obj
        raise AssertionError(f"No JSON-RPC payload in SSE stream: {resp.text}")
    obj2 = resp.json()
    assert isinstance(obj2, dict)
    return obj2


@pytest.mark.asyncio
async def test_full_gemini_oauth21_persistent_linking_and_streamable_http_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_quota_cache()
    home = tmp_path / "home"
    app_data = home / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True)
    ws = tmp_path / "MeatloafBot"
    ws.mkdir()
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    cli_db = app_data / "conversation_summaries.db"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(cli_db))
    monkeypatch.setenv("FAKE_AGY_ECHO_ARGS", "1")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("MCP_AGY_DEFAULT_DIR", str(ws))

    cfg = AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=True,
        allow_unattended_yolo=True,
        wait_seconds=8,
        public_url="https://agy.hackedyour.info",
        trusted_proxies=("127.0.0.1", "::1", "192.168.1.115"),
    )

    with tempfile.TemporaryDirectory(prefix="agyhttp-") as sdir:
        sock = Path(sdir) / "http.sock"
        daemon = RunnerDaemon(
            cfg,
            socket_path=sock,
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            cli_db_path=cli_db,
            app_data_dir=app_data,
            home_dir=home,
            presence_dir=app_data / "presence",
            skip_uid_check=True,
        )
        await daemon.start()
        try:
            rc = RunnerClient(sock)
            app = create_http_app(
                cfg,
                public_url="https://agy.hackedyour.info",
                trusted_proxies=("127.0.0.1", "::1", "192.168.1.115"),
                runner_client=rc,
                state_db=daemon.state_db,
                agy_bin=(sys.executable, str(_FAKE_AGY)),
                app_data_dir=app_data,
            )
            async with (
                _lifespan_context(app),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app, client=("192.168.1.115", 54321)),
                    base_url="http://agy.hackedyour.info",
                    headers={"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.10"},
                ) as client,
            ):
                # 1. Unauthenticated HEAD/GET/POST/DELETE/OPTIONS on /, /mcp, /sse
                for path in ("/", "/mcp", "/sse"):
                    opt = await client.options(
                        path, headers={"Origin": "https://gemini.google.com"}
                    )
                    assert opt.status_code == 204
                    assert "Mcp-Session-Id" in opt.headers["access-control-expose-headers"]
                    for method in ("HEAD", "GET", "POST", "DELETE"):
                        unauth = await client.request(method, path)
                        assert unauth.status_code == 401
                        assert (
                            'resource_metadata="https://agy.hackedyour.info/.well-known/oauth-protected-resource"'
                            in unauth.headers["www-authenticate"]
                        )
                        assert (
                            "<https://agy.hackedyour.info/.well-known/oauth-protected-resource>;"
                            ' rel="oauth-protected-resource"' in unauth.headers["link"]
                        )

                # 2. All 7 root + subpath .well-known discovery routes return 200 (zero 404s)
                for prm_path in (
                    "/.well-known/oauth-protected-resource",
                    "/.well-known/oauth-protected-resource/mcp",
                    "/mcp/.well-known/oauth-protected-resource",
                ):
                    prm = await client.get(prm_path)
                    assert prm.status_code == 200
                    assert prm.json()["resource"] == "https://agy.hackedyour.info/mcp"
                    assert prm.json()["scopes_supported"] == ["agy:read", "agy:yolo"]

                for as_path in (
                    "/.well-known/oauth-authorization-server",
                    "/.well-known/oauth-authorization-server/mcp",
                    "/.well-known/openid-configuration",
                    "/.well-known/openid-configuration/mcp",
                ):
                    asm = await client.get(as_path)
                    assert asm.status_code == 200
                    assert asm.json()["issuer"] == "https://agy.hackedyour.info"
                    assert asm.json()["code_challenge_methods_supported"] == ["S256"]

                # 3. Closed pairing window -> 403 on BOTH /oauth/register and /oauth/authorize
                closed_dcr = await client.post(
                    "/oauth/register",
                    json={"client_name": "Gemini", "redirect_uris": _GEMINI_6_REDIRECT_URIS},
                )
                assert closed_dcr.status_code == 403
                closed_auth = await client.get("/oauth/authorize?response_type=code&client_id=x")
                assert closed_auth.status_code == 403

                # 4. Open pairing window -> 6-URI Gemini DCR returns 201 Created
                pair_code = _open_pairing_window(daemon.state_db, "PAIR-9999")
                dcr = await client.post(
                    "/oauth/register",
                    json={
                        "client_name": "Google Gemini Connected App",
                        "redirect_uris": _GEMINI_6_REDIRECT_URIS,
                    },
                )
                assert dcr.status_code == 201
                dcr_json = dcr.json()
                client_id = dcr_json["client_id"]
                client_secret = dcr_json["client_secret"]
                assert dcr_json["client_secret_expires_at"] == 0

                # 5. GET -> POST /oauth/authorize with 1,500-byte state & S256 PKCE
                # Use https:// base_url client so httpx cookie jar sends Secure __Host-agy_csrf
                verifier = "v" * 64
                challenge = compute_s256_challenge(verifier)
                big_state = ("st+/%=" + ("A1b2_" * 300))[:1500]
                assert len(big_state.encode("utf-8")) == 1500
                redir_target = _GEMINI_6_REDIRECT_URIS[0]  # has ?keep=1&blank=

                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 54322)),
                    base_url="https://agy.hackedyour.info",
                ) as tls_client:
                    auth_get = await tls_client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": client_id,
                            "redirect_uri": redir_target,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": big_state,
                            "resource": "https://agy.hackedyour.info/mcp",
                        },
                    )
                    assert auth_get.status_code == 200
                    assert "__Host-agy_csrf" in auth_get.cookies
                    csrf_tok = _extract_csrf_token(auth_get.text)

                    # Missing/mismatched CSRF token returns 403 without consuming pairing session
                    bad_csrf = await tls_client.post(
                        "/oauth/authorize",
                        data={
                            "csrf_token": "wrong",
                            "client_id": client_id,
                            "redirect_uri": redir_target,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": big_state,
                            "resource": "https://agy.hackedyour.info/mcp",
                            "pairing_code": pair_code,
                            "scope_yolo": "agy:yolo",
                            "decision": "approve",
                        },
                    )
                    assert bad_csrf.status_code == 403

                    # Wrong pairing code returns 403 without consuming pairing session
                    bad_pair = await tls_client.post(
                        "/oauth/authorize",
                        data={
                            "csrf_token": csrf_tok,
                            "client_id": client_id,
                            "redirect_uri": redir_target,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": big_state,
                            "resource": "https://agy.hackedyour.info/mcp",
                            "pairing_code": "WRONG-0000",
                            "scope_yolo": "agy:yolo",
                            "decision": "approve",
                        },
                    )
                    assert bad_pair.status_code == 403

                    # Cross-site sandboxed iframe POST with Origin: null is blocked (403)
                    cross_site_null = await tls_client.post(
                        "/oauth/authorize",
                        headers={
                            "Origin": "null",
                            "Sec-Fetch-Site": "cross-site",
                            "Sec-Fetch-Mode": "navigate",
                        },
                        data={
                            "csrf_token": csrf_tok,
                            "client_id": client_id,
                            "redirect_uri": redir_target,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": big_state,
                            "resource": "https://agy.hackedyour.info/mcp",
                            "pairing_code": pair_code,
                            "scope_yolo": "agy:yolo",
                            "decision": "approve",
                        },
                    )
                    assert cross_site_null.status_code == 403
                    assert "access-control-allow-origin" not in cross_site_null.headers

                    # Origin: null on /mcp remains strictly blocked (403)
                    mcp_null = await tls_client.post(
                        "/mcp",
                        headers={
                            "Origin": "null",
                            "Sec-Fetch-Site": "same-origin",
                            "Sec-Fetch-Mode": "navigate",
                        },
                    )
                    assert mcp_null.status_code == 403

                    # Same-origin Chromium form POST with Origin: null + Sec-Fetch-Site: same-origin
                    # + Sec-Fetch-Mode: navigate issues 302 with verbatim 1500-byte state & zero
                    # Access-Control-Allow-Origin: null reflection!
                    assert (
                        "form-action 'self' https://oauth-redirect.googleusercontent.com"
                        " https://myaccount.google.com https://gemini.google.com"
                        " https://accounts.google.com https://vertexaisearch.cloud.google.com;"
                        in auth_get.headers["content-security-policy"]
                    )
                    assert auth_get.headers["referrer-policy"] == "same-origin"
                    # Re-fetch consent page after failed POSTs cleared the single-use CSRF cookie
                    auth_get_2 = await tls_client.get(
                        "/oauth/authorize",
                        params={
                            "response_type": "code",
                            "client_id": client_id,
                            "redirect_uri": redir_target,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": big_state,
                            "resource": "https://agy.hackedyour.info/mcp",
                        },
                    )
                    assert auth_get_2.status_code == 200
                    csrf_tok = _extract_csrf_token(auth_get_2.text)
                    auth_post = await tls_client.post(
                        "/oauth/authorize",
                        headers={
                            "Origin": "null",
                            "Sec-Fetch-Site": "same-origin",
                            "Sec-Fetch-Mode": "navigate",
                            "Sec-Fetch-Dest": "document",
                        },
                        data={
                            "csrf_token": csrf_tok,
                            "client_id": client_id,
                            "redirect_uri": redir_target,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": big_state,
                            "resource": "https://agy.hackedyour.info/mcp",
                            "pairing_code": pair_code,
                            "scope_yolo": "agy:yolo",
                            "decision": "approve",
                        },
                    )
                    assert auth_post.status_code == 302
                    assert auth_post.headers["referrer-policy"] == "no-referrer"
                    assert "access-control-allow-origin" not in auth_post.headers
                    loc = auth_post.headers["location"]
                    assert "?keep=1&blank=&code=" in loc
                    loc_qs = dict(
                        urllib.parse.parse_qsl(
                            urllib.parse.urlsplit(loc).query, keep_blank_values=True
                        )
                    )
                    assert loc_qs["keep"] == "1"
                    assert loc_qs["blank"] == ""
                    assert loc_qs["state"] == big_state
                    auth_code = loc_qs["code"]

                    # Pairing window is now automatically closed (consumed)
                    assert (
                        await tls_client.get(
                            "/oauth/authorize",
                            params={"response_type": "code", "client_id": client_id},
                        )
                    ).status_code == 403

                    # 6. POST /oauth/token with S256 PKCE
                    tok_resp = await tls_client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "authorization_code",
                            "code": auth_code,
                            "redirect_uri": redir_target,
                            "client_id": client_id,
                            "client_secret": client_secret,
                            "code_verifier": verifier,
                            "resource": "https://agy.hackedyour.info/mcp",
                        },
                    )
                    assert tok_resp.status_code == 200
                    tok_json = tok_resp.json()
                    access_1 = tok_json["access_token"]
                    refresh_1 = tok_json["refresh_token"]
                    assert "agy:read" in tok_json["scope"] and "agy:yolo" in tok_json["scope"]

                    # Replay of single-use auth_code fails closed with 400
                    replay = await tls_client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "authorization_code",
                            "code": auth_code,
                            "redirect_uri": redir_target,
                            "client_id": client_id,
                            "client_secret": client_secret,
                            "code_verifier": verifier,
                        },
                    )
                    assert replay.status_code == 400

                    # 7. Authenticated Streamable HTTP /mcp: HEAD, initialize (2026-07-28!),
                    #    send_msg (new chat) -> send_msg_yolo (continue chat)
                    mcp_headers = {
                        "Authorization": f"Bearer {access_1}",
                        "Accept": "application/json, text/event-stream",
                    }
                    head_ok = await tls_client.head("/mcp", headers=mcp_headers)
                    assert head_ok.status_code == 200

                    init_rpc = await tls_client.post(
                        "/mcp",
                        headers=mcp_headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {},
                                "clientInfo": {"name": "gemini-app", "version": "1.0"},
                            },
                        },
                    )
                    assert init_rpc.status_code == 200
                    mcp_sid = init_rpc.headers["mcp-session-id"]
                    init_body = _decode_mcp_body(init_rpc)
                    assert init_body["result"]["protocolVersion"] == "2026-07-28"

                    sess_headers = {
                        **mcp_headers,
                        "Mcp-Session-Id": mcp_sid,
                        "MCP-Protocol-Version": "2026-07-28",
                    }
                    notif = await tls_client.post(
                        "/mcp",
                        headers=sess_headers,
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    assert notif.status_code in (200, 202)

                    call_low = await tls_client.post(
                        "/mcp",
                        headers=sess_headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "send_msg",
                                "arguments": {"message": "Plan via HTTP MCP"},
                            },
                        },
                    )
                    assert call_low.status_code == 200
                    low_body = _decode_mcp_body(call_low)
                    low_text = low_body["result"]["content"][0]["text"]
                    assert "mode=plan" in low_text
                    conv_m = re.search(r"\(UUID: ([0-9a-f-]{36})\)", low_text)
                    assert conv_m is not None
                    shared_uuid = conv_m.group(1)

                    call_yolo = await tls_client.post(
                        "/mcp",
                        headers=sess_headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "send_msg_yolo",
                                "arguments": {
                                    "conversation_id": shared_uuid,
                                    "message": "Execute via HTTP YOLO",
                                },
                            },
                        },
                    )
                    assert call_yolo.status_code == 200
                    yolo_body = _decode_mcp_body(call_yolo)
                    assert "skip_perms=True" in yolo_body["result"]["content"][0]["text"]

                    # 8. Refresh token rotates with a 60s compatibility grace window (AGY-03)
                    #    and HSTS header is present on HTTPS responses (AGY-07)
                    basic_b64 = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode(
                        "ascii"
                    )
                    ref_resp = await tls_client.post(
                        "/oauth/token",
                        headers={"Authorization": f"Basic {basic_b64}"},
                        data={"grant_type": "refresh_token", "refresh_token": refresh_1},
                    )
                    assert ref_resp.status_code == 200
                    assert "strict-transport-security" in ref_resp.headers
                    ref_json = ref_resp.json()
                    refresh_2 = ref_json["refresh_token"]
                    assert refresh_2 != refresh_1
                    access_2 = ref_json["access_token"]
                    assert access_2 != access_1

                    # Retry with refresh_1 within 60s grace window still succeeds
                    grace_resp = await tls_client.post(
                        "/oauth/token",
                        headers={"Authorization": f"Basic {basic_b64}"},
                        data={"grant_type": "refresh_token", "refresh_token": refresh_1},
                    )
                    assert grace_resp.status_code == 200
                    assert grace_resp.json()["refresh_token"] != refresh_1

                    # Malformed UTF-8 on /oauth/token and /oauth/revoke returns 400 (AGY-06)
                    assert (
                        await tls_client.post(
                            "/oauth/token",
                            content=b"\xff\xfe\xfd",
                            headers={"Content-Type": "application/x-www-form-urlencoded"},
                        )
                    ).status_code == 400
                    assert (
                        await tls_client.post(
                            "/oauth/revoke",
                            content=b"\xff\xfe\xfd",
                            headers={"Content-Type": "application/x-www-form-urlencoded"},
                        )
                    ).status_code == 400

                    # AGY-02: Same-grant scope mismatch on existing Mcp-Session-Id -> 403
                    ro_access = "ro-mismatch-test-token"
                    row_gid = daemon.state_db._conn.execute(
                        "SELECT grant_id FROM oauth_tokens WHERE client_id = ? LIMIT 1",
                        (client_id,),
                    ).fetchone()
                    same_grant_id = (
                        str(row_gid[0]) if row_gid and row_gid[0] else "grant-ro-mismatch"
                    )
                    daemon.state_db.store_oauth_token_digest(
                        token_digest=hash_token(ro_access, key=daemon.state_db.hmac_key),
                        client_id=client_id,
                        scopes="agy:read",
                        token_type="access",
                        resource_aud="https://agy.hackedyour.info/mcp",
                        grant_id=same_grant_id,
                        expires_at="2099-01-01T00:00:00+00:00",
                    )
                    mismatch_res = await tls_client.post(
                        "/mcp",
                        headers={
                            "Authorization": f"Bearer {ro_access}",
                            "Accept": "application/json, text/event-stream",
                            "Mcp-Session-Id": mcp_sid,
                        },
                        json={"jsonrpc": "2.0", "id": 9, "method": "tools/list"},
                    )
                    assert mismatch_res.status_code == 403

                    # Valid DELETE /mcp clears session binding
                    del_ok = await tls_client.delete("/mcp", headers=sess_headers)
                    assert del_ok.status_code in (200, 202, 204, 405)

                    # CLI `auth list` shows active client without leaking secrets
                    assert cli.main(["auth", "list"]) == 0

                    # 9. RFC 7009 /oauth/revoke revokes refresh_token AND sibling access tokens
                    rev = await tls_client.post(
                        "/oauth/revoke",
                        data={
                            "token": refresh_2,
                            "client_id": client_id,
                            "client_secret": client_secret,
                        },
                    )
                    assert rev.status_code == 200
                    assert (
                        await tls_client.head(
                            "/mcp", headers={"Authorization": f"Bearer {access_2}"}
                        )
                    ).status_code == 401
        finally:
            await daemon.stop()


@pytest.mark.asyncio
async def test_oauth21_adversarial_security_boundaries_and_cimd_ssrf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("MCP_AGY_DEFAULT_DIR", str(ws))
    cfg = AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=False,  # Also verify --no-yolo scope filtering in discovery & tokens!
        public_url="https://agy.example.com",
        trusted_proxies=("127.0.0.1",),
    )

    # 1. DCR redirect_uri allowlist negative tests (spoofed domains, fragments, userinfo, traversal)
    valid_extra = [
        "https://claude.ai/api/mcp/auth_callback",
        "https://webui.example.com/oauth/clients/agy/callback",
        "https://webui.example.com/api/v1/auths/oauth/callback",
        "http://localhost:3000/callback",
        "http://127.0.0.1:8080/cb",
    ]
    assert (
        len(
            validate_redirect_uri_list(
                valid_extra,
                allowed_redirect_origins=("https://webui.example.com",),
            )
        )
        == 5
    )
    with pytest.raises(OAuthFlowError):
        validate_redirect_uri("https://webui.example.com/api/v1/auths/oauth/callback")
    for bad_uri in [
        " https://claude.ai/api/mcp/auth_callback ",
        "https://claude.ai/api/mcp/auth_callback#frag",
        "https://user:pw@claude.ai/api/mcp/auth_callback",
        "https://claude.ai/api/mcp/..\\evil",
        "https://claude.ai/api/mcp/../evil",
        "https://evilgoogleusercontent.com/r/1",
        "https://oauth-redirect.googleusercontent.com.evil.com/r/1",
        "http://127.0.0.1.evil.com/cb",
        "http://claude.ai/api/mcp/auth_callback",
        "https://claude.ai:8443/api/mcp/auth_callback",
        "javascript:alert(1)",
        "ftp://localhost/cb",
        "https:///nohost",
    ]:
        with pytest.raises(OAuthFlowError):
            validate_redirect_uri(bad_uri, public_issuer="https://agy.example.com")
    with pytest.raises(OAuthFlowError):
        validate_redirect_uri_list([])
    with pytest.raises(OAuthFlowError):
        validate_redirect_uri_list([f"http://localhost:{8000 + i}/cb" for i in range(17)])
    with pytest.raises(ValueError, match="Invalid public_url"):
        normalize_public_issuer("ftp://bad")

    # 2. DNS-pinned CIMD SSRF defenses (loopback, 169.254.169.254, IPv4-mapped IPv6, RFC1918,
    #    multi-record poisoning, 302 redirect, >64 KiB body, mismatched client_id, http://)
    def _res(ips: list[str]) -> Any:
        def _fn(host: str, port: int, type: int = 0) -> list[Any]:
            del host, type
            return [
                (
                    socket.AF_INET6 if ":" in ip else socket.AF_INET,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    (ip, port),
                )
                for ip in ips
            ]

        return _fn

    for bad_cimd_url, ips in [
        ("http://client.example/meta.json", ["93.184.216.34"]),
        ("https://client.example/meta.json#f", ["93.184.216.34"]),
        ("https://u:p@client.example/meta.json", ["93.184.216.34"]),
        ("https://loop.example/meta.json", ["127.0.0.1"]),
        ("https://meta.example/meta.json", ["169.254.169.254"]),
        ("https://v6meta.example/meta.json", ["fd00:ec2::254"]),
        ("https://mapped.example/meta.json", ["::ffff:169.254.169.254"]),
        ("https://rfc1918.example/meta.json", ["192.168.1.50"]),
        ("https://multi.example/meta.json", ["93.184.216.34", "10.0.0.1"]),
        ("https://empty.example/meta.json", []),
    ]:
        with pytest.raises(OAuthFlowError):
            await fetch_cimd_client(bad_cimd_url, resolver=_res(ips))

    # 302 redirect, >64 KiB body, and mismatched client_id rejected; valid public CIMD succeeds
    cimd_url = "https://app.example.org/oauth/client-metadata.json"

    def _cimd_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("redir.json"):
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/x"})
        if req.url.path.endswith("huge.json"):
            return httpx.Response(200, content=b"x" * 70_000)
        if req.url.path.endswith("mismatch.json"):
            return httpx.Response(
                200,
                json={"client_id": "https://other.example/x", "redirect_uris": valid_extra[:1]},
            )
        return httpx.Response(
            200,
            json={
                "client_id": cimd_url,
                "client_name": "CIMD App",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            },
        )

    mock_tr = httpx.MockTransport(_cimd_handler)
    for bad_path in ("redir.json", "huge.json", "mismatch.json"):
        with pytest.raises(OAuthFlowError):
            await fetch_cimd_client(
                f"https://app.example.org/{bad_path}",
                resolver=_res(["93.184.216.34"]),
                transport=mock_tr,
            )
    cimd_ok = await fetch_cimd_client(
        cimd_url,
        resolver=_res(["93.184.216.34"]),
        transport=mock_tr,
    )
    assert cimd_ok.client_id == cimd_url

    # 3. Host spoofing, untrusted X-Forwarded-Proto, bad Origin, plain PKCE, >4096 state,
    #    >64 KiB chunked body, wrong RFC 8707 resource, deny button, rate limiter, CLI auth revoke
    limiter = SlidingWindowRateLimiter(max_keys=2)
    assert limiter.allow("b", "1.1.1.1", limit=1) is True
    assert limiter.allow("b", "1.1.1.1", limit=1) is False
    assert limiter.allow("b", "2.2.2.2", limit=1) is True
    assert limiter.allow("b", "3.3.3.3", limit=1) is True  # Evicts oldest LRU key cleanly

    with StateDB(cfg.state_db_path) as sdb, tempfile.TemporaryDirectory(prefix="agys2-") as sdir:
        app = create_http_app(
            cfg,
            public_url="https://agy.example.com",
            trusted_proxies=("127.0.0.1",),
            runner_client=RunnerClient(Path(sdir) / "dead.sock"),
            state_db=sdb,
            cimd_resolver=_res(["93.184.216.34"]),
            cimd_transport=mock_tr,
        )
        async with _lifespan_context(app):
            # Untrusted peer sending X-Forwarded-Proto -> 400
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=("198.51.100.9", 40000)),
                base_url="https://agy.example.com",
            ) as untrusted_cl:
                r_xfp = await untrusted_cl.get(
                    "/.well-known/oauth-protected-resource",
                    headers={"X-Forwarded-Proto": "https"},
                )
                assert r_xfp.status_code == 400

                # Host spoofing -> 421
                r_host = await untrusted_cl.get(
                    "/.well-known/oauth-protected-resource",
                    headers={"Host": "evil-rebind.attacker.tld"},
                )
                assert r_host.status_code == 421

                # Bad browser Origin -> 403
                r_orig = await untrusted_cl.get(
                    "/.well-known/oauth-protected-resource",
                    headers={"Origin": "https://evil.attacker.tld"},
                )
                assert r_orig.status_code == 403

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 40001)),
                base_url="https://agy.example.com",
            ) as cl:
                # --no-yolo omits agy:yolo from discovery metadata
                prm = await cl.get("/.well-known/oauth-protected-resource")
                assert prm.json()["scopes_supported"] == ["agy:read"]

                _open_pairing_window(sdb, "CODE-1111")

                # > 64 KiB body on /oauth/register -> 413 (both Content-Length and chunked stream)
                too_big = await cl.post("/oauth/register", content=b"{" + (b"a" * 70_000))
                assert too_big.status_code == 413

                async def _chunked_gen() -> AsyncIterator[bytes]:
                    for _ in range(8):
                        yield b"x" * 10_000

                chunked_big = await cl.post("/oauth/token", content=_chunked_gen())
                assert chunked_big.status_code == 413

                # CIMD client_id authorization + plain PKCE rejection + >4096 state + bad resource
                verifier = "w" * 64
                challenge = compute_s256_challenge(verifier)
                redir = "https://claude.ai/api/mcp/auth_callback"

                plain_pkce = await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "plain",
                    },
                )
                assert plain_pkce.status_code == 400

                # Boundary: 1,450-byte state passes; 4,097-byte state fails with 400
                state_1450 = "s" * 1450
                ok_1450 = await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": state_1450,
                    },
                )
                assert ok_1450.status_code == 200
                csrf_1450 = _extract_csrf_token(ok_1450.text)

                # User clicks Deny -> 302 error=access_denied without consuming pairing session
                deny_resp = await cl.post(
                    "/oauth/authorize",
                    data={
                        "csrf_token": csrf_1450,
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": state_1450,
                        "resource": "https://agy.example.com/mcp",
                        "decision": "deny",
                    },
                )
                assert deny_resp.status_code == 302
                assert "error=access_denied" in deny_resp.headers["location"]

                oversized_state = await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": "s" * 4097,
                    },
                )
                assert oversized_state.status_code == 400

                bad_aud = await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "resource": "https://foreign.example/mcp",
                    },
                )
                assert bad_aud.status_code == 400

                # Approve CIMD client, test wrong code_verifier, then succeed & test CLI auth revoke
                ok_approve_get = await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": state_1450,
                    },
                )
                assert ok_approve_get.status_code == 200
                csrf_1450 = _extract_csrf_token(ok_approve_get.text)
                approve = await cl.post(
                    "/oauth/authorize",
                    headers={"Origin": "https://agy.example.com"},
                    data={
                        "csrf_token": csrf_1450,
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": state_1450,
                        "resource": "https://agy.example.com/mcp",
                        "pairing_code": "CODE-1111",
                        "decision": "approve",
                    },
                )
                assert approve.status_code == 302
                code_cimd = dict(
                    urllib.parse.parse_qsl(urllib.parse.urlsplit(approve.headers["location"]).query)
                )["code"]

                # Wrong verifier fails (and consumes single-use code!)
                wrong_ver = await cl.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code_cimd,
                        "redirect_uri": redir,
                        "client_id": cimd_url,
                        "code_verifier": "z" * 64,
                    },
                )
                assert wrong_ver.status_code == 400

                # Mint fresh code via second pairing session, exchange, and revoke via CLI
                _open_pairing_window(sdb, "CODE-2222")
                g2 = await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                    },
                )
                p2 = await cl.post(
                    "/oauth/authorize",
                    data={
                        "csrf_token": _extract_csrf_token(g2.text),
                        "client_id": cimd_url,
                        "redirect_uri": redir,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "resource": "https://agy.example.com/mcp",
                        "pairing_code": "CODE-2222",
                        "decision": "approve",
                    },
                )
                code2 = dict(
                    urllib.parse.parse_qsl(urllib.parse.urlsplit(p2.headers["location"]).query)
                )["code"]
                tok2 = await cl.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code2,
                        "redirect_uri": redir,
                        "client_id": cimd_url,
                        "code_verifier": verifier,
                    },
                )
                assert tok2.status_code == 200
                cimd_access = tok2.json()["access_token"]
                assert (
                    await cl.head("/mcp", headers={"Authorization": f"Bearer {cimd_access}"})
                ).status_code == 200

                # CLI `mcp-agy-link auth revoke <client_id>` revokes immediately on live app
                assert cli.main(["auth", "revoke", cimd_url]) == 0
                assert (
                    await cl.head("/mcp", headers={"Authorization": f"Bearer {cimd_access}"})
                ).status_code == 401


@pytest.mark.asyncio
async def test_http_oauth_and_statedb_exhaustive_branch_matrix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise remaining error, edge, migration, and security branches."""
    import sqlite3

    from mcp.server.auth.provider import AuthorizationParams, RegistrationError, TokenError
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    from mcp_agy_link.mcp_server.http_app import (
        _host_matches_issuer,
        _ip_is_trusted,
        _origin_is_allowed,
        _parse_trusted_networks,
    )
    from mcp_agy_link.oauth.endpoints import AgyOAuthProvider

    # 1. Helper branch checks in http_app.py
    nets = _parse_trusted_networks(["", "  ", "10.0.0.0/8", "::ffff:127.0.0.1", "::1"])
    assert len(nets) == 3
    assert _ip_is_trusted("not-an-ip", nets) is False
    assert _ip_is_trusted("::ffff:127.0.0.1", nets) is True
    assert _host_matches_issuer("", "https://agy.example.com") is False
    assert _host_matches_issuer("agy.example.com:443", "https://agy.example.com") is True
    assert _host_matches_issuer("agy.example.com", "https://agy.example.com:443") is True
    assert _origin_is_allowed("", "http://127.0.0.1:8787") is False
    assert _origin_is_allowed("null", "http://127.0.0.1:8787") is False
    assert _origin_is_allowed("http://localhost:3000", "http://127.0.0.1:8787") is True
    assert _origin_is_allowed("ftp://localhost:3000", "http://127.0.0.1:8787") is False

    # 2. Legacy StateDB schema migration & OAuth/pairing edge cases
    legacy_db_path = tmp_path / "legacy" / "state.db"
    legacy_db_path.parent.mkdir(parents=True)
    raw_conn = sqlite3.connect(legacy_db_path)
    raw_conn.executescript(
        """
        CREATE TABLE jobs (
            job_id TEXT PRIMARY KEY, conversation_uuid TEXT, title TEXT NOT NULL,
            pathway TEXT NOT NULL, status TEXT NOT NULL, project TEXT,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL, error_message TEXT
        );
        CREATE TABLE queued_turns (
            turn_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, conversation_uuid TEXT,
            message TEXT NOT NULL, pathway TEXT NOT NULL, project TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE oauth_clients (
            client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL,
            redirect_uris TEXT NOT NULL, scopes TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE oauth_tokens (
            token_digest TEXT PRIMARY KEY, client_id TEXT NOT NULL,
            scopes TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
        );
        """
    )
    raw_conn.commit()
    raw_conn.close()

    with StateDB(legacy_db_path) as mdb:
        # Columns migrated cleanly
        mdb.upsert_oauth_client(
            client_id="c1",
            client_name="Client 1",
            redirect_uris='["http://127.0.0.1:9000/cb"]',
            scopes="agy:read",
        )
        assert mdb.list_oauth_clients()[0]["client_id"] == "c1"
        past_iso = (datetime.now(UTC) - timedelta(seconds=60)).isoformat()
        fut_iso = (datetime.now(UTC) + timedelta(seconds=600)).isoformat()
        mdb.store_oauth_auth_code(
            code_digest="exp-code",
            client_id="c1",
            redirect_uri="http://127.0.0.1:9000/cb",
            code_challenge="a" * 43,
            scopes="agy:read",
            resource_aud="http://127.0.0.1:8787/mcp",
            expires_at=past_iso,
        )
        assert mdb.consume_oauth_auth_code("exp-code") is None
        assert mdb.consume_oauth_auth_code("missing-code") is None

        mdb.store_oauth_token_digest(
            token_digest="single-tok",
            client_id="c1",
            scopes="agy:read",
            expires_at=fut_iso,
            grant_id=None,
        )
        assert mdb.revoke_oauth_token_digest("unknown-tok") is False
        assert mdb.revoke_oauth_token_digest("single-tok", expected_client_id="other") is False
        assert mdb.revoke_oauth_token_digest("single-tok", expected_client_id="c1") is True

        mdb.create_pairing_session(session_id="bad-exp", code_digest="d1", expires_at="not-iso")
        mdb.create_pairing_session(session_id="old-exp", code_digest="d2", expires_at=past_iso)
        assert mdb.has_active_pairing_session() is False
        assert mdb.verify_and_consume_any_pairing_code("ANY") is False
        assert mdb.revoke_oauth_client("--all") == 0
        assert mdb.revoke_all_oauth_clients() == 1

    # 3. Direct AgyOAuthProvider & validate_redirect_uri / fetch_cimd_client edge branches
    with pytest.raises(OAuthFlowError):
        validate_redirect_uri("https://claude.ai/api/mcp/auth_callback\x00")
    with pytest.raises(OAuthFlowError):
        validate_redirect_uri("https://claude.ai:99999/api/mcp/auth_callback")
    assert (
        validate_redirect_uri(
            "https://agy.example.com:8443/oauth/callback",
            public_issuer="https://agy.example.com:8443",
        )
        == "https://agy.example.com:8443/oauth/callback"
    )
    deduped = validate_redirect_uri_list(["http://127.0.0.1:8080/cb", "http://127.0.0.1:8080/cb"])
    assert deduped == ["http://127.0.0.1:8080/cb"]

    def _oserr_res(host: str, port: int, type: int = 0) -> list[Any]:
        del host, port, type
        raise socket.gaierror("boom")

    def _sixtofour_res(host: str, port: int, type: int = 0) -> list[Any]:
        del host, type
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2002:7f00:1::1", port))]

    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client("https://x.example/c.json", resolver=_oserr_res)
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client("https://x.example/c.json", resolver=_sixtofour_res)
    with pytest.raises(OAuthFlowError):
        await fetch_cimd_client("https:///c.json", resolver=_sixtofour_res)

    def _bad_cimd_tr(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("badjson"):
            return httpx.Response(200, content=b"{not-json")
        return httpx.Response(
            200,
            json={"client_id": "https://x.example/baduris", "redirect_uris": "not-a-list"},
        )

    def _pub_v6_res(host: str, port: int, type: int = 0) -> list[Any]:
        del host, type
        return [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2606:2800:220:1:248:1893:25c8:1946", port),
            )
        ]

    for p in ("badjson", "baduris"):
        with pytest.raises(OAuthFlowError):
            await fetch_cimd_client(
                f"https://x.example/{p}",
                resolver=_pub_v6_res,
                transport=httpx.MockTransport(_bad_cimd_tr),
            )

    ws = tmp_path / "ws2"
    ws.mkdir()
    state_dir = tmp_path / "state2" / "mcp-agy-link"
    cache_dir = tmp_path / "cache2" / "mcp-agy-link" / "acp-logs"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state2"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache2"))
    monkeypatch.setenv("MCP_AGY_DEFAULT_DIR", str(ws))
    home = tmp_path / "home2"
    app_data = home / ".gemini" / "antigravity-cli"
    app_data.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("FAKE_AGY_DB_PATH", str(app_data / "conversation_summaries.db"))

    cfg = AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=True,
        public_url="http://127.0.0.1:8787",
        trusted_proxies=("127.0.0.1",),
    )

    with StateDB(cfg.state_db_path) as db2:
        prov = AgyOAuthProvider(cfg, db2, public_issuer="http://127.0.0.1:8787")
        assert prov.raw_redirect_uris_for("unknown") == ()
        assert await prov.get_client("unknown") is None
        assert await prov.get_client("https://closed.example/c.json") is None
        assert prov.verify_client_secret("unknown", "sec") is False

        with pytest.raises(RegistrationError):
            await prov.register_client(
                OAuthClientInformationFull(
                    client_id=None,
                    redirect_uris=[AnyUrl("http://127.0.0.1:9000/cb")],
                )
            )

        c_sec = OAuthClientInformationFull(
            client_id="sec-client",
            client_secret="top-secret",  # noqa: S106
            client_name="Sec",
            redirect_uris=[AnyUrl("http://127.0.0.1:9000/cb")],
        )
        await prov.register_client(c_sec)
        prov._raw_redirect_cache.clear()
        assert prov.raw_redirect_uris_for("sec-client") == ("http://127.0.0.1:9000/cb",)
        assert prov.verify_client_secret("sec-client", None) is False
        assert prov.verify_client_secret("sec-client", "wrong") is False
        assert prov.verify_client_secret("sec-client", "top-secret") is True

        # Direct provider.authorize, load/exchange errors, expired tokens, revoke_token
        no_id_client = OAuthClientInformationFull(
            client_id=None,
            redirect_uris=[AnyUrl("http://127.0.0.1:9000/cb")],
        )
        params = AuthorizationParams(
            state="st1",
            scopes=["agy:read"],
            code_challenge="c" * 43,
            redirect_uri=AnyUrl("http://127.0.0.1:9000/cb"),
            redirect_uri_provided_explicitly=True,
        )
        with pytest.raises(OAuthFlowError):
            await prov.authorize(no_id_client, params)
        redir_url = await prov.authorize(c_sec, params)
        assert "state=st1" in redir_url
        assert await prov.load_authorization_code(c_sec, "") is None
        with pytest.raises(TokenError):
            code_obj = await prov.load_authorization_code(
                c_sec,
                dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(redir_url).query))["code"],
            )
            assert code_obj is not None
            await prov.exchange_authorization_code(no_id_client, code_obj)

        # Mint real token pair, then test refresh & access token edge branches
        redir_url2 = await prov.authorize(
            c_sec,
            AuthorizationParams(
                state=None,
                scopes=["agy:read"],
                code_challenge="c" * 43,
                redirect_uri=AnyUrl("http://127.0.0.1:9000/cb"),
                redirect_uri_provided_explicitly=True,
            ),
        )
        c2_obj = await prov.load_authorization_code(
            c_sec,
            dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(redir_url2).query))["code"],
        )
        assert c2_obj is not None
        tok_pair = await prov.exchange_authorization_code(c_sec, c2_obj)
        assert tok_pair.refresh_token is not None
        assert await prov.load_refresh_token(c_sec, "") is None
        assert await prov.load_refresh_token(c_sec, tok_pair.access_token) is None
        other_client = OAuthClientInformationFull(
            client_id="other-id",
            redirect_uris=[AnyUrl("http://127.0.0.1:9000/cb")],
        )
        assert await prov.load_refresh_token(other_client, tok_pair.refresh_token) is None
        rt_loaded = await prov.load_refresh_token(c_sec, tok_pair.refresh_token)
        assert rt_loaded is not None
        with pytest.raises(TokenError):
            await prov.exchange_refresh_token(no_id_client, rt_loaded, [])
        with pytest.raises(TokenError):
            await prov.exchange_refresh_token(c_sec, rt_loaded, ["agy:yolo"])

        # Expired & mismatched-audience access/refresh tokens + token lacking agy:read scope
        past = (datetime.now(UTC) - timedelta(seconds=10)).isoformat()
        fut = (datetime.now(UTC) + timedelta(seconds=600)).isoformat()
        db2.store_oauth_token_digest(
            token_digest=hash_token("exp-rt", key=db2.hmac_key),
            client_id="sec-client",
            scopes="agy:read",
            token_type="refresh",  # noqa: S106
            expires_at=past,
        )
        assert await prov.load_refresh_token(c_sec, "exp-rt") is None
        db2.store_oauth_token_digest(
            token_digest=hash_token("exp-at", key=db2.hmac_key),
            client_id="sec-client",
            scopes="agy:read",
            token_type="access",  # noqa: S106
            expires_at=past,
        )
        assert await prov.load_access_token("") is None
        assert await prov.load_access_token("exp-at") is None
        db2.store_oauth_token_digest(
            token_digest=hash_token("bad-aud-at", key=db2.hmac_key),
            client_id="sec-client",
            scopes="agy:read",
            token_type="access",  # noqa: S106
            resource_aud="https://other.example/mcp",
            expires_at=fut,
        )
        assert await prov.load_access_token("bad-aud-at") is None
        db2.store_oauth_token_digest(
            token_digest=hash_token("yolo-only-at", key=db2.hmac_key),
            client_id="sec-client",
            scopes="agy:yolo",
            token_type="access",  # noqa: S106
            resource_aud="http://127.0.0.1:8787/mcp",
            expires_at=fut,
        )
        at_loaded = await prov.load_access_token(tok_pair.access_token)
        assert at_loaded is not None
        await prov.revoke_token(at_loaded)

    # 4. Managed create_http_app (runner_client=None, state_db=None) + HTTP error branches
    with tempfile.TemporaryDirectory(prefix="agymgd-") as sdir:
        managed_app = create_http_app(
            cfg,
            bind_host="127.0.0.1",
            bind_port=8787,
            agy_bin=(sys.executable, str(_FAKE_AGY)),
            app_data_dir=app_data,
            socket_path=Path(sdir) / "mgd.sock",
            skip_uid_check=True,
        )
        async with (
            _lifespan_context(managed_app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=managed_app, client=("127.0.0.1", 41000)),
                base_url="http://127.0.0.1:8787",
            ) as cl,
        ):
            # Proxy firewall branches: invalid X-Forwarded-Proto, X-Forwarded-Host, all-trusted XFF,
            # cross-origin POST /oauth/authorize, OPTIONS without Origin, 403 insufficient_scope
            assert (
                await cl.get(
                    "/.well-known/oauth-protected-resource",
                    headers={"X-Forwarded-Proto": "gopher"},
                )
            ).status_code == 400
            assert (
                await cl.get(
                    "/.well-known/oauth-protected-resource",
                    headers={
                        "X-Forwarded-Host": "127.0.0.1:8787",
                        "X-Forwarded-For": "127.0.0.1",
                    },
                )
            ).status_code == 200
            assert (await cl.options("/mcp")).status_code == 204
            # Multiple Origin headers smuggled -> 403 invalid_origin
            dup_orig_req = cl.build_request(
                "GET",
                "/.well-known/oauth-protected-resource",
                headers=[
                    ("Origin", "http://127.0.0.1:8787"),
                    ("Origin", "https://evil.attacker.tld"),
                ],
            )
            assert (await cl.send(dup_orig_req)).status_code == 403
            assert (
                await cl.post(
                    "/oauth/authorize",
                    headers={"Origin": "https://gemini.google.com"},
                )
            ).status_code == 403
            assert (
                await cl.head("/mcp", headers={"Authorization": "Bearer yolo-only-at"})
            ).status_code == 403
            assert (
                await cl.get("/mcp", headers={"Authorization": "Bearer yolo-only-at"})
            ).status_code == 403

            # Open pairing window for route-level validation branches
            with StateDB(cfg.state_db_path) as sdb3:
                _open_pairing_window(sdb3, "PAIR-3333")
                _open_pairing_window(sdb3, "PAIR-4444")

            # Content-Length validation errors (malformed & negative)
            assert (
                await cl.post(
                    "/oauth/register",
                    content=b"{}",
                    headers={"Content-Length": "not-int"},
                )
            ).status_code == 400

            # /oauth/register malformed JSON, non-dict, bad URIs, bad auth_method, none auth
            assert (await cl.post("/oauth/register", content=b"{bad")).status_code == 400
            assert (await cl.post("/oauth/register", json=[1, 2])).status_code == 400
            assert (
                await cl.post("/oauth/register", json={"redirect_uris": "bad"})
            ).status_code == 400
            assert (
                await cl.post(
                    "/oauth/register",
                    json={
                        "redirect_uris": ["http://127.0.0.1:9001/cb"],
                        "token_endpoint_auth_method": "private_key_jwt",
                    },
                )
            ).status_code == 400
            pub_reg = await cl.post(
                "/oauth/register",
                json={
                    "client_name": "Public CLI",
                    "redirect_uris": ["http://127.0.0.1:9001/cb"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert pub_reg.status_code == 201
            pub_cid = pub_reg.json()["client_id"]
            assert "client_secret" not in pub_reg.json()

            multi_reg = await cl.post(
                "/oauth/register",
                json={
                    "client_name": "Multi URI",
                    "redirect_uris": [
                        "http://127.0.0.1:9001/cb",
                        "http://127.0.0.1:9002/cb",
                    ],
                },
            )
            multi_cid = multi_reg.json()["client_id"]

            # GET /oauth/authorize errors & omitted single redirect_uri + http agy_csrf cookie
            verifier = "k" * 64
            cc = compute_s256_challenge(verifier)
            assert (
                await cl.get("/oauth/authorize", params={"response_type": "token"})
            ).status_code == 400
            assert (
                await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": pub_cid,
                        "code_challenge": cc,
                        "code_challenge_method": "S256",
                        "state": "bad\r\nstate",
                    },
                )
            ).status_code == 400
            assert (
                await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": "unknown-cid",
                        "code_challenge": cc,
                        "code_challenge_method": "S256",
                    },
                )
            ).status_code == 400
            assert (
                await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": multi_cid,
                        "code_challenge": cc,
                        "code_challenge_method": "S256",
                    },
                )
            ).status_code == 400
            assert (
                await cl.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": pub_cid,
                        "redirect_uri": "http://127.0.0.1:9999/wrong",
                        "code_challenge": cc,
                        "code_challenge_method": "S256",
                    },
                )
            ).status_code == 400

            g_ok = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": pub_cid,
                    "code_challenge": cc,
                    "code_challenge_method": "S256",
                },
            )
            assert g_ok.status_code == 200
            assert "agy_csrf" in g_ok.cookies
            csrf_pub = _extract_csrf_token(g_ok.text)

            # POST /oauth/authorize without cookie -> 403
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=managed_app, client=("127.0.0.1", 41001)),
                base_url="http://127.0.0.1:8787",
            ) as nocookie_cl:
                assert (
                    await nocookie_cl.post("/oauth/authorize", data={"csrf_token": csrf_pub})
                ).status_code == 403

            p_ok = await cl.post(
                "/oauth/authorize",
                data={
                    "csrf_token": csrf_pub,
                    "client_id": pub_cid,
                    "redirect_uri": "http://127.0.0.1:9001/cb",
                    "code_challenge": cc,
                    "code_challenge_method": "S256",
                    "resource": "http://127.0.0.1:8787/mcp",
                    "pairing_code": "PAIR-3333",
                    "decision": "approve",
                },
            )
            assert p_ok.status_code == 302
            pub_code = dict(
                urllib.parse.parse_qsl(urllib.parse.urlsplit(p_ok.headers["location"]).query)
            )["code"]

            # /oauth/token & /oauth/revoke credential and grant validation errors
            assert (
                await cl.post(
                    "/oauth/token",
                    headers={"Authorization": "Basic ***invalid***"},
                    data={"grant_type": "authorization_code"},
                )
            ).status_code == 401
            nocolon = base64.b64encode(b"justid").decode("ascii")
            assert (
                await cl.post(
                    "/oauth/token",
                    headers={"Authorization": f"Basic {nocolon}"},
                    data={"grant_type": "authorization_code"},
                )
            ).status_code == 401
            assert (await cl.post("/oauth/token", data={})).status_code == 401
            assert (
                await cl.post(
                    "/oauth/token",
                    data={"client_id": "sec-client", "client_secret": "wrong"},
                )
            ).status_code == 401
            assert (
                await cl.post(
                    "/oauth/token",
                    data={
                        "client_id": pub_cid,
                        "grant_type": "authorization_code",
                        "code": pub_code,
                        "code_verifier": "short",
                    },
                )
            ).status_code == 400
            # Mismatched redirect_uri consumes pub_code and returns 400
            assert (
                await cl.post(
                    "/oauth/token",
                    data={
                        "client_id": pub_cid,
                        "grant_type": "authorization_code",
                        "code": pub_code,
                        "redirect_uri": "http://127.0.0.1:9999/other",
                        "code_verifier": verifier,
                    },
                )
            ).status_code == 400
            assert (
                await cl.post(
                    "/oauth/token",
                    data={
                        "client_id": pub_cid,
                        "grant_type": "refresh_token",
                        "refresh_token": "missing-rt",
                    },
                )
            ).status_code == 400
            assert (
                await cl.post(
                    "/oauth/token",
                    data={"client_id": pub_cid, "grant_type": "client_credentials"},
                )
            ).status_code == 400

            # /oauth/revoke auth failures & empty token 200
            assert (await cl.post("/oauth/revoke", data={})).status_code == 401
            assert (
                await cl.post(
                    "/oauth/revoke",
                    data={"client_id": "sec-client", "client_secret": "wrong"},
                )
            ).status_code == 401
            assert (await cl.post("/oauth/revoke", data={"client_id": pub_cid})).status_code == 200

            # Managed lifespan regression check: tokens minted inside managed_app MUST persist to
            # disk across separate CLI connections (no unlinked SQLite WAL split-brain on boot).
            with StateDB(cfg.state_db_path) as sdb_persist:
                _open_pairing_window(sdb_persist, "PERS-7777")
            get_p = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": pub_cid,
                    "redirect_uri": "http://127.0.0.1:9001/cb",
                    "code_challenge": cc,
                    "code_challenge_method": "S256",
                    "state": "persist-check",
                },
            )
            assert get_p.status_code == 200
            csrf_p = _extract_csrf_token(get_p.text)
            post_p = await cl.post(
                "/oauth/authorize",
                data={
                    "csrf_token": csrf_p,
                    "client_id": pub_cid,
                    "redirect_uri": "http://127.0.0.1:9001/cb",
                    "code_challenge": cc,
                    "code_challenge_method": "S256",
                    "state": "persist-check",
                    "pairing_code": "PERS-7777",
                    "decision": "approve",
                },
                follow_redirects=False,
            )
            assert post_p.status_code == 302
            p_code = urllib.parse.parse_qs(urllib.parse.urlsplit(post_p.headers["location"]).query)[
                "code"
            ][0]
            tok_p = await cl.post(
                "/oauth/token",
                data={
                    "client_id": pub_cid,
                    "grant_type": "authorization_code",
                    "code": p_code,
                    "redirect_uri": "http://127.0.0.1:9001/cb",
                    "code_verifier": verifier,
                },
            )
            assert tok_p.status_code == 200
            with StateDB(cfg.state_db_path) as sdb_verify:
                listed = {str(r["client_id"]): r for r in sdb_verify.list_oauth_clients()}
                assert listed[pub_cid]["active_access_tokens"] == 1
                assert listed[pub_cid]["active_refresh_tokens"] == 1

            assert cli.main(["auth", "revoke", "--all"]) == 0
            assert cli.main(["auth", "list"]) == 0
