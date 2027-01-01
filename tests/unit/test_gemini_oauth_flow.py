"""End-to-end Google Gemini OAuth 2.1 + Streamable HTTP MCP flow unit tests."""

from __future__ import annotations

import json
import re
import secrets
import urllib.parse
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.http_app import create_http_app
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE, YOLO_SCOPE
from mcp_agy_link.oauth.endpoints import compute_s256_challenge
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.store.state_db import StateDB, hash_token

_PUBLIC_URL = "https://agylink.hackedyour.info"
_GCS_LOGO_URL = (
    "https://storage.googleapis.com/dash-hackedyour-info-assets/mcp-agy-link/icon-192.png"
)
_GOOGLE_REDIRECT = (
    "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-334eb06120df5d01ea6faa10"
)
_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


@asynccontextmanager
async def _lifespan(app: Any) -> Any:
    import asyncio

    in_events = [{"type": "lifespan.startup"}]
    startup_ev = asyncio.Event()
    shutdown_ev = asyncio.Event()
    trigger_shutdown = asyncio.Event()

    async def _receive() -> dict[str, Any]:
        if in_events:
            return in_events.pop(0)
        await trigger_shutdown.wait()
        return {"type": "lifespan.shutdown"}

    async def _send(msg: dict[str, Any]) -> None:
        if msg["type"] == "lifespan.startup.complete":
            startup_ev.set()
        elif msg["type"] == "lifespan.shutdown.complete":
            shutdown_ev.set()

    inner: Any = getattr(app, "app", app)
    task = asyncio.create_task(
        inner({"type": "lifespan", "asgi": {"version": "3.0"}}, _receive, _send)
    )
    await startup_ev.wait()
    try:
        yield
    finally:
        trigger_shutdown.set()
        await shutdown_ev.wait()
        await task


def _extract_csrf(html: str) -> str:
    match = _CSRF_RE.search(html)
    assert match is not None, "csrf_token hidden input missing from consent HTML"
    return match.group(1)


def _open_pairing(sdb: StateDB, code: str) -> str:
    sdb.create_pairing_session(
        session_id=f"pair-{secrets.token_hex(6)}",
        code_digest=hash_token(code, key=sdb.hmac_key),
        expires_at=(datetime.now(UTC) + timedelta(seconds=600)).isoformat(),
    )
    return code


def _parse_mcp_json_or_sse(resp: httpx.Response) -> dict[str, Any]:
    ct = resp.headers.get("content-type", "")
    if "application/json" in ct:
        return dict(resp.json())
    for line in resp.text.splitlines():
        if line.startswith("data:"):
            payload = line.removeprefix("data:").strip()
            if payload:
                return dict(json.loads(payload))
    raise AssertionError(f"No JSON-RPC payload found in response: {resp.status_code} {resp.text!r}")


async def _complete_google_oauth_flow(
    cl: httpx.AsyncClient,
    sdb: StateDB,
    *,
    pair_code: str,
    grant_yolo: bool = True,
    state_len: int = 1500,
) -> tuple[str, str, str, str]:
    """Run DCR -> GET/POST /oauth/authorize (Origin: null) -> POST /oauth/token."""
    _open_pairing(sdb, pair_code)

    reg = await cl.post(
        "/oauth/register",
        json={
            "client_name": "Google",
            "redirect_uris": [_GOOGLE_REDIRECT],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
        },
    )
    assert reg.status_code == 201, reg.text
    reg_body = reg.json()
    client_id = reg_body["client_id"]
    client_secret = reg_body["client_secret"]
    assert reg_body["client_secret_expires_at"] == 0

    verifier = secrets.token_urlsafe(64)
    challenge = compute_s256_challenge(verifier)
    state = ("AMskz5_" + secrets.token_urlsafe(state_len))[:state_len]
    requested_scope = f"{READ_SCOPE} {YOLO_SCOPE}"

    get_auth = await cl.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": _GOOGLE_REDIRECT,
            "scope": requested_scope,
            "resource": f"{_PUBLIC_URL}/mcp",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
        },
    )
    assert get_auth.status_code == 200, get_auth.text
    assert get_auth.headers.get("referrer-policy") == "same-origin"
    csp = get_auth.headers.get("content-security-policy", "")
    for origin in (
        "https://oauth-redirect.googleusercontent.com",
        "https://myaccount.google.com",
        "https://gemini.google.com",
        "https://accounts.google.com",
    ):
        assert origin in csp
    csrf_token = _extract_csrf(get_auth.text)

    form_data: dict[str, str] = {
        "csrf_token": csrf_token,
        "client_id": client_id,
        "redirect_uri": _GOOGLE_REDIRECT,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": f"{_PUBLIC_URL}/mcp",
        "state": state,
        "scope": requested_scope,
        "pairing_code": pair_code,
        "decision": "approve",
    }
    if grant_yolo:
        form_data["scope_yolo"] = YOLO_SCOPE

    post_auth = await cl.post(
        "/oauth/authorize",
        data=form_data,
        headers={
            "Origin": "null",
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
        },
    )
    assert post_auth.status_code == 302, post_auth.text
    assert post_auth.headers.get("referrer-policy") == "no-referrer"
    assert post_auth.headers.get("access-control-allow-origin") != "null"

    location = post_auth.headers["location"]
    assert location.startswith(f"{_GOOGLE_REDIRECT}?")
    parsed = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query, strict_parsing=True)
    assert parsed["state"] == [state]
    auth_code = parsed["code"][0]

    tok = await cl.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": auth_code,
            "redirect_uri": _GOOGLE_REDIRECT,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": verifier,
            "resource": f"{_PUBLIC_URL}/mcp",
        },
    )
    assert tok.status_code == 200, tok.text
    tok_body = tok.json()
    expected_scope = f"{READ_SCOPE} {YOLO_SCOPE}" if grant_yolo else READ_SCOPE
    assert tok_body["token_type"] == "Bearer"
    assert tok_body["scope"] == expected_scope
    return client_id, client_secret, tok_body["access_token"], tok_body["refresh_token"]


@pytest.mark.asyncio
async def test_gemini_end_to_end_oauth_and_mcp_connector_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise the full Google Gemini OAuth 2.1 + Streamable HTTP MCP sequence."""
    ws = tmp_path / "MeatloafBot"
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
        allow_yolo=True,
        public_url=_PUBLIC_URL,
        logo_url=_GCS_LOGO_URL,
        trusted_proxies=("127.0.0.1",),
    )
    sdb = StateDB(cfg.state_db_path)
    rc = RunnerClient(state_dir / "runnerd.sock")
    app = create_http_app(
        cfg,
        public_url=_PUBLIC_URL,
        trusted_proxies=("127.0.0.1",),
        runner_client=rc,
        state_db=sdb,
    )

    try:
        async with (
            _lifespan(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 57100)),
                base_url=_PUBLIC_URL,
            ) as cl,
        ):
            # 1. Unauthenticated HEAD /mcp and POST /mcp return 401 with RFC 9728 headers
            for method in ("HEAD", "POST"):
                unauth = await cl.request(method, "/mcp")
                assert unauth.status_code == 401
                assert (
                    f'resource_metadata="{_PUBLIC_URL}/.well-known/oauth-protected-resource"'
                    in unauth.headers.get("www-authenticate", "")
                )
                assert (
                    f"<{_PUBLIC_URL}/.well-known/oauth-protected-resource>; "
                    'rel="oauth-protected-resource"'
                ) == unauth.headers.get("link")

            # 2. Discovery metadata advertises the GCS logo_uri on all endpoints
            for path in (
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-authorization-server",
                "/.well-known/openid-configuration",
            ):
                disc = await cl.get(path)
                assert disc.status_code == 200
                assert disc.json()["logo_uri"] == _GCS_LOGO_URL

            # 3. DCR fails closed when pairing window is closed
            closed_reg = await cl.post(
                "/oauth/register",
                json={"client_name": "Google", "redirect_uris": [_GOOGLE_REDIRECT]},
            )
            assert closed_reg.status_code == 403
            assert closed_reg.json()["error"] == "access_denied"

            # 4. Complete full Google Gemini OAuth 2.1 flow with YOLO enabled
            cid1, csec1, access1, refresh1 = await _complete_google_oauth_flow(
                cl, sdb, pair_code="PAIR-9001", grant_yolo=True
            )

            # Pairing window closes automatically after authorization
            post_close_reg = await cl.post(
                "/oauth/register",
                json={"client_name": "Google", "redirect_uris": [_GOOGLE_REDIRECT]},
            )
            assert post_close_reg.status_code == 403

            # 5. Refresh token grant preserves agy:read agy:yolo scopes
            refreshed = await cl.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh1,
                    "client_id": cid1,
                    "client_secret": csec1,
                    "resource": f"{_PUBLIC_URL}/mcp",
                },
            )
            assert refreshed.status_code == 200, refreshed.text
            access1_refreshed = refreshed.json()["access_token"]
            assert refreshed.json()["scope"] == f"{READ_SCOPE} {YOLO_SCOPE}"

            # 6. Streamable HTTP MCP initialize -> notifications/initialized -> tools/list
            mcp_headers = {
                "Authorization": f"Bearer {access1_refreshed}",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            }
            init_resp = await cl.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "Google", "version": "1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200, init_resp.text
            sid1 = init_resp.headers["mcp-session-id"]
            init_payload = _parse_mcp_json_or_sse(init_resp)
            icons = init_payload["result"]["serverInfo"]["icons"]
            assert icons[0]["src"] == _GCS_LOGO_URL
            assert all("agylink.hackedyour.info" not in ic["src"] for ic in icons)

            notif_resp = await cl.post(
                "/mcp",
                headers={**mcp_headers, "Mcp-Session-Id": sid1},
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert notif_resp.status_code == 202

            tools_resp = await cl.post(
                "/mcp",
                headers={**mcp_headers, "Mcp-Session-Id": sid1},
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert tools_resp.status_code == 200, tools_resp.text
            tools = {t["name"]: t for t in _parse_mcp_json_or_sse(tools_resp)["result"]["tools"]}
            assert "send_msg_yolo" in tools
            assert tools["send_msg_yolo"]["annotations"]["destructiveHint"] is True
            assert tools["send_msg"]["annotations"]["readOnlyHint"] is True
            assert tools["send_msg"]["annotations"]["destructiveHint"] is False

            # 7. Re-registering a second Google client isolates live sessions (404 on old sid)
            #    and succeeds cleanly on a fresh initialize without Mcp-Session-Id
            _cid2, _csec2, access2, _refresh2 = await _complete_google_oauth_flow(
                cl, sdb, pair_code="PAIR-9002", grant_yolo=True
            )
            mcp_headers2 = {
                "Authorization": f"Bearer {access2}",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            }
            mismatch = await cl.post(
                "/mcp",
                headers={**mcp_headers2, "Mcp-Session-Id": sid1},
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            )
            assert mismatch.status_code == 404

            fresh_init = await cl.post(
                "/mcp",
                headers=mcp_headers2,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "Google", "version": "1.0"},
                    },
                },
            )
            assert fresh_init.status_code == 200, fresh_init.text
            assert fresh_init.headers["mcp-session-id"] != sid1
    finally:
        sdb.close()
