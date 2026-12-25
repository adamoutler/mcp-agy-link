"""Hardened Starlette Streamable HTTP /mcp ASGI app with OAuth 2.1 and 6-part Gemini preflight."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import ipaddress
import json
import time
import urllib.parse
from collections.abc import AsyncIterator, Callable, Sequence
from pathlib import Path
from typing import Any

import httpx
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS
from starlette.applications import Starlette
from starlette.authentication import AuthCredentials
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcp_agy_link.assets import ASSET_SPECS, read_asset_bytes
from mcp_agy_link.config import AppConfig
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.mcp_server.server import create_mcp_server, ensure_runner_client
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE
from mcp_agy_link.oauth.endpoints import (
    AgyOAuthProvider,
    SlidingWindowRateLimiter,
    build_oauth_routes,
    normalize_public_issuer,
)
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.store.state_db import StateDB

if "2026-07-28" not in SUPPORTED_PROTOCOL_VERSIONS:
    SUPPORTED_PROTOCOL_VERSIONS.append("2026-07-28")

_ALLOWED_EXTERNAL_WEB_ORIGINS: frozenset[str] = frozenset(
    {
        "https://gemini.google.com",
        "https://claude.ai",
    }
)
_CORS_ALLOW_METHODS = "GET, HEAD, POST, DELETE, OPTIONS"
_CORS_ALLOW_HEADERS = (
    "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID"
)
_CORS_EXPOSE_HEADERS = "Mcp-Session-Id, WWW-Authenticate, Link"

PUBLIC_ASSET_ROUTE_MAP: dict[str, str] = {
    "/favicon.ico": "favicon.ico",
    "/favicon.png": "icon-64.png",
    "/icon.svg": "icon.svg",
    "/icon.png": "icon-512.png",
    "/apple-touch-icon.png": "icon-192.png",
    "/assets/icon.svg": "icon.svg",
    "/assets/icon-64.png": "icon-64.png",
    "/assets/icon-192.png": "icon-192.png",
    "/assets/icon-512.png": "icon-512.png",
}
PUBLIC_ASSET_PATHS: frozenset[str] = frozenset(PUBLIC_ASSET_ROUTE_MAP.keys())


@functools.lru_cache(maxsize=16)
def _asset_etag(asset_name: str) -> str:
    digest = hashlib.sha256(read_asset_bytes(asset_name)).hexdigest()[:16]
    return f'"{digest}"'


def _make_public_asset_handler(asset_name: str) -> Callable[[Request], Response]:
    content_type = ASSET_SPECS[asset_name]

    def _handler(request: Request) -> Response:
        raw = read_asset_bytes(asset_name)
        etag = _asset_etag(asset_name)
        headers: dict[str, str] = {
            "Cache-Control": "public, max-age=3600",
            "ETag": etag,
            "Access-Control-Allow-Origin": "*",
            "Cross-Origin-Resource-Policy": "cross-origin",
            "X-Content-Type-Options": "nosniff",
        }
        if asset_name.endswith(".svg"):
            headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; sandbox"
            )
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers=headers)
        headers["Content-Length"] = str(len(raw))
        body = b"" if request.method.upper() == "HEAD" else raw
        return Response(content=body, status_code=200, media_type=content_type, headers=headers)

    return _handler


def _parse_trusted_networks(
    entries: Sequence[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in entries:
        tok = raw.strip()
        if not tok:
            continue
        if "/" in tok:
            nets.append(ipaddress.ip_network(tok, strict=False))
        else:
            addr = ipaddress.ip_address(tok)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            prefix = 32 if isinstance(addr, ipaddress.IPv4Address) else 128
            nets.append(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))
    return tuple(nets)


def _ip_is_trusted(
    peer_ip: str,
    trusted_nets: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    try:
        addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr in net for net in trusted_nets)


def _host_matches_issuer(host_header: str, issuer: str) -> bool:
    if not host_header:
        return False
    clean_host = host_header.strip().lower()
    parsed_iss = urllib.parse.urlsplit(issuer)
    expected_netloc = parsed_iss.netloc.lower()
    if clean_host == expected_netloc:
        return True
    default_port = 443 if parsed_iss.scheme == "https" else 80
    if parsed_iss.port is None and clean_host == f"{expected_netloc}:{default_port}":
        return True
    return bool(
        parsed_iss.port == default_port and clean_host == (parsed_iss.hostname or "").lower()
    )


def _origin_is_allowed(origin: str, issuer: str) -> bool:
    clean = origin.strip().rstrip("/").lower()
    if not clean or clean == "null":
        return False
    if clean == issuer.lower():
        return True
    if clean in _ALLOWED_EXTERNAL_WEB_ORIGINS:
        return True
    parsed_iss = urllib.parse.urlsplit(issuer)
    if (parsed_iss.hostname or "").lower() in ("127.0.0.1", "localhost", "::1"):
        parsed_orig = urllib.parse.urlsplit(clean)
        if (parsed_orig.hostname or "").lower() in ("127.0.0.1", "localhost", "::1"):
            return parsed_orig.scheme in ("http", "https")
    return False


def _build_401_headers(
    issuer: str, *, error: str = "invalid_token", desc: str | None = None
) -> dict[str, str]:
    prm_url = f"{issuer}/.well-known/oauth-protected-resource"
    description = desc or "The access token is missing or invalid."
    return {
        "WWW-Authenticate": (
            f'Bearer error="{error}", '
            f'error_description="{description}", '
            f'resource_metadata="{prm_url}"'
        ),
        "Link": f'<{prm_url}>; rel="oauth-protected-resource"',
        "Cache-Control": "no-store",
    }


class _ProxyHostOriginCORSFirewall:
    """Outer ASGI firewall enforcing trusted proxy headers, Host, Origin, and CORS."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        issuer: str,
        trusted_proxies: Sequence[str],
    ) -> None:
        self.app = app
        self.issuer = issuer
        self.trusted_nets = _parse_trusted_networks(trusted_proxies)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        hdr_map: dict[bytes, bytes] = {k.lower(): v for k, v in raw_headers}
        client_tuple = scope.get("client")
        peer_ip = str(client_tuple[0]) if client_tuple else "127.0.0.1"
        trusted = _ip_is_trusted(peer_ip, self.trusted_nets)

        has_xfp = b"x-forwarded-proto" in hdr_map
        has_xfh = b"x-forwarded-host" in hdr_map
        if not trusted and (has_xfp or has_xfh):
            resp = JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Untrusted X-Forwarded-* header rejected.",
                },
                status_code=400,
            )
            await resp(scope, receive, send)
            return

        effective_scheme = str(scope.get("scheme") or "http")
        effective_host = hdr_map.get(b"host", b"").decode("latin-1")
        true_client_ip = peer_ip

        if trusted:
            if has_xfp:
                xfp = hdr_map[b"x-forwarded-proto"].decode("latin-1").split(",")[0].strip().lower()
                if xfp not in ("http", "https"):
                    resp = JSONResponse(
                        {
                            "error": "invalid_request",
                            "error_description": "Invalid X-Forwarded-Proto.",
                        },
                        status_code=400,
                    )
                    await resp(scope, receive, send)
                    return
                effective_scheme = xfp
            if has_xfh:
                effective_host = (
                    hdr_map[b"x-forwarded-host"].decode("latin-1").split(",")[0].strip()
                )
            if b"x-forwarded-for" in hdr_map:
                hops = [
                    h.strip()
                    for h in hdr_map[b"x-forwarded-for"].decode("latin-1").split(",")
                    if h.strip()
                ]
                for hop in reversed(hops):
                    if not _ip_is_trusted(hop, self.trusted_nets):
                        true_client_ip = hop
                        break

        if not _host_matches_issuer(effective_host, self.issuer):
            resp = JSONResponse(
                {"error": "invalid_host", "error_description": "Host header mismatch."},
                status_code=421,
            )
            await resp(scope, receive, send)
            return

        origin_headers = [v for k, v in raw_headers if k.lower() == b"origin"]
        if len(origin_headers) > 1:
            resp = JSONResponse(
                {
                    "error": "invalid_origin",
                    "error_description": "Multiple Origin headers rejected.",
                },
                status_code=403,
            )
            await resp(scope, receive, send)
            return

        origin_bytes = origin_headers[0] if origin_headers else None
        origin_str = origin_bytes.decode("latin-1").strip() if origin_bytes is not None else ""
        path = str(scope.get("path") or "/")
        method = str(scope.get("method") or "GET").upper()
        is_public_asset = path in PUBLIC_ASSET_PATHS and method in ("GET", "HEAD", "OPTIONS")
        sec_fetch_site = hdr_map.get(b"sec-fetch-site", b"").decode("latin-1").strip().lower()
        sec_fetch_mode = hdr_map.get(b"sec-fetch-mode", b"").decode("latin-1").strip().lower()

        if origin_bytes is not None and not is_public_asset:
            is_same_origin_null_form_post = (
                path == "/oauth/authorize"
                and method == "POST"
                and origin_str.lower() == "null"
                and sec_fetch_site == "same-origin"
                and sec_fetch_mode == "navigate"
            )
            if not is_same_origin_null_form_post:
                if not _origin_is_allowed(origin_str, self.issuer):
                    resp = JSONResponse(
                        {"error": "invalid_origin", "error_description": "Origin not permitted."},
                        status_code=403,
                    )
                    await resp(scope, receive, send)
                    return
                if (
                    path == "/oauth/authorize"
                    and method == "POST"
                    and origin_str.rstrip("/").lower() != self.issuer.lower()
                ):
                    resp = JSONResponse(
                        {
                            "error": "invalid_origin",
                            "error_description": "Cross-origin POST to /oauth/authorize denied.",
                        },
                        status_code=403,
                    )
                    await resp(scope, receive, send)
                    return

        cors_reflect_origin = origin_str if origin_str and origin_str.lower() != "null" else ""

        if method == "OPTIONS":
            if is_public_asset:
                asset_preflight = Response(
                    status_code=204,
                    headers={
                        "Access-Control-Allow-Origin": "*",
                        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
                        "Access-Control-Max-Age": "3600",
                    },
                )
                await asset_preflight(scope, receive, send)
                return
            cors_headers: dict[str, str] = {
                "Access-Control-Allow-Methods": _CORS_ALLOW_METHODS,
                "Access-Control-Allow-Headers": _CORS_ALLOW_HEADERS,
                "Access-Control-Expose-Headers": _CORS_EXPOSE_HEADERS,
                "Access-Control-Max-Age": "600",
            }
            if cors_reflect_origin:
                cors_headers["Access-Control-Allow-Origin"] = cors_reflect_origin
                cors_headers["Vary"] = "Origin"
            preflight = Response(status_code=204, headers=cors_headers)
            await preflight(scope, receive, send)
            return

        mutated_scope = dict(scope)
        mutated_scope["scheme"] = effective_scheme
        state_dict = dict(mutated_scope.get("state") or {})
        state_dict["true_client_ip"] = true_client_ip
        mutated_scope["state"] = state_dict

        async def _send_with_cors(message: Any) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                if effective_scheme == "https" and not any(
                    k.lower() == b"strict-transport-security" for k, _ in headers
                ):
                    headers.append(
                        (
                            b"strict-transport-security",
                            b"max-age=63072000; includeSubDomains",
                        )
                    )
                if not is_public_asset:
                    headers.append(
                        (b"access-control-expose-headers", _CORS_EXPOSE_HEADERS.encode())
                    )
                    if cors_reflect_origin:
                        headers.append(
                            (b"access-control-allow-origin", cors_reflect_origin.encode())
                        )
                        headers.append((b"vary", b"Origin"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(mutated_scope, receive, _send_with_cors)


_MAX_SESSIONS = 512
_MAX_SESSIONS_PER_CLIENT = 128
_MAX_PINNED_SESSIONS = 4096
_MAX_INIT_PER_MINUTE = 60
_MAX_STALE_POST_BODY_BYTES = 4 * 1024 * 1024
_SSE_TOKEN_RECHECK_SECONDS = 60.0
_SSE_MAX_DURATION_SECONDS = 3600.0
logger = get_logger(__name__)


def _sid_prefix(session_id: str) -> str:
    return session_id[:8] if session_id else "-"


async def _buffer_post_body_bounded(
    receive: Receive,
    max_bytes: int = _MAX_STALE_POST_BODY_BYTES,
) -> tuple[bytes | None, bool]:
    """Read an ASGI HTTP request body once up to *max_bytes*; return ``(body, too_large)``."""
    chunks: list[bytes] = []
    total = 0
    while True:
        msg = await receive()
        msg_type = msg.get("type")
        if msg_type == "http.disconnect":
            return b"".join(chunks), False
        if msg_type == "http.request":
            chunk = bytes(msg.get("body") or b"")
            total += len(chunk)
            if total > max_bytes:
                return None, True
            chunks.append(chunk)
            if not msg.get("more_body", False):
                return b"".join(chunks), False


def _peek_jsonrpc_method(raw_body: bytes) -> str:
    try:
        parsed = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "invalid_json"
    if isinstance(parsed, dict) and isinstance(parsed.get("method"), str):
        return str(parsed["method"])
    return "non_request"


class _MCPProtectedEndpoint:
    """Raw ASGI endpoint guarding /, /mcp, and /sse with Bearer auth and strict session pinning."""

    def __init__(
        self,
        provider: AgyOAuthProvider,
        session_manager_getter: Callable[[], StreamableHTTPSessionManager],
        rate_limiter: SlidingWindowRateLimiter | None = None,
        client_ip_getter: Callable[[Request], str] | None = None,
    ) -> None:
        self.provider = provider
        self._get_manager = session_manager_getter
        self._rate_limiter = rate_limiter or SlidingWindowRateLimiter()
        self._client_ip_getter = client_ip_getter
        self._session_bindings: dict[str, tuple[str, frozenset[str]]] = {}
        self._session_last_used: dict[str, float] = {}
        self._admission_lock = asyncio.Lock()

    def _prune_dead_bindings(self, manager: StreamableHTTPSessionManager) -> None:
        live = manager._server_instances
        stale_sids = [sid for sid in self._session_bindings if sid not in live]
        for sid in stale_sids:
            self._session_bindings.pop(sid, None)
            self._session_last_used.pop(sid, None)
        stale_lru = [sid for sid in self._session_last_used if sid not in live]
        for sid in stale_lru:
            self._session_last_used.pop(sid, None)

    def _record_session_binding(
        self,
        session_id: str,
        client_id: str,
        scopes: frozenset[str],
        manager: StreamableHTTPSessionManager | None = None,
    ) -> None:
        if manager is not None:
            self._prune_dead_bindings(manager)
        if session_id in self._session_bindings:
            self._session_bindings.pop(session_id, None)
        elif len(self._session_bindings) >= _MAX_PINNED_SESSIONS:
            dead = (
                [sid for sid in self._session_bindings if sid not in manager._server_instances]
                if manager is not None
                else [next(iter(self._session_bindings))]
            )
            if not dead:
                logger.warning("mcp.http.binding_table_full sid=%s", _sid_prefix(session_id))
                return
            for d_sid in dead:
                self._session_bindings.pop(d_sid, None)
                self._session_last_used.pop(d_sid, None)
        self._session_bindings[session_id] = (client_id, scopes)
        self._session_last_used[session_id] = time.monotonic()

    async def _evict_idle_sessions_if_needed(
        self,
        manager: StreamableHTTPSessionManager,
        client_id: str,
    ) -> bool:
        """Evict idle LRU sessions to make room; return False if capped with zero idle slots."""
        async with self._admission_lock:
            self._prune_dead_bindings(manager)
            live = manager._server_instances
            client_sids = [
                sid
                for sid, (cid, _sc) in self._session_bindings.items()
                if cid == client_id and sid in live
            ]
            while len(client_sids) >= _MAX_SESSIONS_PER_CLIENT:
                idle_client = [
                    sid
                    for sid in client_sids
                    if getattr(live.get(sid), "_requests_in_flight", 0) == 0
                ]
                if not idle_client:
                    logger.warning(
                        "mcp.http.client_session_cap_exhausted client_id=%s live=%d",
                        client_id,
                        len(client_sids),
                    )
                    return False
                victim = min(idle_client, key=lambda sid: self._session_last_used.get(sid, 0.0))
                transport = live.get(victim)
                self._session_bindings.pop(victim, None)
                self._session_last_used.pop(victim, None)
                client_sids.remove(victim)
                if transport is not None:
                    await manager._discard_session(victim, transport)
                    logger.info(
                        "mcp.http.session_lru_evicted reason=per_client sid=%s client_id=%s",
                        _sid_prefix(victim),
                        client_id,
                    )

            max_total = manager.max_sessions if manager.max_sessions is not None else _MAX_SESSIONS
            while len(live) >= max_total:
                idle_all = [
                    sid
                    for sid, tr in list(live.items())
                    if getattr(tr, "_requests_in_flight", 0) == 0
                ]
                if not idle_all:
                    logger.warning("mcp.http.global_session_cap_exhausted live=%d", len(live))
                    return False
                victim = min(idle_all, key=lambda sid: self._session_last_used.get(sid, 0.0))
                transport = live.get(victim)
                self._session_bindings.pop(victim, None)
                self._session_last_used.pop(victim, None)
                if transport is not None:
                    await manager._discard_session(victim, transport)
                    logger.info(
                        "mcp.http.session_lru_evicted reason=global sid=%s client_id=%s",
                        _sid_prefix(victim),
                        client_id,
                    )
            return True

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        req = Request(scope, receive=receive)
        method = req.method.upper()
        req_sid = req.headers.get("mcp-session-id", "").strip()
        auth_hdr = req.headers.get("authorization", "")
        token_str = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        access_tok = await self.provider.load_access_token(token_str) if token_str else None

        if access_tok is None:
            logger.info(
                "mcp.http.auth_failed method=%s path=%s sid=%s has_bearer=%s",
                method,
                req.url.path,
                _sid_prefix(req_sid),
                bool(token_str),
            )
            headers_401 = _build_401_headers(self.provider.public_issuer)
            if method == "HEAD":
                resp: Response = Response(status_code=401, headers=headers_401)
            else:
                resp = JSONResponse(
                    {
                        "error": "invalid_token",
                        "error_description": "The access token is missing or invalid.",
                    },
                    status_code=401,
                    headers=headers_401,
                )
            await resp(scope, receive, send)
            return

        req_scopes = frozenset(access_tok.scopes)
        if READ_SCOPE not in req_scopes:
            logger.warning(
                "mcp.http.insufficient_scope method=%s client_id=%s sid=%s",
                method,
                access_tok.client_id,
                _sid_prefix(req_sid),
            )
            headers_403 = _build_401_headers(
                self.provider.public_issuer,
                error="insufficient_scope",
                desc="The access token lacks required agy:read scope.",
            )
            resp_403 = (
                Response(status_code=403, headers=headers_403)
                if method == "HEAD"
                else JSONResponse(
                    {
                        "error": "insufficient_scope",
                        "error_description": "The access token lacks required agy:read scope.",
                    },
                    status_code=403,
                    headers=headers_403,
                )
            )
            await resp_403(scope, receive, send)
            return

        if method == "HEAD":
            head_ok = Response(
                status_code=200,
                headers={
                    "Allow": _CORS_ALLOW_METHODS,
                    "MCP-Protocol-Version": "2025-11-25",
                },
            )
            await head_ok(scope, receive, send)
            return

        manager = self._get_manager()
        is_live_session = bool(req_sid and req_sid in manager._server_instances)

        # AGY-02: Fail closed for any live session missing or mismatching its pinned binding.
        if req_sid and is_live_session:
            binding = self._session_bindings.get(req_sid)
            if binding is None or binding != (access_tok.client_id, req_scopes):
                logger.warning(
                    "mcp.http.session_scope_mismatch sid=%s client_id=%s bound_present=%s",
                    _sid_prefix(req_sid),
                    access_tok.client_id,
                    binding is not None,
                )
                headers_mismatch = _build_401_headers(
                    self.provider.public_issuer,
                    error="insufficient_scope",
                    desc="Token scopes or client identity do not match this MCP session.",
                )
                resp_mismatch = JSONResponse(
                    {
                        "error": "insufficient_scope",
                        "error_description": (
                            "Token scopes or client identity do not match this MCP session."
                        ),
                    },
                    status_code=403,
                    headers=headers_mismatch,
                )
                await resp_mismatch(scope, receive, send)
                return
            self._session_last_used[req_sid] = time.monotonic()

        if method == "DELETE" and req_sid and not is_live_session:
            self._session_bindings.pop(req_sid, None)
            self._session_last_used.pop(req_sid, None)
            logger.info(
                "mcp.http.stale_session_delete sid=%s client_id=%s",
                _sid_prefix(req_sid),
                access_tok.client_id,
            )
            await Response(status_code=204)(scope, receive, send)
            return

        async def _send_pinning_sid(message: Any) -> None:
            if message["type"] == "http.response.start" and method != "DELETE":
                status_code = int(message.get("status", 200))
                if status_code < 400:
                    for k, v in message.get("headers") or ():
                        if k.lower() == b"mcp-session-id":
                            sid_val = v.decode("latin-1").strip()
                            if sid_val and sid_val in manager._server_instances:
                                self._record_session_binding(
                                    sid_val,
                                    access_tok.client_id,
                                    req_scopes,
                                    manager=manager,
                                )
                            break
            await send(message)

        authed_scope = dict(scope)
        authed_scope["user"] = AuthenticatedUser(access_tok)
        authed_scope["auth"] = AuthCredentials(access_tok.scopes)
        authed_app = AuthContextMiddleware(manager.handle_request)

        async def _check_init_rate_and_evict() -> bool:
            client_ip = (
                self._client_ip_getter(req)
                if self._client_ip_getter is not None
                else (req.client.host if req.client else "127.0.0.1")
            )
            allowed = self._rate_limiter.allow(
                f"mcp-init:{access_tok.client_id}",
                client_ip,
                limit=_MAX_INIT_PER_MINUTE,
                window_seconds=60.0,
            )
            if not allowed:
                logger.warning(
                    "mcp.http.init_rate_limited client_id=%s",
                    access_tok.client_id,
                )
                await JSONResponse(
                    {
                        "error": "rate_limit_exceeded",
                        "error_description": "Too many new MCP session initializations.",
                    },
                    status_code=429,
                    headers={"Retry-After": "60"},
                )(scope, receive, send)
                return False
            if not await self._evict_idle_sessions_if_needed(manager, access_tok.client_id):
                await JSONResponse(
                    {
                        "error": "too_many_sessions",
                        "error_description": "No idle MCP session slots available.",
                    },
                    status_code=429,
                    headers={"Retry-After": "30"},
                )(scope, receive, send)
                return False
            return True

        # Strict MCP Streamable HTTP stale-session handling:
        # - Only POST initialize with a stale Mcp-Session-Id strips the header and starts fresh.
        # - All other stale requests (tools/list, tools/call, GET) return spec-compliant 404
        #   so clients evict dead session IDs and re-initialize with full capabilities & AGY-01.
        if req_sid and not is_live_session:
            self._session_bindings.pop(req_sid, None)
            self._session_last_used.pop(req_sid, None)
            if method == "POST":
                raw_body, too_large = await _buffer_post_body_bounded(receive)
                if too_large or raw_body is None:
                    await JSONResponse(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Request body too large"},
                        },
                        status_code=413,
                    )(scope, receive, send)
                    return

                rpc_method = _peek_jsonrpc_method(raw_body)
                replayed = False

                async def _replay_receive() -> Message:
                    nonlocal replayed
                    if not replayed:
                        replayed = True
                        return {"type": "http.request", "body": raw_body, "more_body": False}
                    return await receive()

                if rpc_method == "initialize":
                    if not await _check_init_rate_and_evict():
                        return
                    authed_scope["headers"] = [
                        (k, v)
                        for k, v in (scope.get("headers") or [])
                        if k.lower() != b"mcp-session-id"
                    ]
                    logger.info(
                        "mcp.http.stale_initialize_reset sid=%s client_id=%s",
                        _sid_prefix(req_sid),
                        access_tok.client_id,
                    )
                    await authed_app(authed_scope, _replay_receive, _send_pinning_sid)
                    return

                logger.warning(
                    "mcp.http.stale_session_404 method=POST sid=%s rpc_method=%s client_id=%s",
                    _sid_prefix(req_sid),
                    rpc_method,
                    access_tok.client_id,
                )
                await authed_app(authed_scope, _replay_receive, _send_pinning_sid)
                return

            logger.info(
                "mcp.http.stale_session_404 method=%s sid=%s client_id=%s",
                method,
                _sid_prefix(req_sid),
                access_tok.client_id,
            )
            await authed_app(authed_scope, receive, _send_pinning_sid)
            return

        if method == "POST" and not req_sid and not await _check_init_rate_and_evict():
            return

        if method == "GET" and is_live_session:
            logger.info(
                "mcp.http.sse_open sid=%s client_id=%s",
                _sid_prefix(req_sid),
                access_tok.client_id,
            )
            sse_started = False
            sse_ended = False

            async def _send_tracking_sse(message: Any) -> None:
                nonlocal sse_started, sse_ended
                if message["type"] == "http.response.start":
                    sse_started = True
                elif message["type"] == "http.response.body" and not message.get(
                    "more_body", False
                ):
                    sse_ended = True
                await _send_pinning_sid(message)

            sse_task = asyncio.create_task(authed_app(authed_scope, receive, _send_tracking_sse))

            async def _monitor_sse_auth() -> None:
                started = time.monotonic()
                while not sse_task.done():
                    elapsed = time.monotonic() - started
                    remaining = _SSE_MAX_DURATION_SECONDS - elapsed
                    if remaining <= 0.0:
                        logger.info(
                            "mcp.http.sse_max_duration sid=%s client_id=%s",
                            _sid_prefix(req_sid),
                            access_tok.client_id,
                        )
                        return
                    await asyncio.sleep(min(_SSE_TOKEN_RECHECK_SECONDS, remaining))
                    refreshed = await self.provider.load_access_token(token_str)
                    if refreshed is None or frozenset(refreshed.scopes) != req_scopes:
                        logger.info(
                            "mcp.http.sse_token_revoked sid=%s client_id=%s",
                            _sid_prefix(req_sid),
                            access_tok.client_id,
                        )
                        return

            monitor_task = asyncio.create_task(_monitor_sse_auth())
            try:
                _done, pending = await asyncio.wait(
                    {sse_task, monitor_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await p
                if (
                    sse_task.done()
                    and not sse_task.cancelled()
                    and sse_task.exception() is not None
                ):
                    exc = sse_task.exception()
                    if exc is not None:
                        raise exc
                elif sse_started and not sse_ended:
                    await _send_pinning_sid(
                        {"type": "http.response.body", "body": b"", "more_body": False}
                    )
                elif not sse_started:
                    await JSONResponse(
                        {
                            "error": "invalid_token",
                            "error_description": "The access token expired or was revoked.",
                        },
                        status_code=401,
                        headers=_build_401_headers(self.provider.public_issuer),
                    )(scope, receive, send)
            except asyncio.CancelledError:
                sse_task.cancel()
                monitor_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await asyncio.gather(sse_task, monitor_task, return_exceptions=True)
                raise
            return

        logger.info(
            "mcp.http.request method=%s sid=%s live=%s client_id=%s",
            method,
            _sid_prefix(req_sid),
            is_live_session,
            access_tok.client_id,
        )
        await authed_app(authed_scope, receive, _send_pinning_sid)
        if method == "DELETE" and req_sid and req_sid not in manager._server_instances:
            self._session_bindings.pop(req_sid, None)
            self._session_last_used.pop(req_sid, None)


def create_http_app(
    config: AppConfig,
    *,
    public_url: str | None = None,
    bind_host: str = "127.0.0.1",
    bind_port: int = 8787,
    trusted_proxies: Sequence[str] | None = None,
    runner_client: RunnerClient | None = None,
    state_db: StateDB | None = None,
    agy_bin: tuple[str, ...] = ("agy",),
    app_data_dir: Path | None = None,
    desktop_data_dir: Path | None = None,
    projects_dir: Path | None = None,
    socket_path: Path | None = None,
    skip_uid_check: bool = False,
    cimd_resolver: Callable[..., list[Any]] | None = None,
    cimd_transport: httpx.AsyncBaseTransport | None = None,
    consent_renderer: Callable[..., str] | None = None,
) -> ASGIApp:
    """Construct the hardened Starlette Streamable HTTP + OAuth 2.1 ASGI application."""
    raw_public = public_url or config.public_url or f"http://{bind_host}:{bind_port}"
    issuer = normalize_public_issuer(raw_public)
    effective_proxies = (
        tuple(trusted_proxies) if trusted_proxies is not None else config.trusted_proxies
    )

    own_db = state_db is None
    active_db_box: dict[str, StateDB] = {}
    if state_db is not None:
        active_db_box["db"] = state_db

    def _get_active_db() -> StateDB:
        if "db" not in active_db_box:
            active_db_box["db"] = StateDB(config.state_db_path)
        return active_db_box["db"]

    class _LazyStateDBProxy:
        """Forwards StateDB attribute access lazily so construction does not leak open fds."""

        def __getattr__(self, item: str) -> Any:
            return getattr(_get_active_db(), item)

    provider = AgyOAuthProvider(
        config,
        _LazyStateDBProxy(),  # type: ignore[arg-type]
        public_issuer=issuer,
        cimd_resolver=cimd_resolver,
        cimd_transport=cimd_transport,
    )
    rate_limiter = SlidingWindowRateLimiter()

    holder: dict[str, StreamableHTTPSessionManager] = {}

    def _client_ip(request: Request) -> str:
        st_ip = getattr(request.state, "true_client_ip", None)
        if isinstance(st_ip, str) and st_ip:
            return st_ip
        return request.client.host if request.client else "127.0.0.1"

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        db_inst = _get_active_db()
        try:
            if runner_client is not None:
                mcp_srv = create_mcp_server(
                    config,
                    runner_client,
                    state_db=db_inst,
                    agy_bin=agy_bin,
                    app_data_dir=app_data_dir,
                    desktop_data_dir=desktop_data_dir,
                    projects_dir=projects_dir,
                    public_issuer=issuer,
                )
                mgr = StreamableHTTPSessionManager(
                    app=mcp_srv,
                    stateless=False,
                    json_response=False,
                    security_settings=None,
                    session_idle_timeout=config.session_idle_timeout_seconds,
                    max_sessions=_MAX_SESSIONS,
                )
                holder["mgr"] = mgr
                async with mgr.run():
                    yield
            else:
                async with ensure_runner_client(
                    config,
                    state_db=db_inst,
                    socket_path=socket_path,
                    agy_bin=agy_bin,
                    app_data_dir=app_data_dir,
                    skip_uid_check=skip_uid_check,
                ) as (managed_rc, _managed_db):
                    mcp_srv = create_mcp_server(
                        config,
                        managed_rc,
                        state_db=db_inst,
                        agy_bin=agy_bin,
                        app_data_dir=app_data_dir,
                        desktop_data_dir=desktop_data_dir,
                        projects_dir=projects_dir,
                        public_issuer=issuer,
                    )
                    mgr = StreamableHTTPSessionManager(
                        app=mcp_srv,
                        stateless=False,
                        json_response=False,
                        security_settings=None,
                        session_idle_timeout=config.session_idle_timeout_seconds,
                        max_sessions=_MAX_SESSIONS,
                    )
                    holder["mgr"] = mgr
                    async with mgr.run():
                        yield
        finally:
            if own_db and "db" in active_db_box:
                active_db_box.pop("db").close()

    mcp_endpoint = _MCPProtectedEndpoint(
        provider,
        lambda: holder["mgr"],
        rate_limiter=rate_limiter,
        client_ip_getter=_client_ip,
    )
    oauth_routes = build_oauth_routes(
        provider,
        rate_limiter,
        client_ip_getter=_client_ip,
        consent_renderer=consent_renderer,
    )
    asset_routes = [
        Route(route_path, endpoint=_make_public_asset_handler(asset_name), methods=["GET", "HEAD"])
        for route_path, asset_name in PUBLIC_ASSET_ROUTE_MAP.items()
    ]
    mcp_methods = ["GET", "HEAD", "POST", "DELETE"]
    routes = [
        *asset_routes,
        *oauth_routes,
        Route("/", endpoint=mcp_endpoint, methods=mcp_methods),
        Route("/mcp", endpoint=mcp_endpoint, methods=mcp_methods),
        Route("/sse", endpoint=mcp_endpoint, methods=mcp_methods),
    ]
    starlette_app = Starlette(routes=routes, lifespan=lifespan)
    return _ProxyHostOriginCORSFirewall(
        starlette_app,
        issuer=issuer,
        trusted_proxies=effective_proxies,
    )
