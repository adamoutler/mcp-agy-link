"""Hardened Starlette Streamable HTTP /mcp ASGI app with OAuth 2.1 and 6-part Gemini preflight."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import hmac
import ipaddress
import json
import re
import time
import urllib.parse
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Callable, Sequence
from enum import StrEnum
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
from mcp_agy_link.config import AppConfig, _validate_http_url, parse_trusted_proxy_networks
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.mcp_server.server import create_mcp_server, ensure_runner_client
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE, _safe_log_token
from mcp_agy_link.oauth.endpoints import (
    AgyOAuthProvider,
    SlidingWindowRateLimiter,
    _canonicalize_rate_limit_key,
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
_SAFE_IPV6_ZONE_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_BOM_BYTES_PREFIXES = (
    b"\xef\xbb\xbf",
    b"\xff\xfe\x00\x00",
    b"\x00\x00\xfe\xff",
    b"\xff\xfe",
    b"\xfe\xff",
)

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


class _PostBodyStatus(StrEnum):
    """Distinct terminal status for bounded ASGI POST body buffering."""

    OK = "ok"
    TOO_LARGE = "too_large"
    TIMEOUT = "timeout"
    DISCONNECTED = "disconnected"
    INVALID_EVENT = "invalid_event"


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
    return parse_trusted_proxy_networks(entries)


def _parse_ip_allow_link_local_zone(
    raw_ip: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse *raw_ip*, permitting ``%zone`` strictly on IPv6 link-local addresses."""
    if "%" in raw_ip:
        addr_part, zone_part = raw_ip.split("%", 1)
        if not _SAFE_IPV6_ZONE_RE.fullmatch(zone_part):
            return None
        try:
            addr = ipaddress.ip_address(addr_part)
        except ValueError:
            return None
        if (
            not isinstance(addr, ipaddress.IPv6Address)
            or addr.ipv4_mapped is not None
            or not addr.is_link_local
        ):
            return None
        return addr
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _ip_is_trusted(
    peer_ip: str,
    trusted_nets: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    addr = _parse_ip_allow_link_local_zone(peer_ip)
    if addr is None:
        return False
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
        single_value_headers = {
            b"host",
            b"x-forwarded-proto",
            b"x-forwarded-host",
            b"x-forwarded-for",
            b"sec-fetch-site",
            b"sec-fetch-mode",
        }
        seen_single: set[bytes] = set()
        hdr_map: dict[bytes, bytes] = {}
        for k, v in raw_headers:
            kl = k.lower()
            if kl in single_value_headers:
                if kl in seen_single:
                    resp = JSONResponse(
                        {
                            "error": "invalid_request",
                            "error_description": "Duplicate proxy or framing header rejected.",
                        },
                        status_code=400,
                    )
                    await resp(scope, receive, send)
                    return
                seen_single.add(kl)
            hdr_map[kl] = v

        client_tuple = scope.get("client")
        peer_ip = str(client_tuple[0]) if client_tuple and client_tuple[0] else ""
        trusted = bool(peer_ip) and _ip_is_trusted(peer_ip, self.trusted_nets)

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
        true_client_ip = _canonicalize_rate_limit_key(peer_ip) if peer_ip else "unknown"

        if trusted:
            if has_xfp:
                xfp = hdr_map[b"x-forwarded-proto"].decode("latin-1").split(",")[-1].strip().lower()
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
                    hdr_map[b"x-forwarded-host"].decode("latin-1").split(",")[-1].strip()
                )
            if b"x-forwarded-for" in hdr_map:
                hops = [
                    h.strip()
                    for h in hdr_map[b"x-forwarded-for"].decode("latin-1").split(",")
                    if h.strip()
                ]
                for hop in reversed(hops):
                    hop_addr = _parse_ip_allow_link_local_zone(hop)
                    if hop_addr is None:
                        break
                    hop_canon = str(hop_addr)
                    if not _ip_is_trusted(hop_canon, self.trusted_nets):
                        if isinstance(hop_addr, ipaddress.IPv6Address):
                            net64 = ipaddress.ip_network(f"{hop_addr}/64", strict=False)
                            true_client_ip = f"{net64.network_address}/64"
                        else:
                            true_client_ip = hop_canon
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
_MAX_AUTH_FAIL_PER_MINUTE = 60
_MAX_BEARER_VERIFY_PER_MINUTE = 300
_MAX_BEARER_TOKEN_LEN = 4096
_MAX_CONTENT_LENGTH_DIGITS = 16
_MAX_STALE_POST_BODY_BYTES = 4 * 1024 * 1024
_SSE_TOKEN_RECHECK_SECONDS = 5.0
_SSE_INITIAL_RECHECK_SECONDS = 0.25
_SSE_MAX_DURATION_SECONDS = 3600.0
logger = get_logger(__name__)


def _sid_prefix(session_id: str) -> str:
    cleaned = _safe_log_token(session_id)[:8]
    return cleaned if cleaned else "-"


async def _buffer_post_body_bounded(
    receive: Receive,
    max_bytes: int = _MAX_STALE_POST_BODY_BYTES,
    *,
    timeout_seconds: float = 30.0,
    max_chunks: int = 4096,
) -> tuple[bytes | None, _PostBodyStatus]:
    """Read an ASGI HTTP body once up to *max_bytes* and return ``(body, status)``."""
    chunks: list[bytes] = []
    total = 0
    chunk_count = 0
    try:
        async with asyncio.timeout(timeout_seconds):
            while True:
                chunk_count += 1
                if chunk_count > max_chunks:
                    return None, _PostBodyStatus.TOO_LARGE
                msg = await receive()
                msg_type = msg.get("type")
                if msg_type == "http.disconnect":
                    return None, _PostBodyStatus.DISCONNECTED
                if msg_type != "http.request":
                    return None, _PostBodyStatus.INVALID_EVENT
                chunk = bytes(msg.get("body") or b"")
                total += len(chunk)
                if total > max_bytes:
                    return None, _PostBodyStatus.TOO_LARGE
                chunks.append(chunk)
                if not msg.get("more_body", False):
                    return b"".join(chunks), _PostBodyStatus.OK
    except TimeoutError:
        return None, _PostBodyStatus.TIMEOUT


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _reject_nonfinite_json(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {val!r}")


def _peek_jsonrpc_method(raw_body: bytes) -> str:
    """Decode *raw_body* strictly as RFC 8259 UTF-8 (rejecting BOMs) and peek JSON-RPC method."""
    if raw_body.startswith(_BOM_BYTES_PREFIXES):
        return "invalid_json"
    try:
        decoded = raw_body.decode("utf-8")
        if decoded.startswith("\ufeff"):
            return "invalid_json"
        parsed = json.loads(
            decoded,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite_json,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        return "invalid_json"
    if isinstance(parsed, dict) and isinstance(parsed.get("method"), str):
        return str(parsed["method"])
    return "non_request"


class _AuthFailThrottle:
    """Bounded LRU sliding-window throttle for invalid Bearer auth attempts per client IP."""

    _EVICT_SCAN_LIMIT = 64

    def __init__(self, *, max_keys: int = 4096) -> None:
        self._max_keys = max_keys
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def is_limited(
        self,
        client_ip: str,
        *,
        limit: int = _MAX_AUTH_FAIL_PER_MINUTE,
        window_seconds: float = 60.0,
    ) -> bool:
        key = _canonicalize_rate_limit_key(client_ip)
        now = time.monotonic()
        cutoff = now - window_seconds
        q = self._buckets.get(key)
        if q is None:
            return False
        while q and q[0] <= cutoff:
            q.popleft()
        if not q:
            self._buckets.pop(key, None)
            return False
        self._buckets.move_to_end(key)
        return len(q) >= limit

    def record_failure(
        self,
        client_ip: str,
        *,
        limit: int = _MAX_AUTH_FAIL_PER_MINUTE,
        window_seconds: float = 60.0,
    ) -> None:
        key = _canonicalize_rate_limit_key(client_ip)
        now = time.monotonic()
        cutoff = now - window_seconds
        cap = max(1, limit)
        q = self._buckets.get(key)
        if q is None:
            if len(self._buckets) >= self._max_keys:
                expired: list[str] = []
                non_throttled: str | None = None
                for idx, (k, dq) in enumerate(self._buckets.items()):
                    if idx >= self._EVICT_SCAN_LIMIT:
                        break
                    while dq and dq[0] <= cutoff:
                        dq.popleft()
                    if not dq:
                        expired.append(k)
                    elif non_throttled is None and len(dq) < cap:
                        non_throttled = k
                for ek in expired:
                    self._buckets.pop(ek, None)
                if len(self._buckets) >= self._max_keys:
                    if non_throttled is not None:
                        self._buckets.pop(non_throttled, None)
                    else:
                        self._buckets.popitem(last=False)
            q = deque()
            self._buckets[key] = q
        else:
            while q and q[0] <= cutoff:
                q.popleft()
            self._buckets.move_to_end(key)
        while len(q) >= cap:
            q.popleft()
        q.append(now)


def _extract_request_client_ip(
    req: Request,
    custom_getter: Callable[[Request], str] | None,
) -> str:
    if custom_getter is not None:
        return custom_getter(req)
    st_ip = getattr(req.state, "true_client_ip", None)
    if isinstance(st_ip, str) and st_ip:
        return st_ip
    raw_host = req.client.host if req.client and req.client.host else "unknown"
    return _canonicalize_rate_limit_key(raw_host)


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
        self._auth_fail_throttle = _AuthFailThrottle()
        self._client_ip_getter = client_ip_getter
        self._session_bindings: dict[str, tuple[str, frozenset[str], str]] = {}
        self._session_last_used: dict[str, float] = {}
        self._in_flight_counts: dict[str, int] = {}
        self._evicting_sids: set[str] = set()
        self._pending_admissions: int = 0
        self._pending_by_grant: dict[tuple[str, str], int] = {}
        self._bad_token_cache: OrderedDict[str, float] = OrderedDict()
        self._verified_token_digests: OrderedDict[str, None] = OrderedDict()
        self._admission_lock = asyncio.Lock()

    def _resolve_token_family(self, token_str: str, access_tok: Any) -> str:
        """Resolve grant_id / token-family identifier for strict session pinning."""
        explicit_grant = getattr(access_tok, "grant_id", None)
        if isinstance(explicit_grant, str) and explicit_grant:
            return f"grant:{explicit_grant}"
        state_db = getattr(self.provider, "state_db", None)
        if state_db is not None:
            hmac_key = getattr(state_db, "hmac_key", None)
            lookup = getattr(state_db, "get_oauth_token_by_digest", None)
            if isinstance(hmac_key, bytes) and callable(lookup):
                digest = hmac.new(hmac_key, token_str.encode("utf-8"), hashlib.sha256).hexdigest()
                row = lookup(digest)
                if isinstance(row, dict) and row.get("grant_id"):
                    return f"grant:{row['grant_id']}"
                return f"digest:{digest}"
        return f"tok:{hashlib.sha256(token_str.encode('utf-8')).hexdigest()}"

    def _prune_dead_bindings(self, manager: StreamableHTTPSessionManager) -> None:
        live = manager._server_instances
        stale_sids = [
            sid
            for sid in self._session_bindings
            if sid not in live and sid not in self._evicting_sids
        ]
        for sid in stale_sids:
            self._session_bindings.pop(sid, None)
            self._session_last_used.pop(sid, None)
            self._in_flight_counts.pop(sid, None)
        stale_lru = [
            sid
            for sid in self._session_last_used
            if sid not in live and sid not in self._evicting_sids
        ]
        for sid in stale_lru:
            self._session_last_used.pop(sid, None)

    def _record_session_binding(
        self,
        session_id: str,
        client_id: str,
        scopes: frozenset[str],
        token_family: str,
        manager: StreamableHTTPSessionManager | None = None,
    ) -> bool:
        if manager is not None:
            self._prune_dead_bindings(manager)
        if session_id in self._session_bindings:
            self._session_bindings.pop(session_id, None)
        elif len(self._session_bindings) >= _MAX_PINNED_SESSIONS:
            dead = (
                [
                    sid
                    for sid in self._session_bindings
                    if sid not in manager._server_instances and sid not in self._evicting_sids
                ]
                if manager is not None
                else [next(iter(self._session_bindings))]
            )
            if not dead:
                logger.warning("mcp.http.binding_table_full sid=%r", _sid_prefix(session_id))
                return False
            for d_sid in dead:
                self._session_bindings.pop(d_sid, None)
                self._session_last_used.pop(d_sid, None)
                self._in_flight_counts.pop(d_sid, None)
        self._session_bindings[session_id] = (client_id, scopes, token_family)
        self._session_last_used[session_id] = time.monotonic()
        return True

    async def _discard_and_cleanup_session(
        self,
        manager: StreamableHTTPSessionManager,
        sid: str,
        *,
        pre_marked_evicting: bool = False,
        transport: Any = None,
    ) -> bool:
        """Serialize session discard under _admission_lock and _evicting_sids.

        Metadata is removed in ``finally`` strictly when ``sid not in manager._server_instances``
        so an exception during ``_discard_session`` never leaves a live transport unbound.
        """
        if not sid:
            return False
        target_transport = transport
        if not pre_marked_evicting:
            async with self._admission_lock:
                if sid in self._evicting_sids:
                    return False
                target_transport = manager._server_instances.get(sid)
                if target_transport is None:
                    self._session_bindings.pop(sid, None)
                    self._session_last_used.pop(sid, None)
                    self._in_flight_counts.pop(sid, None)
                    return False
                self._evicting_sids.add(sid)

        try:
            if target_transport is not None:
                await manager._discard_session(sid, target_transport)
        finally:
            async with self._admission_lock:
                self._evicting_sids.discard(sid)
                if sid not in manager._server_instances:
                    self._session_bindings.pop(sid, None)
                    self._session_last_used.pop(sid, None)
                    self._in_flight_counts.pop(sid, None)
        return True

    async def _prune_stale_sid_if_dead(
        self,
        manager: StreamableHTTPSessionManager,
        sid: str,
    ) -> None:
        """Pop stale metadata only when *sid* is neither live nor actively evicting."""
        if not sid:
            return
        async with self._admission_lock:
            if sid not in manager._server_instances and sid not in self._evicting_sids:
                self._session_bindings.pop(sid, None)
                self._session_last_used.pop(sid, None)
                self._in_flight_counts.pop(sid, None)

    def _is_session_idle(self, manager: StreamableHTTPSessionManager, sid: str) -> bool:
        if sid in self._evicting_sids:
            return False
        if self._in_flight_counts.get(sid, 0) > 0:
            return False
        transport = manager._server_instances.get(sid)
        return getattr(transport, "_requests_in_flight", 0) == 0

    async def _admit_new_session(
        self,
        manager: StreamableHTTPSessionManager,
        client_id: str,
        token_family: str,
    ) -> bool:
        """Atomically check caps, evict only same-grant idle sessions, and reserve a slot."""
        grant_key = (client_id, token_family)
        log_cid = _safe_log_token(client_id)
        while True:
            victims_to_discard: list[tuple[str, Any, str]] = []
            async with self._admission_lock:
                self._prune_dead_bindings(manager)
                live = manager._server_instances
                if len(self._session_bindings) + self._pending_admissions >= _MAX_PINNED_SESSIONS:
                    logger.warning("mcp.http.binding_table_full_on_admit client_id=%r", log_cid)
                    return False
                grant_sids = [
                    sid
                    for sid, (cid, _sc, fam) in self._session_bindings.items()
                    if cid == client_id
                    and fam == token_family
                    and sid in live
                    and sid not in self._evicting_sids
                ]
                pending_grant = self._pending_by_grant.get(grant_key, 0)
                if len(grant_sids) + pending_grant >= _MAX_SESSIONS_PER_CLIENT:
                    idle_grant = [sid for sid in grant_sids if self._is_session_idle(manager, sid)]
                    if not idle_grant:
                        logger.warning(
                            "mcp.http.client_session_cap_exhausted client_id=%r live=%d",
                            log_cid,
                            len(grant_sids),
                        )
                        return False
                    victim = min(idle_grant, key=lambda sid: self._session_last_used.get(sid, 0.0))
                    self._evicting_sids.add(victim)
                    victims_to_discard.append((victim, live.get(victim), "per_grant"))
                else:
                    max_total = (
                        manager.max_sessions if manager.max_sessions is not None else _MAX_SESSIONS
                    )
                    active_live = sum(1 for sid in live if sid not in self._evicting_sids)
                    if active_live + self._pending_admissions >= max_total:
                        idle_own = [
                            sid for sid in grant_sids if self._is_session_idle(manager, sid)
                        ]
                        if not idle_own:
                            logger.warning(
                                "mcp.http.global_session_cap_exhausted live=%d", active_live
                            )
                            return False
                        victim = min(
                            idle_own, key=lambda sid: self._session_last_used.get(sid, 0.0)
                        )
                        self._evicting_sids.add(victim)
                        victims_to_discard.append((victim, live.get(victim), "global_own"))
                    else:
                        self._pending_admissions += 1
                        self._pending_by_grant[grant_key] = pending_grant + 1
                        return True

            for victim_sid, transport, reason in victims_to_discard:
                await self._discard_and_cleanup_session(
                    manager,
                    victim_sid,
                    pre_marked_evicting=True,
                    transport=transport,
                )
                logger.info(
                    "mcp.http.session_lru_evicted reason=%s sid=%r client_id=%r",
                    reason,
                    _sid_prefix(victim_sid),
                    log_cid,
                )

    def _release_admission_slot(self, client_id: str, token_family: str) -> None:
        grant_key = (client_id, token_family)
        self._pending_admissions = max(0, self._pending_admissions - 1)
        cur = self._pending_by_grant.get(grant_key, 0)
        if cur <= 1:
            self._pending_by_grant.pop(grant_key, None)
        else:
            self._pending_by_grant[grant_key] = cur - 1

    def _lookup_bad_token_cache(self, tok_neg_key: str, now_mono: float) -> bool:
        exp = self._bad_token_cache.get(tok_neg_key)
        if exp is None:
            return False
        if exp > now_mono:
            self._bad_token_cache.move_to_end(tok_neg_key)
            return True
        self._bad_token_cache.pop(tok_neg_key, None)
        return False

    def _record_bad_token_cache(self, tok_neg_key: str, now_mono: float) -> None:
        self._bad_token_cache[tok_neg_key] = now_mono + 5.0
        self._bad_token_cache.move_to_end(tok_neg_key)
        if len(self._bad_token_cache) > 1024:
            expired = [k for k, exp in self._bad_token_cache.items() if exp <= now_mono]
            for ek in expired:
                self._bad_token_cache.pop(ek, None)
            while len(self._bad_token_cache) > 1024:
                self._bad_token_cache.popitem(last=False)

    def _record_verified_token_digest(self, tok_neg_key: str) -> None:
        self._verified_token_digests[tok_neg_key] = None
        self._verified_token_digests.move_to_end(tok_neg_key)
        while len(self._verified_token_digests) > 1024:
            self._verified_token_digests.popitem(last=False)

    async def _run_with_sse_auth_monitor(
        self,
        *,
        scope: Scope,
        receive: Receive,
        send: Send,
        authed_app: ASGIApp,
        authed_scope: Scope,
        monitored_receive: Receive,
        send_pinning_sid: Callable[[Any], Any],
        manager: StreamableHTTPSessionManager,
        req_sid: str,
        token_str: str,
        client_id: str,
        req_scopes: frozenset[str],
        token_family: str,
    ) -> None:
        """Run an ASGI response while continuously monitoring token revocation on SSE streams."""
        sse_started = False
        sse_ended = False
        revoked_reason: str | None = None
        log_cid = _safe_log_token(client_id)

        async def _send_tracking_sse(message: Any) -> None:
            nonlocal sse_started, sse_ended
            if message["type"] == "http.response.start":
                sse_started = True
            elif message["type"] == "http.response.body" and not message.get("more_body", False):
                sse_ended = True
            await send_pinning_sid(message)

        async def _run_sse() -> None:
            await authed_app(authed_scope, monitored_receive, _send_tracking_sse)

        sse_task = asyncio.create_task(_run_sse())

        async def _monitor_sse_auth() -> None:
            nonlocal revoked_reason
            started = time.monotonic()
            first_tick = True
            while not sse_task.done():
                elapsed = time.monotonic() - started
                remaining = _SSE_MAX_DURATION_SECONDS - elapsed
                if remaining <= 0.0:
                    revoked_reason = "max_duration"
                    logger.info(
                        "mcp.http.sse_max_duration sid=%r client_id=%r",
                        _sid_prefix(req_sid),
                        log_cid,
                    )
                    return
                interval = (
                    min(_SSE_INITIAL_RECHECK_SECONDS, _SSE_TOKEN_RECHECK_SECONDS)
                    if first_tick
                    else _SSE_TOKEN_RECHECK_SECONDS
                )
                first_tick = False
                await asyncio.sleep(min(interval, remaining))
                if sse_task.done():
                    return
                refreshed = await self.provider.load_access_token(token_str)
                if (
                    refreshed is None
                    or refreshed.client_id != client_id
                    or frozenset(refreshed.scopes) != req_scopes
                    or self._resolve_token_family(token_str, refreshed) != token_family
                ):
                    sse_tok_key = hashlib.sha256(token_str.encode("utf-8")).hexdigest()
                    self._verified_token_digests.pop(sse_tok_key, None)
                    if refreshed is None:
                        self._record_bad_token_cache(sse_tok_key, time.monotonic())
                    revoked_reason = "revoked"
                    logger.info(
                        "mcp.http.sse_token_revoked sid=%r client_id=%r",
                        _sid_prefix(req_sid),
                        log_cid,
                    )
                    if req_sid:
                        await self._discard_and_cleanup_session(manager, req_sid)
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
            monitor_exc = (
                monitor_task.exception()
                if monitor_task.done() and not monitor_task.cancelled()
                else None
            )
            if monitor_exc is not None:
                logger.exception(
                    "mcp.http.sse_auth_monitor_error sid=%r client_id=%r",
                    _sid_prefix(req_sid),
                    log_cid,
                    exc_info=monitor_exc,
                )
            if sse_task.done() and not sse_task.cancelled() and sse_task.exception() is not None:
                exc = sse_task.exception()
                if exc is not None:
                    raise exc
            elif sse_started and not sse_ended:
                await send_pinning_sid(
                    {"type": "http.response.body", "body": b"", "more_body": False}
                )
            elif not sse_started:
                if monitor_exc is not None:
                    await JSONResponse(
                        {
                            "error": "server_error",
                            "error_description": "Authentication monitor failed.",
                        },
                        status_code=503,
                    )(scope, receive, send)
                elif revoked_reason == "max_duration":
                    await JSONResponse(
                        {
                            "error": "stream_timeout",
                            "error_description": "SSE stream reached maximum allowed duration.",
                        },
                        status_code=504,
                    )(scope, receive, send)
                elif revoked_reason == "revoked":
                    await JSONResponse(
                        {
                            "error": "invalid_token",
                            "error_description": "The access token expired or was revoked.",
                        },
                        status_code=401,
                        headers=_build_401_headers(self.provider.public_issuer),
                    )(scope, receive, send)
                else:
                    logger.warning(
                        "mcp.http.sse_early_exit_without_response sid=%r client_id=%r",
                        _sid_prefix(req_sid),
                        log_cid,
                    )
                    await JSONResponse(
                        {
                            "error": "server_error",
                            "error_description": (
                                "Upstream MCP handler exited without starting a response."
                            ),
                        },
                        status_code=503,
                    )(scope, receive, send)
        except asyncio.CancelledError:
            sse_task.cancel()
            monitor_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.gather(sse_task, monitor_task, return_exceptions=True)
            raise

    @staticmethod
    def _build_429_auth_response(method: str) -> Response:
        if method == "HEAD":
            return Response(status_code=429, headers={"Retry-After": "60"})
        return JSONResponse(
            {
                "error": "rate_limit_exceeded",
                "error_description": "Too many failed authentication attempts.",
            },
            status_code=429,
            headers={"Retry-After": "60"},
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        raw_headers = list(scope.get("headers") or ())
        auth_headers = [v for k, v in raw_headers if k.lower() == b"authorization"]
        sid_headers = [v for k, v in raw_headers if k.lower() == b"mcp-session-id"]
        method = str(scope.get("method") or "GET").upper()

        if len(auth_headers) > 1 or len(sid_headers) > 1:
            dup_resp: Response = (
                Response(status_code=400)
                if method == "HEAD"
                else JSONResponse(
                    {
                        "error": "invalid_request",
                        "error_description": "Duplicate Authorization or Mcp-Session-Id header.",
                    },
                    status_code=400,
                )
            )
            await dup_resp(scope, receive, send)
            return

        req = Request(scope, receive=receive)
        req_sid = req.headers.get("mcp-session-id", "").strip()
        auth_hdr = req.headers.get("authorization", "")
        token_str = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        client_ip = _extract_request_client_ip(req, self._client_ip_getter)

        # Reject malformed/oversized Bearer tokens (non-ASCII, DEL 0x7f, whitespace, <0x21) pre-DB
        if token_str and (
            len(token_str) > _MAX_BEARER_TOKEN_LEN
            or any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in token_str)
        ):
            token_str = ""

        # SEC-MCPV2-004: Separate missing/known-bad Bearer throttling from valid-Bearer checks so
        # 60 bad/headerless requests/min from a shared NAT IPv4 or IPv6 /64 never lock out peers
        # carrying a valid Bearer token with HTTP 429.
        already_fail_throttled = self._auth_fail_throttle.is_limited(
            client_ip, limit=_MAX_AUTH_FAIL_PER_MINUTE
        )
        tok_neg_key = ""
        if not token_str:
            if already_fail_throttled:
                await self._build_429_auth_response(method)(scope, receive, send)
                return
            access_tok = None
        else:
            tok_neg_key = hashlib.sha256(token_str.encode("utf-8")).hexdigest()
            now_mono = time.monotonic()
            if self._lookup_bad_token_cache(tok_neg_key, now_mono):
                if already_fail_throttled:
                    await self._build_429_auth_response(method)(scope, receive, send)
                    return
                access_tok = None
            else:
                is_known_good = tok_neg_key in self._verified_token_digests
                if not is_known_good and already_fail_throttled:
                    tag_checker = getattr(self.provider, "has_valid_access_token_tag", None)
                    if callable(tag_checker) and not tag_checker(token_str):
                        await self._build_429_auth_response(method)(scope, receive, send)
                        return
                    verify_allowed = self._rate_limiter.allow(
                        "mcp-bearer-verify",
                        client_ip,
                        limit=_MAX_BEARER_VERIFY_PER_MINUTE,
                        window_seconds=60.0,
                    )
                    if not verify_allowed:
                        await self._build_429_auth_response(method)(scope, receive, send)
                        return
                access_tok = await self.provider.load_access_token(token_str)
                if access_tok is None:
                    self._verified_token_digests.pop(tok_neg_key, None)
                    self._record_bad_token_cache(tok_neg_key, now_mono)
                    if already_fail_throttled:
                        await self._build_429_auth_response(method)(scope, receive, send)
                        return
                else:
                    self._record_verified_token_digest(tok_neg_key)

        if access_tok is None:
            self._auth_fail_throttle.record_failure(client_ip, limit=_MAX_AUTH_FAIL_PER_MINUTE)
            logger.info(
                "mcp.http.auth_failed method=%s path=%r sid=%r has_bearer=%s",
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

        log_cid = _safe_log_token(access_tok.client_id)
        req_scopes = frozenset(access_tok.scopes)
        if READ_SCOPE not in req_scopes:
            logger.warning(
                "mcp.http.insufficient_scope method=%s client_id=%r sid=%r",
                method,
                log_cid,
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

        token_family = self._resolve_token_family(token_str, access_tok)
        manager = self._get_manager()
        is_live_session = bool(
            req_sid and req_sid in manager._server_instances and req_sid not in self._evicting_sids
        )

        # Verify client_id and token_family BEFORE scopes; return uniform 404 (or 204 for DELETE).
        if req_sid and is_live_session:
            binding = self._session_bindings.get(req_sid)
            if binding is None or binding[0] != access_tok.client_id or binding[2] != token_family:
                logger.warning(
                    "mcp.http.session_binding_mismatch sid=%r client_id=%r has_binding=%s",
                    _sid_prefix(req_sid),
                    log_cid,
                    binding is not None,
                )
                if method == "DELETE":
                    await Response(status_code=204)(scope, receive, send)
                elif method == "HEAD":
                    await Response(status_code=404)(scope, receive, send)
                else:
                    await JSONResponse(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32001, "message": "Session not found"},
                        },
                        status_code=404,
                    )(scope, receive, send)
                return
            if binding[1] != req_scopes:
                logger.warning(
                    "mcp.http.session_scope_mismatch sid=%r client_id=%r",
                    _sid_prefix(req_sid),
                    log_cid,
                )
                headers_mismatch = _build_401_headers(
                    self.provider.public_issuer,
                    error="insufficient_scope",
                    desc="Token scopes do not match this MCP session.",
                )
                resp_mismatch: Response = (
                    Response(status_code=403, headers=headers_mismatch)
                    if method == "HEAD"
                    else JSONResponse(
                        {
                            "error": "insufficient_scope",
                            "error_description": "Token scopes do not match this MCP session.",
                        },
                        status_code=403,
                        headers=headers_mismatch,
                    )
                )
                await resp_mismatch(scope, receive, send)
                return
            self._session_last_used[req_sid] = time.monotonic()

        if method == "HEAD":
            if req_sid and not is_live_session:
                await Response(status_code=404)(scope, receive, send)
                return
            head_ok = Response(
                status_code=200,
                headers={
                    "Allow": _CORS_ALLOW_METHODS,
                    "MCP-Protocol-Version": SUPPORTED_PROTOCOL_VERSIONS[-1],
                },
            )
            await head_ok(scope, receive, send)
            return

        if method == "DELETE" and req_sid and not is_live_session:
            await self._prune_stale_sid_if_dead(manager, req_sid)
            logger.info(
                "mcp.http.stale_session_delete sid=%r client_id=%r",
                _sid_prefix(req_sid),
                log_cid,
            )
            await Response(status_code=204)(scope, receive, send)
            return

        binding_rejected = False

        async def _send_pinning_sid(message: Any) -> None:
            nonlocal binding_rejected
            if binding_rejected:
                return
            if message["type"] == "http.response.start" and method != "DELETE":
                status_code = int(message.get("status", 200))
                if status_code < 400:
                    for k, v in message.get("headers") or ():
                        if k.lower() == b"mcp-session-id":
                            sid_val = v.decode("latin-1").strip()
                            if sid_val and sid_val in manager._server_instances:
                                pinned_ok = self._record_session_binding(
                                    sid_val,
                                    access_tok.client_id,
                                    req_scopes,
                                    token_family,
                                    manager=manager,
                                )
                                if not pinned_ok:
                                    binding_rejected = True
                                    await self._discard_and_cleanup_session(manager, sid_val)
                                    await JSONResponse(
                                        {
                                            "error": "too_many_sessions",
                                            "error_description": (
                                                "Session binding table is at capacity."
                                            ),
                                        },
                                        status_code=503,
                                        headers={"Retry-After": "30"},
                                    )(scope, receive, send)
                                    return
                            break
            await send(message)

        authed_scope = dict(scope)
        authed_scope["user"] = AuthenticatedUser(access_tok)
        authed_scope["auth"] = AuthCredentials(access_tok.scopes)
        authed_scope["mcp_token_family"] = token_family
        authed_app = AuthContextMiddleware(manager.handle_request)

        async def _check_init_rate_and_evict() -> bool:
            init_rate_key = hashlib.sha256(
                json.dumps(
                    [access_tok.client_id, token_family],
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            allowed = self._rate_limiter.allow(
                "mcp-init",
                init_rate_key,
                limit=_MAX_INIT_PER_MINUTE,
                window_seconds=60.0,
            )
            if not allowed:
                logger.warning(
                    "mcp.http.init_rate_limited client_id=%r",
                    log_cid,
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
            if not await self._admit_new_session(manager, access_tok.client_id, token_family):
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

        # Bound ALL POST bodies up to 4 MiB with explicit timeout/invalid-event handling.
        replay_receive = receive
        rpc_method = ""
        live_post_in_flight = bool(method == "POST" and req_sid and is_live_session)
        if live_post_in_flight:
            self._in_flight_counts[req_sid] = self._in_flight_counts.get(req_sid, 0) + 1
        try:
            if method == "POST":
                has_te = any(k.lower() == b"transfer-encoding" for k, _ in raw_headers)
                cl_vals = [
                    v.decode("latin-1").strip()
                    for k, v in raw_headers
                    if k.lower() == b"content-length"
                ]
                if len(cl_vals) > 1:
                    await JSONResponse(
                        {
                            "error": "invalid_request",
                            "error_description": "Duplicate Content-Length.",
                        },
                        status_code=400,
                    )(scope, receive, send)
                    return
                if has_te and cl_vals:
                    await JSONResponse(
                        {
                            "error": "invalid_request",
                            "error_description": (
                                "Conflicting Transfer-Encoding and Content-Length headers."
                            ),
                        },
                        status_code=400,
                    )(scope, receive, send)
                    return
                cl_int: int | None = None
                if cl_vals:
                    raw_cl = cl_vals[0]
                    if (
                        not raw_cl
                        or len(raw_cl) > _MAX_CONTENT_LENGTH_DIGITS
                        or not raw_cl.isascii()
                        or not raw_cl.isdigit()
                    ):
                        await JSONResponse(
                            {
                                "error": "invalid_request",
                                "error_description": "Invalid Content-Length.",
                            },
                            status_code=400,
                        )(scope, receive, send)
                        return
                    try:
                        cl_int = int(raw_cl)
                    except ValueError:
                        await JSONResponse(
                            {
                                "error": "invalid_request",
                                "error_description": "Invalid Content-Length.",
                            },
                            status_code=400,
                        )(scope, receive, send)
                        return
                    if cl_int > _MAX_STALE_POST_BODY_BYTES:
                        await JSONResponse(
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {"code": -32600, "message": "Request body too large"},
                            },
                            status_code=413,
                        )(scope, receive, send)
                        return

                raw_body, body_status = await _buffer_post_body_bounded(receive)
                if body_status == _PostBodyStatus.DISCONNECTED:
                    return
                if body_status == _PostBodyStatus.TIMEOUT:
                    await JSONResponse(
                        {
                            "error": "request_timeout",
                            "error_description": "Request body read timed out.",
                        },
                        status_code=408,
                    )(scope, receive, send)
                    return
                if body_status == _PostBodyStatus.INVALID_EVENT:
                    await JSONResponse(
                        {
                            "error": "invalid_request",
                            "error_description": "Unexpected ASGI request event.",
                        },
                        status_code=400,
                    )(scope, receive, send)
                    return
                if body_status == _PostBodyStatus.TOO_LARGE or raw_body is None:
                    await JSONResponse(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Request body too large"},
                        },
                        status_code=413,
                    )(scope, receive, send)
                    return
                if cl_int is not None and len(raw_body) != cl_int:
                    await JSONResponse(
                        {
                            "error": "invalid_request",
                            "error_description": "Content-Length mismatch.",
                        },
                        status_code=400,
                    )(scope, receive, send)
                    return

                rpc_method = _peek_jsonrpc_method(raw_body)
                if rpc_method == "invalid_json":
                    await JSONResponse(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": "Parse error"},
                        },
                        status_code=400,
                    )(scope, receive, send)
                    return

                replayed = False

                async def _replay_receive() -> Message:
                    nonlocal replayed
                    if not replayed:
                        replayed = True
                        return {"type": "http.request", "body": raw_body, "more_body": False}
                    return await receive()

                replay_receive = _replay_receive

                # SEC-MCPV2-014: Revalidate token post-read unconditionally on ALL POST requests
                # (including slow-streamed non-live POST initialize) before any state mutation.
                post_refreshed = await self.provider.load_access_token(token_str)
                if (
                    post_refreshed is None
                    or post_refreshed.client_id != access_tok.client_id
                    or frozenset(post_refreshed.scopes) != req_scopes
                    or self._resolve_token_family(token_str, post_refreshed) != token_family
                ):
                    if tok_neg_key:
                        self._verified_token_digests.pop(tok_neg_key, None)
                        if post_refreshed is None:
                            self._record_bad_token_cache(tok_neg_key, time.monotonic())
                    await JSONResponse(
                        {
                            "error": "invalid_token",
                            "error_description": "The access token expired or was revoked.",
                        },
                        status_code=401,
                        headers=_build_401_headers(self.provider.public_issuer),
                    )(scope, receive, send)
                    return

                if live_post_in_flight:
                    post_binding = self._session_bindings.get(req_sid)
                    if (
                        req_sid not in manager._server_instances
                        or req_sid in self._evicting_sids
                        or post_binding is None
                        or post_binding[0] != access_tok.client_id
                        or post_binding[1] != req_scopes
                        or post_binding[2] != token_family
                    ):
                        await JSONResponse(
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {"code": -32001, "message": "Session not found"},
                            },
                            status_code=404,
                        )(scope, receive, send)
                        return

            # Strict MCP Streamable HTTP stale-session handling:
            # - Only POST initialize with a stale Mcp-Session-Id strips the header and starts fresh.
            # - All other stale requests return direct uniform 404.
            if req_sid and not is_live_session:
                await self._prune_stale_sid_if_dead(manager, req_sid)
                if method == "POST" and rpc_method == "initialize":
                    if not await _check_init_rate_and_evict():
                        return
                    try:
                        authed_scope["headers"] = [
                            (k, v)
                            for k, v in (scope.get("headers") or [])
                            if k.lower() != b"mcp-session-id"
                        ]
                        logger.info(
                            "mcp.http.stale_initialize_reset sid=%r client_id=%r",
                            _sid_prefix(req_sid),
                            log_cid,
                        )
                        await authed_app(authed_scope, replay_receive, _send_pinning_sid)
                    finally:
                        self._release_admission_slot(access_tok.client_id, token_family)
                    return

                logger.info(
                    "mcp.http.stale_session_404 method=%s sid=%r client_id=%r",
                    method,
                    _sid_prefix(req_sid),
                    log_cid,
                )
                await JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32001, "message": "Session not found"},
                    },
                    status_code=404,
                )(scope, receive, send)
                return

            if method == "POST" and not req_sid:
                if rpc_method == "initialize":
                    if not await _check_init_rate_and_evict():
                        return
                    try:
                        await authed_app(authed_scope, replay_receive, _send_pinning_sid)
                    finally:
                        self._release_admission_slot(access_tok.client_id, token_family)
                    return
                await JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Mcp-Session-Id header is required"},
                    },
                    status_code=400,
                )(scope, receive, send)
                return

            if req_sid and is_live_session and method in ("GET", "POST"):
                if not live_post_in_flight:
                    self._in_flight_counts[req_sid] = self._in_flight_counts.get(req_sid, 0) + 1
                try:
                    await self._run_with_sse_auth_monitor(
                        scope=scope,
                        receive=receive,
                        send=send,
                        authed_app=authed_app,
                        authed_scope=authed_scope,
                        monitored_receive=replay_receive,
                        send_pinning_sid=_send_pinning_sid,
                        manager=manager,
                        req_sid=req_sid,
                        token_str=token_str,
                        client_id=access_tok.client_id,
                        req_scopes=req_scopes,
                        token_family=token_family,
                    )
                finally:
                    if not live_post_in_flight:
                        cur_in_flight = self._in_flight_counts.get(req_sid, 0)
                        if cur_in_flight <= 1:
                            self._in_flight_counts.pop(req_sid, None)
                        else:
                            self._in_flight_counts[req_sid] = cur_in_flight - 1
                return

            if method == "DELETE" and req_sid and is_live_session:
                async with self._admission_lock:
                    if req_sid in self._evicting_sids or req_sid not in manager._server_instances:
                        await Response(status_code=204)(scope, receive, send)
                        return
                    self._in_flight_counts[req_sid] = self._in_flight_counts.get(req_sid, 0) + 1
                try:
                    logger.info(
                        "mcp.http.request method=%s sid=%r live=%s client_id=%r",
                        method,
                        _sid_prefix(req_sid),
                        True,
                        log_cid,
                    )
                    await authed_app(authed_scope, replay_receive, _send_pinning_sid)
                finally:
                    async with self._admission_lock:
                        cur_del = self._in_flight_counts.get(req_sid, 0)
                        if cur_del <= 1:
                            self._in_flight_counts.pop(req_sid, None)
                        else:
                            self._in_flight_counts[req_sid] = cur_del - 1
                        if (
                            req_sid not in manager._server_instances
                            and req_sid not in self._evicting_sids
                        ):
                            self._session_bindings.pop(req_sid, None)
                            self._session_last_used.pop(req_sid, None)
                            self._in_flight_counts.pop(req_sid, None)
                return

            logger.info(
                "mcp.http.request method=%s sid=%r live=%s client_id=%r",
                method,
                _sid_prefix(req_sid),
                is_live_session,
                log_cid,
            )
            await authed_app(authed_scope, replay_receive, _send_pinning_sid)
        finally:
            if live_post_in_flight:
                cur_in_flight = self._in_flight_counts.get(req_sid, 0)
                if cur_in_flight <= 1:
                    self._in_flight_counts.pop(req_sid, None)
                else:
                    self._in_flight_counts[req_sid] = cur_in_flight - 1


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
    if public_url is not None:
        raw_public = _validate_http_url(public_url, field_name="public_url")
    else:
        raw_public = config.public_url
    if not raw_public:
        norm_bind = bind_host.strip().strip("[]").lower()
        if norm_bind not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError(
                "public_url (https://...) is required when binding to a non-loopback address"
            )
        host_fmt = f"[{norm_bind}]" if ":" in norm_bind else norm_bind
        raw_public = f"http://{host_fmt}:{bind_port}"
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
        raw_host = request.client.host if request.client and request.client.host else "unknown"
        return _canonicalize_rate_limit_key(raw_host)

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
                    token_revalidator=provider.load_access_token,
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
                        token_revalidator=provider.load_access_token,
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
        rate_limiter=SlidingWindowRateLimiter(),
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
