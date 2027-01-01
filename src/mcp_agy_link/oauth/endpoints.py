"""Single-owner OAuth 2.1 Persistent Linking server, DCR/CIMD validator, and Starlette routes."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import functools
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import time
import unicodedata
import urllib.parse
import weakref
from collections import OrderedDict, deque
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl, ValidationError
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE, YOLO_SCOPE
from mcp_agy_link.oauth.consent_ui import (
    CONSENT_CSP_HEADER,
    build_consent_csp_header,
    render_consent_page,
)
from mcp_agy_link.store.state_db import StateDB, hash_token

logger = logging.getLogger(__name__)

_MAX_DCR_URIS = 16
_MAX_STATE_BYTES = 4096
_MAX_OAUTH_BODY_BYTES = 65_536
_MAX_RAW_REDIRECT_CACHE = 1024
_MAX_PENDING_CIMD_CACHE = 1024
_MAX_PENDING_CIMD_PER_IP = 8
_PENDING_CIMD_TTL_SECONDS = 600.0
_CIMD_NEGATIVE_TTL_SECONDS = 45.0
_MAX_CIMD_NEGATIVE_CACHE = 512
_MAX_OAUTH_CLIENTS = 256
_CIMD_TOTAL_TIMEOUT_SECONDS = 8.0
_CIMD_DNS_TIMEOUT_SECONDS = 3.0
_GENERIC_CIMD_ERROR = "Client metadata document could not be fetched."
_CIMD_DNS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4,
    thread_name_prefix="cimd-dns",
)
_CIMD_DNS_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)


def _get_cimd_dns_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _CIMD_DNS_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(4)
        _CIMD_DNS_SEMAPHORES[loop] = sem
    return sem


_AUTH_CODE_TTL_SECONDS = 300
_ACCESS_TOKEN_TTL_SECONDS = 3600
_REFRESH_TOKEN_TTL_SECONDS = 30 * 86400
_REFRESH_GRACE_SECONDS = 60
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_GOOGLE_REDIRECT_HOST_RE = re.compile(r"^oauth-redirect(?:-[a-z0-9-]+)?\.googleusercontent\.com$")
_OPEN_WEBUI_CALLBACK_RE = re.compile(
    r"^(?:/oauth/(?:clients/[A-Za-z0-9._-]+/)?callback|/api/v1/auths/oauth/callback)$"
)
_RESERVED_REDIRECT_QUERY_KEYS: frozenset[str] = frozenset(
    {"code", "state", "error", "error_description", "error_uri", "iss"}
)
_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv6Address("fd00:ec2::254"),
    }
)
_NON_GLOBAL_EXTRA_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT RFC 6598
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 well-known
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # NAT64 local-use
    ipaddress.IPv6Network("2001::/32"),  # Teredo
    ipaddress.IPv6Network("2002::/16"),  # 6to4
    ipaddress.IPv6Network("::ffff:0:0:0/96"),  # IPv4-translated
    ipaddress.IPv6Network("::/96"),  # IPv4-compatible
)


class OAuthFlowError(ValueError):
    """Structured OAuth 2.1 HTTP error carrying status code and RFC 6749 error slug."""

    def __init__(self, status_code: int, error: str, description: str) -> None:
        super().__init__(description)
        self.status_code = status_code
        self.error = error
        self.description = description


class AgyAuthorizationCode(AuthorizationCode):
    """Authorization code model retaining the exact raw redirect_uri string."""

    raw_redirect_uri: str


class AgyRefreshToken(RefreshToken):
    """Refresh token model retaining grant_id for sibling token revocation."""

    grant_id: str | None = None


def _strip_unsafe_unicode(value: str) -> str:
    """Strip Unicode control (Cc) and format/bidi (Cf) characters."""
    return "".join(ch for ch in value if unicodedata.category(ch) not in ("Cc", "Cf"))


def _has_unsafe_unicode(value: str) -> bool:
    """Return True if *value* contains any Unicode Cc or Cf character."""
    return any(unicodedata.category(ch) in ("Cc", "Cf") for ch in value)


def _canonicalize_rate_limit_key(client_ip: str) -> str:
    """Canonicalize IPv6 addresses and /64 CIDRs to unified /64 network prefixes."""
    raw = client_ip.strip()
    if not raw or raw == "__global__":
        return raw
    if "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return raw
        if isinstance(net, ipaddress.IPv6Network):
            if net.prefixlen > 64:
                net = net.supernet(new_prefix=64)
            return str(net.network_address)
        return str(net.network_address)
    try:
        addr = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return raw
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        net = ipaddress.IPv6Network(f"{addr}/64", strict=False)
        return str(net.network_address)
    return str(addr)


class SlidingWindowRateLimiter:
    """Partitioned, bounded LRU sliding-window rate limiter keyed by bucket and client IP."""

    _EVICT_SCAN_LIMIT = 64
    _DEFAULT_MAX_BUCKETS = 64

    def __init__(
        self,
        *,
        max_keys: int = 4096,
        max_buckets: int = _DEFAULT_MAX_BUCKETS,
    ) -> None:
        self._max_keys = max_keys
        self._max_buckets = max(1, max_buckets)
        self._buckets: OrderedDict[str, OrderedDict[str, deque[float]]] = OrderedDict()

    def _evict_outer_buckets(self, now: float) -> None:
        empty_buckets: list[str] = []
        for b_idx, (b_name, b_map) in enumerate(self._buckets.items()):
            if b_idx >= self._EVICT_SCAN_LIMIT:
                break
            expired_inner: list[str] = []
            for k_idx, (k, kq) in enumerate(b_map.items()):
                if k_idx >= self._EVICT_SCAN_LIMIT:
                    break
                while kq and kq[0] <= now:
                    kq.popleft()
                if not kq:
                    expired_inner.append(k)
            for k in expired_inner:
                del b_map[k]
            if not b_map:
                empty_buckets.append(b_name)
        for b_name in empty_buckets:
            self._buckets.pop(b_name, None)
        while len(self._buckets) >= self._max_buckets:
            self._buckets.popitem(last=False)

    def allow(
        self,
        bucket: str,
        client_ip: str,
        *,
        limit: int,
        window_seconds: float = 60.0,
    ) -> bool:
        now = time.monotonic()
        exp = now + window_seconds
        norm_ip = _canonicalize_rate_limit_key(client_ip)
        bucket_map = self._buckets.get(bucket)
        if bucket_map is None:
            if len(self._buckets) >= self._max_buckets:
                self._evict_outer_buckets(now)
            bucket_map = OrderedDict()
            self._buckets[bucket] = bucket_map
        else:
            self._buckets.move_to_end(bucket)
        q = bucket_map.get(norm_ip)
        if q is None:
            if len(bucket_map) >= self._max_keys:
                # Single-pass bounded scan over oldest entries to evict expired/non-throttled keys
                expired_keys: list[str] = []
                non_throttled_key: str | None = None
                for idx, (k, kq) in enumerate(bucket_map.items()):
                    if idx >= self._EVICT_SCAN_LIMIT:
                        break
                    while kq and kq[0] <= now:
                        kq.popleft()
                    if not kq:
                        expired_keys.append(k)
                    elif non_throttled_key is None and len(kq) < limit:
                        non_throttled_key = k
                for k in expired_keys:
                    del bucket_map[k]
                if len(bucket_map) >= self._max_keys:
                    if non_throttled_key is not None:
                        del bucket_map[non_throttled_key]
                    else:
                        bucket_map.popitem(last=False)
            q = deque()
            bucket_map[norm_ip] = q
        else:
            bucket_map.move_to_end(norm_ip)
        while q and q[0] <= now:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(exp)
        return True


_BEARER_TAG_DOMAIN = b"mcp-agy-link:access-token-tag:v1"
_BEARER_FORMAT_PREFIX = "agyt1."


def mint_access_token(hmac_key: bytes) -> str:
    """Mint a 256-bit random access token carrying an O(1) verifiable 128-bit HMAC format tag."""
    nonce = secrets.token_urlsafe(32)
    subkey = hmac.new(hmac_key, _BEARER_TAG_DOMAIN, hashlib.sha256).digest()
    tag_bytes = hmac.new(subkey, nonce.encode("ascii"), hashlib.sha256).digest()[:16]
    tag = base64.urlsafe_b64encode(tag_bytes).rstrip(b"=").decode("ascii")
    return f"{_BEARER_FORMAT_PREFIX}{nonce}.{tag}"


def verify_access_token_tag(token: str, hmac_key: bytes) -> bool:
    """Verify the in-memory HMAC format tag of *token* in O(1) without touching StateDB."""
    if not token.startswith(_BEARER_FORMAT_PREFIX):
        return False
    rest = token[len(_BEARER_FORMAT_PREFIX) :]
    dot = rest.find(".")
    if dot <= 0 or dot != rest.rfind("."):
        return False
    nonce = rest[:dot]
    tag = rest[dot + 1 :]
    if not nonce or len(nonce) > 128 or len(tag) != 22 or not nonce.isascii() or not tag.isascii():
        return False
    subkey = hmac.new(hmac_key, _BEARER_TAG_DOMAIN, hashlib.sha256).digest()
    expected_bytes = hmac.new(subkey, nonce.encode("ascii"), hashlib.sha256).digest()[:16]
    expected_tag = base64.urlsafe_b64encode(expected_bytes).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(tag, expected_tag)


def normalize_public_issuer(public_url: str) -> str:
    """Return canonical ``scheme://netloc`` issuer string without trailing slash."""
    parsed = urllib.parse.urlsplit(public_url.strip())
    scheme = (parsed.scheme or "https").lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid public_url: {public_url!r}")
    return f"{scheme}://{parsed.netloc}"


def allowed_resource_audiences(issuer: str) -> frozenset[str]:
    """Return canonical RFC 8707 audience identifiers accepted by this server."""
    base = issuer.rstrip("/")
    return frozenset({base, f"{base}/", f"{base}/mcp", f"{base}/sse"})


def canonical_mcp_resource(issuer: str) -> str:
    """Return the primary RFC 9728 / RFC 8707 resource URL (``<issuer>/mcp``)."""
    return f"{issuer.rstrip('/')}/mcp"


def _parse_allowed_redirect_origins(
    allowed_redirect_origins: Sequence[str] | None,
    public_issuer: str | None,
) -> set[tuple[str, int]]:
    """Return allowed non-loopback HTTPS (hostname, port) pairs for Open WebUI callbacks."""
    origins: set[tuple[str, int]] = set()
    raw_items: list[str] = []
    if public_issuer:
        raw_items.append(public_issuer)
    if allowed_redirect_origins is not None:
        raw_items.extend(allowed_redirect_origins)
    else:
        env_raw = os.environ.get("MCP_AGY_ALLOWED_REDIRECT_ORIGINS", "")
        if env_raw:
            raw_items.extend(part.strip() for part in env_raw.split(",") if part.strip())

    for item in raw_items:
        try:
            parsed = urllib.parse.urlsplit(item.strip())
        except ValueError:
            continue
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            continue
        if parsed.username is not None or parsed.password is not None:
            continue
        try:
            port = parsed.port or 443
        except ValueError:
            continue
        host = parsed.hostname.lower()
        try:
            ipaddress.ip_address(host)
        except ValueError:
            origins.add((host, port))
        else:
            if _is_public_global_ip(host):
                origins.add((host, port))
    return origins


def _iteratively_unquote_path(raw_path: str, *, max_rounds: int = 5) -> str:
    """Iteratively percent-decode path up to *max_rounds* to detect nested traversal/controls."""
    cur = raw_path
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def validate_redirect_uri(
    raw_uri: str,
    *,
    public_issuer: str | None = None,
    allowed_redirect_origins: Sequence[str] | None = None,
) -> str:
    """Validate a single DCR/CIMD redirect_uri against the 16-URI security allowlist."""
    if not raw_uri or raw_uri != raw_uri.strip():
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri has surrounding spaces.")
    if _has_unsafe_unicode(raw_uri) or "\\" in raw_uri:
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri contains illegal chars.")
    if "#" in raw_uri:
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri must not have a fragment.")

    try:
        parsed = urllib.parse.urlsplit(raw_uri)
    except ValueError as exc:
        raise OAuthFlowError(400, "invalid_redirect_uri", "Malformed redirect_uri.") from exc
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri must not contain userinfo.")
    hostname = (parsed.hostname or "").lower()
    if not hostname or "%" in hostname:
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri is missing hostname.")

    unquoted_path = _iteratively_unquote_path(parsed.path or "/")
    if (
        "\\" in unquoted_path
        or ".." in unquoted_path.split("/")
        or _has_unsafe_unicode(unquoted_path)
    ):
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri contains path traversal.")

    for qk, _qv in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if qk.lower() in _RESERVED_REDIRECT_QUERY_KEYS:
            raise OAuthFlowError(
                400,
                "invalid_redirect_uri",
                f"redirect_uri must not pre-seed reserved OAuth parameter {qk!r}.",
            )

    try:
        port = parsed.port
    except ValueError as exc:
        raise OAuthFlowError(400, "invalid_redirect_uri", f"Invalid port: {exc}") from exc

    # 1. Loopback native/CLI callbacks (localhost / 127.0.0.1 / ::1 ONLY)
    if hostname in ("localhost", "127.0.0.1", "::1"):
        if scheme not in ("http", "https"):
            raise OAuthFlowError(400, "invalid_redirect_uri", "Loopback URI requires http/https.")
        return raw_uri

    # 2. All remote redirect URIs MUST use HTTPS
    if scheme != "https":
        raise OAuthFlowError(400, "invalid_redirect_uri", "Remote redirect_uri must use https://.")
    if port not in (None, 443):
        # Allow custom HTTPS port ONLY when matching configured public_issuer host:port
        try:
            pub_netloc = (
                urllib.parse.urlsplit(public_issuer).netloc.lower() if public_issuer else ""
            )
        except ValueError:
            pub_netloc = ""
        if parsed.netloc.lower() != pub_netloc:
            raise OAuthFlowError(400, "invalid_redirect_uri", "Disallowed non-443 remote port.")

    path = parsed.path or "/"
    if _GOOGLE_REDIRECT_HOST_RE.fullmatch(hostname) and (
        path.startswith("/r/") or path.startswith("/a/") or path.startswith("/oauth/")
    ):
        return raw_uri
    if hostname in ("gemini.google.com", "vertexaisearch.cloud.google.com") and path.startswith(
        "/"
    ):
        return raw_uri
    if hostname == "claude.ai" and path in (
        "/api/mcp/auth_callback",
        "/oauth/callback",
    ):
        return raw_uri
    if _OPEN_WEBUI_CALLBACK_RE.fullmatch(path):
        allowed_origins = _parse_allowed_redirect_origins(allowed_redirect_origins, public_issuer)
        if (hostname, port or 443) in allowed_origins:
            return raw_uri

    raise OAuthFlowError(
        400,
        "invalid_redirect_uri",
        f"redirect_uri host/path not in allowlist: {hostname}{path}",
    )


def validate_redirect_uri_list(
    uris: Sequence[str],
    *,
    public_issuer: str | None = None,
    allowed_redirect_origins: Sequence[str] | None = None,
) -> list[str]:
    """Validate 1..16 DCR/CIMD redirect URIs without duplicates."""
    if not uris or len(uris) > _MAX_DCR_URIS:
        raise OAuthFlowError(
            400,
            "invalid_redirect_uri",
            f"redirect_uris count must be between 1 and {_MAX_DCR_URIS}.",
        )
    out: list[str] = []
    seen: set[str] = set()
    for raw in uris:
        checked = validate_redirect_uri(
            raw,
            public_issuer=public_issuer,
            allowed_redirect_origins=allowed_redirect_origins,
        )
        if checked not in seen:
            seen.add(checked)
            out.append(checked)
    return out


def append_query_params_verbatim(
    raw_redirect_uri: str,
    extra_params: Sequence[tuple[str, str]],
) -> str:
    """Append OAuth query parameters while preserving existing redirect_uri query params intact."""
    try:
        split = urllib.parse.urlsplit(raw_redirect_uri)
    except ValueError as exc:
        raise OAuthFlowError(400, "invalid_redirect_uri", "Malformed redirect_uri.") from exc
    encoded_new = urllib.parse.urlencode(extra_params, quote_via=urllib.parse.quote)
    combined_query = f"{split.query}&{encoded_new}" if split.query else encoded_new
    return urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, combined_query, ""))


def _is_public_global_ip(raw_ip: str) -> bool:
    if "%" in raw_ip:
        return False
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    for net in _NON_GLOBAL_EXTRA_NETWORKS:
        if addr.version == net.version and addr in net:
            return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_public_global_ip(str(addr.ipv4_mapped))
        if addr.sixtofour is not None:
            return _is_public_global_ip(str(addr.sixtofour))
        if addr.teredo is not None:
            return False
    if addr in _METADATA_IPS:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    return bool(addr.is_global)


async def _fetch_cimd_client_inner(
    client_id_url: str,
    *,
    public_issuer: str | None = None,
    allowed_redirect_origins: Sequence[str] | None = None,
    resolver: Callable[..., list[Any]] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> OAuthClientInformationFull:
    """Inner CIMD fetch implementation bounded by an overall deadline."""
    if "#" in client_id_url or "\\" in client_id_url or _has_unsafe_unicode(client_id_url):
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
    try:
        parsed = urllib.parse.urlsplit(client_id_url)
    except ValueError as exc:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR) from exc
    if parsed.scheme.lower() != "https":
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
    hostname = parsed.hostname
    if not hostname or "%" in hostname or "%" in parsed.netloc:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
    try:
        hostname.encode("ascii")
    except UnicodeEncodeError as exc:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR) from exc

    try:
        port = parsed.port
    except ValueError as exc:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR) from exc
    if port is not None and port != 443:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
    effective_port = 443

    unquoted_path = _iteratively_unquote_path(parsed.path or "/")
    if (
        "\\" in unquoted_path
        or ".." in unquoted_path.split("/")
        or "." in unquoted_path.split("/")
        or _has_unsafe_unicode(unquoted_path)
    ):
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)

    try:
        loop = asyncio.get_running_loop()
        sem = _get_cimd_dns_semaphore()
        async with sem:
            if resolver is None:
                infos = await asyncio.wait_for(
                    loop.run_in_executor(
                        _CIMD_DNS_EXECUTOR,
                        functools.partial(
                            socket.getaddrinfo,
                            hostname,
                            effective_port,
                            type=socket.SOCK_STREAM,
                        ),
                    ),
                    timeout=_CIMD_DNS_TIMEOUT_SECONDS,
                )
            else:
                infos = await asyncio.wait_for(
                    loop.run_in_executor(
                        _CIMD_DNS_EXECUTOR,
                        functools.partial(
                            resolver,
                            hostname,
                            effective_port,
                            type=socket.SOCK_STREAM,
                        ),
                    ),
                    timeout=_CIMD_DNS_TIMEOUT_SECONDS,
                )
    except (OSError, TimeoutError, ValueError) as exc:
        logger.warning("cimd.dns_failed host=%s err=%s", hostname, type(exc).__name__)
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR) from exc
    if not infos:
        logger.warning("cimd.dns_empty host=%s", hostname)
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)

    pinned_ip: str | None = None
    for info in infos:
        ip_str = str(info[4][0])
        if not _is_public_global_ip(ip_str):
            logger.warning("cimd.blocked_non_public_ip host=%s", hostname)
            raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
        if pinned_ip is None:
            pinned_ip = ip_str
    if pinned_ip is None:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)

    ip_obj = ipaddress.ip_address(pinned_ip.split("%", 1)[0])
    ip_host = f"[{pinned_ip}]" if isinstance(ip_obj, ipaddress.IPv6Address) else pinned_ip
    host_header = f"[{hostname}]" if ":" in hostname else hostname
    pinned_url = urllib.parse.urlunsplit(
        ("https", f"{ip_host}:{effective_port}", parsed.path or "/", parsed.query, "")
    )

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(5.0),
            trust_env=False,
            transport=transport,
        ) as client:
            req = client.build_request(
                "GET",
                pinned_url,
                headers={
                    "Host": host_header,
                    "Accept": "application/json",
                    "Accept-Encoding": "identity",
                },
                extensions={"sni_hostname": hostname},
            )
            resp = await client.send(req, stream=True)
            try:
                if resp.status_code != 200:
                    logger.warning("cimd.http_status host=%s status=%d", hostname, resp.status_code)
                    raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
                content_enc = (resp.headers.get("content-encoding") or "").strip().lower()
                if content_enc and content_enc != "identity":
                    logger.warning("cimd.disallowed_encoding host=%s enc=%s", hostname, content_enc)
                    raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
                ct_raw = resp.headers.get("content-type") or ""
                content_type = ct_raw.split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    logger.warning(
                        "cimd.disallowed_content_type host=%s ct=%s", hostname, content_type
                    )
                    raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)

                if resp.is_stream_consumed:
                    raw_bytes = resp.content
                    if len(raw_bytes) > _MAX_OAUTH_BODY_BYTES:
                        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
                else:
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_raw():
                        total += len(chunk)
                        if total > _MAX_OAUTH_BODY_BYTES:
                            raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
                        chunks.append(chunk)
                    raw_bytes = b"".join(chunks)
            finally:
                await resp.aclose()
        doc = json.loads(raw_bytes.decode("utf-8"))
    except OAuthFlowError:
        raise
    except (
        httpx.HTTPError,
        httpx.StreamError,
        ValueError,
        RecursionError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        logger.warning("cimd.fetch_or_parse_failed host=%s err=%s", hostname, type(exc).__name__)
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR) from exc

    if not isinstance(doc, dict) or doc.get("client_id") != client_id_url:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
    raw_uris = doc.get("redirect_uris")
    if not isinstance(raw_uris, list) or not all(isinstance(u, str) for u in raw_uris):
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
    checked_uris = validate_redirect_uri_list(
        raw_uris,
        public_issuer=public_issuer,
        allowed_redirect_origins=allowed_redirect_origins,
    )
    raw_name = _strip_unsafe_unicode(str(doc.get("client_name") or hostname))[:120]
    client_name = raw_name or hostname[:120]
    if "scope" in doc and doc["scope"] is not None:
        if not isinstance(doc["scope"], str):
            raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
        scope_tokens = doc["scope"].split()
        scope_str = " ".join(scope_tokens) if scope_tokens else READ_SCOPE
    else:
        scope_str = f"{READ_SCOPE} {YOLO_SCOPE}"
    try:
        return OAuthClientInformationFull(
            client_id=client_id_url,
            client_name=client_name,
            redirect_uris=[AnyUrl(u) for u in checked_uris],
            token_endpoint_auth_method="none",  # noqa: S106
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            scope=scope_str,
        )
    except ValidationError as exc:
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR) from exc


async def fetch_cimd_client(
    client_id_url: str,
    *,
    public_issuer: str | None = None,
    allowed_redirect_origins: Sequence[str] | None = None,
    resolver: Callable[..., list[Any]] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> OAuthClientInformationFull:
    """Fetch and validate an HTTPS Client ID Metadata Document with DNS-pinned SSRF protection."""
    try:
        return await asyncio.wait_for(
            _fetch_cimd_client_inner(
                client_id_url,
                public_issuer=public_issuer,
                allowed_redirect_origins=allowed_redirect_origins,
                resolver=resolver,
                transport=transport,
            ),
            timeout=_CIMD_TOTAL_TIMEOUT_SECONDS,
        )
    except TimeoutError as exc:
        logger.warning("cimd.total_timeout")
        raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR) from exc


def compute_s256_challenge(code_verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge for *code_verifier*."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class AgyOAuthProvider(
    OAuthAuthorizationServerProvider[AgyAuthorizationCode, AgyRefreshToken, AccessToken]
):
    """Direct SQLite-backed OAuth 2.1 Persistent Linking provider."""

    def __init__(
        self,
        config: AppConfig,
        state_db: StateDB,
        *,
        public_issuer: str,
        cimd_resolver: Callable[..., list[Any]] | None = None,
        cimd_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self.state_db = state_db
        self.public_issuer = normalize_public_issuer(public_issuer)
        self._cimd_resolver = cimd_resolver
        self._cimd_transport = cimd_transport
        self._raw_redirect_cache: OrderedDict[str, tuple[str, ...]] = OrderedDict()
        self._pending_cimd_clients: OrderedDict[
            str, tuple[float, OAuthClientInformationFull, str]
        ] = OrderedDict()
        self._negative_cimd_cache: OrderedDict[str, float] = OrderedDict()

    def _cache_raw_redirects(self, client_id: str, uris: tuple[str, ...]) -> None:
        if client_id in self._raw_redirect_cache:
            self._raw_redirect_cache.move_to_end(client_id)
        elif len(self._raw_redirect_cache) >= _MAX_RAW_REDIRECT_CACHE:
            self._raw_redirect_cache.popitem(last=False)
        self._raw_redirect_cache[client_id] = uris

    def _prune_pending_cimd(self, now: float | None = None) -> None:
        cur = time.monotonic() if now is None else now
        expired = [k for k, (exp, _info, _ip) in self._pending_cimd_clients.items() if exp <= cur]
        for k in expired:
            del self._pending_cimd_clients[k]

    def _is_negatively_cached_cimd(self, key: str) -> bool:
        now = time.monotonic()
        exp = self._negative_cimd_cache.get(key)
        if exp is None:
            return False
        if exp <= now:
            del self._negative_cimd_cache[key]
            return False
        return True

    def _record_negative_cimd(self, key: str) -> None:
        now = time.monotonic()
        expired = [k for k, exp in self._negative_cimd_cache.items() if exp <= now]
        for k in expired:
            del self._negative_cimd_cache[k]
        if key in self._negative_cimd_cache:
            self._negative_cimd_cache.move_to_end(key)
        elif len(self._negative_cimd_cache) >= _MAX_CIMD_NEGATIVE_CACHE:
            self._negative_cimd_cache.popitem(last=False)
        self._negative_cimd_cache[key] = now + _CIMD_NEGATIVE_TTL_SECONDS

    def _stage_pending_cimd(
        self,
        client_id: str,
        info: OAuthClientInformationFull,
        *,
        client_ip: str = "",
    ) -> None:
        now = time.monotonic()
        self._prune_pending_cimd(now)
        norm_ip = _canonicalize_rate_limit_key(client_ip) if client_ip else ""
        if client_id in self._pending_cimd_clients:
            self._pending_cimd_clients.move_to_end(client_id)
        else:
            if norm_ip:
                ip_keys = [
                    k
                    for k, (_e, _i, owner) in self._pending_cimd_clients.items()
                    if owner == norm_ip
                ]
                if len(ip_keys) >= _MAX_PENDING_CIMD_PER_IP:
                    del self._pending_cimd_clients[ip_keys[0]]
            if len(self._pending_cimd_clients) >= _MAX_PENDING_CIMD_CACHE:
                self._pending_cimd_clients.popitem(last=False)
        self._pending_cimd_clients[client_id] = (now + _PENDING_CIMD_TTL_SECONDS, info, norm_ip)

    def persist_cimd_client(self, info: OAuthClientInformationFull) -> None:
        """Persist a staged CIMD client to StateDB after pairing approval."""
        if not info.client_id:
            return
        raw_list = validate_redirect_uri_list(
            [str(u) for u in info.redirect_uris] if info.redirect_uris else [],
            public_issuer=self.public_issuer,
        )
        allowed = set(self.supported_scopes())
        req_scopes = info.scope.split() if info.scope is not None else self.supported_scopes()
        filtered_scopes = [s for s in req_scopes if s in allowed] or [READ_SCOPE]
        self.state_db.upsert_oauth_client(
            client_id=info.client_id,
            client_name=info.client_name or info.client_id,
            redirect_uris=json.dumps(raw_list),
            scopes=" ".join(filtered_scopes),
            client_secret_digest=None,
            token_endpoint_auth_method="none",  # noqa: S106
            client_id_issued_at=int(time.time()),
        )
        self._pending_cimd_clients.pop(info.client_id, None)
        self._cache_raw_redirects(info.client_id, tuple(raw_list))

    def supported_scopes(self) -> list[str]:
        """Return currently supported OAuth scopes honoring --no-yolo."""
        return [READ_SCOPE, YOLO_SCOPE] if self.config.allow_yolo else [READ_SCOPE]

    def validate_resource_indicator(self, resource: str | None) -> str:
        """Validate optional RFC 8707 resource parameter and return canonical resource URL."""
        if resource is None or not resource.strip():
            return canonical_mcp_resource(self.public_issuer)
        candidate = resource.strip()
        if candidate not in allowed_resource_audiences(self.public_issuer):
            raise OAuthFlowError(
                400,
                "invalid_target",
                f"Resource indicator {candidate!r} does not match {self.public_issuer}.",
            )
        return canonical_mcp_resource(self.public_issuer)

    def raw_redirect_uris_for(self, client_id: str) -> tuple[str, ...]:
        """Return exact un-normalized registered redirect URIs for byte-exact matching."""
        cached = self._raw_redirect_cache.get(client_id)
        if cached is not None:
            self._raw_redirect_cache.move_to_end(client_id)
            return cached
        pending = self._pending_cimd_clients.get(client_id)
        if pending is not None and pending[0] > time.monotonic():
            raw_p = tuple(str(u) for u in (pending[1].redirect_uris or ()))
            self._cache_raw_redirects(client_id, raw_p)
            return raw_p
        row = self.state_db.get_oauth_client(client_id)
        if row is None or not row.get("redirect_uris"):
            return ()
        uris = tuple(json.loads(str(row["redirect_uris"])))
        self._cache_raw_redirects(client_id, uris)
        return uris

    async def get_client(
        self,
        client_id: str,
        *,
        allow_cimd_fetch: bool = False,
        include_pending: bool = False,
        client_ip: str = "",
    ) -> OAuthClientInformationFull | None:
        row = await asyncio.to_thread(self.state_db.get_oauth_client, client_id)
        if row is not None:
            raw_uris = json.loads(str(row["redirect_uris"] or "[]"))
            self._cache_raw_redirects(client_id, tuple(raw_uris))
            auth_method = str(row.get("token_endpoint_auth_method") or "client_secret_post")
            return OAuthClientInformationFull(
                client_id=client_id,
                client_name=str(row.get("client_name") or client_id),
                redirect_uris=[AnyUrl(u) for u in raw_uris],
                token_endpoint_auth_method=auth_method,  # type: ignore[arg-type]
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                scope=str(row.get("scopes") or READ_SCOPE),
                client_id_issued_at=int(row.get("client_id_issued_at") or 0),
            )
        if client_id.startswith("https://"):
            if not await asyncio.to_thread(self.state_db.has_active_pairing_session):
                return None
            if include_pending or allow_cimd_fetch:
                self._prune_pending_cimd()
                pending = self._pending_cimd_clients.get(client_id)
                if pending is not None:
                    self._pending_cimd_clients.move_to_end(client_id)
                    return pending[1]
            if not allow_cimd_fetch:
                return None
            if self._is_negatively_cached_cimd(client_id):
                raise OAuthFlowError(400, "invalid_client", _GENERIC_CIMD_ERROR)
            try:
                info = await fetch_cimd_client(
                    client_id,
                    public_issuer=self.public_issuer,
                    resolver=self._cimd_resolver,
                    transport=self._cimd_transport,
                )
            except OAuthFlowError:
                self._record_negative_cimd(client_id)
                raise
            allowed = set(self.supported_scopes())
            req_scopes = info.scope.split() if info.scope is not None else self.supported_scopes()
            filtered_scopes = [s for s in req_scopes if s in allowed] or [READ_SCOPE]
            info = info.model_copy(update={"scope": " ".join(filtered_scopes)})
            raw_list = [str(u) for u in info.redirect_uris] if info.redirect_uris else []
            self._stage_pending_cimd(client_id, info, client_ip=client_ip)
            self._cache_raw_redirects(client_id, tuple(raw_list))
            return info
        return None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.client_id:
            raise RegistrationError("invalid_client_metadata", "Missing client_id")
        raw_uris = [str(u) for u in (client_info.redirect_uris or [])]
        checked = validate_redirect_uri_list(raw_uris, public_issuer=self.public_issuer)
        secret_digest = (
            hash_token(client_info.client_secret, key=self.state_db.hmac_key)
            if client_info.client_secret
            else None
        )
        issued_at = client_info.client_id_issued_at or int(time.time())
        auth_method = client_info.token_endpoint_auth_method or (
            "client_secret_post" if secret_digest else "none"
        )
        allowed = set(self.supported_scopes())
        req_scopes = (
            client_info.scope.split() if client_info.scope is not None else self.supported_scopes()
        )
        filtered_scopes = [s for s in req_scopes if s in allowed] or [READ_SCOPE]
        clean_name = _strip_unsafe_unicode(client_info.client_name or client_info.client_id)

        def _persist_with_cap() -> None:
            existing = self.state_db.get_oauth_client(str(client_info.client_id))
            if existing is None:
                total = self.state_db.count_oauth_clients()
                if total >= _MAX_OAUTH_CLIENTS:
                    self.state_db.prune_unlinked_oauth_clients(max_keep=_MAX_OAUTH_CLIENTS - 1)
                    if self.state_db.count_oauth_clients() >= _MAX_OAUTH_CLIENTS:
                        raise OAuthFlowError(
                            503,
                            "temporarily_unavailable",
                            "Client registration capacity reached.",
                        )
            self.state_db.upsert_oauth_client(
                client_id=str(client_info.client_id),
                client_name=clean_name or str(client_info.client_id),
                redirect_uris=json.dumps(checked),
                scopes=" ".join(filtered_scopes),
                client_secret_digest=secret_digest,
                token_endpoint_auth_method=auth_method,
                client_id_issued_at=issued_at,
            )

        await asyncio.to_thread(_persist_with_cap)
        self._cache_raw_redirects(client_info.client_id, tuple(checked))

    def verify_client_secret(self, client_id: str, presented_secret: str | None) -> bool:
        """Constant-time check of client_secret against StateDB HMAC digest."""
        row = self.state_db.get_oauth_client(client_id)
        if row is None:
            return False
        auth_method = str(row.get("token_endpoint_auth_method") or "client_secret_post")
        stored_digest = row.get("client_secret_digest")
        if auth_method == "none" or not stored_digest:
            return True
        if not presented_secret:
            return False
        cand = hash_token(presented_secret, key=self.state_db.hmac_key)
        return hmac.compare_digest(str(stored_digest), cand)

    def issue_authorization_code(
        self,
        *,
        client_id: str,
        raw_redirect_uri: str,
        code_challenge: str,
        scopes: Sequence[str],
        resource_aud: str,
    ) -> str:
        """Mint a single-use 256-bit authorization code stored only as an HMAC digest."""
        raw_code = secrets.token_urlsafe(32)
        code_digest = hash_token(raw_code, key=self.state_db.hmac_key)
        exp_iso = (datetime.now(UTC) + timedelta(seconds=_AUTH_CODE_TTL_SECONDS)).isoformat()
        allowed = set(self.supported_scopes())
        granted = [s for s in scopes if s in allowed] or [READ_SCOPE]
        self.state_db.store_oauth_auth_code(
            code_digest=code_digest,
            client_id=client_id,
            redirect_uri=raw_redirect_uri,
            code_challenge=code_challenge,
            scopes=" ".join(granted),
            resource_aud=resource_aud,
            expires_at=exp_iso,
        )
        return raw_code

    async def authorize(
        self,
        client: OAuthClientInformationFull,
        params: AuthorizationParams,
    ) -> str:
        if not client.client_id:
            raise OAuthFlowError(400, "invalid_client", "Missing client_id")
        aud = self.validate_resource_indicator(params.resource)
        client_scopes = set((client.scope or READ_SCOPE).split())
        req_scopes = params.scopes or self.supported_scopes()
        effective_scopes = [s for s in req_scopes if s in client_scopes] or [READ_SCOPE]
        code = await asyncio.to_thread(
            self.issue_authorization_code,
            client_id=client.client_id,
            raw_redirect_uri=str(params.redirect_uri),
            code_challenge=params.code_challenge,
            scopes=effective_scopes,
            resource_aud=aud,
        )
        q: list[tuple[str, str]] = [("code", code)]
        if params.state is not None:
            q.append(("state", params.state))
        return append_query_params_verbatim(str(params.redirect_uri), q)

    async def load_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: str,
    ) -> AgyAuthorizationCode | None:
        if not client.client_id or not authorization_code:
            return None
        digest = hash_token(authorization_code, key=self.state_db.hmac_key)
        row = await asyncio.to_thread(self.state_db.consume_oauth_auth_code, digest)
        if row is None or row.get("client_id") != client.client_id:
            return None
        raw_redir = str(row["redirect_uri"] or "")
        exp_ts = datetime.fromisoformat(str(row["expires_at"])).timestamp()
        scopes = str(row["scopes"] or READ_SCOPE).split()
        return AgyAuthorizationCode(
            code=authorization_code,
            scopes=scopes,
            expires_at=exp_ts,
            client_id=client.client_id,
            code_challenge=str(row["code_challenge"]),
            redirect_uri=AnyUrl(raw_redir),
            redirect_uri_provided_explicitly=True,
            resource=str(row["resource_aud"] or canonical_mcp_resource(self.public_issuer)),
            raw_redirect_uri=raw_redir,
        )

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AgyAuthorizationCode,
    ) -> OAuthToken:
        if not client.client_id:
            raise TokenError("invalid_client", "Missing client_id")
        now = datetime.now(UTC)
        grant_id = f"grant-{secrets.token_hex(16)}"
        raw_access = mint_access_token(self.state_db.hmac_key)
        raw_refresh = secrets.token_urlsafe(32)
        allowed = set(self.supported_scopes())
        scopes = [s for s in authorization_code.scopes if s in allowed] or [READ_SCOPE]
        scope_str = " ".join(scopes)
        aud = authorization_code.resource or canonical_mcp_resource(self.public_issuer)

        await asyncio.to_thread(
            self.state_db.store_oauth_token_pair,
            access_digest=hash_token(raw_access, key=self.state_db.hmac_key),
            access_expires_at=(now + timedelta(seconds=_ACCESS_TOKEN_TTL_SECONDS)).isoformat(),
            refresh_digest=hash_token(raw_refresh, key=self.state_db.hmac_key),
            refresh_expires_at=(now + timedelta(seconds=_REFRESH_TOKEN_TTL_SECONDS)).isoformat(),
            client_id=client.client_id,
            scopes=scope_str,
            resource_aud=aud,
            grant_id=grant_id,
        )
        return OAuthToken(
            access_token=raw_access,
            token_type="Bearer",  # noqa: S106
            expires_in=_ACCESS_TOKEN_TTL_SECONDS,
            scope=scope_str,
            refresh_token=raw_refresh,
        )

    async def load_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: str,
    ) -> AgyRefreshToken | None:
        if not client.client_id or not refresh_token:
            return None
        digest = hash_token(refresh_token, key=self.state_db.hmac_key)
        row = await asyncio.to_thread(self.state_db.get_oauth_token_by_digest, digest)
        if row is None or row.get("token_type") != "refresh":
            return None
        if row.get("client_id") != client.client_id:
            return None
        exp_dt = datetime.fromisoformat(str(row["expires_at"]))
        is_rotated = row.get("rotated_at") is not None
        grace_used = int(row.get("grace_used") or 0)
        if exp_dt <= datetime.now(UTC) or (is_rotated and grace_used != 0):
            if is_rotated:
                await asyncio.to_thread(
                    self.state_db.revoke_oauth_token_family, row.get("grant_id"), digest
                )
            return None
        return AgyRefreshToken(
            token=refresh_token,
            client_id=client.client_id,
            scopes=str(row.get("scopes") or READ_SCOPE).split(),
            expires_at=int(exp_dt.timestamp()),
            resource=row.get("resource_aud") or canonical_mcp_resource(self.public_issuer),
            grant_id=row.get("grant_id"),
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: AgyRefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        if not client.client_id:
            raise TokenError("invalid_client", "Missing client_id")
        granted_set = set(refresh_token.scopes)
        allowed = set(self.supported_scopes())
        if scopes and (not set(scopes).issubset(granted_set) or not set(scopes).issubset(allowed)):
            raise TokenError("invalid_scope", "Requested scope exceeds original grant.")
        effective_scopes = [
            s for s in (scopes or refresh_token.scopes) if s in granted_set and s in allowed
        ]
        if not effective_scopes:
            effective_scopes = [READ_SCOPE]
        scope_str = " ".join(effective_scopes)

        now = datetime.now(UTC)
        new_access = mint_access_token(self.state_db.hmac_key)
        new_refresh = secrets.token_urlsafe(32)
        aud = refresh_token.resource or canonical_mcp_resource(self.public_issuer)
        refresh_digest = hash_token(refresh_token.token, key=self.state_db.hmac_key)
        outcome = await asyncio.to_thread(
            self.state_db.rotate_refresh_token_atomic,
            refresh_digest,
            client_id=client.client_id,
            new_access_digest=hash_token(new_access, key=self.state_db.hmac_key),
            new_access_expires_at=(now + timedelta(seconds=_ACCESS_TOKEN_TTL_SECONDS)).isoformat(),
            new_refresh_digest=hash_token(new_refresh, key=self.state_db.hmac_key),
            new_refresh_expires_at=(
                now + timedelta(seconds=_REFRESH_TOKEN_TTL_SECONDS)
            ).isoformat(),
            scopes=scope_str,
            resource_aud=aud,
            now_iso=now.isoformat(),
            grace_expires_at=(now + timedelta(seconds=_REFRESH_GRACE_SECONDS)).isoformat(),
        )
        if outcome != "ok":
            raise TokenError("invalid_grant", "Invalid or expired refresh_token.")
        return OAuthToken(
            access_token=new_access,
            token_type="Bearer",  # noqa: S106
            expires_in=_ACCESS_TOKEN_TTL_SECONDS,
            scope=scope_str,
            refresh_token=new_refresh,
        )

    def has_valid_access_token_tag(self, token: str) -> bool:
        """Verify in-memory HMAC format tag of *token* in O(1) without touching StateDB."""
        return verify_access_token_tag(token, self.state_db.hmac_key)

    async def load_access_token(self, token: str) -> AccessToken | None:
        if not token:
            return None
        digest = hash_token(token, key=self.state_db.hmac_key)
        row = await asyncio.to_thread(self.state_db.get_oauth_token_by_digest, digest)
        if row is None or row.get("token_type") != "access":
            return None
        exp_dt = datetime.fromisoformat(str(row["expires_at"]))
        if exp_dt <= datetime.now(UTC):
            return None
        aud = row.get("resource_aud") or canonical_mcp_resource(self.public_issuer)
        if aud not in allowed_resource_audiences(self.public_issuer):
            return None
        allowed = set(self.supported_scopes())
        scopes = [s for s in str(row.get("scopes") or "").split() if s in allowed]
        return AccessToken(
            token=token,
            client_id=str(row["client_id"]),
            scopes=scopes,
            expires_at=int(exp_dt.timestamp()),
            resource=aud,
        )

    async def revoke_token(self, token: AccessToken | AgyRefreshToken) -> None:
        digest = hash_token(token.token, key=self.state_db.hmac_key)
        await asyncio.to_thread(
            self.state_db.revoke_oauth_token_digest, digest, expected_client_id=token.client_id
        )


async def _read_bounded_body(request: Request, max_bytes: int = _MAX_OAUTH_BODY_BYTES) -> bytes:
    """Read request body streamingly, raising 413 if Content-Length or actual bytes > max_bytes."""
    cl_headers = request.headers.getlist("content-length")
    if len(cl_headers) > 1:
        raise OAuthFlowError(400, "invalid_request", "Multiple Content-Length headers.")
    if cl_headers:
        try:
            cl_val = int(cl_headers[0])
        except ValueError as exc:
            raise OAuthFlowError(400, "invalid_request", "Malformed Content-Length.") from exc
        if cl_val < 0:
            raise OAuthFlowError(400, "invalid_request", "Negative Content-Length.")
        if cl_val > max_bytes:
            raise OAuthFlowError(413, "payload_too_large", "OAuth request body exceeds 64 KiB.")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise OAuthFlowError(413, "payload_too_large", "OAuth request body exceeds 64 KiB.")
        chunks.append(chunk)
    return b"".join(chunks)


def _decode_utf8_form_pairs(raw_body: bytes) -> list[tuple[str, str]]:
    """Decode application/x-www-form-urlencoded UTF-8 bytes or raise 400 invalid_request."""
    try:
        decoded = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OAuthFlowError(400, "invalid_request", "Request body must be valid UTF-8.") from exc
    return urllib.parse.parse_qsl(decoded, keep_blank_values=True)


def _json_no_store(payload: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        payload,
        status_code=status_code,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def _extract_client_credentials(
    request: Request,
    form: urllib.parse.ParseResult | dict[str, str],
) -> tuple[str | None, str | None]:
    params = form if isinstance(form, dict) else {}
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.lower().startswith("basic "):
        raw_b64 = auth_hdr[6:].strip()
        try:
            decoded = base64.b64decode(raw_b64, validate=True).decode("utf-8")
        except Exception as exc:
            raise OAuthFlowError(401, "invalid_client", "Malformed Basic authorization.") from exc
        if ":" not in decoded:
            raise OAuthFlowError(401, "invalid_client", "Malformed Basic credentials.")
        cid_enc, csec_enc = decoded.split(":", 1)
        return urllib.parse.unquote_plus(cid_enc), urllib.parse.unquote_plus(csec_enc)
    return params.get("client_id"), params.get("client_secret")


def _csrf_cookie_name(request: Request, issuer: str) -> tuple[str, bool]:
    is_https = issuer.startswith("https://") or request.url.scheme == "https"
    if is_https:
        return "__Host-agy_csrf", True
    return "agy_csrf", False


def _clear_csrf_cookie(resp: Response, request: Request, issuer: str) -> None:
    cookie_name, secure_flag = _csrf_cookie_name(request, issuer)
    resp.delete_cookie(
        key=cookie_name,
        path="/",
        secure=secure_flag,
        httponly=True,
        samesite="lax",
    )


def _compute_cimd_metadata_digest(info: OAuthClientInformationFull) -> str:
    """Compute canonical SHA-256 digest over CIMD consent-relevant metadata."""
    uris = sorted(str(u) for u in (info.redirect_uris or ()))
    scopes = " ".join(sorted((info.scope or READ_SCOPE).split()))
    payload = json.dumps(
        [info.client_name or "", uris, scopes],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compute_csrf_hmac(
    key: bytes,
    *,
    nonce: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str | None,
    resource: str,
    scope: str = "",
    cimd_digest: str = "",
) -> str:
    msg = json.dumps(
        [
            "csrf:v2",
            nonce,
            client_id,
            redirect_uri,
            code_challenge,
            state,
            resource,
            scope,
            cimd_digest,
        ],
        separators=(",", ":"),
    )
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def build_oauth_routes(
    provider: AgyOAuthProvider,
    rate_limiter: SlidingWindowRateLimiter,
    *,
    client_ip_getter: Callable[[Request], str],
    consent_renderer: Callable[..., str] | None = None,
) -> list[Route]:
    """Create Starlette Routes for RFC 9728 / RFC 8414 / OIDC discovery and /oauth/*."""
    folder_name = provider.config.default_dir.name or str(provider.config.default_dir)
    render_html: Callable[..., str] = (
        consent_renderer
        if consent_renderer is not None
        else functools.partial(render_consent_page, default_dir_name=folder_name)
    )
    issuer = provider.public_issuer

    async def protected_resource_metadata(_request: Request) -> JSONResponse:
        logo_uri = provider.config.logo_url or f"{issuer}/icon.svg"
        return JSONResponse(
            {
                "resource": canonical_mcp_resource(issuer),
                "authorization_servers": [issuer],
                "scopes_supported": provider.supported_scopes(),
                "bearer_methods_supported": ["header"],
                "resource_name": "mcp-agy-link",
                "logo_uri": logo_uri,
            }
        )

    async def authorization_server_metadata(_request: Request) -> JSONResponse:
        logo_uri = provider.config.logo_url or f"{issuer}/icon.svg"
        return JSONResponse(
            {
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/oauth/authorize",
                "token_endpoint": f"{issuer}/oauth/token",
                "registration_endpoint": f"{issuer}/oauth/register",
                "revocation_endpoint": f"{issuer}/oauth/revoke",
                "logo_uri": logo_uri,
                "scopes_supported": provider.supported_scopes(),
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_post",
                    "client_secret_basic",
                    "none",
                ],
                "revocation_endpoint_auth_methods_supported": [
                    "client_secret_post",
                    "client_secret_basic",
                    "none",
                ],
                "code_challenge_methods_supported": ["S256"],
                "client_id_metadata_document_supported": True,
            }
        )

    async def oauth_register(request: Request) -> Response:
        ip = client_ip_getter(request)
        if not rate_limiter.allow("register", ip, limit=15) or not rate_limiter.allow(
            "register:global", "__global__", limit=60
        ):
            return _json_no_store(
                {"error": "rate_limit_exceeded", "error_description": "Too many DCR requests."},
                429,
            )
        if not await asyncio.to_thread(provider.state_db.has_active_pairing_session):
            return _json_no_store(
                {"error": "access_denied", "error_description": "Pairing Window Closed"},
                403,
            )
        try:
            raw_body = await _read_bounded_body(request)
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
                raise OAuthFlowError(
                    400, "invalid_client_metadata", "Malformed JSON body."
                ) from exc
            if not isinstance(data, dict):
                raise OAuthFlowError(400, "invalid_client_metadata", "JSON object required.")

            raw_uris = data.get("redirect_uris")
            if not isinstance(raw_uris, list) or not all(isinstance(u, str) for u in raw_uris):
                raise OAuthFlowError(
                    400, "invalid_redirect_uri", "redirect_uris must be a non-empty string list."
                )
            checked_uris = validate_redirect_uri_list(raw_uris, public_issuer=issuer)
            auth_method = str(data.get("token_endpoint_auth_method") or "client_secret_post")
            if auth_method not in ("client_secret_post", "client_secret_basic", "none"):
                raise OAuthFlowError(
                    400, "invalid_client_metadata", "Unsupported token_endpoint_auth_method."
                )

            client_id = f"agy-client-{secrets.token_hex(16)}"
            client_secret = None if auth_method == "none" else secrets.token_urlsafe(32)
            issued_at = int(time.time())
            raw_name = _strip_unsafe_unicode(str(data.get("client_name") or "MCP Client"))[:120]
            client_name = raw_name or "MCP Client"
            supported = provider.supported_scopes()
            if "scope" in data and data["scope"] is not None:
                if not isinstance(data["scope"], str):
                    raise OAuthFlowError(400, "invalid_client_metadata", "scope must be a string.")
                req_scopes = data["scope"].split()
                granted_scopes = [s for s in req_scopes if s in supported] or [READ_SCOPE]
            else:
                granted_scopes = list(supported)
            scope_raw = " ".join(granted_scopes)

            try:
                info = OAuthClientInformationFull(
                    client_id=client_id,
                    client_secret=client_secret,
                    client_id_issued_at=issued_at,
                    client_secret_expires_at=0 if client_secret else None,
                    client_name=client_name,
                    redirect_uris=[AnyUrl(u) for u in checked_uris],
                    token_endpoint_auth_method=auth_method,  # type: ignore[arg-type]
                    grant_types=["authorization_code", "refresh_token"],
                    response_types=["code"],
                    scope=scope_raw,
                )
            except ValidationError as exc:
                raise OAuthFlowError(
                    400, "invalid_client_metadata", "Invalid client metadata."
                ) from exc
            await provider.register_client(info)
            resp_payload: dict[str, Any] = {
                "client_id": client_id,
                "client_name": client_name,
                "client_id_issued_at": issued_at,
                "redirect_uris": checked_uris,
                "token_endpoint_auth_method": auth_method,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": scope_raw,
            }
            if client_secret is not None:
                resp_payload["client_secret"] = client_secret
                resp_payload["client_secret_expires_at"] = 0
            return _json_no_store(resp_payload, 201)
        except OAuthFlowError as exc:
            return _json_no_store(
                {"error": exc.error, "error_description": exc.description},
                exc.status_code,
            )

    async def oauth_authorize(request: Request) -> Response:
        ip = client_ip_getter(request)
        limit = 15 if request.method == "POST" else 30
        if not rate_limiter.allow(
            f"authorize:{request.method}", ip, limit=limit
        ) or not rate_limiter.allow(f"authorize:{request.method}:global", "__global__", limit=60):
            return _json_no_store(
                {"error": "rate_limit_exceeded", "error_description": "Too many requests."},
                429,
            )
        if not await asyncio.to_thread(provider.state_db.has_active_pairing_session):
            return _json_no_store(
                {"error": "access_denied", "error_description": "Pairing Window Closed"},
                403,
            )

        try:
            if request.method == "GET":
                qp = request.query_params
                if qp.get("response_type") != "code":
                    raise OAuthFlowError(
                        400, "unsupported_response_type", "response_type must be 'code'."
                    )
                client_id = qp.get("client_id") or ""
                redirect_uri = qp.get("redirect_uri") or ""
                code_challenge = qp.get("code_challenge") or ""
                cc_method = qp.get("code_challenge_method") or ""
                state = qp.get("state") if "state" in qp else None
                resource_raw = qp.get("resource")

                if cc_method != "S256" or not _PKCE_CHALLENGE_RE.fullmatch(code_challenge):
                    raise OAuthFlowError(
                        400, "invalid_request", "Valid S256 PKCE code_challenge is required."
                    )
                if state is not None:
                    if "\r" in state or "\n" in state:
                        raise OAuthFlowError(400, "invalid_request", "Illegal CRLF in state.")
                    if len(state.encode("utf-8")) > _MAX_STATE_BYTES:
                        raise OAuthFlowError(
                            400, "invalid_request", "state exceeds 4096-byte maximum."
                        )

                aud = provider.validate_resource_indicator(resource_raw)
                client_info = await provider.get_client(
                    client_id, allow_cimd_fetch=True, client_ip=ip
                )
                if client_info is None:
                    raise OAuthFlowError(400, "invalid_client", "Unknown client_id.")
                registered_raw = provider.raw_redirect_uris_for(client_id)
                if not redirect_uri:
                    if len(registered_raw) == 1:
                        redirect_uri = registered_raw[0]
                    else:
                        raise OAuthFlowError(400, "invalid_request", "redirect_uri is required.")
                elif redirect_uri not in registered_raw:
                    raise OAuthFlowError(
                        400, "invalid_redirect_uri", "redirect_uri does not match client."
                    )

                supported = set(provider.supported_scopes())
                client_scopes = set((client_info.scope or READ_SCOPE).split())
                permitted_scopes = supported & client_scopes
                if "scope" in qp:
                    raw_req_scope = qp.get("scope") or ""
                    req_tokens = raw_req_scope.split()
                    if req_tokens:
                        if any(tok not in permitted_scopes for tok in req_tokens):
                            raise OAuthFlowError(
                                400,
                                "invalid_scope",
                                "Requested scope is invalid or not permitted for this client.",
                            )
                        effective_req_scopes = list(dict.fromkeys(req_tokens))
                    else:
                        effective_req_scopes = [READ_SCOPE]
                    bound_scope = " ".join(effective_req_scopes)
                else:
                    effective_req_scopes = [
                        s for s in (client_info.scope or READ_SCOPE).split() if s in supported
                    ] or [READ_SCOPE]
                    bound_scope = ""

                cimd_digest = (
                    _compute_cimd_metadata_digest(client_info)
                    if client_id.startswith("https://")
                    else ""
                )
                csrf_nonce = secrets.token_urlsafe(32)
                csrf_token = _compute_csrf_hmac(
                    provider.state_db.hmac_key,
                    nonce=csrf_nonce,
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                    code_challenge=code_challenge,
                    state=state,
                    resource=aud,
                    scope=bound_scope,
                    cimd_digest=cimd_digest,
                )
                can_yolo = (
                    provider.config.allow_yolo
                    and (YOLO_SCOPE in client_scopes)
                    and (YOLO_SCOPE in effective_req_scopes)
                )
                cookie_name, secure_flag = _csrf_cookie_name(request, issuer)
                render_kwargs: dict[str, Any] = {
                    "client_name": client_info.client_name or client_id,
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": code_challenge,
                    "state": state,
                    "resource": aud,
                    "csrf_token": csrf_token,
                    "allow_yolo": can_yolo,
                }
                if bound_scope:
                    render_kwargs["scope"] = bound_scope
                body_html = render_html(**render_kwargs)
                resp = HTMLResponse(
                    body_html,
                    status_code=200,
                    headers={
                        "Cache-Control": "no-store",
                        "X-Frame-Options": "DENY",
                        "X-Content-Type-Options": "nosniff",
                        "Referrer-Policy": "same-origin",
                        "Content-Security-Policy": (
                            build_consent_csp_header(redirect_uri, issuer=issuer)
                            or CONSENT_CSP_HEADER
                        ),
                    },
                )
                resp.set_cookie(
                    key=cookie_name,
                    value=csrf_nonce,
                    max_age=600,
                    path="/",
                    secure=secure_flag,
                    httponly=True,
                    samesite="lax",
                )
                return resp

            # POST /oauth/authorize
            raw_post = await _read_bounded_body(request)
            parsed_pairs = _decode_utf8_form_pairs(raw_post)
            form_map: dict[str, str] = dict(parsed_pairs)
            has_state = any(k == "state" for k, _ in parsed_pairs)
            state_val = form_map["state"] if has_state else None
            has_scope = any(k == "scope" for k, _ in parsed_pairs)
            submitted_scope = form_map["scope"] if has_scope else ""

            cookie_name, _ = _csrf_cookie_name(request, issuer)
            cookie_nonce = request.cookies.get(cookie_name) or ""
            submitted_csrf = form_map.get("csrf_token") or ""
            client_id = form_map.get("client_id") or ""
            redirect_uri = form_map.get("redirect_uri") or ""
            code_challenge = form_map.get("code_challenge") or ""
            cc_method = form_map.get("code_challenge_method") or ""
            resource_raw = form_map.get("resource") or canonical_mcp_resource(issuer)

            if not cookie_nonce or not submitted_csrf:
                err_resp = _json_no_store(
                    {"error": "access_denied", "error_description": "Missing CSRF token."},
                    403,
                )
                _clear_csrf_cookie(err_resp, request, issuer)
                return err_resp
            aud = provider.validate_resource_indicator(resource_raw)

            client_info = await provider.get_client(
                client_id, allow_cimd_fetch=False, include_pending=True
            )
            cimd_digest = (
                _compute_cimd_metadata_digest(client_info)
                if client_info is not None and client_id.startswith("https://")
                else ""
            )
            expected_csrf = _compute_csrf_hmac(
                provider.state_db.hmac_key,
                nonce=cookie_nonce,
                client_id=client_id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                state=state_val,
                resource=aud,
                scope=submitted_scope,
                cimd_digest=cimd_digest,
            )
            if not hmac.compare_digest(expected_csrf, submitted_csrf):
                err_resp = _json_no_store(
                    {"error": "access_denied", "error_description": "CSRF validation failed."},
                    403,
                )
                _clear_csrf_cookie(err_resp, request, issuer)
                return err_resp
            if cc_method != "S256" or not _PKCE_CHALLENGE_RE.fullmatch(code_challenge):
                raise OAuthFlowError(400, "invalid_request", "Valid S256 PKCE required.")
            if state_val is not None and len(state_val.encode("utf-8")) > _MAX_STATE_BYTES:
                raise OAuthFlowError(400, "invalid_request", "state exceeds 4096 bytes.")

            registered_raw = provider.raw_redirect_uris_for(client_id)
            if client_info is None or redirect_uri not in registered_raw:
                raise OAuthFlowError(400, "invalid_client", "Invalid client or redirect_uri.")

            if form_map.get("decision") == "deny":
                err_q: list[tuple[str, str]] = [("error", "access_denied")]
                if state_val is not None:
                    err_q.append(("state", state_val))
                deny_resp = RedirectResponse(
                    append_query_params_verbatim(redirect_uri, err_q),
                    status_code=302,
                    headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
                )
                _clear_csrf_cookie(deny_resp, request, issuer)
                return deny_resp

            pairing_code = form_map.get("pairing_code") or ""
            verified = await asyncio.to_thread(
                provider.state_db.verify_and_consume_any_pairing_code, pairing_code
            )
            if not verified:
                err_resp = _json_no_store(
                    {"error": "access_denied", "error_description": "Invalid pairing code."},
                    403,
                )
                _clear_csrf_cookie(err_resp, request, issuer)
                return err_resp

            if client_id.startswith("https://") and (
                await asyncio.to_thread(provider.state_db.get_oauth_client, client_id) is None
            ):
                await asyncio.to_thread(provider.persist_cimd_client, client_info)

            client_scopes = set((client_info.scope or READ_SCOPE).split())
            allowed_req = set(submitted_scope.split()) if submitted_scope else client_scopes
            can_yolo = (
                provider.config.allow_yolo
                and (YOLO_SCOPE in client_scopes)
                and (YOLO_SCOPE in allowed_req)
            )
            scopes = [READ_SCOPE]
            if can_yolo and form_map.get("scope_yolo") == YOLO_SCOPE:
                scopes.append(YOLO_SCOPE)

            raw_code = await asyncio.to_thread(
                provider.issue_authorization_code,
                client_id=client_id,
                raw_redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                scopes=scopes,
                resource_aud=aud,
            )
            ok_q: list[tuple[str, str]] = [("code", raw_code)]
            if state_val is not None:
                ok_q.append(("state", state_val))
            ok_resp = RedirectResponse(
                append_query_params_verbatim(redirect_uri, ok_q),
                status_code=302,
                headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
            )
            _clear_csrf_cookie(ok_resp, request, issuer)
            return ok_resp
        except OAuthFlowError as exc:
            err_resp = _json_no_store(
                {"error": exc.error, "error_description": exc.description},
                exc.status_code,
            )
            if request.method == "POST":
                _clear_csrf_cookie(err_resp, request, issuer)
            return err_resp

    async def oauth_token(request: Request) -> Response:
        ip = client_ip_getter(request)
        if not rate_limiter.allow("token", ip, limit=30):
            return _json_no_store(
                {"error": "rate_limit_exceeded", "error_description": "Too many token requests."},
                429,
            )
        try:
            raw_body = await _read_bounded_body(request)
            form = dict(_decode_utf8_form_pairs(raw_body))
            client_id, client_secret = _extract_client_credentials(request, form)
            if not client_id:
                raise OAuthFlowError(401, "invalid_client", "Missing client_id.")
            client_info = await provider.get_client(client_id)
            if client_info is None or not await asyncio.to_thread(
                provider.verify_client_secret, client_id, client_secret
            ):
                raise OAuthFlowError(401, "invalid_client", "Client authentication failed.")

            if "resource" in form and form["resource"]:
                provider.validate_resource_indicator(form["resource"])

            grant_type = form.get("grant_type") or ""
            if grant_type == "authorization_code":
                code_str = form.get("code") or ""
                verifier = form.get("code_verifier") or ""
                redirect_uri = form.get("redirect_uri") or ""
                if not _PKCE_VERIFIER_RE.fullmatch(verifier):
                    raise OAuthFlowError(400, "invalid_grant", "Invalid PKCE code_verifier.")
                auth_code = await provider.load_authorization_code(client_info, code_str)
                if auth_code is None:
                    raise OAuthFlowError(400, "invalid_grant", "Invalid or expired code.")
                if redirect_uri != auth_code.raw_redirect_uri:
                    raise OAuthFlowError(400, "invalid_grant", "redirect_uri mismatch.")
                computed_challenge = compute_s256_challenge(verifier)
                if not hmac.compare_digest(computed_challenge, auth_code.code_challenge):
                    raise OAuthFlowError(400, "invalid_grant", "PKCE verification failed.")
                if form.get("resource"):
                    req_aud = provider.validate_resource_indicator(form["resource"])
                    if auth_code.resource and req_aud != auth_code.resource:
                        raise OAuthFlowError(400, "invalid_target", "Resource audience mismatch.")
                tok = await provider.exchange_authorization_code(client_info, auth_code)
                return _json_no_store(tok.model_dump(exclude_none=True), 200)

            if grant_type == "refresh_token":
                raw_rt = form.get("refresh_token") or ""
                rt_obj = await provider.load_refresh_token(client_info, raw_rt)
                if rt_obj is None:
                    raise OAuthFlowError(400, "invalid_grant", "Invalid or expired refresh_token.")
                if "scope" in form:
                    req_scopes = form["scope"].split()
                    if not req_scopes:
                        raise OAuthFlowError(
                            400, "invalid_scope", "Requested scope must not be empty."
                        )
                else:
                    req_scopes = []
                try:
                    tok = await provider.exchange_refresh_token(client_info, rt_obj, req_scopes)
                except TokenError as exc:
                    raise OAuthFlowError(
                        400, exc.error, exc.error_description or exc.error
                    ) from exc
                return _json_no_store(tok.model_dump(exclude_none=True), 200)

            raise OAuthFlowError(400, "unsupported_grant_type", f"Unsupported grant: {grant_type}")
        except OAuthFlowError as exc:
            return _json_no_store(
                {"error": exc.error, "error_description": exc.description},
                exc.status_code,
            )

    async def oauth_revoke(request: Request) -> Response:
        ip = client_ip_getter(request)
        if not rate_limiter.allow("revoke", ip, limit=30):
            return _json_no_store(
                {"error": "rate_limit_exceeded", "error_description": "Too many requests."},
                429,
            )
        try:
            raw_body = await _read_bounded_body(request)
            form = dict(_decode_utf8_form_pairs(raw_body))
            client_id, client_secret = _extract_client_credentials(request, form)
            if not client_id:
                raise OAuthFlowError(401, "invalid_client", "Missing client_id.")
            client_info = await provider.get_client(client_id)
            if client_info is None or not await asyncio.to_thread(
                provider.verify_client_secret, client_id, client_secret
            ):
                raise OAuthFlowError(401, "invalid_client", "Client authentication failed.")

            raw_tok = form.get("token") or ""
            if raw_tok:
                digest = hash_token(raw_tok, key=provider.state_db.hmac_key)
                await asyncio.to_thread(
                    provider.state_db.revoke_oauth_token_digest,
                    digest,
                    expected_client_id=client_id,
                )
            return _json_no_store({}, 200)
        except OAuthFlowError as exc:
            return _json_no_store(
                {"error": exc.error, "error_description": exc.description},
                exc.status_code,
            )

    return [
        Route(
            "/.well-known/oauth-protected-resource",
            endpoint=protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-protected-resource/{subpath:path}",
            endpoint=protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/{subpath:path}/.well-known/oauth-protected-resource",
            endpoint=protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-authorization-server",
            endpoint=authorization_server_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-authorization-server/{subpath:path}",
            endpoint=authorization_server_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/openid-configuration",
            endpoint=authorization_server_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/openid-configuration/{subpath:path}",
            endpoint=authorization_server_metadata,
            methods=["GET"],
        ),
        Route("/oauth/register", endpoint=oauth_register, methods=["POST"]),
        Route("/oauth/authorize", endpoint=oauth_authorize, methods=["GET", "POST"]),
        Route("/oauth/token", endpoint=oauth_token, methods=["POST"]),
        Route("/oauth/revoke", endpoint=oauth_revoke, methods=["POST"]),
    ]
