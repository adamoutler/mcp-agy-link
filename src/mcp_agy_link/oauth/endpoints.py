"""Single-owner OAuth 2.1 Persistent Linking server, DCR/CIMD validator, and Starlette routes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import re
import secrets
import socket
import time
import urllib.parse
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
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE, YOLO_SCOPE
from mcp_agy_link.store.state_db import StateDB, hash_token

_MAX_DCR_URIS = 16
_MAX_STATE_BYTES = 4096
_MAX_OAUTH_BODY_BYTES = 65_536
_AUTH_CODE_TTL_SECONDS = 300
_ACCESS_TOKEN_TTL_SECONDS = 3600
_REFRESH_TOKEN_TTL_SECONDS = 365 * 86400
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_GOOGLE_REDIRECT_HOST_RE = re.compile(r"^oauth-redirect(?:-[a-z0-9-]+)?\.googleusercontent\.com$")
_OPEN_WEBUI_CALLBACK_RE = re.compile(
    r"^(?:/oauth/(?:clients/[A-Za-z0-9._-]+/)?callback|/api/v1/auths/oauth/callback)$"
)
_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv6Address("fd00:ec2::254"),
    }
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


class SlidingWindowRateLimiter:
    """Bounded LRU sliding-window rate limiter keyed by (bucket, client_ip)."""

    def __init__(self, *, max_keys: int = 4096) -> None:
        self._max_keys = max_keys
        self._hits: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()

    def allow(
        self,
        bucket: str,
        client_ip: str,
        *,
        limit: int,
        window_seconds: float = 60.0,
    ) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)
        q = self._hits.get(key)
        if q is None:
            if len(self._hits) >= self._max_keys:
                self._hits.popitem(last=False)
            q = deque()
            self._hits[key] = q
        else:
            self._hits.move_to_end(key)
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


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


def validate_redirect_uri(raw_uri: str, *, public_issuer: str | None = None) -> str:
    """Validate a single DCR/CIMD redirect_uri against the 16-URI security allowlist."""
    if not raw_uri or raw_uri != raw_uri.strip():
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri has surrounding spaces.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_uri) or "\\" in raw_uri:
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri contains illegal chars.")
    if "#" in raw_uri:
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri must not have a fragment.")

    parsed = urllib.parse.urlsplit(raw_uri)
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None:
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri must not contain userinfo.")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri is missing hostname.")

    unquoted_path = urllib.parse.unquote(parsed.path or "/")
    if "\\" in unquoted_path or ".." in unquoted_path.split("/"):
        raise OAuthFlowError(400, "invalid_redirect_uri", "redirect_uri contains path traversal.")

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
        pub_netloc = urllib.parse.urlsplit(public_issuer).netloc.lower() if public_issuer else ""
        if parsed.netloc.lower() != pub_netloc:
            raise OAuthFlowError(400, "invalid_redirect_uri", "Disallowed non-443 remote port.")

    path = parsed.path or "/"
    if _GOOGLE_REDIRECT_HOST_RE.fullmatch(hostname) and (
        path.startswith("/r/") or path.startswith("/a/") or path.startswith("/oauth")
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
        checked = validate_redirect_uri(raw, public_issuer=public_issuer)
        if checked not in seen:
            seen.add(checked)
            out.append(checked)
    return out


def append_query_params_verbatim(
    raw_redirect_uri: str,
    extra_params: Sequence[tuple[str, str]],
) -> str:
    """Append OAuth query parameters while preserving existing redirect_uri query params intact."""
    split = urllib.parse.urlsplit(raw_redirect_uri)
    encoded_new = urllib.parse.urlencode(extra_params, quote_via=urllib.parse.quote)
    combined_query = f"{split.query}&{encoded_new}" if split.query else encoded_new
    return urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, combined_query, ""))


def _is_public_global_ip(raw_ip: str) -> bool:
    addr = ipaddress.ip_address(raw_ip)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr.sixtofour is not None:
            addr = addr.sixtofour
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


async def fetch_cimd_client(
    client_id_url: str,
    *,
    public_issuer: str | None = None,
    resolver: Callable[..., list[Any]] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> OAuthClientInformationFull:
    """Fetch and validate an HTTPS Client ID Metadata Document with DNS-pinned SSRF protection."""
    if "#" in client_id_url or "\\" in client_id_url:
        raise OAuthFlowError(400, "invalid_client", "CIMD URL contains fragment or backslash.")
    parsed = urllib.parse.urlsplit(client_id_url)
    if parsed.scheme.lower() != "https":
        raise OAuthFlowError(400, "invalid_client", "CIMD client_id URL must use https://.")
    if parsed.username or parsed.password:
        raise OAuthFlowError(400, "invalid_client", "CIMD URL must not contain userinfo.")
    hostname = parsed.hostname
    if not hostname:
        raise OAuthFlowError(400, "invalid_client", "CIMD URL missing hostname.")
    port = parsed.port or 443

    lookup = socket.getaddrinfo if resolver is None else resolver
    try:
        infos = lookup(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OAuthFlowError(400, "invalid_client", f"CIMD DNS lookup failed: {exc}") from exc
    if not infos:
        raise OAuthFlowError(400, "invalid_client", "CIMD DNS returned no records.")

    pinned_ip: str | None = None
    for info in infos:
        ip_str = str(info[4][0])
        if not _is_public_global_ip(ip_str):
            raise OAuthFlowError(400, "invalid_client", f"Blocked non-public CIMD IP: {ip_str}")
        if pinned_ip is None:
            pinned_ip = ip_str
    if pinned_ip is None:
        raise OAuthFlowError(400, "invalid_client", "No valid public IP for CIMD host.")

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if isinstance(ip_obj, ipaddress.IPv6Address) else pinned_ip
    host_header = hostname if port == 443 else f"{hostname}:{port}"
    pinned_url = urllib.parse.urlunsplit(
        ("https", f"{ip_host}:{port}", parsed.path or "/", parsed.query, "")
    )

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
                raise OAuthFlowError(
                    400,
                    "invalid_client",
                    f"CIMD fetch returned HTTP {resp.status_code} (redirects disabled).",
                )
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > _MAX_OAUTH_BODY_BYTES:
                    raise OAuthFlowError(400, "invalid_client", "CIMD document exceeds 64 KiB.")
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
        finally:
            await resp.aclose()

    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OAuthFlowError(400, "invalid_client", f"Invalid CIMD JSON: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("client_id") != client_id_url:
        raise OAuthFlowError(
            400,
            "invalid_client",
            "CIMD JSON client_id must exactly match the fetched URL.",
        )
    raw_uris = doc.get("redirect_uris")
    if not isinstance(raw_uris, list) or not all(isinstance(u, str) for u in raw_uris):
        raise OAuthFlowError(400, "invalid_client", "CIMD redirect_uris must be a string list.")
    checked_uris = validate_redirect_uri_list(raw_uris, public_issuer=public_issuer)
    client_name = str(doc.get("client_name") or hostname)[:120]
    scope_str = str(doc.get("scope") or f"{READ_SCOPE} {YOLO_SCOPE}")
    return OAuthClientInformationFull(
        client_id=client_id_url,
        client_name=client_name,
        redirect_uris=[AnyUrl(u) for u in checked_uris],
        token_endpoint_auth_method="none",  # noqa: S106
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        scope=scope_str,
    )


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
        self._raw_redirect_cache: dict[str, tuple[str, ...]] = {}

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
            return cached
        row = self.state_db.get_oauth_client(client_id)
        if row is None or not row.get("redirect_uris"):
            return ()
        uris = tuple(json.loads(str(row["redirect_uris"])))
        self._raw_redirect_cache[client_id] = uris
        return uris

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        row = self.state_db.get_oauth_client(client_id)
        if row is not None:
            raw_uris = json.loads(str(row["redirect_uris"] or "[]"))
            self._raw_redirect_cache[client_id] = tuple(raw_uris)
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
            if not self.state_db.has_active_pairing_session():
                return None
            info = await fetch_cimd_client(
                client_id,
                public_issuer=self.public_issuer,
                resolver=self._cimd_resolver,
                transport=self._cimd_transport,
            )
            raw_list = [str(u) for u in info.redirect_uris] if info.redirect_uris else []
            # Persist validated CIMD metadata so refresh_token exchanges work after pairing closes
            self.state_db.upsert_oauth_client(
                client_id=client_id,
                client_name=info.client_name or client_id,
                redirect_uris=json.dumps(raw_list),
                scopes=info.scope or READ_SCOPE,
                client_secret_digest=None,
                token_endpoint_auth_method="none",  # noqa: S106
                client_id_issued_at=int(time.time()),
            )
            self._raw_redirect_cache[client_id] = tuple(raw_list)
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
        req_scopes = (client_info.scope or " ".join(self.supported_scopes())).split()
        filtered_scopes = [s for s in req_scopes if s in allowed] or [READ_SCOPE]
        self.state_db.upsert_oauth_client(
            client_id=client_info.client_id,
            client_name=client_info.client_name or client_info.client_id,
            redirect_uris=json.dumps(checked),
            scopes=" ".join(filtered_scopes),
            client_secret_digest=secret_digest,
            token_endpoint_auth_method=auth_method,
            client_id_issued_at=issued_at,
        )
        self._raw_redirect_cache[client_info.client_id] = tuple(checked)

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
        code = self.issue_authorization_code(
            client_id=client.client_id,
            raw_redirect_uri=str(params.redirect_uri),
            code_challenge=params.code_challenge,
            scopes=params.scopes or self.supported_scopes(),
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
        row = self.state_db.consume_oauth_auth_code(digest)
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
        raw_access = secrets.token_urlsafe(32)
        raw_refresh = secrets.token_urlsafe(32)
        allowed = set(self.supported_scopes())
        scopes = [s for s in authorization_code.scopes if s in allowed] or [READ_SCOPE]
        scope_str = " ".join(scopes)
        aud = authorization_code.resource or canonical_mcp_resource(self.public_issuer)

        self.state_db.store_oauth_token_digest(
            token_digest=hash_token(raw_access, key=self.state_db.hmac_key),
            client_id=client.client_id,
            scopes=scope_str,
            token_type="access",  # noqa: S106
            resource_aud=aud,
            grant_id=grant_id,
            expires_at=(now + timedelta(seconds=_ACCESS_TOKEN_TTL_SECONDS)).isoformat(),
        )
        self.state_db.store_oauth_token_digest(
            token_digest=hash_token(raw_refresh, key=self.state_db.hmac_key),
            client_id=client.client_id,
            scopes=scope_str,
            token_type="refresh",  # noqa: S106
            resource_aud=aud,
            grant_id=grant_id,
            expires_at=(now + timedelta(seconds=_REFRESH_TOKEN_TTL_SECONDS)).isoformat(),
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
        row = self.state_db.get_oauth_token_by_digest(digest)
        if row is None or row.get("token_type") != "refresh":
            return None
        if row.get("client_id") != client.client_id:
            return None
        exp_dt = datetime.fromisoformat(str(row["expires_at"]))
        if exp_dt <= datetime.now(UTC):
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
        if scopes and not set(scopes).issubset(granted_set):
            raise TokenError("invalid_scope", "Requested scope exceeds original grant.")
        allowed = set(self.supported_scopes())
        effective_scopes = [
            s for s in (scopes or refresh_token.scopes) if s in granted_set and s in allowed
        ]
        if not effective_scopes:
            effective_scopes = [READ_SCOPE]
        scope_str = " ".join(effective_scopes)

        now = datetime.now(UTC)
        new_access = secrets.token_urlsafe(32)
        aud = refresh_token.resource or canonical_mcp_resource(self.public_issuer)
        self.state_db.store_oauth_token_digest(
            token_digest=hash_token(new_access, key=self.state_db.hmac_key),
            client_id=client.client_id,
            scopes=scope_str,
            token_type="access",  # noqa: S106
            resource_aud=aud,
            grant_id=refresh_token.grant_id,
            expires_at=(now + timedelta(seconds=_ACCESS_TOKEN_TTL_SECONDS)).isoformat(),
        )
        # Non-rotating Persistent Linking: extend refresh token sliding TTL & echo identical token
        refresh_digest = hash_token(refresh_token.token, key=self.state_db.hmac_key)
        self.state_db.update_oauth_token_expiry(
            refresh_digest,
            (now + timedelta(seconds=_REFRESH_TOKEN_TTL_SECONDS)).isoformat(),
        )
        return OAuthToken(
            access_token=new_access,
            token_type="Bearer",  # noqa: S106
            expires_in=_ACCESS_TOKEN_TTL_SECONDS,
            scope=scope_str,
            refresh_token=refresh_token.token,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        if not token:
            return None
        digest = hash_token(token, key=self.state_db.hmac_key)
        row = self.state_db.get_oauth_token_by_digest(digest)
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
        self.state_db.revoke_oauth_token_digest(digest, expected_client_id=token.client_id)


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


def _compute_csrf_hmac(
    key: bytes,
    *,
    nonce: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str,
    resource: str,
) -> str:
    msg = f"csrf:v1:{nonce}|{client_id}|{redirect_uri}|{code_challenge}|{state}|{resource}"
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _render_consent_html(
    *,
    client_name: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str | None,
    resource: str,
    csrf_token: str,
    allow_yolo: bool,
) -> str:
    esc_name = html.escape(client_name, quote=True)
    esc_cid = html.escape(client_id, quote=True)
    esc_redir = html.escape(redirect_uri, quote=True)
    esc_cc = html.escape(code_challenge, quote=True)
    esc_res = html.escape(resource, quote=True)
    esc_csrf = html.escape(csrf_token, quote=True)
    state_input = (
        f'<input type="hidden" name="state" value="{html.escape(state, quote=True)}">'
        if state is not None
        else ""
    )
    yolo_box = (
        '<label><input type="checkbox" name="scope_yolo" value="agy:yolo" checked> '
        "Enable Pathway 2: YOLO Mode (agy:yolo - Re-Approved Every Launch)</label><br>"
        if allow_yolo
        else ""
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Link {esc_name} - mcp-agy-link</title></head><body>"
        f"<h1>Authorize {esc_name}</h1>"
        '<form method="post" action="/oauth/authorize">'
        f'<input type="hidden" name="csrf_token" value="{esc_csrf}">'
        f'<input type="hidden" name="client_id" value="{esc_cid}">'
        f'<input type="hidden" name="redirect_uri" value="{esc_redir}">'
        f'<input type="hidden" name="code_challenge" value="{esc_cc}">'
        '<input type="hidden" name="code_challenge_method" value="S256">'
        f'<input type="hidden" name="resource" value="{esc_res}">'
        f"{state_input}"
        '<label>Pairing Code: <input type="text" name="pairing_code" required></label><br>'
        '<label><input type="checkbox" name="scope_read" value="agy:read" checked disabled>'
        " Pathway 1: Low Permissions (agy:read)</label><br>"
        f"{yolo_box}"
        '<button type="submit" name="decision" value="approve">Approve</button>'
        '<button type="submit" name="decision" value="deny">Deny</button>'
        "</form></body></html>"
    )


def build_oauth_routes(
    provider: AgyOAuthProvider,
    rate_limiter: SlidingWindowRateLimiter,
    *,
    client_ip_getter: Callable[[Request], str],
    consent_renderer: Callable[..., str] | None = None,
) -> list[Route]:
    """Create Starlette Routes for RFC 9728 / RFC 8414 / OIDC discovery and /oauth/*."""
    render_html = consent_renderer or _render_consent_html
    issuer = provider.public_issuer

    async def protected_resource_metadata(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "resource": canonical_mcp_resource(issuer),
                "authorization_servers": [issuer],
                "scopes_supported": provider.supported_scopes(),
                "bearer_methods_supported": ["header"],
                "resource_name": "mcp-agy-link",
            }
        )

    async def authorization_server_metadata(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/oauth/authorize",
                "token_endpoint": f"{issuer}/oauth/token",
                "registration_endpoint": f"{issuer}/oauth/register",
                "revocation_endpoint": f"{issuer}/oauth/revoke",
                "logo_uri": f"{issuer}/assets/icon.svg",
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
        if not rate_limiter.allow("register", ip, limit=15):
            return _json_no_store(
                {"error": "rate_limit_exceeded", "error_description": "Too many DCR requests."},
                429,
            )
        try:
            raw_body = await _read_bounded_body(request)
            if not provider.state_db.has_active_pairing_session():
                return _json_no_store(
                    {"error": "access_denied", "error_description": "Pairing Window Closed"},
                    403,
                )
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise OAuthFlowError(
                    400, "invalid_client_metadata", f"Malformed JSON: {exc}"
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
            client_name = str(data.get("client_name") or "MCP Client")[:120]
            scope_raw = str(data.get("scope") or " ".join(provider.supported_scopes()))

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
            await provider.register_client(info)
            resp_payload: dict[str, Any] = {
                "client_id": client_id,
                "client_name": client_name,
                "client_id_issued_at": issued_at,
                "redirect_uris": checked_uris,
                "token_endpoint_auth_method": auth_method,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": " ".join(
                    [s for s in scope_raw.split() if s in provider.supported_scopes()]
                    or [READ_SCOPE]
                ),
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
        if not rate_limiter.allow(f"authorize:{request.method}", ip, limit=limit):
            return _json_no_store(
                {"error": "rate_limit_exceeded", "error_description": "Too many requests."},
                429,
            )
        if not provider.state_db.has_active_pairing_session():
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
                client_info = await provider.get_client(client_id)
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

                csrf_nonce = secrets.token_urlsafe(32)
                csrf_token = _compute_csrf_hmac(
                    provider.state_db.hmac_key,
                    nonce=csrf_nonce,
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                    code_challenge=code_challenge,
                    state=state if state is not None else "<NONE>",
                    resource=aud,
                )
                cookie_name, secure_flag = _csrf_cookie_name(request, issuer)
                body_html = render_html(
                    client_name=client_info.client_name or client_id,
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                    code_challenge=code_challenge,
                    state=state,
                    resource=aud,
                    csrf_token=csrf_token,
                    allow_yolo=provider.config.allow_yolo,
                )
                resp = HTMLResponse(
                    body_html,
                    status_code=200,
                    headers={
                        "Cache-Control": "no-store",
                        "X-Frame-Options": "DENY",
                        "Content-Security-Policy": (
                            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                            "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"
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
            parsed_pairs = urllib.parse.parse_qsl(raw_post.decode("utf-8"), keep_blank_values=True)
            form_map: dict[str, str] = dict(parsed_pairs)
            has_state = any(k == "state" for k, _ in parsed_pairs)
            state_val = form_map["state"] if has_state else None

            cookie_name, _ = _csrf_cookie_name(request, issuer)
            cookie_nonce = request.cookies.get(cookie_name) or ""
            submitted_csrf = form_map.get("csrf_token") or ""
            client_id = form_map.get("client_id") or ""
            redirect_uri = form_map.get("redirect_uri") or ""
            code_challenge = form_map.get("code_challenge") or ""
            cc_method = form_map.get("code_challenge_method") or ""
            resource_raw = form_map.get("resource") or canonical_mcp_resource(issuer)

            if not cookie_nonce or not submitted_csrf:
                return _json_no_store(
                    {"error": "access_denied", "error_description": "Missing CSRF token."},
                    403,
                )
            aud = provider.validate_resource_indicator(resource_raw)
            expected_csrf = _compute_csrf_hmac(
                provider.state_db.hmac_key,
                nonce=cookie_nonce,
                client_id=client_id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                state=state_val if state_val is not None else "<NONE>",
                resource=aud,
            )
            if not hmac.compare_digest(expected_csrf, submitted_csrf):
                return _json_no_store(
                    {"error": "access_denied", "error_description": "CSRF validation failed."},
                    403,
                )
            if cc_method != "S256" or not _PKCE_CHALLENGE_RE.fullmatch(code_challenge):
                raise OAuthFlowError(400, "invalid_request", "Valid S256 PKCE required.")
            if state_val is not None and len(state_val.encode("utf-8")) > _MAX_STATE_BYTES:
                raise OAuthFlowError(400, "invalid_request", "state exceeds 4096 bytes.")

            client_info = await provider.get_client(client_id)
            registered_raw = provider.raw_redirect_uris_for(client_id)
            if client_info is None or redirect_uri not in registered_raw:
                raise OAuthFlowError(400, "invalid_client", "Invalid client or redirect_uri.")

            if form_map.get("decision") == "deny":
                err_q: list[tuple[str, str]] = [("error", "access_denied")]
                if state_val is not None:
                    err_q.append(("state", state_val))
                return RedirectResponse(
                    append_query_params_verbatim(redirect_uri, err_q),
                    status_code=302,
                    headers={"Cache-Control": "no-store"},
                )

            pairing_code = form_map.get("pairing_code") or ""
            if not provider.state_db.verify_and_consume_any_pairing_code(pairing_code):
                return _json_no_store(
                    {"error": "access_denied", "error_description": "Invalid pairing code."},
                    403,
                )

            scopes = [READ_SCOPE]
            if provider.config.allow_yolo and form_map.get("scope_yolo") == YOLO_SCOPE:
                scopes.append(YOLO_SCOPE)

            raw_code = provider.issue_authorization_code(
                client_id=client_id,
                raw_redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                scopes=scopes,
                resource_aud=aud,
            )
            ok_q: list[tuple[str, str]] = [("code", raw_code)]
            if state_val is not None:
                ok_q.append(("state", state_val))
            return RedirectResponse(
                append_query_params_verbatim(redirect_uri, ok_q),
                status_code=302,
                headers={"Cache-Control": "no-store"},
            )
        except OAuthFlowError as exc:
            return _json_no_store(
                {"error": exc.error, "error_description": exc.description},
                exc.status_code,
            )

    async def oauth_token(request: Request) -> Response:
        ip = client_ip_getter(request)
        if not rate_limiter.allow("token", ip, limit=30):
            return _json_no_store(
                {"error": "rate_limit_exceeded", "error_description": "Too many token requests."},
                429,
            )
        try:
            raw_body = await _read_bounded_body(request)
            form = dict(urllib.parse.parse_qsl(raw_body.decode("utf-8"), keep_blank_values=True))
            client_id, client_secret = _extract_client_credentials(request, form)
            if not client_id:
                raise OAuthFlowError(401, "invalid_client", "Missing client_id.")
            client_info = await provider.get_client(client_id)
            if client_info is None or not provider.verify_client_secret(client_id, client_secret):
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
                req_scopes = form["scope"].split() if form.get("scope") else []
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
            form = dict(urllib.parse.parse_qsl(raw_body.decode("utf-8"), keep_blank_values=True))
            client_id, client_secret = _extract_client_credentials(request, form)
            if not client_id:
                raise OAuthFlowError(401, "invalid_client", "Missing client_id.")
            client_info = await provider.get_client(client_id)
            if client_info is None or not provider.verify_client_secret(client_id, client_secret):
                raise OAuthFlowError(401, "invalid_client", "Client authentication failed.")

            raw_tok = form.get("token") or ""
            if raw_tok:
                digest = hash_token(raw_tok, key=provider.state_db.hmac_key)
                provider.state_db.revoke_oauth_token_digest(digest, expected_client_id=client_id)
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
