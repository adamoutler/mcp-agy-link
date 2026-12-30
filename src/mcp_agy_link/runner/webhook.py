"""DNS-pinned, SSRF-safe async completion webhook sender."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import socket
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx

from mcp_agy_link.security.redactor import redact

_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv6Address("fd00:ec2::254"),
    }
)
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")
_IETF_PROT_NET = ipaddress.IPv4Network("192.0.0.0/24")
_BENCHMARK_NET = ipaddress.IPv4Network("198.18.0.0/15")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_V4_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")
_V4_COMPAT = ipaddress.IPv6Network("::/96")
_LAN_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_LAN_V6_NET = ipaddress.IPv6Network("fc00::/7")

_MAX_PAYLOAD_BYTES = 65_536
_MAX_SCRUB_DEPTH = 32
_MAX_UNWRAP_DEPTH = 4
_ALLOWED_REMOTE_PORTS: frozenset[int] = frozenset({443, 8443})
_ALLOWED_LAN_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8090, 8443})
_MIN_SIGNING_SECRET_BYTES = 16


class WebhookBlockedError(ValueError):
    """Raised when a webhook URL violates SSRF, scheme, IP, or payload size rules."""


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """DNS-resolved webhook target bound to a validated IP literal."""

    original_url: str
    pinned_url: str
    host_header: str
    sni_hostname: str
    ip_address: str


def _unwrap_ip_candidates(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    _depth: int = 0,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Collect *addr* plus any embedded IPv4 transition/tunnel addresses."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if _depth >= _MAX_UNWRAP_DEPTH or not isinstance(addr, ipaddress.IPv6Address):
        return candidates

    embedded: list[ipaddress.IPv4Address] = []
    if addr.ipv4_mapped is not None:
        embedded.append(addr.ipv4_mapped)
    if addr.sixtofour is not None:
        embedded.append(addr.sixtofour)
    if addr.teredo is not None:
        embedded.extend(addr.teredo)
    if (
        addr in _NAT64_WELL_KNOWN
        or addr in _V4_TRANSLATED
        or (addr in _V4_COMPAT and str(addr) not in ("::", "::1") and addr.ipv4_mapped is None)
    ):
        embedded.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))

    for sub in embedded:
        candidates.extend(_unwrap_ip_candidates(sub, _depth=_depth + 1))
    return candidates


def _is_single_ip_blocked(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_lan: bool,
) -> bool:
    if addr in _METADATA_IPS:
        return True
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        if (
            addr in _CGNAT_NET
            or addr in _THIS_NET
            or addr in _IETF_PROT_NET
            or addr in _BENCHMARK_NET
        ):
            return True
        if allow_lan:
            return not (addr.is_global or any(addr in net for net in _LAN_V4_NETS))
        return not addr.is_global

    if addr in _NAT64_LOCAL:
        return True
    if allow_lan:
        return not (addr.is_global or addr in _LAN_V6_NET)
    return not addr.is_global


def _is_blocked_ip(
    raw_ip: str,
    *,
    allow_lan: bool,
) -> bool:
    if "%" in raw_ip:
        return True
    addr = ipaddress.ip_address(raw_ip)
    if isinstance(addr, ipaddress.IPv6Address) and getattr(addr, "scope_id", None):
        return True
    return any(
        _is_single_ip_blocked(candidate, allow_lan=allow_lan)
        for candidate in _unwrap_ip_candidates(addr)
    )


def _is_lan_ip(raw_ip: str) -> bool:
    """Return True iff *raw_ip* (and all unwrapped forms) is strictly a private LAN address."""
    if _is_blocked_ip(raw_ip, allow_lan=True):
        return False
    addr = ipaddress.ip_address(raw_ip)
    for candidate in _unwrap_ip_candidates(addr):
        if isinstance(candidate, ipaddress.IPv4Address):
            if not any(candidate in net for net in _LAN_V4_NETS):
                return False
        elif candidate not in _LAN_V6_NET:
            return False
    return True


def _parse_and_validate_url_parts(
    url: str,
    *,
    allow_lan: bool | None,
) -> tuple[str, str, int, str, str, bool]:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise WebhookBlockedError(f"Malformed webhook URL: {exc}") from exc
    scheme = parsed.scheme.lower()
    allow_private = False if allow_lan is None else allow_lan
    if scheme not in ("http", "https"):
        raise WebhookBlockedError(f"Unsupported webhook scheme: {scheme!r}")
    if scheme == "http" and not allow_private:
        raise WebhookBlockedError("Remote webhooks must use https:// (http:// requires allow_lan).")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise WebhookBlockedError("Webhook URLs must not contain userinfo credentials.")
    hostname = parsed.hostname
    if not hostname:
        raise WebhookBlockedError("Webhook URL must include a hostname.")

    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise WebhookBlockedError(f"Invalid webhook port in URL: {exc}") from exc
    if raw_port is not None and raw_port == 0:
        raise WebhookBlockedError("Webhook port 0 is not allowed.")
    port = raw_port if raw_port is not None else (443 if scheme == "https" else 80)
    allowed_ports = _ALLOWED_LAN_PORTS if allow_private else _ALLOWED_REMOTE_PORTS
    if port not in allowed_ports:
        raise WebhookBlockedError(f"Disallowed webhook port: {port}")

    return scheme, hostname, port, parsed.path or "/", parsed.query, allow_private


def _build_validated_target(
    url: str,
    *,
    scheme: str,
    hostname: str,
    port: int,
    path: str,
    query: str,
    allow_private: bool,
    infos: list[Any],
) -> ValidatedTarget:
    if not infos:
        raise WebhookBlockedError(f"Webhook DNS resolution returned no addresses for {hostname!r}")

    validated_ip: str | None = None
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if _is_blocked_ip(ip_str, allow_lan=allow_private):
            raise WebhookBlockedError(f"Blocked webhook target IP {ip_str} for host {hostname!r}")
        if scheme == "http" and not _is_lan_ip(ip_str):
            raise WebhookBlockedError(
                "Cleartext http:// webhooks are restricted to private LAN addresses; "
                "use https:// for public hosts."
            )
        if not _is_lan_ip(ip_str) and port not in _ALLOWED_REMOTE_PORTS:
            raise WebhookBlockedError(f"Disallowed public webhook port: {port}")
        if validated_ip is None:
            validated_ip = ip_str
    if validated_ip is None:
        raise WebhookBlockedError(f"Webhook DNS resolution yielded no valid IP for {hostname!r}")

    ip_obj = ipaddress.ip_address(validated_ip)
    ip_host = f"[{validated_ip}]" if isinstance(ip_obj, ipaddress.IPv6Address) else validated_ip
    default_port = 443 if scheme == "https" else 80
    host_lit = f"[{hostname}]" if ":" in hostname else hostname
    host_header = host_lit if port == default_port else f"{host_lit}:{port}"
    pinned_netloc = f"{ip_host}:{port}"
    pinned_url = urllib.parse.urlunsplit((scheme, pinned_netloc, path, query, ""))
    clean_sni = hostname.rstrip(".")
    is_ip_literal = False
    try:
        ipaddress.ip_address(clean_sni)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False
    if is_ip_literal:
        sni_ascii = ""
    else:
        try:
            sni_ascii = clean_sni.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise WebhookBlockedError(f"Invalid IDNA webhook hostname {hostname!r}: {exc}") from exc
    return ValidatedTarget(
        original_url=url,
        pinned_url=pinned_url,
        host_header=host_header,
        sni_hostname=sni_ascii,
        ip_address=validated_ip,
    )


def resolve_and_validate_webhook_url(
    url: str,
    *,
    allow_lan: bool | None = None,
    resolver: Callable[..., list[Any]] | None = None,
) -> ValidatedTarget:
    """Validate scheme/host, resolve DNS once, block unsafe IPs, and pin connect URL."""
    scheme, hostname, port, path, query, allow_private = _parse_and_validate_url_parts(
        url, allow_lan=allow_lan
    )
    lookup = socket.getaddrinfo if resolver is None else resolver
    try:
        infos = lookup(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise WebhookBlockedError(f"Webhook DNS resolution failed for {hostname!r}: {exc}") from exc
    return _build_validated_target(
        url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        path=path,
        query=query,
        allow_private=allow_private,
        infos=infos,
    )


async def resolve_and_validate_webhook_url_async(
    url: str,
    *,
    allow_lan: bool | None = None,
    timeout_seconds: float = 5.0,
    resolver: Callable[..., list[Any]] | None = None,
) -> ValidatedTarget:
    """Async non-blocking variant of :func:`resolve_and_validate_webhook_url`."""
    scheme, hostname, port, path, query, allow_private = _parse_and_validate_url_parts(
        url, allow_lan=allow_lan
    )
    try:
        if resolver is None:
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(
                loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM),
                timeout=timeout_seconds,
            )
        else:
            infos = await asyncio.wait_for(
                asyncio.to_thread(resolver, hostname, port, type=socket.SOCK_STREAM),
                timeout=timeout_seconds,
            )
    except (OSError, TimeoutError) as exc:
        raise WebhookBlockedError(f"Webhook DNS resolution failed for {hostname!r}: {exc}") from exc
    return _build_validated_target(
        url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        path=path,
        query=query,
        allow_private=allow_private,
        infos=list(infos),
    )


def _scrub_value(value: Any, *, _depth: int = 0) -> Any:
    if _depth > _MAX_SCRUB_DEPTH:
        raise WebhookBlockedError("Webhook payload exceeds maximum nesting depth.")
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, Mapping):
        return {redact(str(k)): _scrub_value(v, _depth=_depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_value(v, _depth=_depth + 1) for v in value]
    return value


async def send_completion_webhook(
    webhook_url: str,
    payload: Mapping[str, Any],
    *,
    allow_lan: bool | None = None,
    signing_secret: str | bytes | None = None,
    timeout_seconds: float = 5.0,
    resolver: Callable[..., list[Any]] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    """POST a redacted JSON completion payload to a DNS-pinned URL (no redirects, <=64 KiB)."""
    async with asyncio.timeout(timeout_seconds):
        target = await resolve_and_validate_webhook_url_async(
            webhook_url,
            allow_lan=allow_lan,
            timeout_seconds=timeout_seconds,
            resolver=resolver,
        )
        scrubbed = _scrub_value(dict(payload))
        body = json.dumps(scrubbed, ensure_ascii=False).encode("utf-8")
        if len(body) > _MAX_PAYLOAD_BYTES:
            raise WebhookBlockedError(
                f"Webhook payload exceeds {_MAX_PAYLOAD_BYTES} bytes ({len(body)} bytes)"
            )

        headers = {
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
            "Host": target.host_header,
        }
        if signing_secret is not None:
            if isinstance(signing_secret, str) and not signing_secret.strip():
                raise WebhookBlockedError("Webhook signing_secret must not be empty or whitespace.")
            key_bytes = (
                signing_secret.encode("utf-8")
                if isinstance(signing_secret, str)
                else bytes(signing_secret)
            )
            if len(key_bytes) < _MIN_SIGNING_SECRET_BYTES:
                raise WebhookBlockedError(
                    f"Webhook signing_secret must be at least {_MIN_SIGNING_SECRET_BYTES} bytes."
                )
            ts = str(int(time.time()))
            sig = hmac.new(key_bytes, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
            headers["X-Agy-Timestamp"] = ts
            headers["X-Agy-Signature"] = f"sha256={sig}"

        extensions: dict[str, Any] = {}
        if target.pinned_url.startswith("https://") and target.sni_hostname:
            extensions["sni_hostname"] = target.sni_hostname

        async with httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(timeout_seconds),
            transport=transport,
        ) as client:
            req = client.build_request(
                "POST",
                target.pinned_url,
                content=body,
                headers=headers,
                extensions=extensions,
            )
            resp = await client.send(req, stream=True)
            try:
                content_encoding = resp.headers.get("content-encoding", "identity").strip().lower()
                if content_encoding not in ("", "identity"):
                    raise WebhookBlockedError(
                        "Compressed webhook response rejected "
                        f"(Content-Encoding: {content_encoding!r})"
                    )
                read_bytes = 0
                if not resp.is_stream_consumed:
                    async for chunk in resp.aiter_raw():
                        read_bytes += len(chunk)
                        if read_bytes > _MAX_PAYLOAD_BYTES:
                            break
                return resp.status_code
            finally:
                await resp.aclose()
