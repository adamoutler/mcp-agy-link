"""DNS-pinned, SSRF-safe async completion webhook sender."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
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
_MAX_PAYLOAD_BYTES = 65_536
_TRUTHY = frozenset({"1", "true", "yes", "on"})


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


def _is_blocked_ip(
    raw_ip: str,
    *,
    allow_lan: bool,
) -> bool:
    addr = ipaddress.ip_address(raw_ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr in _METADATA_IPS:
        return True
    if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return True
    if allow_lan:
        return False
    return bool(addr.is_private or addr.is_loopback or addr.is_reserved)


def _default_allow_lan(env: Mapping[str, str] | None = None) -> bool:
    environ = os.environ if env is None else env
    return environ.get("MCP_AGY_ALLOW_LAN_WEBHOOK", "").strip().lower() in _TRUTHY


def resolve_and_validate_webhook_url(
    url: str,
    *,
    allow_lan: bool | None = None,
    resolver: Callable[..., list[Any]] | None = None,
) -> ValidatedTarget:
    """Validate scheme/host, resolve DNS once, block unsafe IPs, and pin connect URL."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise WebhookBlockedError(f"Unsupported webhook scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise WebhookBlockedError("Webhook URLs must not contain userinfo credentials.")
    hostname = parsed.hostname
    if not hostname:
        raise WebhookBlockedError("Webhook URL must include a hostname.")

    port = parsed.port or (443 if scheme == "https" else 80)
    allow_private = _default_allow_lan() if allow_lan is None else allow_lan
    lookup = socket.getaddrinfo if resolver is None else resolver
    try:
        infos = lookup(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise WebhookBlockedError(f"Webhook DNS resolution failed for {hostname!r}: {exc}") from exc
    if not infos:
        raise WebhookBlockedError(f"Webhook DNS resolution returned no addresses for {hostname!r}")

    validated_ip: str | None = None
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if _is_blocked_ip(ip_str, allow_lan=allow_private):
            raise WebhookBlockedError(f"Blocked webhook target IP {ip_str} for host {hostname!r}")
        if validated_ip is None:
            validated_ip = ip_str
    if validated_ip is None:
        raise WebhookBlockedError(f"Webhook DNS resolution yielded no valid IP for {hostname!r}")

    ip_obj = ipaddress.ip_address(validated_ip)
    ip_host = f"[{validated_ip}]" if isinstance(ip_obj, ipaddress.IPv6Address) else validated_ip
    default_port = 443 if scheme == "https" else 80
    host_header = hostname if port == default_port else f"{hostname}:{port}"
    pinned_netloc = f"{ip_host}:{port}"
    pinned_url = urllib.parse.urlunsplit(
        (scheme, pinned_netloc, parsed.path or "/", parsed.query, "")
    )
    return ValidatedTarget(
        original_url=url,
        pinned_url=pinned_url,
        host_header=host_header,
        sni_hostname=hostname,
        ip_address=validated_ip,
    )


def _scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, Mapping):
        return {str(k): _scrub_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_value(v) for v in value]
    return value


async def send_completion_webhook(
    webhook_url: str,
    payload: Mapping[str, Any],
    *,
    allow_lan: bool | None = None,
    timeout_seconds: float = 5.0,
    resolver: Callable[..., list[Any]] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    """POST a redacted JSON completion payload to a DNS-pinned URL (no redirects, <=64 KiB)."""
    target = resolve_and_validate_webhook_url(
        webhook_url,
        allow_lan=allow_lan,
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
        "Host": target.host_header,
    }
    extensions: dict[str, Any] = {}
    if target.pinned_url.startswith("https://"):
        extensions["sni_hostname"] = target.sni_hostname

    async with httpx.AsyncClient(
        follow_redirects=False,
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
            read_bytes = 0
            async for chunk in resp.aiter_bytes():
                read_bytes += len(chunk)
                if read_bytes > _MAX_PAYLOAD_BYTES:
                    break
            return resp.status_code
        finally:
            await resp.aclose()
