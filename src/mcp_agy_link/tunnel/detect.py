"""Persistent ingress detector inspecting --public-url, Tailscale Funnel, and cloudflared."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from mcp_agy_link.agy.proc_safety import safe_terminate_sync
from mcp_agy_link.oauth.endpoints import canonical_mcp_resource, normalize_public_issuer

IngressKind = Literal[
    "explicit_https",
    "loopback_http",
    "ephemeral_trycloudflare",
    "tailscale_funnel",
    "cloudflare_named",
    "rejected_cleartext",
    "unconfigured",
]

ProbeRunner = Callable[[Sequence[str], float], tuple[int | None, str, str]]

_LOCAL_STDIO_HINT = "Local zero-tunnel mode works in 5 seconds: mcp-agy-link stdio"
_MAX_CONFIG_BYTES = 262_144
_TS_DOMAIN_RE = re.compile(r"https://([a-zA-Z0-9._-]+\.ts\.net)(?::\d+)?(?:/|\b)")
_YAML_KV_RE = re.compile(r"^\s*-?\s*([A-Za-z0-9_-]+)\s*:\s*(.+?)\s*$")


@dataclass(frozen=True, slots=True)
class IngressReport:
    """Result of inspecting external HTTPS ingress readiness for OAuth 2.1 Persistent Linking."""

    ok: bool
    kind: IngressKind
    public_issuer: str | None
    mcp_url: str | None
    persistent: bool
    warnings: tuple[str, ...]
    remediation: tuple[str, ...]
    local_stdio_hint: str = _LOCAL_STDIO_HINT


def _run_bounded_probe(
    argv: Sequence[str], timeout_seconds: float = 3.0
) -> tuple[int | None, str, str]:
    """Execute a short diagnostic command using Popen + safe_terminate_sync (zero SIGKILL)."""
    try:
        proc = subprocess.Popen(  # noqa: S603
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as exc:
        return None, "", str(exc)

    try:
        out, err = proc.communicate(timeout=timeout_seconds)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        safe_terminate_sync(proc, eof_wait_seconds=0.3, term_wait_seconds=1.0)
        return None, "", "probe timed out"
    finally:
        if proc.poll() is None:
            safe_terminate_sync(proc, eof_wait_seconds=0.2, term_wait_seconds=0.5)


def _read_regular_file_bounded(path: Path, max_bytes: int = _MAX_CONFIG_BYTES) -> str | None:
    """Read a non-symlink regular file up to *max_bytes* safely via O_NOFOLLOW."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > max_bytes:
            return None
        raw = os.read(fd, max_bytes)
    finally:
        os.close(fd)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _is_trycloudflare_host(hostname: str) -> bool:
    clean = hostname.strip().lower().rstrip(".")
    return clean == "trycloudflare.com" or clean.endswith(".trycloudflare.com")


def _evaluate_explicit_url(raw_url: str) -> IngressReport:
    cleaned = raw_url.strip()
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        return IngressReport(
            ok=False,
            kind="rejected_cleartext",
            public_issuer=None,
            mcp_url=None,
            persistent=False,
            warnings=(f"Invalid public URL: {exc}",),
            remediation=("Use https://<your-domain> with a valid URL.",),
        )
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()

    if parsed.username is not None or parsed.password is not None:
        return IngressReport(
            ok=False,
            kind="rejected_cleartext",
            public_issuer=None,
            mcp_url=None,
            persistent=False,
            warnings=("Public URL must not embed credentials/userinfo.",),
            remediation=(
                "Pass a clean HTTPS origin such as --public-url https://agy.example.com.",
            ),
        )

    if scheme not in ("http", "https") or not hostname or not parsed.netloc:
        return IngressReport(
            ok=False,
            kind="rejected_cleartext",
            public_issuer=None,
            mcp_url=None,
            persistent=False,
            warnings=(f"Invalid public URL: {raw_url!r}",),
            remediation=(
                "Use https://<your-domain> (or http://127.0.0.1:8787 for local testing).",
            ),
        )

    try:
        _ = parsed.port
        issuer = normalize_public_issuer(cleaned)
    except ValueError as exc:
        return IngressReport(
            ok=False,
            kind="rejected_cleartext",
            public_issuer=None,
            mcp_url=None,
            persistent=False,
            warnings=(f"Invalid public URL: {exc}",),
            remediation=("Use https://<your-domain> with a valid port.",),
        )

    if scheme == "http":
        if hostname in ("127.0.0.1", "localhost", "::1"):
            return IngressReport(
                ok=True,
                kind="loopback_http",
                public_issuer=issuer,
                mcp_url=canonical_mcp_resource(issuer),
                persistent=True,
                warnings=(
                    "Loopback http:// URL is reachable only on this machine "
                    "(not Google Gemini Web/App).",
                ),
                remediation=(
                    "For Google Gemini App or Claude.ai, expose an HTTPS origin via "
                    "Tailscale Funnel, Named Cloudflare Tunnel, or Nginx Proxy Manager / Caddy.",
                ),
            )
        return IngressReport(
            ok=False,
            kind="rejected_cleartext",
            public_issuer=None,
            mcp_url=None,
            persistent=False,
            warnings=(f"Cleartext remote HTTP ({issuer}) is forbidden for OAuth 2.1.",),
            remediation=(
                "Configure TLS termination and pass an https:// --public-url (Tailscale Funnel, "
                "Named Cloudflare Tunnel, or Nginx Proxy Manager / Caddy).",
            ),
        )

    if _is_trycloudflare_host(hostname):
        return IngressReport(
            ok=True,
            kind="ephemeral_trycloudflare",
            public_issuer=issuer,
            mcp_url=canonical_mcp_resource(issuer),
            persistent=False,
            warnings=(
                "EPHEMERAL QUICK TUNNEL DETECTED (*.trycloudflare.com): hostname rotates on "
                "reboot/restart, invalidating OAuth 2.1 issuer and breaking Persistent Linking!",
            ),
            remediation=(
                "Switch to a Named Cloudflare Tunnel (`cloudflared tunnel create` with "
                "`httpHostHeader: <fqdn>` / `--http-host-header <fqdn>`) or Tailscale Funnel "
                "(`tailscale funnel --bg 8787`).",
            ),
        )

    return IngressReport(
        ok=True,
        kind="explicit_https",
        public_issuer=issuer,
        mcp_url=canonical_mcp_resource(issuer),
        persistent=True,
        warnings=(),
        remediation=(
            f"Ensure your reverse proxy forwards Host: {urllib.parse.urlsplit(issuer).netloc} and "
            "X-Forwarded-Proto: https (and pass --trusted-proxy <proxy-ip> to `mcp-agy-link up`).",
        ),
    )


def _probe_tailscale_funnel(
    ts_bin: str,
    *,
    bind_port: int,
    timeout: float,
    runner: ProbeRunner,
    warnings_out: list[str],
    remediation_out: list[str],
) -> IngressReport | None:
    rc, out, err = runner([ts_bin, "funnel", "status", "--json"], timeout)
    combined = f"{out}\n{err}"
    lower_comb = combined.lower()

    if (
        "funnel not available" in lower_comb
        or "nodeattrs" in lower_comb
        or "not allowed" in lower_comb
        or "https must be enabled" in lower_comb
    ):
        warnings_out.append(
            "Tailscale detected, but Tailscale Funnel ACL (`nodeAttrs` funnel) or "
            "HTTPS certs are not enabled."
        )
        remediation_out.append(
            f"Enable HTTPS Certificates and `funnel` nodeAttrs ACL in Tailscale Admin, then run: "
            f"tailscale funnel --bg {bind_port}"
        )
        return None

    if rc == 0 and out.strip():
        try:
            data: Any = json.loads(out)
        except json.JSONDecodeError:
            data = None

        if isinstance(data, dict):
            allow_funnel = data.get("AllowFunnel")
            if isinstance(allow_funnel, dict) and allow_funnel:
                for host_port, enabled in allow_funnel.items():
                    if enabled is True and isinstance(host_port, str):
                        host = host_port.split(":", 1)[0].strip().rstrip(".").lower()
                        if host.endswith(".ts.net"):
                            issuer = f"https://{host}"
                            return IngressReport(
                                ok=True,
                                kind="tailscale_funnel",
                                public_issuer=issuer,
                                mcp_url=canonical_mcp_resource(issuer),
                                persistent=True,
                                warnings=tuple(warnings_out),
                                remediation=(),
                            )
            warnings_out.append(
                f"Tailscale is installed, but no active Funnel route is exposing port {bind_port}."
            )
            remediation_out.append(
                f"Enable Funnel ACLs if needed and run: tailscale funnel --bg {bind_port}"
            )
            return None

    # Fallback text inspection (`tailscale funnel status` without --json)
    rc_txt, out_txt, err_txt = runner([ts_bin, "funnel", "status"], timeout)
    txt_comb = f"{out_txt}\n{err_txt}"
    low_txt = txt_comb.lower()
    if (
        "nodeattrs" in low_txt
        or "funnel not available" in low_txt
        or "https must be enabled" in low_txt
    ):
        warnings_out.append(
            "Tailscale detected, but Tailscale Funnel ACL (`nodeAttrs` funnel) or "
            "HTTPS certs are missing."
        )
        remediation_out.append(
            f"Enable HTTPS Certificates and `funnel` nodeAttrs ACL in Tailscale Admin, then run: "
            f"tailscale funnel --bg {bind_port}"
        )
        return None
    if rc_txt == 0 and "funnel on" in low_txt:
        m = _TS_DOMAIN_RE.search(txt_comb)
        if m:
            issuer = f"https://{m.group(1).lower().rstrip('.')}"
            return IngressReport(
                ok=True,
                kind="tailscale_funnel",
                public_issuer=issuer,
                mcp_url=canonical_mcp_resource(issuer),
                persistent=True,
                warnings=tuple(warnings_out),
                remediation=(),
            )
    return None


def _parse_cloudflared_yaml(text: str) -> tuple[str | None, str | None, bool]:
    """Extract (tunnel_id, first_named_hostname, has_http_host_header) from cloudflared YAML."""
    tunnel_id: str | None = None
    hostname: str | None = None
    has_host_header = False
    saw_trycloudflare = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        m = _YAML_KV_RE.match(line)
        if not m:
            continue
        key = m.group(1).lower()
        val = m.group(2).strip().strip("\"'")
        if not val:
            continue
        if key == "tunnel" and tunnel_id is None:
            tunnel_id = val
        elif key == "hostname":
            if _is_trycloudflare_host(val):
                saw_trycloudflare = True
            elif hostname is None and "." in val:
                hostname = val.lower().rstrip(".")
        elif key in ("httphostheader", "http-host-header"):
            has_host_header = True

    if hostname is None and saw_trycloudflare:
        return tunnel_id, "ephemeral.trycloudflare.com", has_host_header
    return tunnel_id, hostname, has_host_header


def _probe_cloudflared(
    cf_bin: str | None,
    *,
    config_paths: Sequence[Path],
    timeout: float,
    runner: ProbeRunner,
    warnings_out: list[str],
    remediation_out: list[str],
) -> IngressReport | None:
    for cfg_path in config_paths:
        content = _read_regular_file_bounded(cfg_path)
        if not content:
            continue
        _tunnel_id, hostname, has_host_header = _parse_cloudflared_yaml(content)
        if hostname is not None:
            if _is_trycloudflare_host(hostname):
                warnings_out.append(
                    f"cloudflared config {cfg_path} references ephemeral *.trycloudflare.com, "
                    "which rotates on reboot and breaks Persistent Linking."
                )
                continue
            issuer = normalize_public_issuer(f"https://{hostname}")
            local_warnings = list(warnings_out)
            local_remediation = list(remediation_out)
            if not has_host_header:
                local_warnings.append(
                    f"Named Cloudflare Tunnel in {cfg_path} does not set "
                    f"`httpHostHeader: {hostname}`; Host mismatches trigger HTTP 421 unless "
                    "--http-host-header / httpHostHeader is set."
                )
                local_remediation.append(
                    f"Add `originRequest: {{ httpHostHeader: {hostname} }}` in {cfg_path} "
                    f"(or pass `--http-host-header {hostname}`) and start "
                    f"`mcp-agy-link up --public-url {issuer}`."
                )
            return IngressReport(
                ok=True,
                kind="cloudflare_named",
                public_issuer=issuer,
                mcp_url=canonical_mcp_resource(issuer),
                persistent=True,
                warnings=tuple(local_warnings),
                remediation=tuple(local_remediation),
            )

    if cf_bin is not None:
        rc, out, _err = runner([cf_bin, "tunnel", "list", "--output", "json"], timeout)
        if rc == 0 and out.strip():
            try:
                tunnels = json.loads(out)
            except json.JSONDecodeError:
                tunnels = None
            if isinstance(tunnels, list) and tunnels:
                names = [
                    str(t.get("name"))
                    for t in tunnels
                    if isinstance(t, dict) and t.get("name") and not t.get("deleted_at")
                ]
                if names:
                    warnings_out.append(
                        f"Named Cloudflare Tunnel(s) found ({', '.join(names[:3])}), "
                        "but no local hostname config was detected."
                    )
                    remediation_out.append(
                        "Pass `--public-url https://<your-tunnel-fqdn>` and configure "
                        "`--http-host-header <your-tunnel-fqdn>` (avoid `cloudflared tunnel "
                        "--url` *.trycloudflare.com quick tunnels, which rotate on reboot "
                        "and break Persistent Linking)."
                    )
    return None


def detect_ingress(
    public_url: str | None = None,
    *,
    bind_port: int = 8787,
    probe_timeout: float = 3.0,
    which_fn: Callable[[str], str | None] = shutil.which,
    probe_runner: ProbeRunner | None = None,
    cloudflared_config_paths: Sequence[Path] | None = None,
) -> IngressReport:
    """Inspect persistent HTTPS ingress readiness across --public-url, Tailscale, & cloudflared."""
    if public_url is not None and public_url.strip():
        return _evaluate_explicit_url(public_url)

    runner = _run_bounded_probe if probe_runner is None else probe_runner
    warnings: list[str] = []
    remediation: list[str] = []

    ts_bin = which_fn("tailscale")
    if ts_bin:
        ts_report = _probe_tailscale_funnel(
            ts_bin,
            bind_port=bind_port,
            timeout=probe_timeout,
            runner=runner,
            warnings_out=warnings,
            remediation_out=remediation,
        )
        if ts_report is not None:
            return ts_report

    cf_bin = which_fn("cloudflared")
    default_cf_paths: tuple[Path, ...] = (
        Path.home() / ".cloudflared" / "config.yml",
        Path.home() / ".cloudflared" / "config.yaml",
        Path("/etc/cloudflared/config.yml"),
    )
    cf_paths = (
        tuple(cloudflared_config_paths)
        if cloudflared_config_paths is not None
        else default_cf_paths
    )
    cf_report = _probe_cloudflared(
        cf_bin,
        config_paths=cf_paths,
        timeout=probe_timeout,
        runner=runner,
        warnings_out=warnings,
        remediation_out=remediation,
    )
    if cf_report is not None:
        return cf_report

    if not remediation:
        remediation.extend(
            [
                f"Option A (Tailscale Funnel): `tailscale funnel --bg {bind_port}`",
                "Option B (Named Cloudflare Tunnel): configure `httpHostHeader` -> "
                f"`http://127.0.0.1:{bind_port}` (do NOT use ephemeral `*.trycloudflare.com`, "
                "which rotates on reboot)",
                "Option C (Nginx Proxy Manager / Caddy): pass `--public-url https://<your-domain>`",
            ]
        )
    if not warnings:
        warnings.append("No active persistent HTTPS ingress detected.")

    return IngressReport(
        ok=False,
        kind="unconfigured",
        public_issuer=None,
        mcp_url=None,
        persistent=False,
        warnings=tuple(warnings),
        remediation=tuple(remediation),
    )
