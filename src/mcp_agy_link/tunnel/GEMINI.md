# GEMINI.md - `mcp_agy_link.tunnel`

## What This Module Is
Persistent HTTPS ingress detector (`detect.py`) for `mcp-agy-link pair` and remote OAuth 2.1 Persistent Linking. Classifies explicit `--public-url` configurations (Nginx Proxy Manager, Caddy, Named Cloudflare Tunnel, loopback HTTP, or ephemeral `*.trycloudflare.com` quick-tunnels) and auto-probes local `tailscale funnel status` and `cloudflared` configurations without emitting `SIGKILL` or process-group signals.

## What It Depends On
- Python stdlib (`dataclasses`, `json`, `os`, `pathlib`, `re`, `shutil`, `stat`, `subprocess`, `typing`, `urllib.parse`).
- `mcp_agy_link.agy.proc_safety` (`safe_terminate_sync` for bounded `SIGTERM`-only subprocess timeout cleanup).
- `mcp_agy_link.oauth.endpoints` (`canonical_mcp_resource`, `normalize_public_issuer`).

## What Depends On It
- `mcp_agy_link.oauth.pairing` (`run_pair_wizard` pre-flight ingress check).
- `mcp_agy_link.cli` (`mcp-agy-link pair`).

## Security & Behavioral Contracts
- **Fail-Closed Cleartext Remote Rejection:** Remote `http://` URLs (outside `127.0.0.1`, `localhost`, `::1`) and URLs containing embedded userinfo or unsupported schemes return `ok=False, kind="rejected_cleartext"`.
- **Ephemeral Quick-Tunnel Warning (`*.trycloudflare.com`):** Flags `persistent=False` and emits an explicit warning that `*.trycloudflare.com` URLs rotate on restart/reboot, breaking OAuth 2.1 Persistent Linking, with remediation for Named Cloudflare Tunnels (`--http-host-header`) or Tailscale Funnel.
- **Zero-`SIGKILL` Bounded Probing:** Subprocess probes (`tailscale`, `cloudflared`) run with `subprocess.Popen` + `communicate(timeout=...)` and terminate exclusively via `safe_terminate_sync` (`stdin.close()` -> validated direct-child `proc.terminate()`). Config files are read with `O_NOFOLLOW` regular-file verification and a `256 KiB` cap.
