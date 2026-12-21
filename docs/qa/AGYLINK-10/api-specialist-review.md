# API, Architecture, & Security Specialist Review - `AGYLINK-10`

- **Ticket:** `AGYLINK-10` (`[M4-01] Implement 60-Second pair CLI Pre-Flight Wizard, Persistent Tunnel Detector, Rootless Dockerfile, and PyPI Workflow`)
- **Reviewer:** Backend Architect (`2215e48d-a213-4e79-8c6c-6782c2837315`, Clean-Room Read-Only Audit)
- **Verdict: APPROVED**

---

## Executive Summary

A line-by-line clean-room inspection of the `AGYLINK-10` implementation across `tunnel/`, `oauth/pairing.py`, `store/state_db.py`, `cli.py`, `Dockerfile`, `.dockerignore`, `.github/workflows/release.yml`, and `tests/unit/test_pairing_and_tunnel_detect.py` confirms complete compliance with every architectural contract, API specification, and security invariant. Zero defects, regressions, or policy violations were identified.

---

## 1. Persistent Tunnel & Ingress Detector (`src/mcp_agy_link/tunnel/`)

- **Module Manifest & Public Exports:** `src/mcp_agy_link/tunnel/GEMINI.md:1-21` and `src/mcp_agy_link/tunnel/__init__.py:1-7` cleanly export `IngressKind`, `IngressReport`, and `detect_ingress`.
- **Explicit `--public-url` Classification & Fail-Closed Cleartext Rejection:** `src/mcp_agy_link/tunnel/detect.py:107-212` (`_evaluate_explicit_url`) rejects embedded credentials/userinfo, non-HTTP(S) schemes, missing hostnames, malformed ports, and all non-loopback `http://` URLs fail-closed (`ok=False, kind="rejected_cleartext"`), permitting `http://` strictly on `127.0.0.1`, `localhost`, and `::1` with an explicit local-only warning (`kind="loopback_http"`), and accepting persistent HTTPS origins as `ok=True, kind="explicit_https", persistent=True`.
- **Ephemeral `*.trycloudflare.com` vs. Named Cloudflare Tunnel Distinction:** `src/mcp_agy_link/tunnel/detect.py:102-104, 182-198, 308-415` flags `trycloudflare.com` / `*.trycloudflare.com` as `persistent=False, kind="ephemeral_trycloudflare"` with an explicit reboot-rotation warning, parses local `cloudflared` YAML configs safely (`O_NOFOLLOW`, `<= 256 KiB`), validates `httpHostHeader` presence on Named Tunnels, falls back to `cloudflared tunnel list --output json`, and surfaces `Local zero-tunnel mode works in 5 seconds: mcp-agy-link stdio`.
- **Tailscale Funnel Inspection & Zero-`SIGKILL` Probing:** `src/mcp_agy_link/tunnel/detect.py:51-75, 215-305` probes `tailscale funnel status --json` (and text fallback) using `subprocess.Popen` + `safe_terminate_sync` (zero `SIGKILL` / `os.kill` / `os.killpg` / `.kill()`), detecting MagicDNS `*.ts.net` Funnel origins and flagging missing `nodeAttrs` Funnel ACLs or HTTPS certificates.

---

## 2. 60-Second `pair` Pre-Flight Wizard, `StateDB` Single-Session Enforcement, & CLI

- **CSPRNG `XXXX-XXXX` Pairing Code & HMAC-Only Persistence:** `src/mcp_agy_link/oauth/pairing.py:19-26, 134-141` mints an unambiguous 30-char Crockford CSPRNG `XXXX-XXXX` code and stores only its `HMAC-SHA256` digest in `StateDB`.
- **Upfront Fail-Closed Pre-Flight & `--dry-run`:** `src/mcp_agy_link/oauth/pairing.py:51-129` rejects `timeout <= 0` (`rc = 2`), runs `run_doctor` + `discover_projects` + `detect_ingress` upfront, aborts fail-closed (`rc = 1`) on root `euid == 0`, UID split-brain, or invalid ingress, and exits cleanly (`rc = 0`) on `--dry-run` without opening a pairing session.
- **Single Active 10-Minute Pairing Window & Lifecycle Cleanup:** `src/mcp_agy_link/oauth/pairing.py:131-202` and `src/mcp_agy_link/store/state_db.py:736-801` invalidate all prior unconsumed sessions before opening a new 10-minute session (at most 1 active code at any instant), print the 3-step guide + `https://<fqdn>/mcp` URL, support hyphenless/lowercase code paste via constant-time `hmac.compare_digest`, and unconditionally invalidate unconsumed sessions in `finally:` on timeout (`rc = 1`) or `SIGINT` (`rc = 130`).
- **CLI Subcommand Wiring:** `src/mcp_agy_link/cli.py:72-119, 309-325` wires `mcp-agy-link pair` (`--default-dir`, `--no-yolo`, `--agy-bin`, `--public-url`, `--dry-run`, `--timeout`).

---

## 3. Hardened Rootless `Dockerfile`, `.dockerignore`, & Release Workflow

- **`Dockerfile` & `.dockerignore`:** Multi-stage `python:3.12-slim` build (`USER 1000:1000`, `PYTHONSAFEPATH=1`, `0700` state/cache directories, pure-Python `*py3-none-any.whl` verification, cryptographically hashed `--only-binary=:all:` + `--no-deps` offline wheel installation, build-time `scripts/check_licenses.py` verification, and `pip` removal from runtime venv).
- **`.github/workflows/release.yml`:** Tag-triggered (`v*`) + `workflow_dispatch` (`dry_run`), enforcing tag-to-version parity, full No-SIGKILL + Ruff + Mypy + Pytest (`>= 95%` coverage) + `uv build --wheel` (`py3-none-any.whl`) + isolated `--no-build` gate, PyPI OIDC Trusted Publishing (`id-token: write`, `pypa/gh-action-pypi-publish@release/v1`, `attestations: true`, zero long-lived tokens), and multi-arch (`linux/amd64,linux/arm64`) GHCR container build & provenance attestation.

---

## Findings

None. Zero Critical, High, Medium, or Low issues identified.

**Verdict: APPROVED**
