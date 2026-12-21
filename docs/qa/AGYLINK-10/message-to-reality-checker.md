# Message to Reality Checker - AGYLINK-10

- **Ticket**: `AGYLINK-10` - `[M4-01] Implement 60-Second pair CLI Pre-Flight Wizard, Persistent Tunnel Detector, Rootless Dockerfile, and PyPI Workflow`
- **Code Commit**: `9dfb02fb82228724d12d5a6684832346ac4b996b`
- **Public 6/6 Multi-Arch GitHub Actions CI Run**: `https://github.com/adamoutler/mcp-agy-link/actions/runs/50826462343` (`6/6` passed across `ubuntu-latest` and `ubuntu-24.04-arm` x Python `3.11`, `3.12`, `3.13`)
- **Test, Coverage, & Wheel Summary**: `160 passed`, `0` warnings, **`96.70%` aggregate branch+statement coverage** (`oauth/pairing.py`: `100.00%`, `tunnel/__init__.py`: `100.00%`, `tunnel/detect.py`: `98.61%`, `cli.py`: `97.32%`, `store/state_db.py`: `96.94%`; every repository module `>= 95.06%`), universal pure-Python wheel built at `dist/mcp_agy_link-0.1.0-py3-none-any.whl`.

## Requirement-to-File/Line Traceability Map

1. **Persistent Ingress Detector (`src/mcp_agy_link/tunnel/detect.py`, `REQ-02, REQ-07, REQ-08`)**:
   - `src/mcp_agy_link/tunnel/detect.py:51-75`: `_run_bounded_probe` executes `tailscale` / `cloudflared` probes via `subprocess.Popen` + `proc.communicate(timeout=...)` and terminates exclusively via `safe_terminate_sync` (zero `SIGKILL`, zero `os.kill`, zero `os.killpg`).
   - `src/mcp_agy_link/tunnel/detect.py:78-99`: `_read_regular_file_bounded` reads `cloudflared` YAML configs safely via `O_NOFOLLOW` + `fstat` regular-file and `256 KiB` bounds checks.
   - `src/mcp_agy_link/tunnel/detect.py:102-212`: `_evaluate_explicit_url` classifies persistent HTTPS (`explicit_https`), loopback HTTP (`loopback_http`), rejects non-loopback cleartext HTTP / userinfo / bad ports fail-closed (`rejected_cleartext`), and flags ephemeral `*.trycloudflare.com` quick-tunnels (`ephemeral_trycloudflare`, `persistent=False`) with an explicit warning that reboot URL rotation breaks OAuth 2.1 Persistent Linking.
   - `src/mcp_agy_link/tunnel/detect.py:215-305`: `_probe_tailscale_funnel` inspects `tailscale funnel status --json` (and text fallback) for MagicDNS `*.ts.net` HTTPS routes and missing `nodeAttrs` Funnel ACLs / HTTPS certificates.
   - `src/mcp_agy_link/tunnel/detect.py:308-486`: `_parse_cloudflared_yaml`, `_probe_cloudflared`, and `detect_ingress` distinguish Named Cloudflare Tunnels (`httpHostHeader` / `--http-host-header`) from `*.trycloudflare.com` and surface `Local zero-tunnel mode works in 5 seconds: mcp-agy-link stdio`.
   - Verified in `tests/unit/test_pairing_and_tunnel_detect.py:38-308`.

2. **60-Second `pair` CLI Pre-Flight Wizard & Single-Window 10-Minute Pairing Manager (`oauth/pairing.py`, `store/state_db.py`, `cli.py` `pair`, `REQ-05, REQ-07`)**:
   - `src/mcp_agy_link/oauth/pairing.py:19-26`: `generate_pairing_code()` mints unambiguous 8-char Crockford CSPRNG `XXXX-XXXX` codes (`23456789ABCDEFGHJKMNPQRSTVWXYZ`).
   - `src/mcp_agy_link/oauth/pairing.py:29-129`: `run_pair_wizard` runs `run_doctor`, `discover_projects`, and `detect_ingress` upfront, displays `--default-dir` + discovered `projects/*.json`, aborts fail-closed (`rc = 1`) on root `euid == 0`, UID split-brain, or invalid ingress, and supports `--dry-run` (`docs/qa/AGYLINK-10/pair-cli-transcript.txt`).
   - `src/mcp_agy_link/oauth/pairing.py:131-203` & `src/mcp_agy_link/store/state_db.py:736-801`: Invalidates all prior active pairing sessions before opening a single 10-minute `StateDB` pairing session (`HMAC-SHA256` digest only), prints the 3-step guide + `https://<fqdn>/mcp` URL, supports hyphenless/lowercase paste, and automatically invalidates unconsumed sessions in `finally:` on completion, timeout, or `SIGINT`.
   - `src/mcp_agy_link/cli.py:72-119, 309-325`: Wires `mcp-agy-link pair` (`--default-dir`, `--no-yolo`, `--agy-bin`, `--public-url`, `--dry-run`, `--timeout`).
   - Verified in `tests/unit/test_pairing_and_tunnel_detect.py:311-489` and live CLI output in `docs/qa/AGYLINK-10/pair-cli-transcript.txt`.

3. **Rootless Multi-Stage `Dockerfile` & PyPI OIDC Trusted Publishing Workflow (`Dockerfile`, `.dockerignore`, `.github/workflows/release.yml`, `REQ-08`)**:
   - `Dockerfile:1-70` & `.dockerignore:1-18`: Multi-stage `python:3.12-slim` image running as `USER 1000:1000` with `PYTHONSAFEPATH=1`, `0700` XDG state/cache directories, `py3-none-any.whl` verification, cryptographically hashed `--only-binary=:all:` + `--no-deps` offline wheel install, and build-time `scripts/check_licenses.py` check.
   - `.github/workflows/release.yml:1-182`: Tag-triggered (`v*`) + `workflow_dispatch` (`dry_run`), running tag-to-version parity, full No-SIGKILL + Ruff + Mypy + Pytest + `uv build --wheel` (`py3-none-any.whl`) + isolated `--no-build` gate, PyPI OIDC Trusted Publishing (`id-token: write`, `pypa/gh-action-pypi-publish@release/v1`), and multi-arch (`linux/amd64,linux/arm64`) GHCR container build & provenance attestation.
   - Verified in `tests/unit/test_pairing_and_tunnel_detect.py:492-510` and `docs/qa/AGYLINK-10/build-check.txt`.
