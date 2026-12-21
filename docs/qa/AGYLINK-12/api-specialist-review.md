# AGYLINK-12 Clean-Room API, Security, & Forensic Verifier Review

- **Ticket:** `AGYLINK-12` (`[M4-03] Hook Live mcp-agy-link Instance with Custom Icon to Google Gemini App and Confirm End-to-End Chat Kickoff`)
- **Review Mode:** Clean-room, read-only API, OAuth 2.1 Security, and Forensic Verifier Audit
- **Verdict:** `APPROVED`

---

## 1. Forensic QA Bundle Auditor (`scripts/verify_live_e2e.py` & `tests/unit/test_verify_live_e2e_audit.py`)

### Findings
- **RFC 2083 PNG Verification (All 5 Required Screenshots):** `parse_png_dimensions` and `validate_screenshots` in `scripts/verify_live_e2e.py` strictly validate all 5 required PNGs (`01-kanban-and-connector-icon.png` through `05-agy-history-visibility-proof.png`):
  - Enforces exact 8-byte PNG magic header (`\x89PNG\r\n\x1a\n`), 13-byte `IHDR` chunk length and tag, big-endian `zlib.crc32` integrity check over `IHDR` (`data[12:29]` vs `data[29:33]`), trailing `IEND` chunk presence (`b"IEND" in data[-16:]`), and minimum `300x300` dimensions.
  - All 5 screenshots in `docs/qa/AGYLINK-12/screenshots/` were visually inspected and confirmed to be real, full-resolution captures of: (1) Kanban project icon settings, (2) `/oauth/authorize` consent pairing card for `MeatloafBot`, (3) Google Gemini Connected Apps showing `Mcp Agy Link`, (4) Gemini Live chat execution returning conversation `"Gemini App E2E Bridge Status"` (`7d8573ae-7ee8-45b0-bd87-a02f1ea5d367`) + quota telemetry, and (5) `https://antigravity.google.com` showing Turn 1 and Turn 2 in the shared CLI conversation.
- **`O_NOFOLLOW` Symlink & Non-Regular File Rejection:**
  - `_read_regular_bytes_nofollow` checks `os.lstat(path)` to reject symlinks and non-regular files prior to opening with `os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC`, then re-verifies `stat.S_ISREG(fst.st_mode)` and size bounds (`16 MiB` binary / `4 MiB` text) on the open file descriptor (`os.fstat(fd)`) to eliminate TOCTOU races.
  - Directory traversal checks (`qa_dir.is_symlink()`, `screenshots_dir.is_symlink()`, `conv_brain.is_symlink()`, `transcript.is_symlink()`, and `scan_qa_dir_for_secrets` `os.lstat` loop) reject symlinks and `.env*` files anywhere inside the QA bundle.
- **Health, `$UID`, & `agy remote-control` Coexistence:**
  - `_extract_doctor_json` parses the embedded JSON block in `docs/qa/AGYLINK-12/coexistence-and-session-audit.txt` and requires `healthy is True` and `uid_check_ok is True` (confirmed `euid: 1000`, `landlock_abi: 8`, `bwrap_ok: true`, `acp_handshake_ok: true`).
  - Verifies `PRE_REMOTE_CONTROL_PID == POST_REMOTE_CONTROL_PID > 1` when `daemon/cli-server.json` exists (confirmed unbroken PID `39119` on port `42499` before and after E2E execution, while rejecting `NONE_1_5_30` spoofing whenever `cli-server.json` is present on disk).
  - Enforces `POST_ACP_WORKER_COUNT == "0"` (`0` lingering `agy acp` orphan workers).
- **Multi-Surface Native Visibility (`7d8573ae-7ee8-45b0-bd87-a02f1ea5d367`):**
  - Validates canonical UUID format and confirms `7d8573ae-7ee8-45b0-bd87-a02f1ea5d367` appears in `=== AGY_CONVERSATIONS_LIST ===` (`agy conversations list`) and `=== REMOTE_CONTROL_LIST_CONVERSATIONS ===` (`LanguageServerService.GetAllCascadeTrajectories` on port `42499` + `https://antigravity.google.com`).
  - Opens `conversation_summaries.db` exclusively via `open_readonly_summary_db` (`src/mcp_agy_link/agy/catalog.py`), which enforces `os.lstat` symlink rejection, `file:...?mode=ro` URI mode, `PRAGMA busy_timeout = 3000;`, `PRAGMA query_only = ON;` (explicitly asserted via `PRAGMA query_only;` returning `1`), and `PRAGMA trusted_schema = OFF;`, then verifies row presence for `lower(conversation_id) = ?`.
  - Verifies `brain/<uuid>/.system_generated/logs/transcript.jsonl` (or non-symlink `.md` fallback for `1.5.30` hosts) exists as a non-symlink regular file with `st_size > 0`.
- **Zero Unredacted Secrets Across QA Artifacts:**
  - `scan_qa_dir_for_secrets` combines `_QA_ARTIFACT_SECRET_PATTERNS` (Google `ya29.`, `1//`, `GOCSPX-`, `AIza`, GitHub PATs, Anthropic/OpenAI `sk-`, AWS `AKIA`, PEM private keys, unredacted `Bearer` tokens, OAuth query params `code`/`access_token`/`refresh_token`/`client_secret`/`id_token`, JSON/KV OAuth fields including `antigravity-oauth-token`, `__Host-agy_csrf`, and `Cookie`/`Set-Cookie` headers) with the 3-stage `contains_unredacted_secret(content)` redactor check (`src/mcp_agy_link/security/redactor.py`), without echoing any matched secret value to `stderr`.
  - `docs/qa/AGYLINK-12/coexistence-and-session-audit.txt` has all sensitive values scrubbed to `[REDACTED]` (`0` unredacted secrets).
  - `tests/unit/test_verify_live_e2e_audit.py` thoroughly exercises active-daemon, `1.5.30` fallback, all 9 secret leak classes (verifying non-echo in `stderr`), malformed SHA-256 manifests, `.env` smuggling, symlinks, disguised PNGs, corrupt CRC32/IHDR/IEND chunks, and DB/brain failure branches.

---

## 2. OAuth 2.1 Approval Hardening, CSP, CORS, & SEP-973 Icon Security

### Findings
- **Zero CSRF Vulnerabilities (`Origin: null` + Fetch Metadata + HMAC-Bound `__Host-agy_csrf`):**
  - In `src/mcp_agy_link/mcp_server/http_app.py` (`_ProxyHostOriginCORSFirewall`), `Origin: null` is globally rejected (`403`) on `/mcp` and all other routes, and is permitted **exclusively** on `POST /oauth/authorize` when accompanied by Chromium Fetch Metadata headers `Sec-Fetch-Site: same-origin` and `Sec-Fetch-Mode: navigate`. Cross-site sandboxed `<iframe>` form submissions (`Origin: null` + `Sec-Fetch-Site: cross-site`) fail closed with `403` (verified in `tests/integration/test_http_mcp_and_oauth21.py`).
  - Even on same-origin navigation POSTs, `oauth_authorize` (`src/mcp_agy_link/oauth/endpoints.py`) requires a valid pairing window, double-submit `__Host-agy_csrf` cookie (`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600` on HTTPS) bound via constant-time `HMAC-SHA256` (`csrf:v1:{nonce}|{client_id}|{redirect_uri}|{code_challenge}|{state}|{resource}`), and a single-use 8-character pairing code (`verify_and_consume_any_pairing_code`). Duplicate `Origin` header smuggling is also rejected (`403`).
- **Zero CORS Vulnerabilities (`Access-Control-Allow-Origin: null` Never Reflected):**
  - `cors_reflect_origin = origin_str if origin_str and origin_str.lower() != "null" else ""` guarantees `Access-Control-Allow-Origin: null` is **never** emitted on `OPTIONS` preflights or standard responses. Only exact configured `issuer`, `https://gemini.google.com`, `https://claude.ai`, or loopback-to-loopback origins pass `_origin_is_allowed` with `Vary: Origin`.
  - Public icon assets (`PUBLIC_ASSET_PATHS`) restrict `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin` strictly to `GET`/`HEAD`/`OPTIONS` static icon bytes with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox` on `.svg` responses.
- **Zero Open-Redirect or Referrer Token Leakage Vulnerabilities:**
  - `validate_redirect_uri` (`src/mcp_agy_link/oauth/endpoints.py`) rejects whitespace, control characters, backslashes, `#` fragments, `userinfo@`, `..` path traversal, non-HTTPS remote URIs, non-443 remote ports (unless matching `public_issuer`), and any host/path outside the explicit Google (`oauth-redirect*.googleusercontent.com` `/r/*|/a/*|/oauth*`, `gemini.google.com`, `vertexaisearch.cloud.google.com`), `claude.ai`, Open WebUI callback regex, or loopback allowlist. Both `GET` and `POST /oauth/authorize` enforce byte-exact membership against registered `raw_redirect_uris_for(client_id)`.
  - `GET /oauth/authorize` sets `Referrer-Policy: same-origin` (preventing query-string PKCE/state leakage off-origin while preserving same-origin context), and `POST /oauth/authorize` `302 Found` responses (both `approve` and `deny`) set `Referrer-Policy: no-referrer` and `Cache-Control: no-store` so authorization codes and `Referer` headers never leak across the OAuth redirect chain.
- **Zero XSS or CSP Bypass Vulnerabilities (`build_consent_csp_header` & `render_consent_page`):**
  - `render_consent_page` (`src/mcp_agy_link/oauth/consent_ui.py`) escapes every interpolated attribute and text node with `html.escape(..., quote=True)` and uses zero JavaScript (`default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; ...; frame-ancestors 'none'; base-uri 'none'` + `X-Frame-Options: DENY`).
  - `build_consent_csp_header` validates `redirect_uri` scheme (`http`/`https`), rejects `userinfo`, validates port parsing, enforces `_SAFE_CSP_NETLOC_RE` (`^(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?$`) to block `;`/whitespace CSP directive injection, and appends Google's fixed HTTPS callback chain origins (`https://myaccount.google.com`, `https://gemini.google.com`, `https://accounts.google.com`, `https://vertexaisearch.cloud.google.com`) to `form-action` only when `redirect_uri` is an HTTPS Google OAuth host (`oauth-redirect*.googleusercontent.com`, `gemini.google.com`, or `vertexaisearch.cloud.google.com`).
- **SEP-973 `data:` URI Primary Icons & Documentation Alignment:**
  - `build_server_icons` (`src/mcp_agy_link/assets/__init__.py`) places `data:image/svg+xml;base64,...` and `data:image/png;base64,...` (`64x64`) descriptors ahead of HTTPS asset URLs so strict host CSPs (such as `gemini.google.com`'s `img-src ... blob: data:`) render the connector icon cleanly without cross-domain blocks, while RFC 8414 `logo_uri` and public `/icon.svg` + `/assets/icon-*.png` serve external clients.
  - `README.md`, `src/mcp_agy_link/oauth/GEMINI.md`, and `src/mcp_agy_link/mcp_server/GEMINI.md` accurately document the live verification gate (`scripts/verify_live_e2e.py docs/qa/AGYLINK-12`), multi-hop Google `form-action` CSP, `Referrer-Policy` split, and Fetch-Metadata-verified `Origin: null` handling using clean ASCII punctuation.

---

## 3. Final Verdict

**`APPROVED`** - Zero security, API contract, or forensic verification defects identified.
