# Clean-Room API & Security Specialist Review (`api-specialist-review.md`)

- **Ticket**: `AGYLINK-9` - `[M3-02] Implement Streamable HTTP MCP Endpoint and Single-Owner OAuth 2.1 Persistent Linking Server`
- **Repository**: `/home/adamoutler/gemini-agy-link`
- **Reviewer**: Security Engineer (`612f045a-2bbb-4520-ac66-d17daf57cc1f`, Clean-Room Read-Only Line-by-Line Audit)
- **Verdict: APPROVED**

---

## Executive Summary

All implementation and integration files (`src/mcp_agy_link/oauth/GEMINI.md`, `src/mcp_agy_link/oauth/endpoints.py`, `src/mcp_agy_link/mcp_server/GEMINI.md`, `src/mcp_agy_link/mcp_server/http_app.py`, `src/mcp_agy_link/store/state_db.py`, `src/mcp_agy_link/cli.py`, and `tests/integration/test_http_mcp_and_oauth21.py`) were inspected line-by-line against every `AGYLINK-9` functional requirement and security invariant.

Zero defects, zero security vulnerabilities, and zero banned signal calls (`SIGKILL`, `os.killpg`, `os.kill`, `.kill()`) were found. Every OAuth 2.1, RFC 9728, RFC 8414, RFC 8707, RFC 7636 (`S256` PKCE), RFC 7009, CIMD SSRF, CSRF, proxy/Host/Origin/CORS, and `StateDB` cryptographic digest boundary fails closed and is backed by adversarial integration test assertions.

---

## Requirement & Invariant Verification Matrix

### 1. 7 Root + Subpath `.well-known` Discovery Routes (RFC 9728 / RFC 8414 / OIDC)
- **Status**: **PASS**
- **Code Citations**:
  - Route declarations for all 7 discovery paths: `src/mcp_agy_link/oauth/endpoints.py:1244-1279`
  - RFC 9728 Protected Resource Metadata payload (`resource: "https://<fqdn>/mcp"`, `authorization_servers: [issuer]`, `scopes_supported`, `bearer_methods_supported: ["header"]`): `src/mcp_agy_link/oauth/endpoints.py:846-855`
  - RFC 8414 / OIDC Authorization Server Metadata payload (`issuer`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `revocation_endpoint`, `code_challenge_methods_supported: ["S256"]`, `client_id_metadata_document_supported: True`): `src/mcp_agy_link/oauth/endpoints.py:857-882`
  - Dynamic `--no-yolo` scope filtering (`["agy:read", "agy:yolo"]` when `allow_yolo=True` vs. `["agy:read"]` under `--no-yolo`): `src/mcp_agy_link/oauth/endpoints.py:372-374`
  - Test verification: `tests/integration/test_http_mcp_and_oauth21.py:194-216` and `test_http_mcp_and_oauth21.py:678-680`.

### 2. Pairing-Window-Gated 16-URI DCR (`POST /oauth/register`) & `/oauth/authorize` (`403` Fail-Closed)
- **Status**: **PASS**
- **Code Citations**:
  - Fail-closed `403 Pairing Window Closed` check when `not provider.state_db.has_active_pairing_session()`:
    - `POST /oauth/register`: `src/mcp_agy_link/oauth/endpoints.py:893-897`
    - `GET` and `POST /oauth/authorize`: `src/mcp_agy_link/oauth/endpoints.py:971-975`
    - Unsolicited CIMD fetches in `get_client`: `src/mcp_agy_link/oauth/endpoints.py:424-426`
    - Active pairing session query: `src/mcp_agy_link/store/state_db.py:722-735`
  - `POST /oauth/register` returns HTTP `201 Created` (`endpoints.py:953`) with `client_secret_expires_at: 0` (`endpoints.py:928, 952`) and stores only `HMAC-SHA256` `client_secret_digest` (`endpoints.py:451-471`).
  - 1..16 URI cap (`_MAX_DCR_URIS = 16`) & strict `validate_redirect_uri` allowlist: `src/mcp_agy_link/oauth/endpoints.py:40, 137-226`.
  - Test verification: `tests/integration/test_http_mcp_and_oauth21.py:40-47, 218-241, 534-570`.

### 3. DNS-Pinned SSRF-Safe CIMD Fetcher (`fetch_cimd_client`)
- **Status**: **PASS**
- **Code Citations**:
  - `https://` scheme enforcement, fragment/backslash/userinfo rejection, single DNS resolution validating every returned A/AAAA record via `_is_public_global_ip`, blocking loopback, RFC1918, link-local, metadata (`169.254.169.254`, `fd00:ec2::254`), IPv4-mapped IPv6, and 6to4 IPv6, connecting to pinned IP with `follow_redirects=False`, `Host`, and `sni_hostname`: `src/mcp_agy_link/oauth/endpoints.py:52-57, 240-354`.
  - Test verification: `tests/integration/test_http_mcp_and_oauth21.py:572-644, 981-1019`.

### 4. Mandatory `S256` PKCE, Verbatim `<= 4096`-Byte `state`, RFC 8707 `aud`, Non-Rotating HMAC Refresh Tokens, `__Host-agy_csrf`, RFC 7009 `/oauth/revoke`, & CLI `auth list|revoke`
- **Status**: **PASS**
- **Code Citations**:
  - Mandatory `S256` PKCE (`plain` rejected): `src/mcp_agy_link/oauth/endpoints.py:46-47, 357-360, 991-994, 1087-1088, 1170-1180`
  - Verbatim `state` (`<= 4096` UTF-8 bytes) & `append_query_params_verbatim` preserving `?keep=1&blank=`: `src/mcp_agy_link/oauth/endpoints.py:41, 229-237, 995-1001, 1089-1090`
  - RFC 8707 `aud` binding (`https://<public-fqdn>/mcp`): `src/mcp_agy_link/oauth/endpoints.py:376-387, 667-669, 1003, 1072, 1163-1164, 1181-1184`
  - Non-rotating 256-bit refresh tokens stored as `HMAC-SHA256` digests in `0600` `StateDB` with sliding TTL: `src/mcp_agy_link/oauth/endpoints.py:557-586, 634-656`, `src/mcp_agy_link/store/state_db.py:628-665`
  - `__Host-agy_csrf` cookie + constant-time HMAC form token + CSP / `X-Frame-Options: DENY`: `src/mcp_agy_link/oauth/endpoints.py:768-835, 1018-1086`
  - RFC 7009 `/oauth/revoke` sibling grant revocation & CLI `auth list|revoke`: `src/mcp_agy_link/oauth/endpoints.py:1209-1237`, `src/mcp_agy_link/store/state_db.py:536-565, 678-720`, `src/mcp_agy_link/cli.py:123-146, 250-291`.

### 5. Loopback Bind, `/`, `/mcp`, `/sse` Methods, Dual `401` Headers, `2025-11-25` + `2026-07-28` Negotiation, Firewall, `64 KiB` Cap, & Rate Limiting
- **Status**: **PASS**
- **Code Citations**:
  - Default `127.0.0.1:8787` Uvicorn bind: `src/mcp_agy_link/cli.py:104-115, 242-248`, `src/mcp_agy_link/mcp_server/http_app.py:345-346`
  - `/`, `/mcp`, `/sse` handlers (`GET`, `HEAD`, `POST`, `DELETE`, `OPTIONS`) with both `WWW-Authenticate` and `Link` on `401`: `src/mcp_agy_link/mcp_server/http_app.py:113-126, 239-250, 286-330, 465-470`
  - MCP `2025-11-25` + `2026-07-28` negotiation: `src/mcp_agy_link/mcp_server/http_app.py:36-37`, `tests/integration/test_http_mcp_and_oauth21.py:372-395`
  - Trusted proxy, `Host == <public-fqdn>`, `Origin`, and CORS `Expose-Headers`: `src/mcp_agy_link/mcp_server/http_app.py:48, 51-110, 129-269`
  - Streaming `64 KiB` `/oauth/*` body cap & bounded LRU `SlidingWindowRateLimiter`: `src/mcp_agy_link/oauth/endpoints.py:42, 81-114, 687-708, 886, 965, 1147, 1210`.

### 6. Zero `SIGKILL` / `os.killpg` / `os.kill` / `.kill()` Invariant
- **Status**: **PASS** (0 violations).

---

## Findings

None. Zero Critical, High, Medium, or Low issues identified.

**Verdict: APPROVED**
