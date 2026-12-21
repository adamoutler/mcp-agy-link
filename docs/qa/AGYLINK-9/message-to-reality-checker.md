# Message to Reality Checker - AGYLINK-9

- **Ticket**: `AGYLINK-9` - `[M3-02] Implement Streamable HTTP MCP Endpoint and Single-Owner OAuth 2.1 Persistent Linking Server`
- **Code Commits**: `134db95b7f0211c6ee8a854c9725c9c38ea12e34` + `b4ad107489744a80c132a89ba5bf6184caac0f2f`
- **Public 6/6 Multi-Arch GitHub Actions CI Run**: `https://github.com/adamoutler/mcp-agy-link/actions/runs/50821245960` (`6/6` passed: `ubuntu-latest` + `ubuntu-24.04-arm` x Python `3.11`, `3.12`, `3.13`)
- **Test & Coverage Summary**: `156 passed in 16.52s`, `0` warnings, **`96.55%` aggregate branch+statement coverage**, every individual module `>= 95.06%` (`http_app.py`: `97.81%`, `oauth/endpoints.py`: `96.56%`, `state_db.py`: `96.81%`, `cli.py`: `97.07%`).

## Requirement-to-File/Line Traceability Map

1. **7 Root & Subpath `.well-known` Discovery Routes (`REQ-06, REQ-07`)**:
   - `src/mcp_agy_link/oauth/endpoints.py:846-882, 1244-1279`: Serves RFC 9728 (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/{subpath:path}`, `/{subpath:path}/.well-known/oauth-protected-resource`) and RFC 8414 / OIDC (`/.well-known/oauth-authorization-server`, `/.well-known/oauth-authorization-server/{subpath:path}`, `/.well-known/openid-configuration`, `/.well-known/openid-configuration/{subpath:path}`) advertising `scopes_supported: ["agy:read", "agy:yolo"]` (or `["agy:read"]` when `--no-yolo` is set, `endpoints.py:372-374`).
   - Verified in `tests/integration/test_http_mcp_and_oauth21.py:194-216, 678-680` and live JSON dump in `docs/qa/AGYLINK-9/oauth-discovery-samples.json`.

2. **Pairing-Window-Gated 16-URI DCR (`POST /oauth/register`) & `/oauth/authorize` (`403 Pairing Window Closed`)**:
   - `src/mcp_agy_link/oauth/endpoints.py:40, 137-226, 424-426, 893-897, 928, 952-953, 971-975` & `src/mcp_agy_link/store/state_db.py:722-735`: Enforces `403 Pairing Window Closed` whenever no active pairing session exists, validates 1..16 redirect URIs against the strict allowlist covering all 6 `oauth-redirect*.googleusercontent.com` URIs, `gemini.google.com`, `vertexaisearch.cloud.google.com`, `claude.ai`, Open WebUI callbacks, and loopback, and returns `201 Created` with `client_secret_expires_at: 0` while persisting only `HMAC-SHA256` secret digests.
   - Verified in `tests/integration/test_http_mcp_and_oauth21.py:40-47, 218-241, 534-570, 964-979`.

3. **DNS-Pinned SSRF-Safe Client ID Metadata Document (CIMD) Fetcher**:
   - `src/mcp_agy_link/oauth/endpoints.py:52-57, 240-354`: Enforces `https://`, single DNS lookup validating every returned A/AAAA record via `_is_public_global_ip` (blocking loopback, RFC1918, link-local, `169.254.169.254`, `fd00:ec2::254`, IPv4-mapped IPv6, and 6to4 IPv6), direct IP connection with `follow_redirects=False`, explicit `Host`, and `sni_hostname`, `64 KiB` cap, and `doc["client_id"] == client_id_url`.
   - Verified in `tests/integration/test_http_mcp_and_oauth21.py:572-644, 981-1019`.

4. **Mandatory `S256` PKCE, Verbatim `<= 4096`-Byte `state`, RFC 8707 `aud`, Non-Rotating HMAC Refresh Tokens, `__Host-agy_csrf`, RFC 7009 `/oauth/revoke`, & CLI `auth list|revoke`**:
   - `src/mcp_agy_link/oauth/endpoints.py:41, 46-47, 229-237, 357-360, 376-387, 557-586, 634-677, 768-835, 991-1186, 1209-1237`
   - `src/mcp_agy_link/store/state_db.py:536-720`
   - `src/mcp_agy_link/cli.py:123-146, 250-291`
   - Verified in `tests/integration/test_http_mcp_and_oauth21.py:243-358, 462-505, 695-851, 1020-1429`.

5. **Hardened Streamable HTTP `/mcp` App & 6-Part Gemini App Pre-Flight (`mcp_server/http_app.py`, `cli.py` `up`)**:
   - `src/mcp_agy_link/mcp_server/http_app.py:36-37, 48, 51-269, 272-338, 341-476` & `src/mcp_agy_link/cli.py:92-122, 221-249`: Loopback `127.0.0.1:8787` default Uvicorn bind; `/`, `/mcp`, `/sse` mounted for `GET`, `HEAD`, `POST`, `DELETE`, `OPTIONS`; dual `WWW-Authenticate` + `Link` headers on `401`; MCP `2025-11-25` + `2026-07-28` negotiation; trusted proxy `X-Forwarded-*` enforcement; `Host == <public-fqdn>` (`421` on mismatch); `Origin` validation (`403` on untrusted or cross-origin `POST /oauth/authorize`); CORS `expose_headers=["Mcp-Session-Id","WWW-Authenticate","Link"]`; streaming `64 KiB` `/oauth/*` body cap (`413`); and bounded LRU `SlidingWindowRateLimiter` (`429`).
   - Verified in `tests/integration/test_http_mcp_and_oauth21.py:173-192, 360-460, 646-693, 1140-1212`.

6. **Module Manifests & Forensic Proof Packet**:
   - `src/mcp_agy_link/oauth/GEMINI.md` and updated `src/mcp_agy_link/mcp_server/GEMINI.md`.
   - Proof artifacts in `docs/qa/AGYLINK-9/`: `git-diff.patch`, `unit-test-results.txt`, `build-check.txt`, `api-specialist-review.md` (`APPROVED`), `ui-specialist-review.md` (`N/A - Non-UI Ticket`), `message-to-reality-checker.md`, `oauth-discovery-samples.json`, and `changed-files-manifest.txt`.
