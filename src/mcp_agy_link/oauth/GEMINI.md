# GEMINI.md - `mcp_agy_link.oauth`

## What This Module Is
Single-owner OAuth 2.1 Persistent Linking authorization server (`endpoints.py`: `OAuthAuthorizationServerProvider`), RFC 9728 Protected Resource Metadata + RFC 8414 / OIDC discovery endpoints, pairing-window-gated 16-URI Dynamic Client Registration (DCR), DNS-pinned SSRF-safe Client ID Metadata Document (CIMD) fetcher, responsive 375px mobile `__Host-agy_csrf` HMAC consent UI (`consent_ui.py`), S256 PKCE + RFC 8707 `aud` token exchange, non-rotating 256-bit refresh tokens, RFC 7009 revocation, and the 60-second `mcp-agy-link pair` pre-flight wizard + single-window 10-minute pairing manager (`pairing.py`).

## What It Depends On
- `mcp.server.auth.provider` (`OAuthAuthorizationServerProvider`, `AuthorizationCode`, `RefreshToken`, `AccessToken`, `AuthorizationParams`) and `mcp.shared.auth` (`OAuthClientInformationFull`, `OAuthToken`)
- `starlette` (`Request`, `Response`, `JSONResponse`, `HTMLResponse`, `RedirectResponse`, `Route`)
- `httpx` (DNS-pinned `follow_redirects=False`, `trust_env=False` CIMD HTTPS fetching)
- `mcp_agy_link.store.state_db` (`StateDB`, `hash_token`)
- `mcp_agy_link.mcp_server.yolo_gate` (`READ_SCOPE`, `YOLO_SCOPE`)

## What Depends On It
- `mcp_agy_link.mcp_server.http_app` (mounts discovery + `/oauth/*` routes and verifies `/mcp` Bearer tokens)
- `mcp_agy_link.cli` (`mcp-agy-link up`, `pair`, and `auth list|revoke`)

## Security & Behavioral Contracts
- **Pairing Window Fail-Closed (`403`):** Both `POST /oauth/register` and `GET/POST /oauth/authorize` return HTTP `403 Pairing Window Closed` whenever no unconsumed, unexpired pairing session exists in `StateDB`.
- **16-URI DCR & DNS-Pinned CIMD:** Validates `1..16` `redirect_uris` against strict Google/Gemini (`oauth-redirect*.googleusercontent.com`, `gemini.google.com`, `vertexaisearch.cloud.google.com`), Claude (`claude.ai`), Open WebUI callback paths, and loopback rules (rejecting fragments `#`, userinfo, backslashes, `..` traversal, and domain-suffix spoofing). CIMD fetches HTTPS only, resolves DNS once, requires every resolved IP to be public/global (blocking loopback, RFC1918, CGNAT, link-local, and cloud metadata `169.254.169.254` / `fd00:ec2::254`), disables redirects, caps bodies at `64 KiB`, and verifies `doc["client_id"] == fetched_url`.
- **Mandatory `S256` PKCE, Verbatim `<= 4096`-Byte `state`, Multi-Hop Google `form-action` CSP, & `__Host-agy_csrf`:** Rejects missing/`plain` `code_challenge_method`, preserves existing `redirect_uri` query params while echoing `state` (`<= 4096` UTF-8 bytes) byte-for-byte, serves `Referrer-Policy: same-origin` on `GET /oauth/authorize` + `Referrer-Policy: no-referrer` on `POST /oauth/authorize` `302` redirects, dynamically extends `Content-Security-Policy` `form-action` (`build_consent_csp_header`) with the validated `redirect_uri` origin and Google Account Linking callback hops (`oauth-redirect*.googleusercontent.com` -> `myaccount.google.com` / `gemini.google.com`), binds consent form submission to `__Host-agy_csrf` (`Secure; HttpOnly; SameSite=Lax; Path=/`) via constant-time HMAC, enforces RFC 8707 `aud`, and stores all client secrets, auth codes, access tokens, and non-rotating refresh tokens strictly as `HMAC-SHA256` digests in `StateDB`.
