# Clean-Room API & Security Specialist Review (`api-specialist-review.md`)

- **Ticket:** `AGYLINK-11` (`[M4-02] Design Custom mcp-agy-link Brand Icon, Build 375px Mobile OAuth Consent UI, Assign Kanban Project Icon, and Capture Playwright Visual QA`)
- **Reviewer:** Backend Architect (`38b28921-9596-4dd4-b419-9a8e9e14055e`, Clean-Room Read-Only Audit)
- **Verdict:** `APPROVED`

---

## Executive Summary

All four API, protocol, security, and packaging pillars for `AGYLINK-11` satisfy the specification without defect:

1. **Public HTTP Brand Asset Routes & ASGI Firewall (`src/mcp_agy_link/mcp_server/http_app.py:55-99, 187-332, 525-536`):** All 9 unauthenticated brand routes (`/favicon.ico`, `/favicon.png`, `/icon.svg`, `/icon.png`, `/apple-touch-icon.png`, `/assets/{icon.svg,icon-64.png,icon-192.png,icon-512.png}`) serve `GET`, `HEAD`, and `OPTIONS` with a single `Access-Control-Allow-Origin: *` header (zero duplicate ACAO headers), `X-Content-Type-Options: nosniff`, `Cross-Origin-Resource-Policy: cross-origin`, SHA-256 `ETag` + `304 Not Modified`, and `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox` on SVG responses, while strictly enforcing trusted-proxy `X-Forwarded-*` checks (`400`) and exact `Host` header validation (`421 Misdirected Request`) before any asset handler executes.
2. **RFC 8414 `logo_uri` & SEP-973 MCP `serverInfo.icons` (`src/mcp_agy_link/assets/__init__.py:60-73`, `src/mcp_agy_link/oauth/endpoints.py:813-838`, `src/mcp_agy_link/mcp_server/server.py:513-530`):** `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` publish `"logo_uri": "<issuer>/icon.svg"`, and `Server("mcp-agy-link", ..., icons=build_server_icons(...))` advertises both `image/svg+xml` and `image/png` descriptors across `stdio` (`data:` URIs when offline) and Streamable HTTP (canonical `<issuer>` asset URLs).
3. **375px Mobile OAuth 2.1 Consent UI (`src/mcp_agy_link/oauth/consent_ui.py:11-470`, `src/mcp_agy_link/oauth/endpoints.py:766-800, 965-1071`):** `GET /oauth/authorize` enforces `Content-Security-Policy: default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` alongside `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`. Every dynamic input passes through `html.escape(..., quote=True)`. `__Host-agy_csrf` + constant-time `hmac.compare_digest` form binding and `formnovalidate` on `Deny` are preserved intact.
4. **Zero New Runtime Dependencies & Wheel Packaging (`pyproject.toml:14-20, 34-40`, `src/mcp_agy_link/assets/__init__.py:76-214`):** `pyproject.toml` retains the exact 5 runtime dependencies, rasterizes `64/192/512` PNGs and `16/32/48` multi-size `favicon.ico` purely with Python stdlib (`math`, `struct`, `zlib`), and bundles `*.svg`, `*.png`, and `*.ico` in `[tool.hatch.build.targets.wheel].artifacts`.

---

## Findings Summary

- **Critical / High / Medium / Low Defects:** `0`
- **Verdict:** `APPROVED`
