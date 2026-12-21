# GEMINI.md - `mcp_agy_link.assets`

## What This Module Is
Brand icon asset bundle (`icon.svg`, `icon-64.png`, `icon-192.png`, `icon-512.png`, `favicon.ico`), deterministic pure-Python stdlib (`math`, `struct`, `zlib`) 4x-SSAA Signed Distance Function (SDF) rasterizer, `importlib.resources` binary loader, and SEP-973 MCP `types.Icon` descriptor builder (`build_server_icons`).

## What It Depends On
- Python stdlib (`base64`, `functools`, `importlib.resources`, `math`, `pathlib`, `struct`, `typing`, `zlib`).
- `mcp.types` (`Icon`).

## What Depends On It
- `mcp_agy_link.mcp_server.server` (`Server(..., icons=build_server_icons(...))` SEP-973 `initialize` metadata).
- `mcp_agy_link.mcp_server.http_app` (unauthenticated `GET`/`HEAD` routes for `/favicon.ico`, `/favicon.png`, `/icon.svg`, `/icon.png`, `/apple-touch-icon.png`, and `/assets/*` with `Access-Control-Allow-Origin: *`).
- `mcp_agy_link.oauth.consent_ui` (inline brand mark on `/oauth/authorize`) and `mcp_agy_link.oauth.endpoints` (RFC 8414 `logo_uri`).
- `README.md` and the `AGYLINK` Kanban project icon.

## Design & Security Contracts
- **Zero External Image Dependencies:** Raster PNGs (`64x64`, `192x192`, `512x512`) and multi-size PNG-in-ICO (`16x16`, `32x32`, `48x48`) are generated deterministically from closed-form 2D SDFs matching the 4-primitive `viewBox="0 0 64 64"` SVG (`#1E293B` rounded-square badge, `#38BDF8` Sky-400 bridge chevron + crossbar, `#F8FAFC` apex node) using only Python stdlib `zlib` and `struct`.
- **Sandboxed SVG Delivery:** `icon.svg` contains strictly 4 static geometric primitives (`<rect>`, 2x `<path>`, `<circle>`), zero scripts, zero external links, and is served over HTTP with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox` and `X-Content-Type-Options: nosniff`.
