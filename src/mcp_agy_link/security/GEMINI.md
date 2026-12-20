# GEMINI.md - `mcp_agy_link.security`

## What This Module Is
Outbound secret redaction and untrusted workspace data spotlighting for `mcp-agy-link`.

## What It Depends On
- Python stdlib only (`base64`, `collections`, `html`, `math`, `re`, `secrets`).

## What Depends On It
- `mcp_agy_link.mcp_server.formatting` (redacts and spotlights untrusted workspace bodies before returning MCP tool responses).

## Behavioral Contracts
- `redact(text)` runs in linear time (`O(N)`) across 3 stages: known token/header/URL prefixes, PEM/JSON/URL-encoded/Base64 credential payloads, and high-entropy (`> 4.2 bits/char`, `len >= 20`) `KEY=VALUE` assignments while preserving UUIDv4s and labeled commit/SHA hashes.
- `wrap_untrusted(payload, source_label)` generates a fresh 128-bit (`secrets.token_hex(16)`) nonce per call, neutralizes `</untrusted_workspace_data` breakout attempts, and escapes `source_label` attributes.
