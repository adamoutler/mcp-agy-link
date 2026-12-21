# GEMINI.md - `mcp_agy_link.mcp_server`

## What This Module Is
7-tool Model Context Protocol (`mcp>=1.28.1,<2.0.0`) server, per-launch YOLO authorization & uncached `elicitation/create` gate, TTS-friendly Spotlight formatter, and `mcp-agy-link stdio` transport runner.

- `formatting.py`: `format_tts_reply(lead_summary, ref, untrusted_body=None)` producing `<= 2` sentences (`<= 280` chars) plain TTS lead, canonical `"<Title>" (UUID: <uuid>)` reference, and 3-stage redacted + 128-bit CSPRNG nonce-fenced body.
- `yolo_gate.py`: `enforce_yolo_launch_gate`, `is_yolo_visible`, `resolve_client_auth_context`, `bind_client_auth_context`, and `validate_slash_command` enforcing `--no-yolo` (`config.allow_yolo`), `"agy:read"` + `"agy:yolo"` scopes, and uncached per-call `session.elicit_form(...)` confirmation whenever the connected MCP client declares form elicitation support.
- `server.py`: `create_mcp_server` exposing `send_msg`, `send_msg_yolo`, `get_conversation`, `cancel_turn`, `list_conversations`, `search_brain`, and `get_quota_status` with strict JSON Schemas (`additionalProperties: False`), exact `ToolAnnotations`, pre-elicitation target/project mismatch validation, `O_NOFOLLOW` bounded tail hydration, and `ensure_runner_client` / `run_stdio_server`.
- `http_app.py`: `create_http_app` Starlette Streamable HTTP ASGI server mounting `/`, `/mcp`, and `/sse` (`GET`, `HEAD`, `POST`, `DELETE`, `OPTIONS`), negotiating `2025-11-25` and `2026-07-28`, returning `401` with both `WWW-Authenticate` and `Link` headers, enforcing trusted-proxy `X-Forwarded-*`, exact `Host == <public-fqdn>`, and `Origin` / CORS rules (including Fetch-Metadata-verified `Sec-Fetch-Site: same-origin` + `Sec-Fetch-Mode: navigate` `Origin: null` form POSTs on `/oauth/authorize` with zero `Access-Control-Allow-Origin: null` reflection).

## What It Depends On
- `mcp` (`mcp.server.lowlevel.Server`, `mcp.server.stdio.stdio_server`, `mcp.types`)
- `mcp_agy_link.agy.{brain,catalog,quota}`
- `mcp_agy_link.runner.{client,daemon,spool}`
- `mcp_agy_link.security.{redactor,spotlight}`
- `mcp_agy_link.store.state_db.StateDB`

## What Depends On It
- `mcp_agy_link.cli` (`stdio` and `up` subcommands)
- Remote Streamable HTTP `/mcp` app (`AGYLINK-9`)

## Behavioral & Security Contracts
- `send_msg_yolo` is omitted from `tools/list` and hard-blocked in `tools/call` whenever `--no-yolo` is active or `"agy:yolo"` is absent from `ClientAuthContext.scopes`.
- Target workspace and conversation resolution (`ProjectConversationMismatchError` / `CatalogError`) executes **before** `elicitation/create` and pins the resolved `UUID` prior to `runnerd.dispatch_turn` (eliminating confused-deputy UI prompts and TOCTOU drift).
- YOLO approval is **never cached** across turns, conversations, or sessions; every `send_msg_yolo` call triggers a fresh `elicitation/create` when `supports_elicitation=True` and requires strict `action == "accept"` + `approved is True`.
- Every tool return path (successes, acks, and errors) passes through `format_tts_reply`.
