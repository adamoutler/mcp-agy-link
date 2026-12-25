# GEMINI.md - `mcp_agy_link.mcp_server`

## What This Module Is
7-tool Model Context Protocol (`mcp>=1.28.1,<2.0.0`) server, per-launch YOLO authorization & uncached `elicitation/create` gate, TTS-friendly Spotlight formatter, and `mcp-agy-link stdio` transport runner.

- `formatting.py`: `format_tts_reply(lead_summary, ref, untrusted_body=None)` producing `<= 2` sentences (`<= 280` chars) plain TTS lead, canonical `"<Title>" (UUID: <uuid>)` reference, and 3-stage redacted + 128-bit CSPRNG nonce-fenced body.
- `yolo_gate.py`: `enforce_yolo_launch_gate`, `is_yolo_visible`, `resolve_client_auth_context`, `bind_client_auth_context`, and `validate_slash_command` enforcing `--no-yolo` (`config.allow_yolo`), `"agy:read"` + `"agy:yolo"` scopes, and uncached per-call `session.elicit_form(...)` confirmation whenever the connected MCP client declares form elicitation support.
- `server.py`: `create_mcp_server` exposing `SERVER_INSTRUCTIONS` (`InitializeResult.instructions` voice/STT routing metadata) and `send_msg`, `send_msg_yolo`, `get_conversation`, `cancel_turn`, `list_conversations`, `search_brain`, and `get_quota_status` with voice/mobile-aware descriptions (`Antigravity`, `anti-gravity`, `anti gravity`, `AGY`, `agy`, `my Agent`, `check quota`, `find a chat in agy`), strict JSON Schemas (`additionalProperties: False`), exact `ToolAnnotations`, pre-elicitation target/project mismatch validation, `O_NOFOLLOW` bounded tail hydration, and `ensure_runner_client` / `run_stdio_server`.
- `http_app.py`: `create_http_app` Starlette Streamable HTTP ASGI server mounting `/`, `/mcp`, and `/sse` (`GET`, `HEAD`, `POST`, `DELETE`, `OPTIONS`) on a single stateful `StreamableHTTPSessionManager` (`session_idle_timeout=86400s`, `max_sessions=512`, per-client cap `128`, idle-session LRU eviction, new-session rate limit `60/min`), enforcing fail-closed `AGY-02` `_session_bindings` (with dead-binding pruning), spec-compliant `404` on stale non-`initialize` `Mcp-Session-Id` (so clients evict dead sessions cleanly and never bypass `AGY-01` elicitation), `204` on stale `DELETE`, stale `initialize` reset, periodic SSE token-revocation/max-duration enforcement, trusted-proxy `X-Forwarded-*`, exact `Host == <public-fqdn>`, and `Origin` / CORS rules.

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
