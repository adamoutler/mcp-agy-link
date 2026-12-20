# GEMINI.md - `mcp_agy_link.mcp_server`

## What This Module Is
MCP server presentation layer for formatting TTS-friendly, security-fenced tool responses.

## What It Depends On
- `mcp_agy_link.models.ConversationRef`
- `mcp_agy_link.security.redactor.redact`
- `mcp_agy_link.security.spotlight.wrap_untrusted`

## What Depends On It
- MCP tool handlers returning responses to remote/local clients.

## Behavioral Contracts
- `format_tts_reply(lead_summary, ref, untrusted_body=None)` normalizes em/en-dashes to ` - `, strips Markdown table pipes and code fences, caps the lead to `<= 2` sentences and `<= 280` chars, always includes `ref.format_canonical()`, and redacts + nonce-fences `untrusted_body` when provided.
