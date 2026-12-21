# Specialist API & Security Review Report - AGYLINK-8 (`[M3-01]`)

## Scope Inspected
- `src/mcp_agy_link/mcp_server/yolo_gate.py`
- `src/mcp_agy_link/mcp_server/server.py`
- `src/mcp_agy_link/mcp_server/formatting.py`
- `src/mcp_agy_link/mcp_server/GEMINI.md`
- `src/mcp_agy_link/mcp_server/__init__.py`
- `src/mcp_agy_link/cli.py`
- `tests/unit/test_mcp_tools_and_yolo_gate.py`

## Verification Matrix (AGYLINK-8 DoD & Security Invariants)
1. **7-Tool Catalog, Strict Schemas, `ToolAnnotations`, and Scope/Config Gating (PASS):**
   - Out of the box (`config.allow_yolo=True` and `{"agy:read", "agy:yolo"}` scopes), `handle_list_tools` exposes all 7 tools (`send_msg`, `send_msg_yolo`, `get_conversation`, `cancel_turn`, `list_conversations`, `search_brain`, `get_quota_status`) with `"additionalProperties": False` schemas, `validate_input=True`, and exact `ToolAnnotations`.
   - `"agy:read"` is enforced on both `tools/list` and `tools/call`; `send_msg_yolo` is dynamically hidden in `tools/list` and fail-closed blocked in `tools/call` when `--no-yolo` (`config.allow_yolo=False`) or `"agy:yolo"` is absent from `auth_ctx.scopes`.
2. **Per-Launch `send_msg_yolo` Security Ordering, TOCTOU Pinning, and Uncached Elicitation (PASS):**
   - Enforces `config.allow_yolo` + `"agy:yolo"` scope, validates `slash_command` against `^/?[A-Za-z0-9][A-Za-z0-9:_-]{0,63}$`, resolves target workspace/conversation BEFORE `elicitation/create` (`ProjectConversationMismatchError` / `CatalogError` reject prior to any popup and pin `target.ref.uuid` against TOCTOU), fires an uncached `session.elicit_form(..., timeout=120.0)` on every single call when `supports_elicitation=True` requiring strict `action == "accept"` and `approved is True`, and works cleanly on non-elicitation clients via `destructiveHint=True`.
3. **Read-Only `get_conversation` Hydration, Bounded Tail I/O, and Universal `format_tts_reply` Wrapping (PASS):**
   - `_read_regular_tail_bounded` uses `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `stat.S_ISREG` checks, 256 KiB tail seek, and 16 KiB rendered output cap; `get_conversation` short-polls active `RUNNING` turns up to clamped `wait_seconds` (`0..15`), and every return path (including errors) passes through `format_tts_reply`.
4. **`mcp-agy-link stdio` Lifecycle & Zero-SIGKILL Compliance (PASS):**
   - `cli.py` wires `mcp-agy-link stdio` (`--default-dir`, `--no-yolo`, `--agy-bin`, `--socket-path`) into `run_stdio_server` and `ensure_runner_client` with zero `SIGKILL` / `os.killpg`.

## Verdict
`APPROVED`
