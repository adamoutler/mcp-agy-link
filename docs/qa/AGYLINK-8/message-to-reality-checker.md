# Message to Reality Checker - AGYLINK-8

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-8` - `[M3-01] Implement 7-Tool MCP Server (send_msg Low-Perm + send_msg_yolo Per-Launch Approval) and Local stdio Transport`
- **Code Commit on `main`:** `0db13d632d92d706ccd7e7be671b1391c7290cc1` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50816185484` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage (`153 passed`, `0` warnings, `96.47%` repo aggregate):**
  - `src/mcp_agy_link/mcp_server/yolo_gate.py`: `100.00%`
  - `src/mcp_agy_link/mcp_server/server.py`: `96.44%`
  - `src/mcp_agy_link/mcp_server/formatting.py`: `100.00%`
  - `src/mcp_agy_link/mcp_server/__init__.py`: `100.00%`
  - `src/mcp_agy_link/cli.py`: `100.00%`

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
1. **`REQ-01`, `REQ-02`, `REQ-03`, `REQ-04` (7-Tool `agy`-Native MCP Catalog, New-vs-Existing Defaults, Default Folder, Read-Only Hydration, & 2-Sentence TTS Formatting):**
   - `src/mcp_agy_link/mcp_server/server.py`: Registers all 7 tools (`SEND_MSG_TOOL` `L60-L110`, `SEND_MSG_YOLO_TOOL` `L112-L176`, `GET_CONVERSATION_TOOL` `L178-L216`, `CANCEL_TURN_TOOL` `L218-L246`, `LIST_CONVERSATIONS_TOOL` `L248-L278`, `SEARCH_BRAIN_TOOL` `L280-L315`, `GET_QUOTA_STATUS_TOOL` `L317-L330`) with strict `"additionalProperties": False` JSON Schemas, `@server.call_tool(validate_input=True)`, and exact `ToolAnnotations`.
   - `docs/qa/AGYLINK-8/tools-list-schema.json`: Raw JSON dump of `tools/list` from a live connected `ClientSession`.
   - `server.py:_read_regular_tail_bounded` (`L345-L380`) & `_hydrate_conversation_turns` (`L383-L473`): Pure read-only `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `stat.S_ISREG` 256 KiB tail reader with `conversations/<uuid>.db` (`open_readonly_summary_db`) and `read_spool_events` fallbacks, plus short-polling up to clamped `wait_seconds` (`0..15`) on active `RUNNING` jobs (`L730-L760`).
   - `server.py:_tool_result` (`L333-L342`): Every single tool return path (including errors) passes through `format_tts_reply` (2-sentence TTS lead + canonical `"<Title>" (UUID: <uuid>)` + 3-stage `redact()` + 128-bit CSPRNG `<untrusted_workspace_data nonce="...">` spotlighting).
2. **`REQ-06` & `REQ-07` (Per-Launch Uncached YOLO Re-Approval Gate & Local `stdio` Transport):**
   - `src/mcp_agy_link/mcp_server/yolo_gate.py`: `resolve_client_auth_context` (`L79-L112`) supports `stdio`, explicit `ContextVar`, and MCP SDK `auth_context_var` OAuth `AccessToken`; `is_yolo_visible` (`L128-L132`) dynamically omits `send_msg_yolo` when `--no-yolo` (`config.allow_yolo=False`) or `"agy:yolo"` is absent; `validate_slash_command` (`L115-L125`) enforces `^/?[A-Za-z0-9][A-Za-z0-9:_-]{0,63}$`; `enforce_yolo_launch_gate` (`L135-L200`) triggers an uncached `session.elicit_form(..., timeout=120.0)` on **every** call when `supports_elicitation=True` requiring strict `result.action == "accept"` and `approved is True`, while allowing non-elicitation clients via `destructiveHint=True`.
   - `server.py` (`L610-L685`): Validates `config.allow_yolo` + `"agy:yolo"` scope and resolves target workspace/conversation **before** `elicitation/create` (`ProjectConversationMismatchError` / `CatalogError` reject prior to any popup) and pins `target.ref.uuid` against TOCTOU.
   - `server.py:ensure_runner_client` & `run_stdio_server` (`L957-L1034`) + `src/mcp_agy_link/cli.py` (`L84-L95`, `L160-L173`): Wires `mcp-agy-link stdio` (`--default-dir`, `--no-yolo`, `--agy-bin`, `--socket-path`), verified over both in-memory MCP sessions and a real `stdio_client` subprocess in `tests/unit/test_mcp_tools_and_yolo_gate.py` (`L1-L845`).
