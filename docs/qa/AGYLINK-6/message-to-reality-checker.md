# Message to Reality Checker - AGYLINK-6

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-6` - `[M2-01] Implement Low-Perm vs YOLO Overlays, PreToolUse Vault Guard, and 4-Vector Read-Only Git Sandbox`
- **Code Commit on `main`:** `c6b7310e994cf97d9b039f3a0ce2ac02c6301477` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50707961978` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage:** `src/mcp_agy_link/agy/overlay.py` (`100.00%`), `src/mcp_agy_link/cli.py` (`100.00%`), `src/mcp_agy_link/security/hook_guard.py` (`96.43%`), repo aggregate `96.83%` (`140 passed`, `0` warnings).

## Prior Reality Checker Findings Closed (`006dbfb` .. `c6b7310`)
1. **`CWE-436` Multi-Key Command & Top-Level Alias Smuggling Closed:** `_extract_single_command` (`hook_guard.py` L257-L269) and `evaluate_pre_tool_use` (`L495-L517`) fail closed on multiple command keys (`cmd` + `command`), non-string command values, or conflicting top-level `tool_name`/`toolName` and `tool_input`/`toolInput` aliases (`test_overlay_and_hook_guard.py` L675-L714).
2. **Read-Only Tool Directory-Walk, Glob, & Unrecognized-Key Escapes Closed:** Removed `codebase_search`/`glob`/`find_by_name` (`hook_guard.py` L60-L73), added strict per-tool non-path key whitelisting (`_validate_low_tool_keys`, `L464-L481`), rejected glob metacharacters (`*?[]{}`), `$` env vars, `.env*` segments (`.env.d/secret.txt`), truthy `recursive` on `list_dir`, and directory targets (`resolved.is_dir()`) on all content/grep tools (`L557-L587`; `test_overlay_and_hook_guard.py` L716-L776).
3. **`file:` / `file://` URI + `${XDG_STATE_HOME}` / `$HOME` / Redirection `state.db` Bypasses Closed:** Added `_normalize_uri_or_path` (`L183-L202`), `_expand_env_and_home` (`L205-L229`), redirection-aware `_tokenize_for_state_scan` (`L243-L254`), and `%00` rejection (`L493`), tested across `"yolo"` and `"low"` (`test_overlay_and_hook_guard.py` L778-L837).
4. **Venv/`uvx`-Safe `hooks.json` Command, Partial-Write Cleanup, & `GIT_DIR`/`[pager]` Hardening:** Added `_default_hook_guard_executable` (`overlay.py` L63-L68), cleanup-on-error around `_write_secure_json` (`L166-L171`), `GIT_DIR`/`GIT_WORK_TREE`/`GIT_COMMON_DIR`/`GIT_INDEX_FILE`/`GIT_CONFIG*` stripping (`L34-L60`), and `"[pager]"` detection (`hook_guard.py` L38; `test_overlay_and_hook_guard.py` L839-L865).

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-05` & `REQ-06`:** `src/mcp_agy_link/agy/overlay.py` (`OverlayContext`, L71-L96; `stage_overlay`, L108-L181; `build_sanitized_child_env`, L184-L217).
- **`REQ-08` & `REQ-09`:** `src/mcp_agy_link/security/hook_guard.py` (`_scrub_git_command`, L418-L461; `evaluate_pre_tool_use`, L484-L589), `src/mcp_agy_link/cli.py` (`hook-guard`, L58-L68, L101-L120).
