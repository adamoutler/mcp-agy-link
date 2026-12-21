# Application Security Specialist Review - AGYLINK-6

- **Reviewer:** Application Security Engineer (`persona-security-engineer`)
- **Commit Reviewed:** `c6b7310e994cf97d9b039f3a0ce2ac02c6301477` (`c6b7310`)
- **Verdict:** `APPROVED`

## Verification Summary

1. **`CWE-436` Multi-Key Command & Top-Level Alias Smuggling Closed (`src/mcp_agy_link/security/hook_guard.py`):**
   - Verified `_extract_single_command` (`hook_guard.py` L257-L269) fails closed whenever `tool_input` contains `> 1` key matching `_COMMAND_KEYS_LOWER` (`command`, `commandline`, `cmd`, case-insensitive) or a non-`str` command value (`{"cmd": "git status", "command": "cat ..."}` -> `deny`).
   - Verified `evaluate_pre_tool_use` (`hook_guard.py` L495-L517) fails closed whenever `payload` supplies `!= 1` `_TOOL_NAME_KEYS_LOWER` key or `> 1` `_TOOL_INPUT_KEYS_LOWER` key.

2. **Read-Only Tool Directory-Walk, Glob, & Unknown-Parameter Escapes Closed (`src/mcp_agy_link/security/hook_guard.py`):**
   - Removed `codebase_search`, `glob`, and `find_by_name` from `_READONLY_FILE_TOOLS_LOWER` (`hook_guard.py` L60-L73).
   - Verified `_validate_low_tool_keys` (`L464-L481`) rejects unrecognized parameter keys (`include`, `includes`, `target_directories`, `folder`, etc.) and rejects truthy `recursive` on `list_dir`.
   - Verified `_extract_paths_strict` (`L272-L291`) and path loop (`L557-L587`) require explicit paths on all file/grep tools, reject glob metacharacters (`*?[]{}`) and `$` env expansion, reject `.env*` segments (including `.env.d/secret.txt` at `L305`), and reject directory targets (`resolved.is_dir()` at `L582`) on all content/grep tools.

3. **`file://` / `file:` URI + `${XDG_STATE_HOME}` / `$HOME` / Redirection `state.db` Protection (`src/mcp_agy_link/security/hook_guard.py`):**
   - Verified `_normalize_uri_or_path` (`L183-L202`), `_expand_env_and_home` (`L205-L229`), `_tokenize_for_state_scan` (`L243-L254`), and `%00` rejection (`L493`) block `file:///etc/passwd`, `sqlite3 file:<state_db>?mode=ro`, `${XDG_STATE_HOME}/mcp-agy-link/state.db`, `$HOME`/`${HOME}` paths, and `cat<<state_db>` redirections across both `"yolo"` and `"low"` modes (`tests/unit/test_overlay_and_hook_guard.py` L778-L837).

4. **`uvx`/Venv-Safe `hooks.json` Executable, Partial-Write Cleanup, & Git Env/Config Hardening (`src/mcp_agy_link/agy/overlay.py`):**
   - Verified `_default_hook_guard_executable` (`overlay.py` L63-L68) resolves `Path(sys.executable).with_name("mcp-agy-link")` or `sys.executable -m mcp_agy_link`, `stage_overlay` cleans up `overlay_dir` on partial JSON write error (`L166-L171`), `_STRIPPED_LOW_ENV_VARS` (`L34-L60`) strips `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_CONFIG`, `GIT_CONFIG_SYSTEM`, `GIT_CEILING_DIRECTORIES`, `GIT_NAMESPACE`, and `GIT_SUPER_PREFIX`, and `_DANGEROUS_GIT_CONFIG_TOKENS` includes `"[pager]"` (`hook_guard.py` L36-L45).
