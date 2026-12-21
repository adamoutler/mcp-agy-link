# Message to Reality Checker - AGYLINK-6

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-6` - `[M2-01] Implement Low-Perm vs YOLO Overlays, PreToolUse Vault Guard, and 4-Vector Read-Only Git Sandbox`
- **Code Commit on `main`:** `e8e529a21eedaaf1c2e46b2c2047b1db2272d1ab` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50712080040` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage:** `src/mcp_agy_link/agy/overlay.py` (`100.00%`), `src/mcp_agy_link/cli.py` (`100.00%`), `src/mcp_agy_link/security/hook_guard.py` (`95.99%`), repo aggregate `96.39%` (`140 passed`, `0` warnings).

## Prior Reality Checker Findings Closed (`e8e529a`)
1. **Closed `.git/config` `[diff "<driver>"] command` & `\\\r?\n` Continuation Bypasses (ADV-01):** Folded `\\\r?\n` continuations (`hook_guard.py` L478) and added positive `_ALLOWED_GIT_CONFIG_SECTIONS` + `_FORBIDDEN_GIT_CONFIG_KEYS` INI validation (`hook_guard.py` L72-L116, L483-L500; `test_overlay_and_hook_guard.py` L1009-L1028).
2. **Enforced Standalone `<workspace>/.git/config` & `GIT_CEILING_DIRECTORIES` (ADV-02):** Required real non-symlink `<workspace>/.git` dir + regular `<workspace>/.git/config` file (`hook_guard.py` L448-L473), set `GIT_CEILING_DIRECTORIES` in `build_sanitized_child_env` (`overlay.py` L211-L220), and hardened `_write_secure_json` with `O_EXCL | O_NOFOLLOW` (`overlay.py` L98; `test_overlay_and_hook_guard.py` L1056-L1077).
3. **Closed `"yolo"` Universal `state_dir` Bypasses via `~<user>`, Globs, & `Cwd`/`cd` (ADV-03):** Expanded `~<user>` (`hook_guard.py` L310-L353), collected `Cwd`/`dir_path`/`cd` bases (`_collect_scan_base_dirs`, `L586-L619`), and added `fnmatchcase` + `glob.glob` + unresolved-`~` state checks (`_token_targets_state_dir`, `L622-L667`; `test_overlay_and_hook_guard.py` L1079-L1127).

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-05` & `REQ-06`:** `src/mcp_agy_link/agy/overlay.py` (`OverlayContext`, L71-L95; `stage_overlay`, L109-L187; `build_sanitized_child_env`, L190-L237).
- **`REQ-08` & `REQ-09`:** `src/mcp_agy_link/security/hook_guard.py` (`_inspect_git_config`, L446-L501; `_scrub_git_command`, L542-L583; `_token_targets_state_dir`, L622-L667; `evaluate_pre_tool_use`, L725-L871), `src/mcp_agy_link/cli.py` (`hook-guard`, L58-L68, L101-L133).
