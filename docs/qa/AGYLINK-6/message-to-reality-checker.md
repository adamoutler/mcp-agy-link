# Message to Reality Checker - AGYLINK-6

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-6` - `[M2-01] Implement Low-Perm vs YOLO Overlays, PreToolUse Vault Guard, and 4-Vector Read-Only Git Sandbox`
- **Code Commit on `main`:** `5ddb9257fa0f66ac22360c5aa9aa71bf345d47e3` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50710051691` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage:** `src/mcp_agy_link/agy/overlay.py` (`100.00%`), `src/mcp_agy_link/cli.py` (`100.00%`), `src/mcp_agy_link/security/hook_guard.py` (`97.11%`), repo aggregate `96.70%` (`140 passed`, `0` warnings).

## Prior Reality Checker Findings Closed (`5ddb925`)
1. **Closed Cross-Tool `cmd_value` Parameter-Injection Short-Circuit (Finding A1):** Removed `or cmd_value is not None` from command routing (`hook_guard.py` L616-L630) and explicitly denied any non-command tool carrying `cmd`/`command`/`commandLine` (`test_overlay_and_hook_guard.py` L876-L889).
2. **Enforced Command-Tool `Cwd == workspace_root` & `env` Denial (Finding A2):** Added `_validate_low_command_tool_input` (`hook_guard.py` L489-L522; `test_overlay_and_hook_guard.py` L890-L958).
3. **Blocked Percent-Encoded `file://` Globs & Dollars Post-`unquote` (Finding A3):** Validated `_GLOB_META_CHARS`, `"$"`, and `_matches_secret_pattern` on both `raw_path` and `norm_path` (`hook_guard.py` L651-L678; `test_overlay_and_hook_guard.py` L913-L924).
4. **Hardened `.git/config` `gpg`/`showSignature`/`pager` Gadgets, `.git/**/config`, & `cli.py` Duplicate JSON Keys (Finding A4):** Added `gpg`, `showsignature`, `alternaterefscommand`, and `pager` (`hook_guard.py` L36-L50), `GIT_CONFIG_COUNT=4` `log.showSignature=false` (`overlay.py` L219-L228), `lower_name == "config" and ".git" in lower_parts[:-1]` (`hook_guard.py` L333), and `_reject_dup_keys` `object_pairs_hook` (`cli.py` L104-L121).
5. **Live Read-Only `.git` Subprocess `.git/index.lock` Test & `docs/qa/report.md` (Finding A5):** Added real `git init` + `0o555` read-only `.git` subprocess execution of `git status` and `git diff --stat` under `build_sanitized_child_env(pathway="low")` plus `docs/qa/report.md` (`test_overlay_and_hook_guard.py` L156-L208).

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-05` & `REQ-06`:** `src/mcp_agy_link/agy/overlay.py` (`OverlayContext`, L71-L96; `stage_overlay`, L108-L186; `build_sanitized_child_env`, L189-L228).
- **`REQ-08` & `REQ-09`:** `src/mcp_agy_link/security/hook_guard.py` (`_scrub_git_command`, L447-L486; `_validate_low_command_tool_input`, L489-L522; `evaluate_pre_tool_use`, L543-L683), `src/mcp_agy_link/cli.py` (`hook-guard`, L58-L68, L101-L133).
