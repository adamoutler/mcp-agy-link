# Application Security Specialist Review - AGYLINK-6

- **Reviewer:** Application Security Engineer (`persona-security-engineer`)
- **Commit Reviewed:** `e8e529a21eedaaf1c2e46b2c2047b1db2272d1ab` (`e8e529a`)
- **Verdict:** `APPROVED`

## Verification Summary

1. **`_inspect_git_config` INI Line-Continuation Folding & Positive Section/Key Allowlist (`src/mcp_agy_link/security/hook_guard.py` L72-L116, L446-L501):**
   - Folds Git C-lexer backslash-newline continuations (`re.sub(r"\\\r?\n", "", raw)`, `L478`) prior to scanning and enforces a positive section allowlist (`_ALLOWED_GIT_CONFIG_SECTIONS`) + forbidden key denylist (`_FORBIDDEN_GIT_CONFIG_KEYS`), blocking `[diff "pwn"] command = ...`, `ext\\\nernal = ...`, and `[fil\\\nter "lfs"]` (`tests/unit/test_overlay_and_hook_guard.py` L1009-L1028).

2. **Mandatory Standalone `<workspace>/.git/config` & `GIT_CEILING_DIRECTORIES` (`src/mcp_agy_link/security/hook_guard.py` L448-L473, `src/mcp_agy_link/agy/overlay.py` L96-L104, L195-L237):**
   - `_inspect_git_config` requires `<workspace>/.git` (`os.lstat` + `S_ISDIR`, non-symlink) and `<workspace>/.git/config` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`), preventing non-git subdirectory workspaces from climbing into uninspected ancestor `.git` repositories (`test_overlay_and_hook_guard.py` L1056-L1077).
   - `build_sanitized_child_env` sets `GIT_CEILING_DIRECTORIES` to `workspace_root.parent` (or `/`), and `_write_secure_json` uses `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` (`0o600`).

3. **Universal `"yolo"` & `"low"` `state_dir` Protection Across `~<user>`, Wildcard Globs, & `Cwd`/`cd`-Relative Paths (`src/mcp_agy_link/security/hook_guard.py` L310-L353, L586-L667):**
   - `_expand_env_and_home` resolves `~<real_home.name>` and `os.path.expanduser`, `_collect_scan_base_dirs` includes `Cwd`/`dir_path` and `cd <dir>` targets, and `_token_targets_state_dir` blocks unresolved `~user` state references plus `fnmatchcase` and `glob.glob` wildcard matches against `real_state_dir` (`test_overlay_and_hook_guard.py` L1079-L1127).
