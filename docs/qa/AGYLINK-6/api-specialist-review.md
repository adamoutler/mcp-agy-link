# Application Security Specialist Review - AGYLINK-6

- **Reviewer:** Application Security Engineer (`persona-security-engineer`)
- **Commit Reviewed:** `07820f54e59556c9a56dd017e246d19cff376b77` (`07820f5`)
- **Verdict:** `APPROVED`

## Verification Summary

1. **Git `config.c` Character-Level INI Parser (`src/mcp_agy_link/security/hook_guard.py` L40-L88, L432-L583):**
   - `_parse_and_validate_git_config` (`L441-L583`) implements Git `config.c` token rules: folds `\\\r?\n` continuations across whitespace, section headers, subsections, keys, and values (`_skip_backslash_newline`, `L432-L438`); skips unquoted `#`/`;` comments strictly to `\n` without folding trailing `\`; parses single-line `[section] key = value` statements without discarding trailing tokens after `]`; validates quoted subsections and quoted values; and enforces `_ALLOWED_GIT_CONFIG_SECTIONS` (`L40-L62`) + `_FORBIDDEN_GIT_CONFIG_KEYS` (`L63-L88`, including `'worktree'`, `'program'`, `'smudge'`, `'clean'`, `'process'`, `'fsmonitor'`, `'command'`, `'external'`, `'driver'`, `'helper'`, `'pager'`, `'showsignature'`).
   - Eliminates false positives on real developer repositories containing `[commit] gpgsign = true`, `[branch "feat/cli-command"]`, `[branch "fix/auth-helper"]`, and remote URLs containing `"command"`/`"helper"`/`"gpg"` (`tests/unit/test_overlay_and_hook_guard.py` L1147-L1217).

2. **XDG-Compliant `_default_state_dir` & Co-Protected Canonical `~/.local/state/mcp-agy-link` (`src/mcp_agy_link/security/hook_guard.py` L242-L255, L736-L779, L879-L905):**
   - `_default_state_dir` (`L242-L245`) requires `Path(xdg).is_absolute()`, matching `AppConfig.from_env()`.
   - `_protected_state_dirs` (`L248-L255`) and `_token_targets_state_dir` (`L736-L779`) co-protect `real_state_dir`, canonical `real_home / ".local" / "state" / "mcp-agy-link"`, and `_default_state_dir(real_home)` across both `"low"` and `"yolo"` pathways (`test_overlay_and_hook_guard.py` L1219-L1247).

3. **In-Workspace Secret & `.git/config*` Blocking (`src/mcp_agy_link/security/hook_guard.py` L413-L430):**
   - `_matches_secret_pattern` blocks `.git/config` and `.git/config.*` (including `config.worktree`), `.password-store`, `CREDENTIALS*`, `.env*`, `antigravity-oauth-token`, and any path segment ending with `_key`, `.pem`, or `.key`. Verified on in-workspace `<workspace>/.password-store/x`, `<workspace>/meatloaf_key`, and `<workspace>/.git/config.worktree` with explicit `"protected secret pattern"` reason checks (`test_overlay_and_hook_guard.py` L257-L291).
