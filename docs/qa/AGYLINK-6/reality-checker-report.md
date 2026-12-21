# Integration Agent Reality-Based Report - `AGYLINK-6`

## Reality Check Validation
- **Ticket Audited**: `AGYLINK-6` - `[M2-01] Implement Low-Perm vs YOLO Overlays, PreToolUse Vault Guard, and 4-Vector Read-Only Git Sandbox` (`REQ-05, REQ-06, REQ-08, REQ-09`)
- **Repository & Branch State (`HEAD` on `main`)**:
  - `.git/HEAD` -> `ref: refs/heads/main` -> `950071be7ade81597afe31b08f2532929de5065a` (proof packet refresh for code commit `07820f54e59556c9a56dd017e246d19cff376b77`, building on `811b3456f8ad5f32e6bcc5c330217d0f888575bc`).
- **Primary Non-`docs/qa/` Source, Manifest, & Test Files Inspected Directly**:
  - `src/mcp_agy_link/agy/overlay.py` (`L1-L236`)
  - `src/mcp_agy_link/security/hook_guard.py` (`L1-L985`)
  - `src/mcp_agy_link/cli.py` (`L1-L135`)
  - `src/mcp_agy_link/agy/doctor.py` (`L1-L443`)
  - `src/mcp_agy_link/agy/__init__.py` (`L1-L102`)
  - `src/mcp_agy_link/security/__init__.py` (`L1-L12`)
  - `src/mcp_agy_link/models.py` (`L1-L84`)
  - `src/mcp_agy_link/config.py` (`L1-L113`)
  - `src/mcp_agy_link/GEMINI.md`, `src/mcp_agy_link/agy/GEMINI.md`, `src/mcp_agy_link/security/GEMINI.md`
  - `tests/unit/test_overlay_and_hook_guard.py` (`L1-L1248`)
  - `tests/conftest.py` (`L1-L73`), `scripts/check_no_sigkill.py` (`L1-L206`), `pyproject.toml` (`L1-L76`), `.github/workflows/ci.yml` (`L1-L67`)
- **Forensic Proof Packet Artifacts Inspected (`docs/qa/AGYLINK-6/`)**:
  - `git-diff.patch` (`2591` lines - verified identical line-for-line against `HEAD` files `overlay.py`, `cli.py`, `hook_guard.py`, and `test_overlay_and_hook_guard.py`)
  - `unit-test-results.txt` (`140 passed in 8.16s`, `0` warnings, `96.33%` total branch coverage; `overlay.py` `100.00%`, `cli.py` `100.00%`, `hook_guard.py` `95.29%`)
  - `build-check.txt` (`check_no_sigkill.py`, `ruff check`, `ruff format --check`, `mypy --strict`, isolated `--no-build` wheel install + `check_licenses.py` all `EXIT_CODE=0`, plus GitHub Actions multi-arch CI run `50716142814` on `07820f5` passing `6/6` across `ubuntu-latest` and `ubuntu-24.04-arm` Python `3.11`/`3.12`/`3.13`)
  - `api-specialist-review.md` (`APPROVED` on `07820f54e59556c9a56dd017e246d19cff376b77`)
  - `ui-specialist-review.md` (`N/A - Non-UI Ticket`)
  - `message-to-reality-checker.md`
  - `changed-files-manifest.txt` (6 sibling artifact SHA-256 digests recorded cleanly without circular self-hash)

---

## Complete System Evidence (Non-UI Security & CLI Boundary Audit)
- **Visual Documentation**: `N/A - Non-UI Ticket` (confirmed in ticket DoD item 8 and `ui-specialist-review.md`).
- **What the System Actually Delivers**:
  1. **Zero `--gemini-dir` / `--app-data-dir` Split (`overlay.py` L69-L192)**:
     - `stage_overlay("low", workspace_root)` creates an ephemeral `0o700` `.mcp-agy-link-low-<16-hex>` directory inside `~/.gemini/antigravity-cli` (or explicit `app_data_dir`), atomically writes `0o600` `settings.json` and `hooks.json` with `O_CREAT | O_EXCL | O_NOFOLLOW` + `os.fchmod(fd, 0o600)`, emits strictly `("--cli_dir_name", rel_name)`, and cleans up ONLY its own ephemeral directory on exit/error without touching `conversations/` or `conversation_summaries.db`.
     - `stage_overlay("yolo", workspace_root)` emits strictly `("--dangerously-skip-permissions",)` with `overlay_dir=None` and a no-op cleanup, preserving native MCP servers, subagents, skills, and shared conversation history.
  2. **Child Git Environment Sanitization (`overlay.py` L33-L59, L195-L236)**:
     - `build_sanitized_child_env(..., pathway="low")` strips 23 dangerous Git/pager/editor environment variables (`GIT_EXTERNAL_DIFF`, `GIT_CONFIG_PARAMETERS`, `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`, `GIT_SSH_COMMAND`, `GIT_SSH`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_EDITOR`, `VISUAL`, `EDITOR`, `LESSOPEN`, `LESSCLOSE`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_CONFIG`, `GIT_CONFIG_SYSTEM`, `GIT_CEILING_DIRECTORIES`, `GIT_NAMESPACE`, `GIT_SUPER_PREFIX`) and injects `GIT_CEILING_DIRECTORIES` (workspace parent or `/`), `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_PAGER=cat`, `PAGER=cat`, `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, and `GIT_CONFIG_COUNT=4` (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `protocol.allow=never`, `log.showSignature=false`).
     - Real `subprocess.run(["git", "status"])` and `git diff --stat` on a `0o555` `.git` directory and `0o444` `.git/index` succeed with exit code `0` and zero `index.lock` errors (`test_overlay_and_hook_guard.py` L161-L192).
  3. **Fail-Closed `PreToolUse` Vault Guard & Git `config.c` INI State-Machine Scrubber (`hook_guard.py` L1-L985, `cli.py` L58-L70, L101-L133)**:
     - **Universal `state_dir` Protection (`low` & `yolo`)**: `_default_state_dir` (`L248-L251`) enforces `Path(xdg).is_absolute()`, and `_protected_state_dirs` (`L254-L262`) co-protects `real_state_dir`, canonical `~/.local/state/mcp-agy-link`, and `_default_state_dir(real_home)` across literal paths, `file:`/`file://` URIs, `$XDG_STATE_HOME`/`$HOME`, `~`/`~user`, shell globs, `<` redirections, `--db=` flags, `Cwd`, and `cd <dir> && ...` tokens (`L699-L779`).
     - **Pathway 1 (`low`) Fail-Closed Allowlist & Secret Isolation**: Rejects NUL/`%00`, duplicate/case-colliding JSON keys on `cli.py hook-guard` stdin (`cli.py` L104-L113), CWE-436 multi-key `tool_name` / `tool_input` / `command` smuggling (`hook_guard.py` L367-L381, L853-L875), cross-tool `cmd` injection (`L924-L925`), mutating/MCP/search-escape tools (`write_file`, `edit_file`, `glob`, `codebase_search`, recursive `list_dir`, directory targets on file/grep tools), non-workspace `Cwd`, and all paths resolving outside `workspace_root` or matching `.gemini`, `.ssh`, `.aws`, `.gnupg`, `.password-store`, `antigravity-oauth-token`, `.git/config*`, `CREDENTIALS*`, `.env*`, `*_key`, `*.pem`, `*.key` (`L407-L425`, `L942-L983`).
     - **4-Vector Hardened Read-Only `git` Scrubber + Git `config.c` Character Parser (`hook_guard.py` L428-L696)**: Rejects `\n`/`\r`/`\x00` and shell/glob metacharacters prior to `shlex.split`, requires `argv[0] == "git"` and `argv[1] in {"status", "diff", "log", "show"}`, enforces the positive pre-`--` flag allowlist (`--stat`, `--staged`, `--cached`, `-n`, `--max-count`, `--max-count=<N>`, `--oneline`, `--name-only`, `--name-status`, `-U<N>`, `--`), validates `<workspace_root>/.git` (`lstat` non-symlink dir) and `<workspace_root>/.git/config` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, `<= 256 KiB`) with a full character-level Git `config.c` lexer/parser (`_parse_and_validate_git_config` handling single-line `[section] key = value`, `\\\r?\n` continuations, `#`/`;` comments strictly to `\n` without folding trailing `\`, quoted subsections/values, `_ALLOWED_GIT_CONFIG_SECTIONS`, and `_FORBIDDEN_GIT_CONFIG_KEYS` including `worktree`, `program`, `smudge`, `clean`, `process`, `fsmonitor`, `command`, `textconv`, `external`, `driver`, `helper`, `pager`, `showsignature`), and checks every positional pathspec / `rev:path` token against `:0:`/`:` index magic, workspace escape, and secret patterns.

---

## Adversarial & Boundary Probes Verified in Primary Source & Tests

| Probe ID | Adversarial / Negative Vector | Primary Code Enforcement | Unit Test Proof | Status |
| :--- | :--- | :--- | :--- | :--- |
| **ADV-01** | Git `config.c` single-line `[tag] program = /tmp/evil.sh`, `[core] smudge = ...`, `[core] worktree = ..`, `# comment \` followed by `[filter "lfs"]`, `\\\r?\n` split keys/headers (`ext\\\nernal`, `[fil\\\nter]`), `[include]`, `[gpg]`, `[pager]`, and benign developer configs (`[commit] gpgsign = true`, `[branch "feat/cli-command"]`, remote URLs with `"command"`/`"helper"`/`"gpg"`). | `hook_guard.py:41-91,428-583` | `test_overlay_and_hook_guard.py:1019-1039,1147-1208` | **PASS** |
| **ADV-02** | Relative `XDG_STATE_HOME=rel_state` or drifted `XDG_STATE_HOME=/tmp/custom_xdg` attempting to expose canonical `~/.local/state/mcp-agy-link/state.db` (or `$XDG_STATE_HOME/mcp-agy-link/state.db`) in `"yolo"` or `"low"`, plus `~user`, shell globs, `sqlite3 file:...?mode=ro`, `Cwd`, and `cd ~/.local/state && ...`. | `hook_guard.py:248-262,699-779` | `test_overlay_and_hook_guard.py:859-895,1085-1142,1210-1247` | **PASS** |
| **ADV-03** | In-workspace secret vaults (`<workspace>/.password-store/x`, `<workspace>/meatloaf_key`, `<workspace>/CREDENTIALS.md`, `<workspace>/.git/config.worktree`, `<workspace>/.git/modules/sub/config`, `<workspace>/.env.d/secret.txt`) and workspace symlink `link_oauth.txt -> ~/.gemini/antigravity-oauth-token`. | `hook_guard.py:407-425,942-983` | `test_overlay_and_hook_guard.py:211-289,918-978` | **PASS** |
| **ADV-04** | CWE-436 duplicate raw JSON keys on `mcp-agy-link hook-guard` stdin (`{"command": "cat .ENV", "command": "git status"}`), multi-key alias smuggling (`cmd` + `command`, `tool_name` + `toolName`, `tool_input` + `toolInput`), cross-tool `cmd` injection, and non-git subdirectory inheriting malicious parent `.git/config`. | `cli.py:104-125`, `hook_guard.py:367-381,586-598,853-875` | `test_overlay_and_hook_guard.py:745-779,1007-1016,1065-1083` | **PASS** |
| **ADV-05** | Mock-masking & Zero-`SIGKILL` enforcement across `overlay.py`, `hook_guard.py`, `cli.py`, and `test_overlay_and_hook_guard.py` (real `git init`/`status`/`diff` execution on `0o555` `.git` dir; zero `SIGKILL`/`killpg`/`os.kill`/`.kill()` violations). | `check_no_sigkill.py:1-206`, `conftest.py:1-73` | `test_overlay_and_hook_guard.py:161-L192`, `build-check.txt:1-4` | **PASS** |

---

## Definition of Done Traceability

1. **Implementation (`overlay.py`, `hook_guard.py`, `cli.py` `hook-guard`)**: **PASS** - `overlay.py:107-236` (`stage_overlay`, `build_sanitized_child_env`), `hook_guard.py:839-985` (`evaluate_pre_tool_use`), and `cli.py:58-70,101-133` (`hook-guard`) are complete and wired into `doctor.py:189-263`.
2. **Unit Tests (`>=95%` touched-module coverage, `0` failures, `0` warnings)**: **PASS** - `unit-test-results.txt:130-213` proves `140 passed in 8.16s` under `-W error`, with `overlay.py` = `100.00%`, `cli.py` = `100.00%`, `hook_guard.py` = `95.29%`, and repository total = `96.33%`. All 3 required test categories (Positive, Negative/Security, Boundary) plus 10 adversarial regression suites pass in `test_overlay_and_hook_guard.py:1-1248`.
3. **Build / Lint / Type Check / Public Multi-Arch CI**: **PASS** - `build-check.txt:1-93` proves `check_no_sigkill.py`, `ruff check`, `ruff format --check`, `mypy --strict`, isolated `--no-build` wheel install, `check_licenses.py`, and GitHub Actions multi-arch CI run `50716142814` (`6/6` jobs green on `07820f5`) all exit `0`.
4. **Specialist Reviews**: **PASS** - `api-specialist-review.md` (`APPROVED` on `07820f5`) and `ui-specialist-review.md` (`N/A - Non-UI Ticket`).
5. **Forensic Proof Packet (`docs/qa/AGYLINK-6/`)**: **PASS** - All 7 non-UI artifacts exist, match `HEAD` source code, contain zero placeholders, and are covered in `changed-files-manifest.txt`.

---

## Comprehensive Issue Assessment
- **Prior Reality Checker Findings**: All 3 prior findings (`ADV-NEW-01` Git `config.c` INI parser, `ADV-NEW-02` absolute `XDG_STATE_HOME` + co-protected canonical `~/.local/state/mcp-agy-link`, and `ADV-NEW-03` in-workspace `.password-store/x`, `meatloaf_key`, and `.git/config*` assertions) are verified closed in primary source and unit tests.
- **New Critical / Medium / Minor Issues Discovered**: None (`0` unresolved defects).

---

## Realistic Quality Certification & Structured Gate Verdict (`kb-transition-verdict/v1`)
- **Overall Quality Rating**: **A**
- **Design Implementation Level**: Excellent
- **System Completeness**: `100%` of `AGYLINK-6` specification implemented and verified
- **Production Readiness**: **READY** (`decision: "approve"`)

```json
{
  "schema": "kb-transition-verdict/v1",
  "ticket_id": "AGYLINK-6",
  "verdict": "READY",
  "decision": "approve",
  "grade": "A",
  "cited_files": [
    "src/mcp_agy_link/agy/overlay.py",
    "src/mcp_agy_link/security/hook_guard.py",
    "src/mcp_agy_link/cli.py",
    "src/mcp_agy_link/agy/doctor.py",
    "src/mcp_agy_link/agy/__init__.py",
    "src/mcp_agy_link/security/__init__.py",
    "src/mcp_agy_link/models.py",
    "src/mcp_agy_link/config.py",
    "src/mcp_agy_link/GEMINI.md",
    "src/mcp_agy_link/agy/GEMINI.md",
    "src/mcp_agy_link/security/GEMINI.md",
    "tests/unit/test_overlay_and_hook_guard.py",
    "tests/conftest.py",
    "scripts/check_no_sigkill.py",
    "pyproject.toml",
    ".github/workflows/ci.yml",
    "docs/03-architecture-and-implementation-plan.md",
    "docs/qa/AGYLINK-6/git-diff.patch",
    "docs/qa/AGYLINK-6/unit-test-results.txt",
    "docs/qa/AGYLINK-6/build-check.txt",
    "docs/qa/AGYLINK-6/api-specialist-review.md",
    "docs/qa/AGYLINK-6/ui-specialist-review.md",
    "docs/qa/AGYLINK-6/message-to-reality-checker.md",
    "docs/qa/AGYLINK-6/changed-files-manifest.txt"
  ],
  "dod_checks": [
    {
      "clause": "Implementation: overlay.py, hook_guard.py, and cli.py (hook-guard) exist and implement stage_overlay, build_sanitized_child_env, and evaluate_pre_tool_use for both 'low' and 'yolo' without --gemini-dir or --app-data-dir.",
      "status": "PASS",
      "evidence": "src/mcp_agy_link/agy/overlay.py:107-236, src/mcp_agy_link/security/hook_guard.py:839-985, src/mcp_agy_link/cli.py:58-70,101-133"
    },
    {
      "clause": "Unit Tests: tests/unit/test_overlay_and_hook_guard.py passes (0 failures / 0 warnings, >=95% touched-module coverage) covering positive, negative/security, and boundary cases.",
      "status": "PASS",
      "evidence": "tests/unit/test_overlay_and_hook_guard.py:19-1248, docs/qa/AGYLINK-6/unit-test-results.txt:130-213 (140 passed, 0 warnings; overlay.py 100.00%, cli.py 100.00%, hook_guard.py 95.29%, total 96.33%)"
    },
    {
      "clause": "Build/Lint: uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy --strict src tests exits 0 (plus No-SIGKILL gate, isolated --no-build wheel install, and 6/6 multi-arch GitHub Actions CI).",
      "status": "PASS",
      "evidence": "docs/qa/AGYLINK-6/build-check.txt:1-93 (GitHub Actions run 50716142814 on 07820f54e59556c9a56dd017e246d19cff376b77)"
    },
    {
      "clause": "Reviews: api-specialist-review.md APPROVED and ui-specialist-review.md = N/A - Non-UI Ticket.",
      "status": "PASS",
      "evidence": "docs/qa/AGYLINK-6/api-specialist-review.md:1-18, docs/qa/AGYLINK-6/ui-specialist-review.md:1"
    },
    {
      "clause": "Proof Packet: All 7 standard artifacts in docs/qa/AGYLINK-6/ exist, match HEAD, and are recorded in changed-files-manifest.txt.",
      "status": "PASS",
      "evidence": "docs/qa/AGYLINK-6/changed-files-manifest.txt:1-6, docs/qa/AGYLINK-6/git-diff.patch:1-2591, docs/qa/AGYLINK-6/message-to-reality-checker.md:1-15"
    }
  ],
  "adversarial_checks": [
    {
      "probe": "Git config.c single-line '[section] key = value', comment trailing '\\', CRLF line continuations, forbidden sections/keys (worktree, program, smudge, fsmonitor, command, external, helper, pager), and benign developer configs (gpgsign, branch names, remote URLs).",
      "status": "PASS",
      "evidence": "src/mcp_agy_link/security/hook_guard.py:41-91,428-583; tests/unit/test_overlay_and_hook_guard.py:1019-1039,1147-1208"
    },
    {
      "probe": "Relative or drifted XDG_STATE_HOME co-protecting canonical ~/.local/state/mcp-agy-link alongside configured state_dir across URIs, env vars, ~user, shell globs, redirections, and Cwd/cd in both 'low' and 'yolo'.",
      "status": "PASS",
      "evidence": "src/mcp_agy_link/security/hook_guard.py:248-262,699-779; tests/unit/test_overlay_and_hook_guard.py:859-895,1085-1142,1210-1247"
    },
    {
      "probe": "In-workspace secret vaults (.password-store/x, meatloaf_key, CREDENTIALS.md, .git/config.worktree, .git/modules/*/config, .env.d/*) and symlink escapes to ~/.gemini/antigravity-oauth-token.",
      "status": "PASS",
      "evidence": "src/mcp_agy_link/security/hook_guard.py:407-425,942-983; tests/unit/test_overlay_and_hook_guard.py:211-289,918-978"
    },
    {
      "probe": "CWE-436 duplicate/case-colliding JSON keys on hook-guard stdin, multi-key tool/command parameter smuggling, cross-tool cmd injection, and parent-repo .git/config inheritance.",
      "status": "PASS",
      "evidence": "src/mcp_agy_link/cli.py:104-125; src/mcp_agy_link/security/hook_guard.py:367-381,586-598,853-875; tests/unit/test_overlay_and_hook_guard.py:745-779,1007-1016,1065-1083"
    },
    {
      "probe": "Live read-only git execution on 0o555 .git dir / 0o444 .git/index with GIT_OPTIONAL_LOCKS=0 (zero index.lock errors) and Zero-SIGKILL static/runtime compliance.",
      "status": "PASS",
      "evidence": "tests/unit/test_overlay_and_hook_guard.py:161-192; docs/qa/AGYLINK-6/build-check.txt:1-4"
    }
  ],
  "reason_markdown": "All Definition of Done criteria, prior Reality Checker findings (ADV-NEW-01..03), and adversarial boundary probes for AGYLINK-6 are verified directly in primary source code and unit tests at HEAD (950071b / code commit 07820f5) with 100.00% coverage on overlay.py and cli.py, 95.29% coverage on hook_guard.py, 0 warnings, and 6/6 green multi-arch CI jobs."
}
```
