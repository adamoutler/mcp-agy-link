# Reality Checker Forensic QA Audit Report - `AGYLINK-1`

- **Ticket:** `AGYLINK-1` - `[M0-01] Bootstrap Pure-Python uvx Package, Strict CI/License Gates, XDG Config, and SQLite 0600 State Store`
- **Audited Commit (`HEAD` / `main` / `origin/main`):** `eb12d7762c63e7ac3d50dfbe618de9be1dd29ccf` (Revision Cycle 3: `e500a87` -> `2f0624c` -> `211e0e7` / `eb12d77`)
- **Public Multi-Arch CI Run:** GitHub Actions Run `50704684362` (`6/6` passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **Verdict:** `READY` (`decision: "approve"`)
- **Grade:** `A`

---

## 1. Primary Source, Test, CI, and Proof Files Inspected (`cited_files`)

Every file listed below was directly read and cross-examined in full during this clean-room audit:

### Primary Production, Build & Gate Sources
1. [LICENSE](file:///home/adamoutler/gemini-agy-link/LICENSE#L1-L21)
2. [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L1-L76)
3. [uv.lock](file:///home/adamoutler/gemini-agy-link/uv.lock#L1-L942)
4. [.github/workflows/ci.yml](file:///home/adamoutler/gemini-agy-link/.github/workflows/ci.yml#L1-L67)
5. [scripts/check_licenses.py](file:///home/adamoutler/gemini-agy-link/scripts/check_licenses.py#L1-L224)
6. [scripts/check_no_sigkill.py](file:///home/adamoutler/gemini-agy-link/scripts/check_no_sigkill.py#L1-L206)
7. [src/mcp_agy_link/GEMINI.md](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/GEMINI.md#L1-L15)
8. [src/mcp_agy_link/__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/__init__.py#L1-L5)
9. [src/mcp_agy_link/__main__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/__main__.py#L1-L10)
10. [src/mcp_agy_link/cli.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/cli.py#L1-L124)
11. [src/mcp_agy_link/config.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/config.py#L1-L113)
12. [src/mcp_agy_link/models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L1-L84)
13. [src/mcp_agy_link/store/GEMINI.md](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/GEMINI.md#L1-L18)
14. [src/mcp_agy_link/store/__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/__init__.py#L1-L5)
15. [src/mcp_agy_link/store/state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L1-L516)
16. [src/mcp_agy_link/agy/proc_safety.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/proc_safety.py#L1-L96)
17. [README.md](file:///home/adamoutler/gemini-agy-link/README.md#L1-L40)
18. [docs/03-architecture-and-implementation-plan.md](file:///home/adamoutler/gemini-agy-link/docs/03-architecture-and-implementation-plan.md#L1-L196)

### Primary Test Files
19. [tests/conftest.py](file:///home/adamoutler/gemini-agy-link/tests/conftest.py#L1-L73)
20. [tests/unit/test_config_and_models.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_config_and_models.py#L1-L223)
21. [tests/unit/test_state_db.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_state_db.py#L1-L315)
22. [tests/unit/test_check_licenses.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_check_licenses.py#L1-L131)
23. [tests/unit/test_no_sigkill_gate.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_no_sigkill_gate.py#L1-L116)

### Forensic Proof Packet (`docs/qa/AGYLINK-1/`) & Git Ref Metadata
24. [docs/qa/AGYLINK-1/changed-files-manifest.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/changed-files-manifest.txt#L1-L6)
25. [docs/qa/AGYLINK-1/git-diff.patch](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/git-diff.patch#L1-L3404)
26. [docs/qa/AGYLINK-1/unit-test-results.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/unit-test-results.txt#L1-L186)
27. [docs/qa/AGYLINK-1/build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/build-check.txt#L1-L99)
28. [docs/qa/AGYLINK-1/api-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/api-specialist-review.md#L1-L23)
29. [docs/qa/AGYLINK-1/ui-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/ui-specialist-review.md#L1)
30. [docs/qa/AGYLINK-1/message-to-reality-checker.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/message-to-reality-checker.md#L1-L19)

---

## 2. Scoped Definition of Done Verification (`dod_checks`)

| # | Scoped DoD Clause | Status | Primary Source & Test Proof (`file:line`) |
| :- | :--- | :---: | :--- |
| 1 | **Implementation:** All target files exist and export `AppConfig`, `ConversationRef`, `provisional_slug`, `Pathway`, `JobRecord`, `ClientAuthContext`, `RunnerTelemetry`, `StateDB`, `cli:main`, `check_no_sigkill`, and `conftest.py`. | **PASS** | All 15 scoped target files + [src/mcp_agy_link/GEMINI.md](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/GEMINI.md#L1-L15) exist at `HEAD` (`eb12d77`). Verified exports: `AppConfig` ([config.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/config.py#L24-L113)), `Pathway` ([models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L11)), `JobStatus` ([models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L17-L24)), `ConversationRef` ([models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L28-L36)), `provisional_slug` ([models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L39-L51)), `JobRecord` ([models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L55-L66)), `ClientAuthContext` ([models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L70-L75)), `RunnerTelemetry` ([models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L79-L84)), `StateDB` ([store/__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/__init__.py#L3-L5), [state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L82-L516)), `cli:main` ([cli.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/cli.py#L87-L124), [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L23-L24)), `python3 -P -s -m mcp_agy_link` ([__main__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/__main__.py#L1-L10)), `check_no_sigkill` ([scripts/check_no_sigkill.py](file:///home/adamoutler/gemini-agy-link/scripts/check_no_sigkill.py#L132-L202)), and session signal firewall ([tests/conftest.py](file:///home/adamoutler/gemini-agy-link/tests/conftest.py#L62-L73)). |
| 2 | **Unit Tests:** All unit test files pass (`0` failures / `0` warnings, `>=95%` touched-module coverage on every individual module). | **PASS** | Verified across all 4 required test suites ([test_config_and_models.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_config_and_models.py#L1-L223), [test_state_db.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_state_db.py#L1-L315), [test_check_licenses.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_check_licenses.py#L1-L131), [test_no_sigkill_gate.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_no_sigkill_gate.py#L1-L116)) and recorded in [unit-test-results.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/unit-test-results.txt#L155-L186): `140 passed in 6.99s` under `pytest -W error` (`0` failures, `0` warnings) with branch coverage enabled (`branch = true`, `fail_under = 95`). Individual `AGYLINK-1` module coverage: `scripts/check_licenses.py` (`96%`), `scripts/check_no_sigkill.py` (`96%`), `src/mcp_agy_link/__init__.py` (`100%`), `src/mcp_agy_link/__main__.py` (`100%`), `src/mcp_agy_link/cli.py` (`100%`), `src/mcp_agy_link/config.py` (`100%`), `src/mcp_agy_link/models.py` (`100%`), `src/mcp_agy_link/store/__init__.py` (`100%`), `src/mcp_agy_link/store/state_db.py` (`95%`); repo total `96.47%`. |
| 3 | **Build/Lint:** `uv run python scripts/check_no_sigkill.py && uv run ruff check src tests scripts && uv run ruff format --check src tests scripts && uv run mypy --strict src tests scripts && uv build --wheel` exits `0` and produces a `py3-none-any.whl` artifact. | **PASS** | Verified in [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L1-L76), [.github/workflows/ci.yml](file:///home/adamoutler/gemini-agy-link/.github/workflows/ci.yml#L12-L67), and [build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/build-check.txt#L1-L99): `check_no_sigkill.py` (`0` violations, `EXIT_CODE=0`), `ruff check` (`EXIT_CODE=0`), `ruff format --check` (`EXIT_CODE=0`), `mypy --strict` (`0` issues in 41 files, `EXIT_CODE=0`), `uv build --wheel` produces `dist/mcp_agy_link-0.1.0-py3-none-any.whl` (`EXIT_CODE=0`), `--no-build` isolated venv install + `mcp-agy-link --version` + `python -P -s -m mcp_agy_link --version` + `scripts/check_licenses.py` (`EXIT_CODE=0`), and public GitHub Actions run `50704684362` passes `6/6` matrix jobs (`ubuntu-latest` + `ubuntu-24.04-arm`, Python `3.11`/`3.12`/`3.13`). |
| 4 | **Reviews:** `api-specialist-review.md` `APPROVED` (`ui-specialist-review.md` = `N/A - Non-UI Ticket`). | **PASS** | Cross-validated [api-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/api-specialist-review.md#L1-L23) (`Verdict: APPROVED`, commit `eb12d77` — every line citation verified against actual `HEAD` files) and [ui-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/ui-specialist-review.md#L1) (exact literal `N/A - Non-UI Ticket`). |
| 5 | **Proof Packet:** All 7 artifacts in `docs/qa/AGYLINK-1/` pass `sha256sum -c changed-files-manifest.txt`. | **PASS** | Verified all 7 proof packet files exist in `/home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/`: [changed-files-manifest.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/changed-files-manifest.txt#L1-L6) contains valid 64-hex SHA-256 digests in standard `sha256sum -c` two-space format for all 6 sibling proof files (`api-specialist-review.md`, `build-check.txt`, `git-diff.patch`, `message-to-reality-checker.md`, `ui-specialist-review.md`, `unit-test-results.txt`), and [git-diff.patch](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/git-diff.patch#L1-L3404) matches the exact line-for-line contents of all 20 `AGYLINK-1` implementation, lock, workflow, manifest, and test files at `HEAD`. |

---

## 3. Adversarial & Security Checks (`adversarial_checks`)

1. **4-Layer Permanent No-`SIGKILL` / No-`killpg` Firewall & Anti-`MagicMock().pid == 1` Guard (`PASS`):**
   - **Static Layer 1 (Ruff `TID251`):** [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L42-L50) bans `os.killpg`, `os.kill`, `posix.killpg`, `posix.kill`, and `signal.SIGKILL`.
   - **Static Layer 2 (Stdlib AST Gate):** [scripts/check_no_sigkill.py](file:///home/adamoutler/gemini-agy-link/scripts/check_no_sigkill.py#L42-L130) rejects `from ... import SIGKILL|killpg|kill`, `*.SIGKILL`, `*.killpg`, `os|posix|signal|libc.kill`, any `.kill()` method call, `getattr(..., 'SIGKILL'|'killpg'|'kill')`, `send_signal(9)`, syntax errors (fail-closed at L136-L139), and `patch('...Popen')` / `create_subprocess_*` without `side_effect` (preventing mocked `Popen` instances where `int(MagicMock().pid) == 1` could target `init`/PID 1). Exempts solely `tests/conftest.py` (L26).
   - **Runtime Layer 3 (`pytest` `autouse=True` Firewall):** [tests/conftest.py](file:///home/adamoutler/gemini-agy-link/tests/conftest.py#L28-L73) monkeypatches `os.killpg`, `subprocess.Popen.kill`, and `asyncio.subprocess.Process.kill` to unconditionally raise `RuntimeError`, while `_make_guarded_os_kill` inspects `sys._getframe(1)` to allow ONLY CPython stdlib `subprocess.py`/`base_subprocess.py:send_signal` delivering `signal.SIGTERM` (`15`) to a real `int` (non-`bool`) child `pid > 1` (`!= getpid()`, `!= getppid()`), raising `RuntimeError` on any direct `os.kill`, `SIGKILL`, or `pid <= 1`. Proven in [test_no_sigkill_gate.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_no_sigkill_gate.py#L16-L66).

2. **`StateDB` Filesystem Symlink, FIFO DoS, `umask(0o022)` WAL Sidecar, & Single-Open `.hmac_key` Hardening (`PASS`):**
   - **Parent Directory (`0o700` & Symlink Rejection):** `_ensure_secure_parent` ([state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L114-L124)) inspects `os.lstat(parent)` and rejects symlinked or non-directory parents (`PermissionError`) before enforcing `0o700`.
   - **Pre-Open `S_ISREG` + Kernel `O_NOFOLLOW | O_CLOEXEC` + `fchmod(0o600)`:** `_open_secure_regular_fd` ([state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L126-L150)) checks `os.lstat` before `os.open` so pre-planted named pipes (`FIFO`s) fail closed immediately without blocking on `open(2)`, opens with `O_CREAT | O_RDWR | O_NOFOLLOW | _O_CLOEXEC`, re-verifies `stat.S_ISREG(os.fstat(fd).st_mode)`, and forces `os.fchmod(fd, 0o600)` on both creation and reopen.
   - **Single-FD CSPRNG `.hmac_key`:** `_load_or_create_hmac_key` ([state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L157-L170)) reads or writes+`fsync`s 32 bytes from `secrets.token_bytes(32)` through a single `_open_secure_regular_fd` descriptor (zero two-open TOCTOU window) and rejects empty explicit keys (`ValueError`).
   - **WAL/SHM Sidecar Hardening:** `_secure_wal_sidecars` ([state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L173-L197)) validates `-wal` and `-shm` against symlinks/FIFOs and enforces `0o600` before `sqlite3.connect` and around every `_commit_locked()`. Proven under `os.umask(0o022)` reopen-write and pre-planted symlink/FIFO `-wal` attacks in [test_state_db.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_state_db.py#L282-L315).

3. **`StateDB` Thread Concurrency (`RLock`), Parameterized SQLi Immunity, & Digest-Only Secrets (`PASS`):**
   - Verified every one of the 15 CRUD/telemetry methods plus `close()` in [state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L199-L516) serializes access to `self._conn` (`check_same_thread=False`) under `with self._lock:` (`threading.RLock()`), exercised concurrently by `ThreadPoolExecutor(max_workers=8)` across 24 worker tasks in [test_state_db.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_state_db.py#L237-L280).
   - Verified `PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 3000; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;` ([state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L99-L103)).
   - Verified 100% `?`-parameterized SQL across all tables (`jobs`, `queued_turns`, `oauth_clients`, `oauth_tokens`, `pairing_sessions`), raw DB byte scan confirming zero plaintext tokens/codes on disk ([test_state_db.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_state_db.py#L207-L209)), and constant-time `hmac.compare_digest` + single-consumption enforcement in `consume_pairing_session` ([state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L441-L475)).

4. **Supply-Chain `--no-build` Wheel & Strict SPDX Boolean License Parser (`PASS`):**
   - [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L15-L21) and [uv.lock](file:///home/adamoutler/gemini-agy-link/uv.lock#L933-L942) pin plain `uvicorn` (`click` + `h11` only, zero `[standard]` C/Rust sdist extras) and `requires-python = ">=3.11,<3.14"`, enabling 3ms `--no-build` wheel installation in isolated venvs ([build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-1/build-check.txt#L25-L55)).
   - [scripts/check_licenses.py](file:///home/adamoutler/gemini-agy-link/scripts/check_licenses.py#L47-L99) implements a full recursive-descent boolean SPDX parser (`OR` / `AND` / parentheses) that rejects `MIT AND GPL-3.0-only`, `(MIT OR GPL-3.0-only) AND GPL-2.0-only`, `BSD-4-Clause`, mixed permissive+copyleft classifiers, `UNKNOWN` metadata, and missing root distribution metadata while traversing extra-gated runtime transitive dependencies (`pyjwt[crypto]` -> `cryptography` -> `cffi` -> `pycparser`).

5. **XDG Base Directory v0.8 Spec Compliance, Bounds Clamping, & Canonical Slug Fallback (`PASS`):**
   - [config.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/config.py#L64-L79) rejects relative `XDG_STATE_HOME` / `XDG_CACHE_HOME` values (`Path(...).is_absolute()`), falling back to `~/.local/state/mcp-agy-link` and `~/.cache/mcp-agy-link/acp-logs`, validates `default_dir` exists and is a directory (`ValueError`), defaults `allow_yolo=True` with `--no-yolo` / `MCP_AGY_NO_YOLO` opt-out, and clamps `wait_seconds` into `[0, 15]` in both `from_env` and `__post_init__`.
   - [models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L28-L51) formats `ConversationRef.format_canonical()` as `'"<title>" (UUID: <uuid>)'` and ensures `provisional_slug()` strips control/punctuation noise, never returns `"Untitled"` (case-insensitive check -> `"New Antigravity Chat"`), selects up to 6 alphanumeric words, and caps length at 80 characters.

---

## 4. Non-Blocking Operational Notes

1. **Proof Packet Git Commit Sync Before Remote Transition Gate:** `HEAD` (`eb12d77`) contains all production, CI, lockfile, and unit test changes and passed GitHub Actions run `50704684362`. Because `docs/qa/AGYLINK-1/build-check.txt`, `api-specialist-review.md`, `message-to-reality-checker.md`, and `changed-files-manifest.txt` incorporate the post-push run `50704684362` telemetry for `eb12d77`, ensure any unstaged updates under `docs/qa/AGYLINK-1/` are committed and pushed if a remote `👍kanban` git-tree transition gate inspects `origin/main` directly.
2. **Dash Repo Registration:** Querying `dash.get_status(repo="adamoutler/mcp-agy-link")` confirmed `adamoutler/mcp-agy-link` is not yet registered in Dash's tracked-repo list (GitHub Actions verification is captured directly via `gh run view 50704684362` in `build-check.txt`).

---

## 5. Structured Gate Verdict (`kb-transition-verdict/v1`)

```json
{
  "schema": "kb-transition-verdict/v1",
  "ticket_id": "AGYLINK-1",
  "commit_sha": "eb12d7762c63e7ac3d50dfbe618de9be1dd29ccf",
  "decision": "approve",
  "verdict": "READY",
  "grade": "A"
}
```
