# Reality Checker Audit Report - AGYLINK-4

- **Ticket:** `AGYLINK-4` (`[M1-01] Implement Default-Folder + STT Project Routing, Read-Only SQLite Catalog, and New-vs-Existing Chat Resolver`)
- **Repository HEAD Inspected:** `d2fc34a44fbf7f2b855dbc55fe16df15ab842ea0` (includes post-review hardening commit `42d82f4`)
- **Requirements Verified:** `REQ-02`, `REQ-03` ([03-architecture-and-implementation-plan.md](file:///home/adamoutler/gemini-agy-link/docs/03-architecture-and-implementation-plan.md#L16-L17))
- **Verdict:** `READY` (`decision: approve`)
- **Grade:** `A`

---

## 1. Primary Source & Proof Files Inspected (`cited_files`)

- [catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L1-L573)
- [__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/__init__.py#L1-L102)
- [GEMINI.md](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/GEMINI.md#L1-L25)
- [brain.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/brain.py#L1-L300)
- [config.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/config.py#L1-L113)
- [models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L1-L84)
- [state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L1-L480)
- [test_catalog_and_resolver.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_catalog_and_resolver.py#L1-L867)
- [conftest.py](file:///home/adamoutler/gemini-agy-link/tests/conftest.py#L1-L73)
- [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L1-L76)
- [03-architecture-and-implementation-plan.md](file:///home/adamoutler/gemini-agy-link/docs/03-architecture-and-implementation-plan.md#L1-L196)
- [git-diff.patch](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/git-diff.patch#L1-L1452)
- [unit-test-results.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/unit-test-results.txt#L1-L179)
- [build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/build-check.txt#L1-L99)
- [api-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/api-specialist-review.md#L1-L21)
- [ui-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/ui-specialist-review.md#L1)
- [message-to-reality-checker.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/message-to-reality-checker.md#L1-L22)
- [changed-files-manifest.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/changed-files-manifest.txt#L1-L6)

---

## 2. Scoped Definition of Done Verification (`dod_checks`)

1. **Implementation & Exports (`PASS`):**
   - [catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L175-L573) (and package re-export in [__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/__init__.py#L6-L22)) exports `discover_projects`, `resolve_workspace`, `open_readonly_summary_db`, `list_conversations`, and `resolve_conversation`.
   - **Default-folder & STT project routing (`REQ-02`):**
     - `resolve_workspace` ([catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L236-L285)) returns `config.default_dir` directly when `project is None or not project.strip()` (L242-L243).
     - `discover_projects` ([catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L175-L233)) reads `~/.gemini/config/projects/*.json` via `_read_json_nofollow` (`os.O_RDONLY | os.O_NOFOLLOW | O_NONBLOCK`, `stat.S_ISREG`, 256 KiB cap at L132-L150), extracts both direct `folderUri` and nested `gitFolder.folderUri` via `_extract_folder_uris` (L153-L172), skips placeholder JSONs without a valid `file://` `folderUri`, and scans `<default_dir>/active-projects/*` (skipping symlinks and non-directories at L219-L220).
     - Normalizes hyphens, underscores, spaces, and case (`_SEP_RE` at L31, L113-L114), matches `name` and `project_id`, falls back to `difflib.get_close_matches(..., n=5, cutoff=0.82)` (L270-L275), and fails closed via `AmbiguousProjectError` or `UnknownProjectError`.
   - **Read-only SQLite summary DB & dual-home catalog (`REQ-03`):**
     - `open_readonly_summary_db` ([catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L288-L304)) rejects symlinks via `os.lstat` + `stat.S_ISLNK`, opens strictly with `file:{urllib.parse.quote(str(db_path))}?mode=ro` (`uri=True`, never `immutable=1`), and executes `PRAGMA busy_timeout = 3000;`, `PRAGMA query_only = ON;`, and `PRAGMA trusted_schema = OFF;` (closing the connection cleanly if any PRAGMA fails).
     - `_query_db_conversations` ([catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L352-L383)) checks `PRAGMA table_info(conversation_summaries)` to select static SQL `_SELECT_SUMMARIES_WITH_KILLED_SQL` (`1.6.1+`) or `_SELECT_SUMMARIES_NO_KILLED_SQL` (`1.5.30`), filtering top-level rows via `COALESCE(parent_conversation_id, '') = '' AND COALESCE(nesting_depth, 0) = 0`.
     - `list_conversations` ([catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L386-L448)) deduplicates across CLI and Desktop DBs by `conversation_id` (`MAX(last_modified_time)` at L407-L411), overlays `StateDB` active turns via `state_db.get_runner_telemetry()`, and exposes canonical formatting via `ConversationSummary.to_ref().format_canonical()`.
   - **Deterministic New-vs-Existing conversation resolver (`REQ-02`, `REQ-03`):**
     - `resolve_conversation` ([catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L477-L573)) returns `NewConversationTarget` whenever `default_to_new=True` and `query` is `None`, empty/whitespace, or `"new"` (case-insensitive, L496-L499).
     - Resolves existing conversations in strict precedence: (1) `"latest"` (L524-L527), (2) full 36-char UUID or canonical `"... (UUID: <uuid>)"` enforcing `ProjectConversationMismatchError` on explicit project mismatch (L529-L541), (3) 8+ char hex/hyphenated UUID prefix (L543-L549), (4) exact case-insensitive title (L552-L558), (5) case-insensitive substring (L560-L566) and multi-word token match (L568-L571), failing closed via `AmbiguousConversationError` with the top 3 canonical `"<Title>" (UUID: <uuid>)` candidates.

2. **Unit Tests & Coverage (`PASS`):**
   - [test_catalog_and_resolver.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_catalog_and_resolver.py#L118-L867) exercises real SQLite WAL databases, concurrent WAL writer locks, `1.5.30` and `1.6.1` schemas, symlink rejection, remote `file://host/path` rejection, `>256 KiB` JSON rejection, and full resolver precedence.
   - [unit-test-results.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/unit-test-results.txt#L151-L179) records `uv run pytest -W error -v --cov=src/mcp_agy_link --cov=scripts --cov-report=term-missing` passing `133 passed in 3.34s` (`0` failures, `0` warnings, `EXIT_CODE=0`), with `src/mcp_agy_link/agy/catalog.py` at `95%` branch+statement coverage (`312` statements, `142` branches; aggregate `96.75%`).

3. **Build, Static Analysis, Packaging & CI (`PASS`):**
   - [build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/build-check.txt#L1-L99) confirms `EXIT_CODE=0` across `check_no_sigkill.py`, `ruff check src tests scripts`, `ruff format --check src tests scripts`, `mypy --strict src tests scripts`, `uv build --wheel`, isolated `--no-build` wheel install + `check_licenses.py`, and GitHub Actions run `50701837677` (`6/6` matrix jobs passing across `ubuntu-latest` and `ubuntu-24.04-arm` on Python `3.11`, `3.12`, `3.13`).

4. **Specialist Reviews (`PASS`):**
   - [api-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/api-specialist-review.md#L1-L21) is `APPROVED` with accurate line-level citations matching `HEAD`.
   - [ui-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/ui-specialist-review.md#L1) is literal `N/A - Non-UI Ticket`.

5. **Forensic Proof Packet & Manifest (`PASS`):**
   - All 7 standard artifacts exist in `docs/qa/AGYLINK-4/`.
   - [git-diff.patch](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/git-diff.patch#L1-L1452) matches [catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py) (573 lines) and [test_catalog_and_resolver.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_catalog_and_resolver.py) (867 lines) at `HEAD` line-for-line.
   - [changed-files-manifest.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-4/changed-files-manifest.txt#L1-L6) lists SHA-256 digests for all 6 sibling artifacts in standard `sha256sum -c` format.

---

## 3. Adversarial & Security Checks (`adversarial_checks`)

- **SQLite URI Parameter Injection:** `open_readonly_summary_db` quotes `str(db_path)` with `urllib.parse.quote` (default `safe='/'`), neutralizing `?` (`%3F`) and `#` (`%23`) in directory names so `?mode=ro` cannot be overridden.
- **Zero Dynamic SQL Interpolation:** `_query_db_conversations` selects between two module-level static SQL constants (`_SELECT_SUMMARIES_WITH_KILLED_SQL` and `_SELECT_SUMMARIES_NO_KILLED_SQL`) after checking `PRAGMA table_info`.
- **Symlink, Oversize & Remote URI Guards:** `_read_json_nofollow` enforces `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, and a 256 KiB cap; `active-projects/*` rejects symlinks; `_uri_to_path` rejects non-`file:` schemes and remote `file://host/...` netlocs.
- **Fail-Closed Fuzzy Matching:** `resolve_workspace` collects all `difflib` keys meeting `cutoff=0.82` (`n=5`) rather than taking index `0`, raising `AmbiguousProjectError` whenever two close project names compete (verified in `test_discover_projects_edge_cases_and_fuzzy_ambiguity`).
- **Hex-Word Title Fallthrough:** In `resolve_conversation`, an 8+ char string matching `_HEX_PREFIX_RE` (e.g. a title like `"feedback-cafe"`) with `0` UUID prefix hits falls through cleanly to title/substring/token matching rather than raising a premature error.
- **No Mock-Masking:** All 7 tests run against real filesystem symlinks, real SQLite WAL connections, and real `StateDB` instances (with only a 10-line monkeypatch testing connection teardown on `PRAGMA` failure at L862-L867).

---

## 4. Non-Blocking Observations for Downstream Milestones

1. **Per-UUID Queued Job Overlay (`AGYLINK-7` integration note):** `list_conversations` currently overlays `RUNNING` job status from `StateDB.get_runner_telemetry().active_turns` (since `StateDB.get_runner_telemetry()` returns aggregate `queued_count` rather than per-UUID queued refs). When `when_quota_ready` scheduler wiring lands in `AGYLINK-7`, consider exposing per-UUID `QUEUED` refs on `RunnerTelemetry` if `list_conversations` needs to distinguish `QUEUED` vs `RUNNING` per thread.
2. **Regular-File Check on `open_readonly_summary_db`:** `os.lstat(db_path)` rejects symlinks (`stat.S_ISLNK`); adding `not stat.S_ISREG(st.st_mode)` would additionally guard against a local named pipe (FIFO) placed at `conversation_summaries.db`.

---

**Final Determination:** `READY` | **Grade:** `A`
