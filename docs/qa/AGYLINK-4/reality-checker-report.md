# Integration Agent Reality-Based Report

## Reality Check Validation

**Ticket Audited**: `AGYLINK-4` (`[M1-01] Implement Default-Folder + STT Project Routing, Read-Only SQLite Catalog, and New-vs-Existing Chat Resolver`)
**Repository & Branch Inspected**: `/home/adamoutler/gemini-agy-link` (`HEAD` on `main` = `3b25210075d2962891afedc775dfc6207b164f0b`, containing `AGYLINK-4` implementation commit `8fad877`, revision/hardening commit `42d82f4`, and proof packet commit `6cf0467`)
**Read-Only Audit Operations Executed**:
- Fetched live Kanban ticket `AGYLINK-4` (`lod="full"`) via `kanban.read_ticket`.
- Checked `.git/HEAD`, `.git/refs/heads/main`, and `.git/logs/HEAD` directly via `read_file` (queried `dash.get_status` as well; repo is hosted on GitHub Actions rather than registered in Dash).
- Inspected primary production source and unit test files at `HEAD`: `src/mcp_agy_link/agy/catalog.py`, `src/mcp_agy_link/agy/__init__.py`, `src/mcp_agy_link/agy/GEMINI.md`, `src/mcp_agy_link/agy/brain.py`, `src/mcp_agy_link/config.py`, `src/mcp_agy_link/models.py`, `src/mcp_agy_link/store/state_db.py`, `tests/unit/test_catalog_and_resolver.py`, `tests/conftest.py`, `pyproject.toml`, and `docs/03-architecture-and-implementation-plan.md`.
- Cross-checked all committed `docs/qa/AGYLINK-4/` proof artifacts against primary source at `HEAD`.

**QA Cross-Validation**:
- Every line number and behavioral claim in `api-specialist-review.md` and `message-to-reality-checker.md` was verified line-for-line against `catalog.py` and `test_catalog_and_resolver.py` at `HEAD`.
- `git-diff.patch` matches `src/mcp_agy_link/agy/catalog.py` (573 lines) and `tests/unit/test_catalog_and_resolver.py` (867 lines) at `HEAD` without drift.
- Git reflog history confirms `AGYLINK-4` underwent a dedicated hardening revision cycle (`42d82f4: fix(AGYLINK-4): harden catalog.py and tests per reality-checker feedback`).

---

## Complete System Evidence

**Visual Documentation**:
- `N/A - Non-UI Ticket` (`ui-specialist-review.md`). `AGYLINK-4` is pure backend Python discovery, read-only SQLite catalog querying, and deterministic target resolution (`REQ-02`, `REQ-03`).

**What System Actually Delivers**:
1. **Default-Folder & STT-Tolerant Project Discovery (`REQ-02`)**:
   - `resolve_workspace` (`catalog.py:236-285`) returns `config.default_dir` directly whenever `project is None or not project.strip()`.
   - `discover_projects` (`catalog.py:175-233`) reads `~/.gemini/config/projects/*.json` via `_read_json_nofollow` (`catalog.py:132-150`) using `os.O_RDONLY | os.O_NOFOLLOW | O_NONBLOCK`, `stat.S_ISREG(st.st_mode)`, and a strict `256 KiB` size cap (`_MAX_PROJECT_JSON_BYTES`).
   - `_extract_folder_uris` (`catalog.py:153-172`) extracts both flat `res.get("folderUri")` and nested `res.get("gitFolder", {}).get("folderUri")` entries, skipping synthetic placeholder JSONs without a local `file://` URI (`default-cli-project.json`, `outside-of-project.json`) and rejecting remote `file://remote-host/...` or `https://...` URIs via `_uri_to_path` (`catalog.py:119-129`).
   - Scans `<default_dir>/active-projects/*` (`L214-L231`), explicitly skipping symlinks (`child.is_symlink()`) and non-directories (`not child.is_dir()`), and deduplicating resolved `Path` objects across both sources.
   - Normalizes hyphens, underscores, whitespace, and case via `_SEP_RE` (`r"[-_\s]+"` -> `" "`), performs exact normalized matching against both `p.name` and `p.project_id`, falls back to `difflib.get_close_matches(..., n=5, cutoff=0.82)`, and fails closed via `AmbiguousProjectError` or `UnknownProjectError`.
2. **Dual-Home Read-Only SQLite Summary Catalog (`REQ-03`)**:
   - `open_readonly_summary_db` (`catalog.py:288-304`) rejects symlinks via `os.lstat` + `stat.S_ISLNK`, constructs `file:{urllib.parse.quote(str(db_path))}?mode=ro` (`uri=True`, zero `immutable=1` so concurrent WAL commits remain visible), executes `PRAGMA busy_timeout = 3000;`, `PRAGMA query_only = ON;`, and `PRAGMA trusted_schema = OFF;`, and closes `conn` cleanly on exception.
   - `_query_db_conversations` (`catalog.py:352-383`) inspects `PRAGMA table_info(conversation_summaries)` and selects between static SQL constants `_SELECT_SUMMARIES_WITH_KILLED_SQL` (`agy 1.6.1+` with `COALESCE(killed, 0) = 0`) and `_SELECT_SUMMARIES_NO_KILLED_SQL` (`agy 1.5.30` without `killed`), enforcing `COALESCE(parent_conversation_id, '') = '' AND COALESCE(nesting_depth, 0) = 0`.
   - `list_conversations` (`catalog.py:386-448`) merges `~/.gemini/antigravity-cli/conversation_summaries.db` and `~/.gemini/antigravity/conversation_summaries.db`, deduplicates by `conversation_id` picking the newer `last_modified_time`, scopes by resolved workspace URI when `project` is specified, overlays `StateDB.get_runner_telemetry().active_turns` (`RUNNING` job state), sorts descending by `last_modified_time`, and exposes canonical formatting via `ConversationSummary.to_ref().format_canonical()` (`"<Title>" (UUID: <uuid>)`).
3. **Deterministic Shared New-vs-Existing Conversation Resolver (`REQ-02`, `REQ-03`)**:
   - `resolve_conversation` (`catalog.py:477-573`):
     - When `default_to_new=True` and `query` is `None`, `""`/whitespace, or `"new"` (case-insensitive), always returns `NewConversationTarget`.
     - When `default_to_new=False` and `query` is empty/whitespace, fails closed with `ConversationNotFoundError`.
     - Resolves existing conversations in strict 5-tier precedence: (1) `"latest"`, (2) exact 36-char UUID or canonical `"... (UUID: <uuid>)"` raising `ProjectConversationMismatchError` on workspace mismatch, (3) 8+ character hex/hyphenated UUID prefix failing closed on ambiguity, (4) exact case-insensitive human title match failing closed on ambiguity, (5) case-insensitive title substring match followed by multi-word token match failing closed with top 3 canonical candidates.

---

## Integration Testing Results

**End-to-End Integration with Sibling Modules**: **PASS**
- Re-exported cleanly from `src/mcp_agy_link/agy/__init__.py` and documented in `src/mcp_agy_link/agy/GEMINI.md`.
- Actively consumed by sibling `AGYLINK-5` module `brain.py` (`CatalogError`, `_normalize_name`, `_parse_workspace_uris`, `_uri_to_path`, `open_readonly_summary_db`, `resolve_workspace`), confirming zero interface mismatch across M1 components.

**Unit Test & Coverage Validation**: **PASS**
- `test_catalog_and_resolver.py` executes 7 comprehensive multi-assertion tests against real filesystem symlinks, real SQLite WAL databases with concurrent `BEGIN IMMEDIATE` writers, `1.5.30` and `1.6.1` schemas, and real `StateDB` instances under the `tests/conftest.py` No-`SIGKILL` runtime firewall.
- `unit-test-results.txt` proves `0` failures, `0` warnings (`-W error`), and **`95.15%` combined statement+branch coverage** on `src/mcp_agy_link/agy/catalog.py` (`>= 95.0%` threshold satisfied; repo aggregate `96.33%` across `140 passed`).

**Static Analysis, Packaging & Public Multi-Arch CI Validation**: **PASS**
- `build-check.txt` confirms `EXIT_CODE=0` across `check_no_sigkill.py`, `ruff check`, `ruff format --check`, `mypy --strict`, `uv build --wheel`, isolated `--no-build` wheel install + `check_licenses.py`, and public GitHub Actions 6-job matrix (`ubuntu-latest` + `ubuntu-24.04-arm` across Python `3.11`, `3.12`, `3.13`, runs `50701837677` and `50716142814`).

**Specification Compliance**: **PASS**
- Every clause of `AGYLINK-4` Scoped Technical Actions (1-4), Mandatory Feature Unit Tests (Positive, Negative/Security, Boundary at `>=95%` coverage), Scoped Definition of Done (5 checkboxes), and Forensic Verification Proof (7 artifacts in `docs/qa/AGYLINK-4/`) is implemented and verified in primary source.

---

## Comprehensive Issue Assessment

**Critical Issues**: None (`0`).
**Medium Issues**: None (`0`).
**Minor / Non-Blocking Downstream Observations**:
1. **Queued-Turn Per-UUID Status Overlay (`AGYLINK-7` integration note)**: `StateDB.get_runner_telemetry()` exposes per-UUID `active_turns` (`status = 'RUNNING'`) and an integer `queued_count` (`status = 'QUEUED'`), so `list_conversations` overlays `active_job_status = "RUNNING"` for active turns.
2. **FIFO Guard Parity on `open_readonly_summary_db`**: `open_readonly_summary_db` rejects symlinks via `stat.S_ISLNK(st.st_mode)`.

---

## Realistic Quality Certification

- **Overall Quality Rating**: **A**
- **Design Implementation Level**: **Excellent**
- **System Completeness**: **100%** of `AGYLINK-4` Scoped Definition of Done (`REQ-02`, `REQ-03`)
- **Production Readiness**: **READY** (`decision: approve`)

---

## Structured Gate Verdict (`kb-transition-verdict/v1`)

```json
{
  "schema": "kb-transition-verdict/v1",
  "ticket": "AGYLINK-4",
  "head_sha": "3b25210075d2962891afedc775dfc6207b164f0b",
  "decision": "approve",
  "status": "READY",
  "grade": "A",
  "cited_files": [
    "src/mcp_agy_link/agy/catalog.py",
    "src/mcp_agy_link/agy/__init__.py",
    "src/mcp_agy_link/agy/GEMINI.md",
    "src/mcp_agy_link/agy/brain.py",
    "src/mcp_agy_link/config.py",
    "src/mcp_agy_link/models.py",
    "src/mcp_agy_link/store/state_db.py",
    "tests/unit/test_catalog_and_resolver.py",
    "tests/conftest.py",
    "pyproject.toml",
    "docs/03-architecture-and-implementation-plan.md",
    "docs/qa/AGYLINK-4/changed-files-manifest.txt",
    "docs/qa/AGYLINK-4/git-diff.patch",
    "docs/qa/AGYLINK-4/unit-test-results.txt",
    "docs/qa/AGYLINK-4/build-check.txt",
    "docs/qa/AGYLINK-4/api-specialist-review.md",
    "docs/qa/AGYLINK-4/ui-specialist-review.md",
    "docs/qa/AGYLINK-4/message-to-reality-checker.md"
  ],
  "dod_checks": [
    {
      "clause": "Implementation: src/mcp_agy_link/agy/catalog.py exists and exports discover_projects, resolve_workspace, open_readonly_summary_db, list_conversations, and resolve_conversation.",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/catalog.py:175-573 defines all 5 functions and domain target/error types; src/mcp_agy_link/agy/__init__.py:6-21,58-90 re-exports them."
    },
    {
      "clause": "Default-Folder + STT Project Routing (REQ-02): project None/blank -> config.default_dir; projects/*.json (O_RDONLY|O_NOFOLLOW, flat folderUri + gitFolder.folderUri, skip synthetic placeholders) + active-projects/*; hyphen/underscore/space/case normalization + difflib cutoff=0.82 failing closed on ambiguity.",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/catalog.py:114-285 (_normalize_name, _uri_to_path, _read_json_nofollow, _extract_folder_uris, discover_projects, resolve_workspace)."
    },
    {
      "clause": "Dual-Home Read-Only SQLite Catalog (REQ-03): ?mode=ro without immutable=1, busy_timeout=3000, query_only=ON, trusted_schema=OFF; top-level non-killed filtering across 1.5.30 and 1.6.1; CLI/Desktop dedup by MAX(last_modified_time); StateDB active turn overlay; canonical '<Title>' (UUID: <uuid>) formatting.",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/catalog.py:80-95,288-448 (ConversationSummary.to_ref, open_readonly_summary_db, _query_db_conversations, list_conversations) + src/mcp_agy_link/models.py:28-37."
    },
    {
      "clause": "Deterministic New-vs-Existing Conversation Resolver (REQ-02, REQ-03): default_to_new=True + None/''/'new' -> NewConversationTarget; strict precedence (1) 'latest', (2) UUIDv4 / canonical '(UUID: ...)' with ProjectConversationMismatchError, (3) 8+ char hex prefix, (4) exact case-insensitive title, (5) substring & multi-word tokens failing closed with top 3 canonical candidates.",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/catalog.py:477-573 (resolve_conversation)."
    },
    {
      "clause": "Unit Tests: tests/unit/test_catalog_and_resolver.py passes (0 failures / 0 warnings, >=95% touched-module coverage).",
      "status": "PASS",
      "proof": "tests/unit/test_catalog_and_resolver.py:1-867; docs/qa/AGYLINK-4/unit-test-results.txt:151-179 verifies 95.15% branch+statement coverage on catalog.py with 0 failures and 0 warnings (-W error)."
    },
    {
      "clause": "Build/Lint: uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy --strict src tests exits 0.",
      "status": "PASS",
      "proof": "docs/qa/AGYLINK-4/build-check.txt:1-99 verifies EXIT_CODE=0 on check_no_sigkill, ruff check, ruff format --check, mypy --strict, wheel build/license check, and 6/6 GitHub Actions matrix jobs."
    },
    {
      "clause": "Reviews & Proof Packet: api-specialist-review.md APPROVED, ui-specialist-review.md = 'N/A - Non-UI Ticket', and all 7 artifacts in docs/qa/AGYLINK-4/ listed in changed-files-manifest.txt.",
      "status": "PASS",
      "proof": "docs/qa/AGYLINK-4/api-specialist-review.md:1-21, docs/qa/AGYLINK-4/ui-specialist-review.md:1, docs/qa/AGYLINK-4/changed-files-manifest.txt:1-7."
    }
  ],
  "adversarial_checks": [
    {
      "probe": "SQLite URI query-parameter injection via crafted db_path containing '?' or '#'",
      "result": "PASS",
      "evidence": "src/mcp_agy_link/agy/catalog.py:294 uses urllib.parse.quote(str(db_path)) (default safe='/'), encoding '?' as '%3F' and '#' as '%23' so '?mode=ro' cannot be overridden or injected with immutable=1/mode=rwc."
    },
    {
      "probe": "SQL injection or schema crash across agy 1.5.30 (no 'killed' column) vs 1.6.1 ('killed' column)",
      "result": "PASS",
      "evidence": "src/mcp_agy_link/agy/catalog.py:334-367 inspects PRAGMA table_info(conversation_summaries) and selects between two static module-level SQL strings with zero dynamic string interpolation; tested in tests/unit/test_catalog_and_resolver.py:337-498."
    },
    {
      "probe": "Symlink escape, remote/UNC file://host/share SSRF, and oversized JSON DoS in project discovery",
      "result": "PASS",
      "evidence": "src/mcp_agy_link/agy/catalog.py:119-150,218-221 enforces O_RDONLY|O_NOFOLLOW|O_NONBLOCK, stat.S_ISREG, <=256 KiB cap, child.is_symlink() skip, and rejects non-file schemes and non-localhost netlocs; verified in tests/unit/test_catalog_and_resolver.py:118-193."
    },
    {
      "probe": "Fuzzy difflib false-confidence selection when multiple similarly named projects exceed 0.82 cutoff",
      "result": "PASS",
      "evidence": "src/mcp_agy_link/agy/catalog.py:265-285 aggregates all entries across all close_keys (n=5, cutoff=0.82) and raises AmbiguousProjectError whenever len(matched_entries) != 1; verified in tests/unit/test_catalog_and_resolver.py:766-805."
    },
    {
      "probe": "Mock-masking & concurrent WAL writer lock behavior",
      "result": "PASS",
      "evidence": "tests/unit/test_catalog_and_resolver.py:259-334 uses two real SQLite connections in WAL mode with an active BEGIN IMMEDIATE writer transaction, proving PRAGMA query_only=ON blocks DELETE, busy_timeout=3000 is active, and post-commit WAL updates are visible (proving absence of immutable=1)."
    }
  ],
  "reason_markdown": "Clean-room forensic audit of `AGYLINK-4` at `HEAD` (`3b25210075d2962891afedc775dfc6207b164f0b`) confirms full compliance with every Scoped Definition of Done clause, `REQ-02`, and `REQ-03`. Primary source (`src/mcp_agy_link/agy/catalog.py`, 573 lines) and real-SQLite/real-filesystem unit tests (`tests/unit/test_catalog_and_resolver.py`, 867 lines, `95.15%` branch+statement coverage, `0` warnings) pass all static gates (`check_no_sigkill.py`, `ruff`, `mypy --strict`) and 6/6 multi-arch GitHub Actions jobs with zero unresolved defects."
}
```
