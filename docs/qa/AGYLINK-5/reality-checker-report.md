# Integration Agent Reality-Based Report

## Reality Check Validation

- **Ticket Audited**: `AGYLINK-5` (`[M1-02] Implement Dual-Home FTS5 Brain Search with Transcript Hydration and Zero-Token agy Quota Telemetry`)
- **Repository & Branch**: `/home/adamoutler/gemini-agy-link` (`HEAD` -> `refs/heads/main` @ `3b25210075d2962891afedc775dfc6207b164f0b`; latest `AGYLINK-5` code commit `c6b7310e994cf97d9b039f3a0ce2ac02c6301477`; latest repository code commit `07820f54e59556c9a56dd017e246d19cff376b77`)
- **Proof Packet Location**: `/home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/`
- **Read-Only Commands / Tools Executed**:
  1. `call_mcp_tool(kanban, read_ticket, identifier="AGYLINK-5", lod="full")` and `call_mcp_tool(kanban, search_tickets, project="AGYLINK", include_closed=true)` to inspect exact literal DoD criteria, dependencies (`AGYLINK-2`, `AGYLINK-3`, `AGYLINK-4`), and project wave state.
  2. `call_mcp_tool(dash, get_status, repo="adamoutler/mcp-agy-link", branch="main")` (verified `adamoutler/mcp-agy-link` is hosted on GitHub Actions rather than Dash's registered repo list; cross-verified GitHub Actions Multi-Arch CI runs `50707961978` on `c6b7310` and `50716142814` on `07820f5`).
  3. Direct `read_file` inspection of git metadata (`.git/HEAD`, `.git/refs/heads/main`, `.git/logs/HEAD`), all 7 proof packet files in `docs/qa/AGYLINK-5/`, latest repo-wide test/build proofs, and all primary production source, test, and CI/governance files at `HEAD`.
- **QA & Revision History Cross-Validation**:
  - `.git/logs/HEAD` confirms `AGYLINK-5` went through 3 distinct engineering revision cycles (`587d9ce` -> `abd0816` -> `006dbfb`/`c6b7310`), addressing real edge-case and security defects:
    1. FTS5 standalone-punctuation (`-`, `/`, `&`, `?`, `*`, `--`) `unicode61` 0-term `bEof=1` implicit-`AND` query poisoning and `\w+` term extraction for `.md`/`transcript.jsonl` snippet matching.
    2. Exact positional signature alignment `search_brain(query: str, project: str | None = None, limit: int = 5, *, config: AppConfig | None = None, ...)` so positional `project` arguments enforce workspace scoping.
    3. `O_NONBLOCK` FIFO DoS protection in `_read_regular_file_bounded` alongside `O_RDONLY | O_NOFOLLOW` and `stat.S_ISREG`.
    4. `quota.py` `stdin=asyncio.subprocess.DEVNULL`, `BaseException` (`TimeoutError` + `asyncio.CancelledError`) child reaping via `asyncio.shield(safe_terminate_async(...))`, non-finite/boolean fraction rejection (`True`/`NaN`/`Inf` -> `0.0%`), and outbound `redact()` scrubbing on `stderr`/malformed-JSON `RuntimeError` messages.
  - Line-by-line comparison between `docs/qa/AGYLINK-5/git-diff.patch` and `HEAD` confirms all 5 `AGYLINK-5` target files (`brain.py` 539L, `quota.py` 184L, `tests/fake_agy/cli.py` 211L, `test_brain_fts5.py` 611L, `test_quota_telemetry.py` 237L) are completely unchanged between `c6b7310` and `HEAD` (`3b25210`).

---

## Complete System Evidence

### Visual Documentation
- **UI Screenshots**: `N/A - Non-UI Ticket` (verified in `ui-specialist-review.md` and ticket DoD item #8).

### Primary Source, Test, Governance & Proof Files Audited (`30` Files)
- **Production Implementation**: `src/mcp_agy_link/agy/brain.py`, `src/mcp_agy_link/agy/quota.py`, `src/mcp_agy_link/agy/__init__.py`, `src/mcp_agy_link/agy/GEMINI.md`.
- **Upstream Dependencies Verified Against Integration Contracts**: `src/mcp_agy_link/agy/catalog.py`, `src/mcp_agy_link/agy/proc_safety.py`, `src/mcp_agy_link/security/redactor.py`, `src/mcp_agy_link/security/spotlight.py`, `src/mcp_agy_link/models.py`, `src/mcp_agy_link/store/state_db.py`.
- **Simulator, Unit Tests & Safety Firewalls**: `tests/fake_agy/cli.py`, `tests/unit/test_brain_fts5.py`, `tests/unit/test_quota_telemetry.py`, `scripts/check_no_sigkill.py`, `tests/conftest.py`, `pyproject.toml`, `.github/workflows/ci.yml`.
- **Architecture Specs & Proof Packet**: `docs/01-deep-research-survey.md`, `docs/02-brainstorm.md`, `docs/03-architecture-and-implementation-plan.md`, and `docs/qa/AGYLINK-5/*`.

### What the System Actually Delivers
1. **Dual-Home Read-Only SQLite FTS5 Brain Search (`REQ-01`, `agy/brain.py`)**:
   - Queries both `~/.gemini/antigravity-cli/conversation_summaries.db` and `~/.gemini/antigravity/conversation_summaries.db` (`brain.py:497-522`) strictly read-only via `open_readonly_summary_db()` (`os.lstat` symlink rejection, `file:...?mode=ro` without `immutable=1`, `PRAGMA busy_timeout = 3000`, `PRAGMA query_only = ON`, `PRAGMA trusted_schema = OFF`).
   - Sanitizes arbitrary user queries via `sanitize_fts5_query()` (`brain.py:109-120`), stripping punctuation-only tokens that lack `\w` characters and double-quoting every remaining token with internal quotes doubled (`""`) so FTS5 operators (`NEAR`, `OR`, `NOT`, `AND`, `^`, `*`, `col:term`, `--`, unbalanced quotes) cannot inject syntax or trigger `sqlite3.OperationalError`.
   - Deduplicates multi-chunk `conversations_fts` hits per `conversation_id` by best `-bm25(conversations_fts)` score before applying `limit` (`brain.py:321-351`), filters `COALESCE(archived, 0) = 0` when present, and merges/deduplicates across CLI and Desktop stores (`brain.py:518-539`).
   - Automatically degrades on missing/corrupt `conversations_fts` (`sqlite3.DatabaseError`) to escaped parameterized `LIKE ... ESCAPE '\'` across `conversation_summaries` (supporting both `1.6.1` `killed` and `1.5.30` `no-killed` schemas while filtering out subagents via `COALESCE(parent_conversation_id, '') = '' AND COALESCE(nesting_depth, 0) = 0`) plus bounded `brain/<uuid>/*.md` and `transcript.jsonl` scan (`brain.py:352-459`).
   - Hydrates term-matched snippets (`600` chars max, `256 KiB` per-file read cap, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `stat.S_ISREG`, CWE-22 regex + `resolve().relative_to()` + intermediate `.system_generated/logs` symlink rejection) from `brain/<uuid>/*.md` and `brain/<uuid>/.system_generated/logs/transcript.jsonl`, scrubs secrets via `redact()`, wraps untrusted content via `wrap_untrusted(..., source_label="brain")`, and formats canonical references via `ConversationRef.format_canonical()` (`"<Title>" (UUID: <uuid>)`).
2. **Zero-Token Async Quota & Live Runner Telemetry (`REQ-04`, `agy/quota.py`)**:
   - Executes `asyncio.create_subprocess_exec(*agy_bin, "usage", "--json", stdin=DEVNULL, stdout=PIPE, stderr=PIPE)` (`quota.py:135-142` - never `shell=True`, never `--print-timeout`), bounded by `asyncio.wait_for(..., timeout=20.0)` and a `30.0s` `time.monotonic()` in-memory TTL cache keyed by `tuple(agy_bin)`.
   - Terminates timed-out or cancelled subprocesses strictly via `await asyncio.shield(safe_terminate_async(proc, eof_wait_seconds=0.0, term_wait_seconds=3.0))` (`quota.py:148-154`) using validated `pid > 1` direct-child `proc.terminate()` (`SIGTERM` only; zero `proc.kill()`, zero `SIGKILL`, zero `os.killpg`).
   - Parses dynamic `command.data.groups[].buckets[]` across Personal AI Pro/Ultra, Free/Plus, Google Workspace Team/Credits, GCP PAYG, and `GEMINI_API_KEY` modes, clamping valid fractions to `[0.0, 1.0]` (`0.0%..100.0%`), rejecting `bool`/`NaN`/`Inf` values fail-closed to `0.0%`, and refreshing live `state_db.get_runner_telemetry()` even when serving cached quota groups (`quota.py:127-133`).

---

## Integration Testing Results

- **Unit & Integration Test Execution**: **PASS**
  - `unit-test-results.txt`: `140 passed`, `0` failures, `0` warnings (`filterwarnings = ["error"]`).
  - **Zero Mock-Masking**: Verified that neither `test_brain_fts5.py` nor `test_quota_telemetry.py` imports or uses `unittest.mock`, `MagicMock`, or `AsyncMock`. Every test runs against real SQLite FTS5 databases, real filesystem symlinks and named pipes (`os.mkfifo`), real `StateDB` instances, and real spawned Python subprocesses under `tests/conftest.py`'s runtime `os.kill`/`os.killpg`/`.kill()` firewall.
  - **Touched-Module Branch+Statement Coverage (`>=95%` Required)**:
    - `src/mcp_agy_link/agy/brain.py`: **`95.71%`** (`290` statements, `12` missed, `130` branches, `6` partial) -> **PASS** (`>= 95.00%`).
    - `src/mcp_agy_link/agy/quota.py`: **`99.25%`** (`104` statements, `0` missed, `30` branches, `1` partial) -> **PASS** (`>= 95.00%`).
    - `src/mcp_agy_link/agy/__init__.py`: **`100.00%`** (`10` statements, `0` missed) -> **PASS**.
- **Static Analysis, Build, Wheel & Multi-Arch Public CI Validation**: **PASS**
  - `build-check.txt`: `check_no_sigkill.py`, `ruff check`, `ruff format --check`, `mypy --strict`, `uv build --wheel` + isolated `--no-build` install + `check_licenses.py` all exit `0`.
  - **Public Multi-Arch GitHub Actions CI**: Run `50707961978` (`c6b7310`) and latest `main` Run `50716142814` (`07820f5`) both passed **6/6** matrix jobs (`ubuntu-latest` x86_64 and `ubuntu-24.04-arm` arm64 across Python `3.11`, `3.12`, `3.13`).
- **Specification Compliance**: **PASS (100% of Scoped DoD & `REQ-01` / `REQ-04` Contracts Met)**

---

## Comprehensive Issue Assessment

- **Issues from Prior Revision Cycles Still Present**: **None (`0`)** - all 5 prior boundary and security findings (`bEof=1` punctuation tokens, positional `project` parameter order, `O_NONBLOCK` FIFO guard, `CancelledError`/`NaN`/`bool` quota hardening, and live SQLite hostile-query execution) are verified closed in primary source and unit tests at `HEAD`.
- **New Critical / High / Medium Issues Discovered**: **None (`0`)**.

---

## Realistic Quality Certification

- **Overall Quality Rating**: **`A`**
- **Design Implementation Level**: **Excellent**
- **System Completeness**: **`100%` of `AGYLINK-5` Scoped Specification Implemented & Verified**
- **Production Readiness**: **`READY`**
- **Revision Cycle Required**: **NO** (3 revision cycles already completed and verified on `main`)

---

## Structured Gate Verdict (`kb-transition-verdict/v1`)

```json
{
  "schema": "kb-transition-verdict/v1",
  "ticket_id": "AGYLINK-5",
  "verdict": "READY",
  "decision": "approve",
  "grade": "A",
  "cited_files": [
    "src/mcp_agy_link/agy/brain.py",
    "src/mcp_agy_link/agy/quota.py",
    "src/mcp_agy_link/agy/__init__.py",
    "src/mcp_agy_link/agy/GEMINI.md",
    "src/mcp_agy_link/agy/catalog.py",
    "src/mcp_agy_link/agy/proc_safety.py",
    "src/mcp_agy_link/security/redactor.py",
    "src/mcp_agy_link/security/spotlight.py",
    "src/mcp_agy_link/models.py",
    "src/mcp_agy_link/store/state_db.py",
    "tests/fake_agy/cli.py",
    "tests/unit/test_brain_fts5.py",
    "tests/unit/test_quota_telemetry.py",
    "tests/conftest.py",
    "scripts/check_no_sigkill.py",
    "pyproject.toml",
    ".github/workflows/ci.yml",
    "docs/01-deep-research-survey.md",
    "docs/02-brainstorm.md",
    "docs/03-architecture-and-implementation-plan.md",
    "docs/qa/AGYLINK-5/changed-files-manifest.txt",
    "docs/qa/AGYLINK-5/git-diff.patch",
    "docs/qa/AGYLINK-5/unit-test-results.txt",
    "docs/qa/AGYLINK-5/build-check.txt",
    "docs/qa/AGYLINK-5/api-specialist-review.md",
    "docs/qa/AGYLINK-5/ui-specialist-review.md",
    "docs/qa/AGYLINK-5/message-to-reality-checker.md"
  ],
  "dod_checks": [
    {
      "clause": "Implementation: src/mcp_agy_link/agy/brain.py and src/mcp_agy_link/agy/quota.py exist and export search_brain and get_quota_status with zero proc.kill() / SIGKILL.",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/brain.py:96-539; src/mcp_agy_link/agy/quota.py:18-184; src/mcp_agy_link/agy/__init__.py:5-101; tests/fake_agy/cli.py:95-206."
    },
    {
      "clause": "Unit Tests: tests/unit/test_brain_fts5.py and tests/unit/test_quota_telemetry.py pass (0 failures / 0 warnings, >=95% touched-module coverage).",
      "status": "PASS",
      "proof": "tests/unit/test_brain_fts5.py:1-611; tests/unit/test_quota_telemetry.py:1-237; docs/qa/AGYLINK-5/unit-test-results.txt:158-215 (140 passed, 0 warnings; brain.py = 95.71%, quota.py = 99.25%, agy/__init__.py = 100.00%)."
    },
    {
      "clause": "Build/Lint: uv run python scripts/check_no_sigkill.py && uv run ruff check src tests scripts && uv run ruff format --check src tests scripts && uv run mypy --strict src tests scripts exits 0.",
      "status": "PASS",
      "proof": "docs/qa/AGYLINK-5/build-check.txt:1-94 (all 4 local gates + uv build --wheel + --no-build install + check_licenses.py exit 0; GitHub Actions Multi-Arch CI Run 50707961978 6/6 green)."
    },
    {
      "clause": "Reviews: api-specialist-review.md APPROVED (ui-specialist-review.md = N/A - Non-UI Ticket).",
      "status": "PASS",
      "proof": "docs/qa/AGYLINK-5/api-specialist-review.md:1-26 (Verdict: APPROVED on c6b7310); docs/qa/AGYLINK-5/ui-specialist-review.md:1 (exact literal 'N/A - Non-UI Ticket')."
    },
    {
      "clause": "Proof Packet: All 7 standard artifacts in docs/qa/AGYLINK-5/ present and manifest-verified.",
      "status": "PASS",
      "proof": "docs/qa/AGYLINK-5/changed-files-manifest.txt:1-7; git-diff.patch:1-1812 (exact line-for-line match with HEAD across all 5 target files)."
    }
  ],
  "adversarial_checks": [
    {
      "probe": "Zero mock-masking verification across SQLite FTS5 and subprocess timeout/cancellation tests",
      "status": "PASS",
      "proof": "tests/unit/test_brain_fts5.py:1-611 and tests/unit/test_quota_telemetry.py:1-237 contain zero unittest.mock / MagicMock / AsyncMock usages."
    },
    {
      "probe": "Hostile FTS5 operator injection and standalone-punctuation unicode61 bEof=1 implicit-AND poisoning",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/brain.py:109-120 filters non-word tokens and double-quotes all remaining tokens; verified against live SQLite FTS5 MATCH in tests/unit/test_brain_fts5.py:129-187."
    },
    {
      "probe": "CWE-22 path traversal, leaf & intermediate (.system_generated/logs) symlink escape, and FIFO blocking DoS",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/brain.py:149-191,219-231 (_SAFE_CONV_ID_RE, resolve().relative_to(), O_RDONLY|O_NOFOLLOW|O_NONBLOCK, stat.S_ISREG, 256KiB cap); verified in tests/unit/test_brain_fts5.py:249-258,473-544."
    },
    {
      "probe": "Sibling workspace prefix boundary isolation (/proj-a vs /proj-a-secret) and unindexed brain/ scan fail-closed scoping",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/brain.py:267-290,432-437 compares resolved Path equality rather than string prefix; verified in tests/unit/test_brain_fts5.py:259-268,358-370,601-611."
    },
    {
      "probe": "Outbound secret redaction and 128-bit nonce spotlighting on brain excerpts and quota subprocess error paths",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/brain.py:344,393,449 wraps redact(raw_excerpt) in wrap_untrusted(..., source_label='brain'); src/mcp_agy_link/agy/quota.py:157,165 applies redact() to error/stdout previews."
    },
    {
      "probe": "Hung quota subprocess timeout, asyncio.CancelledError child reaping without SIGKILL, and bool/NaN/Inf fraction rejection",
      "status": "PASS",
      "proof": "src/mcp_agy_link/agy/quota.py:88-98,148-154 shields safe_terminate_async (SIGTERM only) on BaseException and rejects bool/non-finite floats; /proc/<pid> disappearance verified in tests/unit/test_quota_telemetry.py:109-124,176-237."
    }
  ],
  "reason_markdown": "All 5 Scoped Definition of Done clauses, REQ-01/REQ-04 architectural contracts, and 6 adversarial security/boundary checks are independently verified in primary source and real-process/real-SQLite unit tests at HEAD (`brain.py` 95.71% coverage, `quota.py` 99.25% coverage, 0 warnings, 0 mock-masking, 0 SIGKILL/killpg violations, 6/6 multi-arch CI jobs green). Approved as Grade A (`READY`)."
}
```
