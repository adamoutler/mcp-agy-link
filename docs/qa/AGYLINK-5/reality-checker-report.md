# Integration Agent Reality-Based Forensic QA Report - `AGYLINK-5`

- **Ticket:** `AGYLINK-5` - `[M1-02] Implement Dual-Home FTS5 Brain Search with Transcript Hydration and Zero-Token agy Quota Telemetry`
- **Repository / Branch / `HEAD`:** `/home/adamoutler/gemini-agy-link` (`main` @ `6cf0467c808453849f76b4d6fd5b59e0ef4c7db7`; code commit `c6b7310e994cf97d9b039f3a0ce2ac02c6301477`)
- **Proof Packet Directory:** `/home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/`
- **Verdict:** `READY`
- **Grade:** `A`

---

## Reality Check Validation

### Primary Source, Test, Governance & Proof Files Inspected (`cited_files`)
All 27 files below were directly read and cross-examined at `HEAD`:
1. [brain.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/brain.py#L1-L539)
2. [quota.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/quota.py#L1-L184)
3. [__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/__init__.py#L1-L102)
4. [GEMINI.md](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/GEMINI.md#L1-L25)
5. [catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L280-L296)
6. [proc_safety.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/proc_safety.py#L1-L96)
7. [redactor.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/security/redactor.py#L1-L268)
8. [spotlight.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/security/spotlight.py#L1-L35)
9. [state_db.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/store/state_db.py#L482-L516)
10. [models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L25-L84)
11. [check_no_sigkill.py](file:///home/adamoutler/gemini-agy-link/scripts/check_no_sigkill.py#L1-L206)
12. [conftest.py](file:///home/adamoutler/gemini-agy-link/tests/conftest.py#L1-L73)
13. [cli.py](file:///home/adamoutler/gemini-agy-link/tests/fake_agy/cli.py#L1-L211)
14. [test_brain_fts5.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_brain_fts5.py#L1-L611)
15. [test_quota_telemetry.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_quota_telemetry.py#L1-L237)
16. [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L1-L76)
17. [ci.yml](file:///home/adamoutler/gemini-agy-link/.github/workflows/ci.yml#L1-L67)
18. [01-deep-research-survey.md](file:///home/adamoutler/gemini-agy-link/docs/01-deep-research-survey.md#L105-L128)
19. [02-brainstorm.md](file:///home/adamoutler/gemini-agy-link/docs/02-brainstorm.md#L1-L89)
20. [03-architecture-and-implementation-plan.md](file:///home/adamoutler/gemini-agy-link/docs/03-architecture-and-implementation-plan.md#L14-L115)
21. [changed-files-manifest.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/changed-files-manifest.txt#L1-L6)
22. [git-diff.patch](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/git-diff.patch#L1-L1812)
23. [unit-test-results.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/unit-test-results.txt#L1-L215)
24. [build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/build-check.txt#L1-L94)
25. [api-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/api-specialist-review.md#L1-L26)
26. [ui-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/ui-specialist-review.md#L1)
27. [message-to-reality-checker.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/message-to-reality-checker.md#L1-L17)

### Revision History & QA Cross-Validation
Git reflog inspection confirms `AGYLINK-5` underwent three substantive revision cycles (`587d9ce` -> `abd0816` -> `006dbfb`/`c6b7310`) prior to proof packet sealing (`6cf0467`), closing concrete boundary and security defects (FTS5 standalone-punctuation `bEof=1` poisoning, positional `search_brain(query, project=None, limit=5)` binding, `O_NONBLOCK` FIFO DoS defense, `quota.py` `stdin=DEVNULL` + `CancelledError` child reaping + non-finite fraction rejection, and outbound `stderr`/`stdout` error redaction).

---

## Scoped Definition of Done Verification (`dod_checks`)

1. **[PASS] Implementation (`brain.py` & `quota.py` exports + zero `proc.kill()` / `SIGKILL`):**
   - [brain.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/brain.py#L98-L539) implements and exports `BrainSearchHit` (`L98-L109`), `sanitize_fts5_query` (`L114-L124`), and `search_brain(query: str, project: str | None = None, limit: int = 5, ...)` (`L463-L539`), opening both `~/.gemini/antigravity-cli/conversation_summaries.db` and `~/.gemini/antigravity/conversation_summaries.db` (`L496-L521`) via `open_readonly_summary_db()` ([catalog.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/catalog.py#L280-L296): `file:...?mode=ro`, `busy_timeout = 3000`, `query_only = ON`, `trusted_schema = OFF`, symlink `lstat` rejection, no `immutable=1`), querying `conversations_fts` (`L304-L349`), falling back on `sqlite3.DatabaseError` to escaped parameterized `LIKE` + bounded `256 KiB` `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `stat.S_ISREG` `brain/<uuid>/*.md` & `transcript.jsonl` scan (`L163-L190`, `L350-L457`), passing every hydrated excerpt through `redact()` + `wrap_untrusted(..., source_label="brain")` (`L341`, `L389`, `L445`), and formatting hits via `ConversationRef.format_canonical()` (`L107-L109`, [models.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/models.py#L32-L34)).
   - [quota.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/quota.py#L18-L184) implements and exports `QuotaBucket`, `QuotaGroup`, `QuotaStatus`, `clear_quota_cache`, and `async def get_quota_status(state_db: StateDB, *, agy_bin=("agy",), timeout_seconds=20.0, cache_ttl_seconds=30.0)` (`L118-L184`), executing `asyncio.create_subprocess_exec(*agy_bin, "usage", "--json", stdin=DEVNULL, stdout=PIPE, stderr=PIPE)` (`L137-L144`, never `shell=True`, never `--print-timeout`), enforcing a 20s `asyncio.wait_for` timeout (`L146-L149`) and 30s `time.monotonic()` TTL cache (`L126-L135`, `L172-L177`), terminating timed-out or cancelled children strictly via `await asyncio.shield(safe_terminate_async(proc, eof_wait_seconds=0.0, term_wait_seconds=3.0))` (`L150-L155`, [proc_safety.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/proc_safety.py#L63-L96) - `SIGTERM` only, zero `proc.kill()` / `SIGKILL` / `os.killpg`), parsing dynamic `command.data.groups[].buckets[]` across Pro/Ultra, Free/Plus, Workspace Team/Credits, GCP PAYG, and `GEMINI_API_KEY` modes (`L60-L115`), and merging live `state_db.get_runner_telemetry()` (`L132`, `L181`).
   - Re-exported in [__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/__init__.py#L5-L99) and documented in [GEMINI.md](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/GEMINI.md#L9-L10).
   - Extending simulator: [tests/fake_agy/cli.py](file:///home/adamoutler/gemini-agy-link/tests/fake_agy/cli.py#L95-L206) implements `usage --json` across `pro`, `free`, `workspace`, `payg`, and `gemini_api_key` modes plus `FAKE_AGY_USAGE_SLEEP_SECONDS` while preserving `acp`.

2. **[PASS] Unit Tests (`0` failures, `0` warnings, `>=95%` touched-module coverage):**
   - Verified in [test_brain_fts5.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_brain_fts5.py#L1-L611), [test_quota_telemetry.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_quota_telemetry.py#L1-L237), and [unit-test-results.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/unit-test-results.txt#L1-L215):
     - `140 passed in 7.09s`, `0` failures, `0` warnings (`filterwarnings = ["error"]` in [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L64)).
     - Per-module branch+statement coverage (`branch = true`):
       - `src/mcp_agy_link/agy/brain.py`: **`95.71%`** (`290` stmts, `12` miss, `130` branches, `6` partial) - exceeds `95.0%`.
       - `src/mcp_agy_link/agy/quota.py`: **`99.25%`** (`104` stmts, `0` miss, `30` branches, `1` partial) - exceeds `95.0%`.
       - `src/mcp_agy_link/agy/__init__.py`: **`100.00%`** (`10` stmts, `0` miss).
       - Aggregate repository coverage: **`96.83%`**.

3. **[PASS] Build, Static Gates, Strict Typing & Multi-Arch Public CI:**
   - Verified in [build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/build-check.txt#L1-L94) and [ci.yml](file:///home/adamoutler/gemini-agy-link/.github/workflows/ci.yml#L34-L67):
     - `uv run python scripts/check_no_sigkill.py` -> `0 violations`, `EXIT_CODE=0`.
     - `uv run ruff check src tests scripts` -> `All checks passed!`, `EXIT_CODE=0`.
     - `uv run ruff format --check src tests scripts` -> `46 files already formatted`, `EXIT_CODE=0`.
     - `uv run mypy --strict src tests scripts` -> `Success: no issues found in 41 source files`, `EXIT_CODE=0`.
     - `uv build --wheel` + `--no-build` isolated install + `check_licenses.py` -> `EXIT_CODE=0`.
     - Public GitHub Actions Run `50707961978` on commit `c6b7310` passed **6/6** jobs (`ubuntu-latest` x86_64 & `ubuntu-24.04-arm` arm64 across Python `3.11`, `3.12`, `3.13`).

4. **[PASS] Specialist Reviews:**
   - [api-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/api-specialist-review.md#L1-L26): `Verdict: APPROVED` on commit `c6b7310e994cf97d9b039f3a0ce2ac02c6301477`.
   - [ui-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/ui-specialist-review.md#L1): exact literal `N/A - Non-UI Ticket`.

5. **[PASS] Forensic Proof Packet Completeness & Manifest Alignment:**
   - All 7 standard artifacts exist in `/home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/`: `api-specialist-review.md`, `build-check.txt`, `changed-files-manifest.txt`, `git-diff.patch`, `message-to-reality-checker.md`, `ui-specialist-review.md`, and `unit-test-results.txt`.
   - [git-diff.patch](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/git-diff.patch#L1-L1812) matches all 5 `AGYLINK-5` target files at `HEAD` line-for-line (`brain.py` 539L, `quota.py` 184L, `tests/fake_agy/cli.py` 211L, `test_brain_fts5.py` 611L, `test_quota_telemetry.py` 237L), and [changed-files-manifest.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-5/changed-files-manifest.txt#L1-L6) records SHA-256 digests for all 6 peer artifacts (`ui-specialist-review.md` SHA-256 `776a582d06bd15aa84e9af9e6c3f8ac5f8a7f38d330aa7ed4099fa5bf1eaa46a` independently cross-verified).

---

## Adversarial & Security Audit (`adversarial_checks`)

1. **[PASS] Zero Mock-Masking Across SQLite FTS5 & Subprocess Lifecycle:**
   - Audited [test_brain_fts5.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_brain_fts5.py#L1-L611) and [test_quota_telemetry.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_quota_telemetry.py#L1-L237): **zero** `MagicMock`, `AsyncMock`, or `unittest.mock.patch` calls exist in either test module. All tests execute against real on-disk SQLite databases (`USING fts5(...)`, `?mode=ro`, `trusted_schema=OFF`), real symlinks, real FIFOs (`os.mkfifo`), and real child Python processes under [conftest.py](file:///home/adamoutler/gemini-agy-link/tests/conftest.py#L61-L73)'s runtime `os.kill` / `os.killpg` / `.kill()` firewall.

2. **[PASS] Hostile FTS5 Operator, Column-Filter, Prefix-Wildcard & Standalone-Punctuation Injection:**
   - [brain.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/brain.py#L114-L124) drops punctuation-only tokens lacking `\w` characters (`-`, `--`, `*`, `?`, `/`, `&`) so `unicode61` cannot compile 0-term `bEof=1` phrases that poison implicit-`AND` `MATCH` queries, and double-quotes every remaining token with internal `"` doubled (`""`), neutralizing `NEAR(...)`, `OR`, `NOT`, `AND`, `^`, column filters (`title:foo`), and prefix wildcards (`tok*`). Verified directly against a live SQLite `conversations_fts` table in [test_brain_fts5.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_brain_fts5.py#L124-L180).

3. **[PASS] CWE-22 Traversal, Leaf/Intermediate Symlink Escape & FIFO DoS Rejection:**
   - `_safe_conv_dir` ([brain.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/brain.py#L148-L161)) enforces `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, rejects symlinked `brain_dir` or `<uuid>` directories, and verifies `real_candidate.relative_to(real_brain)`.
   - `_read_transcript_safe` (`L219-L229`) rejects symlinked `.system_generated` and `.system_generated/logs` intermediate directories before opening `transcript.jsonl`.
   - `_read_regular_file_bounded` (`L163-L190`) opens with `os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK`, verifies `stat.S_ISREG(os.fstat(fd).st_mode)`, and caps reads at `256 KiB` (`262,144` bytes). Verified against `../../traversal-escape`, leaf `leak.md` symlink, intermediate `.system_generated/logs` symlink, `os.mkfifo`, and a `300 KiB` file in [test_brain_fts5.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_brain_fts5.py#L244-L254) and [test_brain_fts5.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_brain_fts5.py#L467-L545).

4. **[PASS] Workspace Scoping & Sibling-Prefix Boundary Isolation:**
   - `_project_matches` ([brain.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/brain.py#L267-L285)) compares resolved `Path` objects (`uri_path == resolved_project_path`) rather than string prefixes, preventing `/tmp/proj-a` from matching sibling `/tmp/proj-a-secret`, and fails closed (`if meta is None: continue`, `L431-L435`) during unindexed `brain/` directory scans when a project filter is active. Verified in [test_brain_fts5.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_brain_fts5.py#L255-L265) and [test_brain_fts5.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_brain_fts5.py#L349-L360).

5. **[PASS] Outbound Secret Redaction & 128-bit CSPRNG Spotlighting on Brain Excerpts & Quota Errors:**
   - Every hydrated FTS5, `LIKE` fallback, and `brain/` scan excerpt passes through `wrap_untrusted(redact(raw_excerpt), source_label="brain")` ([brain.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/brain.py#L341)), scrubbing embedded `AIza...` / `ghp_...` / OAuth / PEM secrets and neutralizing `<untrusted_workspace_data>` tag breakouts ([spotlight.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/security/spotlight.py#L22-L35)).
   - Non-zero exit `stderr` and malformed-JSON `stdout` previews in `get_quota_status` are scrubbed via `redact()` before raising `RuntimeError` ([quota.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/quota.py#L158-L167)), verified in [test_quota_telemetry.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_quota_telemetry.py#L121-L148).

6. **[PASS] Subprocess Timeout, `CancelledError` Reaping & Non-Finite Quota Fraction Hardening:**
   - Timed-out and cancelled `get_quota_status` calls shield `safe_terminate_async(proc, eof_wait_seconds=0.0, term_wait_seconds=3.0)` ([quota.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/quota.py#L150-L155)), confirmed by asserting `/proc/<pid>` disappearance for both `TimeoutError` and `task.cancel()` in [test_quota_telemetry.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_quota_telemetry.py#L103-L119) and [test_quota_telemetry.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_quota_telemetry.py#L168-L199).
   - `_parse_quota_payload` ([quota.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/quota.py#L86-L97)) rejects `bool` (`isinstance(raw_frac, bool)`), `NaN`, `Inf`, `None`, and malformed strings, failing closed to `0.0%`.

---

## Structured Gate Verdict (`kb-transition-verdict/v1`)

```json
{
  "schema": "kb-transition-verdict/v1",
  "ticket_id": "AGYLINK-5",
  "verdict": "READY",
  "decision": "approve",
  "grade": "A"
}
```
