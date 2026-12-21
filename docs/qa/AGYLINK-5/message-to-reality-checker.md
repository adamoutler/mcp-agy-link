# Message to Reality Checker - AGYLINK-5

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-5` - `[M1-02] Implement Dual-Home FTS5 Brain Search with Transcript Hydration and Zero-Token agy Quota Telemetry`
- **Code Commit on `main`:** `c6b7310e994cf97d9b039f3a0ce2ac02c6301477` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50707961978` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage:** `src/mcp_agy_link/agy/brain.py` (`95.71%`), `src/mcp_agy_link/agy/quota.py` (`99.25%`), repo aggregate `96.83%` (`140 passed`, `0` warnings).

## Prior Reality Checker Findings Closed (`006dbfb` .. `c6b7310`)
1. **FTS5 Standalone-Punctuation `bEof=1` Poisoning & Term Normalization Fixed:** `sanitize_fts5_query` (`brain.py` L114-L125) filters out tokens without `\w` characters (`-`, `/`, `&`, `?`, `*`, `--`) and returns `""` on punctuation-only inputs; `_extract_search_terms` (`brain.py` L128-L137, L478) extracts normalized `\w+` terms for `.md` / `transcript.jsonl` matching and centering.
2. **Aligned `search_brain(query, project=None, limit=5, *, config=None, ...)` Signature:** Updated `brain.py` (L463-L479) so positional `search_brain("landlock", "proj-a", 5)` binds `"proj-a"` to `project` and enforces workspace scoping (`test_brain_fts5.py` L335-L361).
3. **Added `O_NONBLOCK` FIFO DoS Guard:** `_read_regular_file_bounded` (`brain.py` L167) includes `O_NONBLOCK` alongside `O_RDONLY | O_NOFOLLOW` and `stat.S_ISREG`, verified against `os.mkfifo` (`test_brain_fts5.py` L537-L539).
4. **Hardened `quota.py` `stdin=DEVNULL`, `CancelledError` Reaping, & `bool`/`NaN`/`Inf` Fractions:** Updated `quota.py` (L86-L97, L130-L148) and verified PID reaping under `task.cancel()` plus `True`/`"NaN"`/`Inf`/`None` fractions (`test_quota_telemetry.py` L168-L237).
5. **Live SQLite FTS5 Hostile-Query Execution & Scoped `git-diff.patch`:** `test_brain_fts5.py` (L124-L180) executes hostile and punctuation queries directly against live SQLite `conversations_fts`, and `docs/qa/AGYLINK-5/git-diff.patch` is strictly scoped to `AGYLINK-5`'s 5 target files.

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-01`:** `src/mcp_agy_link/agy/quota.py` (`QuotaBucket`, `QuotaGroup`, `QuotaStatus`, L18-L44; `_parse_quota_payload`, L60-L115; `get_quota_status`, L118-L183), `tests/fake_agy/cli.py` (`_handle_usage`, L75-L154).
- **`REQ-04`:** `src/mcp_agy_link/agy/brain.py` (`BrainSearchHit`, L99-L111; `sanitize_fts5_query`, L114-L125; `_hydrate_excerpt`, L223-L253; `search_brain`, L463-L545).
