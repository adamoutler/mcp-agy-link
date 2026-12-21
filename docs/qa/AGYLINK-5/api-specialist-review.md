# Backend Architect Specialist Review - AGYLINK-5

- **Reviewer:** Senior Backend Architect (`persona-backend-architect`)
- **Commit Reviewed:** `c6b7310e994cf97d9b039f3a0ce2ac02c6301477` (`c6b7310`)
- **Verdict:** `APPROVED`

## Verification Summary

1. **`sanitize_fts5_query` Standalone-Punctuation Filtering (`src/mcp_agy_link/agy/brain.py` L114-L125):**
   - Filters `_TOKEN_RE.findall(raw_query.strip())` via `if _WORD_RE.search(tok)`, dropping standalone punctuation-only tokens (`-`, `/`, `&`, `?`, `*`, `--`) that otherwise compile to 0-term `unicode61` phrases (`bEof = 1`) and poison implicit-`AND` `MATCH` queries. Punctuation-only queries (`"---"`) return `""` / `[]` immediately.

2. **`_extract_search_terms` Word Normalization (`src/mcp_agy_link/agy/brain.py` L128-L137, L478):**
   - Extracts deduplicated `\w+` word tokens so attached quotes/punctuation (`'"landlock"'`, `'landlock?'`, `'PKCE / fix'`) match and center snippets across `brain/<uuid>/*.md`, `transcript.jsonl`, and `LIKE` fallback.

3. **`search_brain` Positional Signature Alignment (`src/mcp_agy_link/agy/brain.py` L463-L479):**
   - Matches `search_brain(query: str, project: str | None = None, limit: int = 5, *, config: AppConfig | None = None, ...)`, ensuring positional `search_brain("landlock", "proj-a", 5)` enforces project scoping rather than binding `"proj-a"` to `config`.

4. **`O_NONBLOCK` FIFO DoS Defense (`src/mcp_agy_link/agy/brain.py` L163-L185):**
   - `_read_regular_file_bounded` opens files with `os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and rejects non-regular files (`not stat.S_ISREG(st.st_mode)`), verified with `os.mkfifo` in `tests/unit/test_brain_fts5.py` (L537-L539).

5. **`quota.py` `stdin=DEVNULL`, `CancelledError` Reaping, & Non-Finite Fraction Hardening (`src/mcp_agy_link/agy/quota.py` L86-L97, L130-L148):**
   - `get_quota_status` passes `stdin=asyncio.subprocess.DEVNULL`, catches `BaseException` (`TimeoutError` and `asyncio.CancelledError`), and runs `await asyncio.shield(safe_terminate_async(proc, ...))` before re-raising (`test_quota_telemetry.py` L168-L198).
   - `_parse_quota_payload` rejects `bool` (`True`/`False`) and non-finite floats (`NaN`/`Inf`), failing closed to `0.0%` (`test_quota_telemetry.py` L204-L237).

6. **Live SQLite FTS5 Hostile-Query Execution (`tests/unit/test_brain_fts5.py` L124-L180):**
   - Executes `'NEAR(a, b) OR * -- "unbalanced'`, `'landlock NEAR(a, b) OR * -- "unbalanced'`, `'landlock - sandbox'`, `'PKCE / fix'`, `'"landlock"'`, and `'landlock?'` directly against a live SQLite `conversations_fts` table (`0` `OperationalError`s, `source == "cli"`).
