# Message to Reality Checker - AGYLINK-2

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-2` - `[M0-02] Implement 3-Stage Secret Redactor, 128-Bit Nonce Spotlighting, and 2-Sentence TTS Lead Formatter`
- **Code Commit on `main`:** `c6b7310e994cf97d9b039f3a0ce2ac02c6301477` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50707961978` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage:** `src/mcp_agy_link/security/__init__.py` (`100.00%`), `src/mcp_agy_link/security/redactor.py` (`99.11%`), `src/mcp_agy_link/security/spotlight.py` (`100.00%`), `src/mcp_agy_link/mcp_server/__init__.py` (`100.00%`), `src/mcp_agy_link/mcp_server/formatting.py` (`100.00%`), repo aggregate `96.83%` (`140 passed`, `0` warnings).

## Prior Reality Checker Findings Closed (`006dbfb` .. `c6b7310`)
1. **Exponential `CWE-1333` ReDoS Closed in `_ENV_ASSIGN_RE`:** Replaced `(?:\\.|(?!\3)[^\r\n]){20,}` with strictly character-disjoint `(?:\\[^\r\n]|(?!\3)[^\\\r\n]){20,}` (`redactor.py` L97-L100) plus exact-prefix C substring fast-paths (`redactor.py` L26, L225-L237; `~67 ms` per `1 MiB`). Verified on `'KEY="' + '\\' * 5_000` (`< 50 ms`, `test_redactor_and_spotlight.py` L265-L270).
2. **All Three `O(N^2)` Quadratic Regexes Closed:** Updated `_SPOOFED_TAG_RE` (`spotlight.py` L9-L19), `_TILDE_FENCED_BLOCK_RE` & `_BACKTICK_FENCED_BLOCK_RE` (`(?s)```.*?(?:```|\Z)`, `formatting.py` L12-L13), and `_TABLE_SEP_RE` (`[ \t]*(?:\|[ \t]*)?`, `formatting.py` L18-L20). Verified against `1 MiB` single-line triple-backticks, `200,000`-space lines, and `200,000`-space `<` spotlight tags (`test_tts_formatting.py` L98-L120; `test_redactor_and_spotlight.py` L272-L277).
3. **Stage 1 & 2 Bypasses Closed:** Added `+` and `%09`/`%0A`/`%0D` support in `_URLENCODED_JSON_CRED_RE` (`redactor.py` L75-L79), `#` OAuth fragment support in `_URL_QUERY_CRED_RE` (`redactor.py` L54-L56, L240), JSON/escaped/single-quoted `Cookie` & `Authorization` & Python dict `repr()` scrubbing (`redactor.py` L29-L70), and token-based hash label preservation (`_is_hash_key_name`, `redactor.py` L106-L115).
4. **Multi-Pipe Prose Preservation & Closed Fence Test:** Removed greedy `_INLINE_PIPE_TABLE_RE` (`formatting.py` L27-L40), closed the fenced block before sentence 2 in `test_tts_formatting.py` (L21-L41), and verified `"Stage A | B passed. Stage C | D is running."` renders `"Stage A B passed. Stage C D is running."`.

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-02`:** `src/mcp_agy_link/mcp_server/formatting.py` (`_clean_lead`, L27-L47; `format_tts_reply`, L50-L64), `src/mcp_agy_link/mcp_server/GEMINI.md` (L1-L15).
- **`REQ-09`:** `src/mcp_agy_link/security/redactor.py` (`redact`, L219-L260; `contains_unredacted_secret`, L263-L268), `src/mcp_agy_link/security/spotlight.py` (`wrap_untrusted`, L22-L35), `src/mcp_agy_link/security/GEMINI.md` (L1-L19).
