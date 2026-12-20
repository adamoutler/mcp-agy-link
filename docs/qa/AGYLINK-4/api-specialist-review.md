# API & Architecture Specialist Review - `AGYLINK-4`

- **Branch:** `feat/agylink-4`
- **Commit:** `c4e9ba5`
- **Reviewer:** Backend Architect (`api-specialist-review`) + Security Engineer (`security-review`)
- **Verdict:** **APPROVED**

## 1. Project Discovery & Workspace Resolution (`src/mcp_agy_link/agy/catalog.py`)
- `discover_projects()` extracts both flat (`folderUri`) and nested (`gitFolder.folderUri`) resources from `~/.gemini/config/projects/*.json` and `<default_dir>/active-projects/*`, skips placeholder JSONs without `folderUri`, and skips symlinks (`os.O_RDONLY | os.O_NOFOLLOW`).
- `resolve_workspace()` enforces `REQ-02`: `project=None` or `""` resolves directly to `AppConfig.default_dir`; named projects use STT-tolerant separator/case normalization and fuzzy matching, failing closed with `UnknownProjectError` or `AmbiguousProjectError`.

## 2. Read-Only Summary DB & Conversation Resolution (`catalog.py`)
- `open_readonly_summary_db()` opens `conversation_summaries.db` via `file:...?mode=ro` with `PRAGMA busy_timeout = 3000`, `PRAGMA query_only = ON`, and `PRAGMA trusted_schema = OFF` (never `immutable=1`).
- `list_conversations()` deduplicates across Antigravity homes, filters top-level non-archived threads, and overlays active `StateDB` job statuses.
- `resolve_conversation()` enforces `REQ-02`/`REQ-03`: `conversation_id` omitted/`""`/`"new"` returns `NewConversationTarget`; provided values resolve by full UUID, `"<Title>" (UUID: <uuid>)`, 8+ char UUID prefix, exact title, substring, multi-word tokens, or `"latest"` into `ExistingConversationTarget`, failing closed on `AmbiguousConversationError`, `ConversationNotFoundError`, or `ProjectConversationMismatchError`.

## 3. Security Engineer Sign-Off
- `APPROVED` across `catalog.py` (`O_NOFOLLOW`, `?mode=ro` + strict PRAGMAs, fail-closed ambiguity/mismatch errors, `.resolve()` workspace boundary checks).

## 4. Verification Evidence (`docs/qa/AGYLINK-4/`)
- `unit-test-results.txt`: 8/8 unit tests passed, 98.28% total coverage (exceeds 95% gate), including concurrent WAL reads and ambiguity/mismatch error paths.
- `build-check.txt`: `ruff check`, `ruff format --check`, and `mypy --strict` all passed.

**VERDICT: APPROVED**
