# Specialist Review - AGYLINK-4

- **Reviewer Role:** Backend Architect (`persona-backend-architect`)
- **Commit:** `d2fc34a`
- **Requirements:** `REQ-02`, `REQ-03`
- **Verdict:** `APPROVED`

## Verified File & Line Citations
1. **Project Discovery & STT Routing (`src/mcp_agy_link/agy/catalog.py`, `95%` coverage):**
   - `_extract_folder_uris` (L153-L172) extracts both direct `folderUri` and nested `gitFolder.folderUri` from `projectResources.resources`.
   - `discover_projects` (L175-L233) reads `~/.gemini/config/projects/*.json` via `_read_json_nofollow` (`O_RDONLY | O_NOFOLLOW`, `stat.S_ISREG`, 256 KiB cap at L132-L150) and `<default_dir>/active-projects/*` (skipping symlinks).
   - `resolve_workspace` (L236-L285) defaults to `config.default_dir` when `project` is `None`/blank, performs normalized exact matching on `name` and `project_id`, and falls back to `difflib.get_close_matches(..., cutoff=0.82)` for STT tolerance, failing closed via `AmbiguousProjectError` or `UnknownProjectError`.
2. **Read-Only Dual-Home Summary DB (`src/mcp_agy_link/agy/catalog.py`):**
   - `open_readonly_summary_db` (L288-L304): Rejects symlinks via `os.lstat` + `stat.S_ISLNK`, opens with `file:<quoted_path>?mode=ro` (explicitly without `immutable=1` so live WAL updates remain visible), and sets `PRAGMA busy_timeout = 3000;`, `PRAGMA query_only = ON;`, and `PRAGMA trusted_schema = OFF;`.
   - `_query_db_conversations` (L352-L383): Inspects `PRAGMA table_info(conversation_summaries)` to select static SQL `_SELECT_SUMMARIES_WITH_KILLED_SQL` (`1.6.1+`) or `_SELECT_SUMMARIES_NO_KILLED_SQL` (`1.5.30`), filtering top-level (`COALESCE(parent_conversation_id, '') = ''`, `COALESCE(nesting_depth, 0) = 0`), non-killed conversations.
   - `list_conversations` (L386-L448): Deduplicates CLI and Desktop DBs by `conversation_id` (`MAX(last_modified_time)`), overlays `StateDB` active turns, and formats via `ConversationRef.format_canonical()`.
3. **Deterministic Conversation Resolution (`src/mcp_agy_link/agy/catalog.py`):**
   - `resolve_conversation` (L477-L573): Returns `NewConversationTarget` when `default_to_new=True` and `query` is `None`/`""`/`"new"`, and resolves existing chats in strict precedence: `"latest"`, exact UUID / canonical `"(UUID: <uuid>)"` (raising `ProjectConversationMismatchError` on project mismatch), 8+ char UUID prefix, exact title, substring, and multi-word tokens (raising `AmbiguousConversationError` with top 3 canonical candidates when ambiguous).

## Security & Test Adequacy Assessment
- `tests/unit/test_catalog_and_resolver.py` (L118-L867) exercises `1.5.30` and `1.6.1` SQLite WAL fixtures, concurrent WAL writer `busy_timeout=3000`, `PRAGMA query_only=ON` write rejection, symlink rejection, flat + nested `gitFolder.folderUri` parsing, and full resolver precedence at `95%` branch+statement coverage.
