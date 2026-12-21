# Message to Reality Checker - AGYLINK-4

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-4` - `[M1-01] Implement Default-Folder + STT Project Routing, Read-Only SQLite Catalog, and New-vs-Existing Chat Resolver`
- **Commit on `main`:** `d2fc34a` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50701837677` - 6/6 multi-arch matrix jobs passing)
- **Per-Module Coverage:** `src/mcp_agy_link/agy/catalog.py` (`95%` branch+statement coverage), aggregate `96.75%` (`133 passed`, `0` warnings).

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
1. **`REQ-02` (Deterministic `conversation_id` [Omitted = New Chat] & `project` [Omitted = Default Folder] Semantics):**
   - `src/mcp_agy_link/agy/catalog.py` (`_read_json_nofollow`, L132-L150; `_extract_folder_uris`, L153-L172; `discover_projects`, L175-L233; `resolve_workspace`, L236-L285):
     - Omitting `project` (`None` or `""`) returns `config.default_dir` directly (L242-L243).
     - Specifying `project` scans `~/.gemini/config/projects/*.json` (`O_RDONLY | O_NOFOLLOW`, `S_ISREG`, `256 KiB` cap, extracting both flat `folderUri` and nested `gitFolder.folderUri` while skipping placeholder JSONs lacking `folderUri`) plus `<default_dir>/active-projects/*` (skipping symlinks), normalizing hyphens/underscores/spaces/case with `difflib.get_close_matches(..., cutoff=0.82)` fallback and raising `AmbiguousProjectError` (L43-L48) or `UnknownProjectError` (L39-L40).
   - `src/mcp_agy_link/agy/catalog.py` (`resolve_conversation`, L477-L573):
     - With `default_to_new=True` (for `send_msg` and `send_msg_yolo`), omitting `query` (`None`, `""`, or `"new"`) always returns `NewConversationTarget` (L98-L102, L496-L499).
2. **`REQ-03` (Off-Desk Voice `wait_seconds=8`, Tokenized Lookup, `cancel_turn` & Webhooks):**
   - `src/mcp_agy_link/agy/catalog.py` (`open_readonly_summary_db`, L288-L304; `_query_db_conversations`, L352-L383; `list_conversations`, L386-L448):
     - Opens CLI and Desktop `conversation_summaries.db` via `file:<quoted>?mode=ro` (rejecting symlinks via `os.lstat`, never passing `immutable=1`, and executing `PRAGMA busy_timeout = 3000; PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;`), checks `PRAGMA table_info` for `1.5.30` (no `killed` column) vs. `1.6.1` (`killed` column) compatibility using static SQL constants (L334-L349), filters top-level conversations (`COALESCE(parent_conversation_id, '') = '' AND COALESCE(nesting_depth, 0) = 0`), deduplicates across CLI/Desktop DBs by `MAX(last_modified_time)`, overlays `StateDB` active turns, and formats canonical `"<Title>" (UUID: <uuid>)`.
   - `src/mcp_agy_link/agy/catalog.py` (`resolve_conversation`, L477-L573):
     - Resolves existing threads in strict precedence: (1) `"latest"`, (2) full 36-char UUIDv4 or canonical `"<Title>" (UUID: <uuid>)` (enforcing `ProjectConversationMismatchError` when `project` conflicts), (3) 8+ char hex/hyphenated UUID prefix, (4) exact case-insensitive title, (5) case-insensitive substring and multi-word token match (failing closed via `AmbiguousConversationError` with top 3 canonical candidates).

## Unit Test Coverage Map
- `tests/unit/test_catalog_and_resolver.py` (L118-L867): Covers `resolve_workspace(None)` default-folder routing, STT normalization (`"mcp agy link"` -> `"mcp-agy-link"`), flat + nested `gitFolder.folderUri` extraction, `1.5.30` and `1.6.1` SQLite fixtures, `PRAGMA query_only = ON` write rejection, concurrent WAL writer `busy_timeout = 3000`, `NewConversationTarget` vs. `ExistingConversationTarget`, `AmbiguousConversationError` top-3 candidate formatting, and `ProjectConversationMismatchError`.
