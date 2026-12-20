# GEMINI.md - `mcp_agy_link.store`

## What This Module Is
Local SQLite persistence layer (`state.db`) for `mcp-agy-link` job records, queued turns, OAuth 2.1 clients, HMAC-SHA256 OAuth token digests, pairing sessions, and runner telemetry.

## What It Depends On
- Python stdlib `sqlite3`, `os`, `stat`, `hmac`, `hashlib`, `datetime`, and `pathlib`.
- `mcp_agy_link.models` (`JobRecord`, `JobStatus`, `ConversationRef`, `RunnerTelemetry`, `Pathway`).

## What Depends On It
- `runnerd` supervisor, Streamable HTTP `/mcp` server, `stdio` bridge, and `auth` / `pair` CLI commands.

## Security & Behavioral Contracts
1. **No Symlinks & Strict Permissions:** Parent directory is created with `0o700`. `db_path` is verified not to be a symlink via `os.lstat` and opened with `os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW` at `0o600`, with `os.chmod(..., 0o600)` enforced on both creation and re-open.
2. **SQLite Safety:** Uses `WAL` journal mode, `busy_timeout = 3000`, `foreign_keys = ON`, and strictly parameterized SQL queries.
3. **Zero Plaintext Tokens:** `oauth_tokens` stores only HMAC-SHA256 digests of bearer/refresh tokens, never plaintext secrets.
4. **Zero Shadow Antigravity DBs:** This store tracks bridge/runner state only; Antigravity conversation history lives natively in `~/.gemini/antigravity-cli/`.
