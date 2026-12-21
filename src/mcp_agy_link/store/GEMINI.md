# GEMINI.md - `mcp_agy_link.store`

## What This Module Is
Local SQLite persistence layer (`state.db`) for `mcp-agy-link` job records, queued turns, OAuth 2.1 clients, HMAC-SHA256 OAuth token digests, pairing sessions, and runner telemetry.

## What It Depends On
- Python stdlib `sqlite3`, `os`, `stat`, `hmac`, `hashlib`, `datetime`, and `pathlib`.
- `mcp_agy_link.models` (`JobRecord`, `JobStatus`, `ConversationRef`, `RunnerTelemetry`, `Pathway`).

## What Depends On It
- `runnerd` supervisor, Streamable HTTP `/mcp` server, `stdio` bridge, and `auth` / `pair` CLI commands.

## Security & Behavioral Contracts
1. **No Symlinks & Strict Permissions:** Parent directory is verified not to be a symlink via `os.lstat` and set to `0o700`. `db_path`, `.hmac_key`, and any `-wal`/`-shm` sidecars are verified not to be symlinks or non-regular files (FIFOs/devices) via `os.lstat`, `os.O_NOFOLLOW`, and `stat.S_ISREG`, with `os.fchmod(fd, 0o600)` enforced on both creation and re-open.
2. **CSPRNG HMAC Key:** `hash_token(token, *, key=...)` requires an explicit non-empty key. `StateDB` auto-generates and persists a 32-byte CSPRNG key in `<db_dir>/.hmac_key` (`0o600`) when no `hmac_key` is passed.
3. **SQLite Safety & Threading:** Uses `WAL` journal mode, `busy_timeout = 3000`, `foreign_keys = ON`, `secure_delete = ON`, `threading.RLock()` serialization, and strictly parameterized SQL queries.
4. **Zero Plaintext Tokens:** `oauth_tokens` and `pairing_sessions` store only HMAC-SHA256 digests, never plaintext secrets. `consume_pairing_session` validates `code_digest` in constant time, expiry, and unconsumed state.
5. **Zero Shadow Antigravity DBs:** This store tracks bridge/runner state only; Antigravity conversation history lives natively in `~/.gemini/antigravity-cli/`.
