# Specialist Review - AGYLINK-1

- **Reviewer Role:** Backend Architect (`persona-backend-architect`)
- **Commit:** `eb12d77` (CI run `50704684362` - 6/6 multi-arch matrix jobs passing)
- **Requirements:** `REQ-02`, `REQ-05`, `REQ-06`, `REQ-07`, `REQ-08`
- **Verdict:** `APPROVED`

## Summary of Verified Remediations & File/Line Citations
1. **`StateDB` `RLock` Serialization (`src/mcp_agy_link/store/state_db.py`, `95%` coverage):**
   - Verified all 15 CRUD/telemetry methods plus `close` serialize under `self._lock` (`threading.RLock()`): `close` (L199-L202), `create_job` (L212-L255), `get_job` (L257-L274), `update_job_status` (L276-L298), `delete_job` (L300-L305), `enqueue_turn` (L309-L328), `dequeue_turn` (L330-L335), `upsert_oauth_client` (L339-L358), `get_oauth_client` (L360-L369), `store_oauth_token_digest` (L371-L386), `get_oauth_token_by_digest` (L388-L397), `revoke_oauth_token_digest` (L399-L407), `create_pairing_session` (L411-L428), `get_pairing_session` (L430-L439), `consume_pairing_session` (L441-L475), and `get_runner_telemetry` (L479-L516).
2. **Secure Regular FD & Single-Open `.hmac_key` (`src/mcp_agy_link/store/state_db.py`):**
   - `_open_secure_regular_fd` (L126-L150) checks `stat.S_ISLNK(st.st_mode)` and `not stat.S_ISREG(st.st_mode)` before `os.open`, opens with `os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | _O_CLOEXEC` (L140), and re-verifies `stat.S_ISREG(fstat.st_mode)` + `os.fchmod(fd, 0o600)`.
   - `_load_or_create_hmac_key` (L157-L170) opens `.hmac_key` once via `_open_secure_regular_fd(key_path)` without any two-open TOCTOU window.
3. **WAL Sidecar Hardening (`src/mcp_agy_link/store/state_db.py`):**
   - `_secure_wal_sidecars` (L173-L192) runs in `__init__` (L86) before `sqlite3.connect` and in `_commit_locked()` (L194-L197) both before and after `self._conn.commit()`.
4. **CLI Runtime Flag Wiring & Package Manifest (`src/mcp_agy_link/cli.py`, `src/mcp_agy_link/GEMINI.md`):**
   - `_RUNTIME_CONFIG_SUBCOMMANDS` (`runnerd`, `stdio`, `up`, `pair` at L23) wires `--default-dir` and `--no-yolo` (`cli.py` L70-L81, `100%` coverage).
   - `src/mcp_agy_link/GEMINI.md` (L1-L15) documents the top-level package alongside `src/mcp_agy_link/store/GEMINI.md` (L1-L18).
5. **No-`SIGKILL` & License Gates (`pyproject.toml`, `.github/workflows/ci.yml`, `scripts/check_no_sigkill.py`, `scripts/check_licenses.py`, `tests/conftest.py`):**
   - Ruff `TID251`, `scripts/check_no_sigkill.py` (`96%` coverage), `tests/conftest.py` session firewall, and `scripts/check_licenses.py` (`96%` coverage) all pass cleanly.
6. **Concurrency & Sidecar Tests (`tests/unit/test_state_db.py`, `tests/unit/test_config_and_models.py`):**
   - `test_state_db_multithreaded_rlock_and_post_reopen_wal_hardening` (`test_state_db.py` L237-L315) exercises `ThreadPoolExecutor(max_workers=8)`, reopen-write under `os.umask(0o022)` verifying `0o600` on `-wal`, and pre-planted symlinked and FIFO `-wal` sidecar rejection (`PermissionError`).
   - `test_cli_runtime_subparsers_accept_default_dir_and_no_yolo` (`test_config_and_models.py` L217-L223) verifies `--default-dir` and `--no-yolo` parsing on `runnerd`, `stdio`, `up`, and `pair`.
