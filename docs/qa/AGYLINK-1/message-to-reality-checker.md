# Message to Reality Checker - AGYLINK-1

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-1` - `[M0-01] Bootstrap Pure-Python uvx Package, Strict CI/License Gates, XDG Config, and SQLite 0600 State Store`
- **Commit on `main`:** `eb12d77` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50704684362` - 6/6 multi-arch matrix jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **Per-Module Coverage:** `scripts/check_licenses.py` (`96%`), `scripts/check_no_sigkill.py` (`96%`), `src/mcp_agy_link/__init__.py` (`100%`), `src/mcp_agy_link/__main__.py` (`100%`), `src/mcp_agy_link/cli.py` (`100%`), `src/mcp_agy_link/config.py` (`100%`), `src/mcp_agy_link/models.py` (`100%`), `src/mcp_agy_link/store/__init__.py` (`100%`), `src/mcp_agy_link/store/state_db.py` (`95%`), aggregate `96.47%` (`140 passed`, `0` warnings).

## Prior Reality Checker Findings Closed (`211e0e7` .. `eb12d77`)
1. **All 15 `StateDB` CRUD/Telemetry Methods Serialized Under `self._lock`:** Every operation on `self._conn` (`create_job`, `get_job`, `update_job_status`, `delete_job`, `enqueue_turn`, `dequeue_turn`, `upsert_oauth_client`, `get_oauth_client`, `store_oauth_token_digest`, `get_oauth_token_by_digest`, `revoke_oauth_token_digest`, `create_pairing_session`, `get_pairing_session`, `consume_pairing_session`, `get_runner_telemetry`, `close`) acquires `self._lock` (`state_db.py` L199-L516), verified by `test_state_db_multithreaded_rlock_and_post_reopen_wal_hardening` (`ThreadPoolExecutor(max_workers=8)`, `test_state_db.py` L237-L280).
2. **Pre-Open `S_ISREG`, `O_CLOEXEC`, Single-Open `.hmac_key`, & Post-Reopen WAL `0o600` Hardening:** `_open_secure_regular_fd` (`state_db.py` L126-L150) rejects symlinks and non-regular files (`FIFO`/device) before `os.open`, uses `O_NOFOLLOW | _O_CLOEXEC`, opens `.hmac_key` once (`_load_or_create_hmac_key`, L157-L170), and runs `_secure_wal_sidecars` (L173-L192) before `sqlite3.connect` and in `_commit_locked()` (L194-L197). Tested under `os.umask(0o022)` reopen+write and pre-planted symlink/FIFO `-wal` (`test_state_db.py` L282-L315).
3. **CLI `--default-dir` & `--no-yolo` Subparser Wiring + Top-Level `src/mcp_agy_link/GEMINI.md`:** Wired `--default-dir` and `--no-yolo` on `runnerd`, `stdio`, `up`, and `pair` (`cli.py` L23, L70-L81; `test_config_and_models.py` L217-L223) and added `src/mcp_agy_link/GEMINI.md` (L1-L15).
4. **Complete Forensic `git-diff.patch`:** `docs/qa/AGYLINK-1/git-diff.patch` includes all target files including `src/mcp_agy_link/cli.py`, `src/mcp_agy_link/GEMINI.md`, and `uv.lock`.

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-02`:** `config.py` (`AppConfig`, L24-L113), `models.py` (`ConversationRef`, L28-L36; `provisional_slug`, L39-L51).
- **`REQ-05`:** `pyproject.toml` (`TID251`, L42-L50), `scripts/check_no_sigkill.py` (`_NoSigkillVisitor`, L42-L130; `main`, L181-L202), `tests/conftest.py` (`_ban_destructive_process_signals`, L63-L73), `store/state_db.py` (`StateDB`, L82-L516).
- **`REQ-06`:** `config.py` (`allow_yolo`, L29, L81-L82), `models.py` (`Pathway`, L11; `ClientAuthContext`, L70-L75), `cli.py` (`--no-yolo`, L76-L81).
- **`REQ-07`:** `pyproject.toml` (L15-L21), `cli.py` (`build_parser`, L26-L84; `main`, L87-L124), `__main__.py` (L1-L10).
- **`REQ-08`:** `.github/workflows/ci.yml` (L15-L67), `scripts/check_licenses.py` (`_is_spdx_allowed`, L47-L99; `check_licenses`, L183-L202).
