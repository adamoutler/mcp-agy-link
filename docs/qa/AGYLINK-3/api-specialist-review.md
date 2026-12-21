# Application Security Specialist Review - AGYLINK-3

- **Reviewer:** Application Security Engineer (`persona-security-engineer`)
- **Commit Reviewed:** `5ddb9257fa0f66ac22360c5aa9aa71bf345d47e3` (`5ddb925`)
- **Verdict:** `APPROVED`

## Verification Summary

1. **`run_doctor()` Fail-Closed Short-Circuit on `not uid_ok` (`src/mcp_agy_link/agy/doctor.py` L414-L429):**
   - `run_doctor` runs `_check_uid_and_db(db_path)` first and short-circuits `_run_acp_handshake` whenever `not uid_ok` (`acp_ok = False`, `acp_detail = "skipped: uid/inode check failed"`, `pre_tool_ok = False`), preventing root/mismatched-UID execution from staging overlays, pre-creating WAL sidecars, or spawning `agy acp` (verified against real `fake_agy` in `tests/unit/test_doctor_cli.py` L77-L110).

2. **`_check_uid_and_db` `os.lstat` & Ancestor Profile Directory Validation (`src/mcp_agy_link/agy/doctor.py` L67-L99):**
   - Replaces `Path.exists()` with `os.lstat(cli_db_path)` (rejecting dangling symlinks and symlink loops fail-closed) and, when `cli_db_path` is absent (`FileNotFoundError`), inspects `cli_db_path.parent` and `cli_db_path.parent.parent` via `os.lstat` to reject symlinked or mismatched-UID profile directories (`test_doctor_cli.py` L112-L157).

3. **`PresenceLock.acquire` Symlinked-Directory / FIFO / `0o600` Hardening & Executable `100755` `fake_agy` (`src/mcp_agy_link/agy/locks.py` L76-L115):**
   - Rejects symlinked `presence_dir` before and after `mkdir(mode=0o700)`, opens `.lock` with `O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` (`0o600`), verifies `stat.S_ISREG(os.fstat(fd).st_mode)` (rejecting pre-planted FIFOs), and enforces `0o700` / `0o600` permissions (`tests/unit/test_locks_and_uid_guard.py` L144-L156).
   - `tests/fake_agy/cli.py` is directly executable (`100755`) and exercises `PRE_TOOL_USE_CMD` sentinel execution under `apply_landlock_in_child(spec)` (`tests/unit/test_landlock_and_sandbox.py` L375-L410).
