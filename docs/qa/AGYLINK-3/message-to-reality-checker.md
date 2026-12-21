# Message to Reality Checker - AGYLINK-3

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-3` - `[M0-03] Implement Linux Landlock ABI v8 Wrapper, UID Split-Brain Guard, fake_agy Simulator, and Live Doctor Probe`
- **Code Commit on `main`:** `5ddb9257fa0f66ac22360c5aa9aa71bf345d47e3` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50710051691` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage:** `src/mcp_agy_link/agy/__init__.py` (`100.00%`), `src/mcp_agy_link/cli.py` (`100.00%`), `src/mcp_agy_link/agy/locks.py` (`98.08%`), `src/mcp_agy_link/agy/sandbox.py` (`96.81%`), `src/mcp_agy_link/agy/proc_safety.py` (`95.18%`), `src/mcp_agy_link/agy/doctor.py` (`95.06%`), repo aggregate `96.70%` (`140 passed`, `0` warnings).

## Prior Reality Checker Findings Closed (`5ddb925`)
1. **`run_doctor()` Short-Circuits Before `_run_acp_handshake()` When `not uid_ok`:** Updated `doctor.py` (L417-L429) so `euid == 0` and `UidSplitBrainError` return `acp_handshake_ok=False` (`"skipped: uid/inode check failed"`) without creating overlays, WAL files, or `agy acp` processes; updated `test_doctor_uid_and_root_checks` (`test_doctor_cli.py` L77-L110) to pass real `fake_agy` + `overlay_app_data_dir` and assert `not overlay_app_data_dir.exists()`.
2. **`_check_uid_and_db()` Uses `os.lstat` & Validates Ancestor Profile Directories:** Replaced `cli_db_path.exists()` with `os.lstat(cli_db_path)` (`doctor.py` L71-L99), rejecting dangling symlinks and mismatched-UID / symlinked parent directories (`test_doctor_cli.py` L112-L157).
3. **`PresenceLock.acquire` Symlinked-Dir / FIFO / `0o600` Hardening & Executable `100755` `fake_agy`:** Hardened `PresenceLock.acquire` (`locks.py` L76-L115; `test_locks_and_uid_guard.py` L144-L156), marked `tests/fake_agy/cli.py` `100755`, and exercised direct `./cli.py acp` + `PRE_TOOL_USE_CMD` Python sentinel execution under `apply_landlock_in_child(spec)` (`test_landlock_and_sandbox.py` L375-L410).

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-05`:** `src/mcp_agy_link/agy/proc_safety.py` (`validate_live_child_pid`, L15-L23; `safe_terminate_sync`, L26-L62; `safe_terminate_async`, L65-L96), `src/mcp_agy_link/agy/locks.py` (`verify_uid_and_db_inode`, L24-L53; `PresenceLock`, L56-L134).
- **`REQ-08`:** `src/mcp_agy_link/agy/doctor.py` (`DoctorReport`, L31-L64; `run_doctor`, L401-L441), `src/mcp_agy_link/cli.py` (`doctor`, L38-L55, L92-L99), `tests/fake_agy/cli.py` (L1-L211, mode `100755`).
- **`REQ-09`:** `src/mcp_agy_link/agy/sandbox.py` (`probe_landlock`, L117-L148; `probe_bwrap`, L151-L180; `build_default_sandbox_spec`, L196-L289; `prepare_sandbox_write_targets`, L353-L355; `apply_landlock_in_child`, L382-L457).
