# Message to Reality Checker - AGYLINK-3

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-3` - `[M0-03] Implement Linux Landlock ABI v8 Wrapper, UID Split-Brain Guard, fake_agy Simulator, and Live Doctor Probe`
- **Code Commit on `main`:** `c6b7310e994cf97d9b039f3a0ce2ac02c6301477` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50707961978` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage:** `src/mcp_agy_link/agy/__init__.py` (`100.00%`), `src/mcp_agy_link/agy/locks.py` (`100.00%`), `src/mcp_agy_link/cli.py` (`100.00%`), `src/mcp_agy_link/agy/doctor.py` (`97.13%`), `src/mcp_agy_link/agy/sandbox.py` (`96.81%`), `src/mcp_agy_link/agy/proc_safety.py` (`95.18%`), repo aggregate `96.83%` (`140 passed`, `0` warnings).

## Prior Reality Checker Findings Closed (`006dbfb` .. `c6b7310`)
1. **Eliminated `proc.stderr.read()` Pipe Deadlock:** Replaced unbounded `proc.stderr.read()` with selector-bounded `_drain_stderr_bounded` (`100 ms` deadline, `4096`-byte cap, invoked only on `"EOF"` / `BrokenPipeError` in `finally:` immediately before `safe_terminate_sync`, `doctor.py` L122-L145, L326-L364). Verified against a live child writing `"WARNING: non-json startup banner\n"` on `stdout` while blocking on `stdin.read()` (`test_doctor_cli.py` L238-L255).
2. **Raised `doctor.py` Exact 2-Decimal Coverage to `97.13%` (and `sandbox.py` to `96.81%`):** Added real-subprocess tests for live non-JSON banners (first and second request), non-dict `session/new` `"result"`, `BrokenPipeError` on early child `stdin` close, and malformed `hooks.json`/`settings.json` structures (`test_doctor_cli.py` L182-L315).
3. **Pre-Fork `O_NOFOLLOW | O_NONBLOCK` `0o600` Write Preparation:** Moved `import sqlite3` to top-level in `sandbox.py` (L10), added `_touch_secure_nofollow` (`L292-L311`, rejecting symlinks, directories, and FIFOs), and added `prepare_sandbox_write_targets` (`L353-L355`) invoked pre-fork in the parent while post-fork `apply_landlock_in_child` runs with `init_sqlite_wal=False` (`L387`).
4. **Validated & Executed Staged `hooks.json` / `settings.json` Under Landlock:** `_extract_staged_hook_cmd` (`doctor.py` L148-L178) validates `toolPermission == "strict"`, `allowNonWorkspaceAccess is False`, and `hooks.PreToolUse[0].hooks[0].command`, executing that exact command under Landlock (`doctor-probe-output.json` recorded live against host `agy 1.6.1`).

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-05`:** `src/mcp_agy_link/agy/proc_safety.py` (`validate_live_child_pid`, L15-L23; `safe_terminate_sync`, L26-L62; `safe_terminate_async`, L65-L96), `src/mcp_agy_link/agy/locks.py` (`verify_uid_and_db_inode`, L24-L53; `PresenceLock`, L56-L118).
- **`REQ-08`:** `src/mcp_agy_link/agy/doctor.py` (`DoctorReport`, L30-L63; `run_doctor`, L374-L407), `src/mcp_agy_link/cli.py` (`doctor`, L38-L55, L92-L99), `tests/fake_agy/cli.py` (L1-L211).
- **`REQ-09`:** `src/mcp_agy_link/agy/sandbox.py` (`probe_landlock`, L117-L148; `probe_bwrap`, L151-L180; `build_default_sandbox_spec`, L196-L289; `prepare_sandbox_write_targets`, L353-L355; `apply_landlock_in_child`, L382-L457).
