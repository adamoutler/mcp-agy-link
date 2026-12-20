# API & Architecture Specialist Review - `AGYLINK-3`

- **Branch:** `feat/agylink-3`
- **Commit:** `7a22fad`
- **Reviewer:** Backend Architect (`api-specialist-review`) + Security Engineer (`security-review`)
- **Verdict:** **APPROVED**

## 1. Fail-Closed Sandboxing (`src/mcp_agy_link/agy/sandbox.py`)
- Pure-Python `ctypes` Linux Landlock LSM enforcement (syscalls `444`/`445`/`446`) with dynamic ABI bitmask clamping (`_handled_fs_mask_for_abi`) and `PR_SET_NO_NEW_PRIVS`.
- `probe_bwrap()` with AppArmor `userns` remediation guidance, macOS Seatbelt SBPL profile generation, and `build_default_sandbox_spec()` enforcing an additive Pathway 1 read/write allowlist excluding `$HOME` secret vaults and `state.db`.

## 2. UID/Inode Split-Brain Guard & Presence Locks (`src/mcp_agy_link/agy/locks.py`)
- `verify_uid_and_db_inode()` fails closed on `euid=0` vs. non-root daemon mismatch, DB `st_uid` mismatch, or `st_ino` drift.
- `PresenceLock.acquire()` validates `session_uuid` against `_SAFE_SESSION_RE`, opens `<presence_dir>/<session_uuid>.lock` with `O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC` at `0o600`, and acquires non-blocking `fcntl.flock(LOCK_EX | LOCK_NB)`, raising `ConversationBusyError` on contention.

## 3. `doctor` Diagnostics, CLI & Hermetic `fake_agy` (`doctor.py`, `cli.py`, `tests/fake_agy/cli.py`, `agy/GEMINI.md`)
- `mcp-agy-link doctor` (`--json`, `--agy-bin`, `--workspace`) executes UID/inode verification, Landlock & `bwrap` probes, and a Landlock-confined `acp` `initialize` + `session/new` + `PreToolUse` dry-run.
- `tests/fake_agy/cli.py` provides a hermetic line-delimited JSON-RPC `agy acp` simulator with WAL SQLite session creation.
- `agy/GEMINI.md` accurately documents module boundaries, dependencies, and dependents.

## 4. Security Engineer Sign-Off
- `APPROVED` across `sandbox.py`, `locks.py`, `tests/unit/test_landlock_and_sandbox.py`, and `docs/qa/AGYLINK-3/doctor-probe-output.json`.

## 5. Verification Evidence (`docs/qa/AGYLINK-3/`)
- `unit-test-results.txt`: 20/20 unit tests passed, 95.68% total coverage (exceeds 95% gate), including real Landlock child enforcement.
- `build-check.txt`: `ruff` and `mypy --strict` passed across 5 source files.
- `doctor-probe-output.json`: Live probe on host reports `healthy: true`, `landlock_abi: 8`, `bwrap_ok: true`, `acp_handshake_ok: true`, `pre_tool_use_ok: true`.

**VERDICT: APPROVED**
