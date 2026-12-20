# GEMINI.md - `mcp_agy_link.agy`

## What This Module Is
`mcp_agy_link.agy` implements the local Antigravity (`agy`) runtime boundary:
- `sandbox.py`: Fail-closed Landlock LSM (`ctypes` syscalls 444/445/446 with dynamic ABI bitmask clamping), `bwrap` user-namespace probing with AppArmor remediation, macOS Seatbelt SBPL generation, and `build_default_sandbox_spec` (Pathway 1 additive allowlist).
- `locks.py`: `$UID` / DB owner / `st_ino` split-brain verification (`verify_uid_and_db_inode`) and non-blocking exclusive BSD `flock` presence locks (`PresenceLock`).
- `doctor.py`: Runtime diagnostics (`run_doctor`, `DoctorReport`) executing UID/inode checks, Landlock & bwrap probes, and a Landlock-confined `acp` JSON-RPC handshake + `PreToolUse` dry-run.

## What It Depends On
- Python stdlib (`ctypes`, `fcntl`, `os`, `subprocess`, `dataclasses`, `pathlib`, `json`, `shlex`).
- Local Linux kernel Landlock LSM (or `bwrap` / macOS `sandbox-exec`) and `agy` (or `tests.fake_agy.cli` in hermetic tests).

## What Depends On It
- `mcp_agy_link.cli` (`doctor` subcommand).
- Future `runnerd` and Pathway 1 (`send_msg`) execution layers.
