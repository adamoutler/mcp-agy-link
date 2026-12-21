# Forensic Reality Checker QA Audit Report - `AGYLINK-3`

- **Ticket:** `AGYLINK-3` (`[M0-03] Implement Linux Landlock ABI v8 Wrapper, UID Split-Brain Guard, fake_agy Simulator, and Live Doctor Probe`)
- **Repository & Branch:** `/home/adamoutler/gemini-agy-link` (`main` @ `0123daa1aecda727d36047caaa95f0bd598dd961`, code commit `5ddb9257fa0f66ac22360c5aa9aa71bf345d47e3`)
- **Verdict:** `READY` (`decision: "approve"`)
- **Grade:** `A`

---

## 1. Primary Source & Proof Files Inspected (`cited_files`)

### Production Source, Build & Static/Runtime Enforcement Files (`HEAD`)
- [__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/__init__.py#L1-L102)
- [GEMINI.md](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/GEMINI.md#L1-L25)
- [proc_safety.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/proc_safety.py#L1-L96)
- [sandbox.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/sandbox.py#L1-L457)
- [locks.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/locks.py#L1-L128)
- [doctor.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/doctor.py#L1-L443)
- [cli.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/cli.py#L1-L135)
- [overlay.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/overlay.py#L1-L230)
- [quota.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/quota.py#L1-L184)
- [hook_guard.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/security/hook_guard.py#L1-L120)
- [check_no_sigkill.py](file:///home/adamoutler/gemini-agy-link/scripts/check_no_sigkill.py#L1-L206)
- [pyproject.toml](file:///home/adamoutler/gemini-agy-link/pyproject.toml#L1-L76)
- [ci.yml](file:///home/adamoutler/gemini-agy-link/.github/workflows/ci.yml#L1-L67)
- [03-architecture-and-implementation-plan.md](file:///home/adamoutler/gemini-agy-link/docs/03-architecture-and-implementation-plan.md#L1-L196)

### Hermetic Simulator & Unit Test Files (`HEAD`)
- [__init__.py](file:///home/adamoutler/gemini-agy-link/tests/fake_agy/__init__.py#L1)
- [cli.py](file:///home/adamoutler/gemini-agy-link/tests/fake_agy/cli.py#L1-L211)
- [conftest.py](file:///home/adamoutler/gemini-agy-link/tests/conftest.py#L1-L73)
- [test_proc_safety.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_proc_safety.py#L1-L159)
- [test_landlock_and_sandbox.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_landlock_and_sandbox.py#L1-L450)
- [test_locks_and_uid_guard.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_locks_and_uid_guard.py#L1-L161)
- [test_doctor_cli.py](file:///home/adamoutler/gemini-agy-link/tests/unit/test_doctor_cli.py#L1-L467)

### Forensic Proof Packet Artifacts (`docs/qa/AGYLINK-3/`)
- [changed-files-manifest.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/changed-files-manifest.txt#L1-L7)
- [git-diff.patch](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/git-diff.patch#L1-L2913)
- [unit-test-results.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/unit-test-results.txt#L1-L215)
- [build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/build-check.txt#L1-L93)
- [doctor-probe-output.json](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/doctor-probe-output.json#L1-L12)
- [api-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/api-specialist-review.md#L1-L17)
- [ui-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/ui-specialist-review.md#L1)
- [message-to-reality-checker.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/message-to-reality-checker.md#L1-L16)

---

## 2. Scoped Definition of Done Verification (`dod_checks`)

| DoD Clause | Status | Primary Source & Forensic Proof (`file:line`) |
| :--- | :---: | :--- |
| **1. Implementation:** All 9 target files exist and implement `proc_safety` (`UnsafeProcessHandleError`, `validate_live_child_pid`, `safe_terminate_sync`, `safe_terminate_async`), `SandboxSpec`, `probe_landlock`, `probe_bwrap`, `build_seatbelt_profile`, `apply_landlock_in_child`, `verify_uid_and_db_inode`, `PresenceLock`, `tests/fake_agy/cli.py`, and `mcp-agy-link doctor` with zero `SIGKILL`/`os.killpg`/`.kill()`. | **PASS** | [__init__.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/__init__.py#L1-L102), [GEMINI.md](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/GEMINI.md#L1-L25), [proc_safety.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/proc_safety.py#L11-L96), [sandbox.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/sandbox.py#L84-L448), [locks.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/locks.py#L16-L128), [doctor.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/doctor.py#L30-L443), [cli.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/cli.py#L38-L99), [tests/fake_agy/cli.py](file:///home/adamoutler/gemini-agy-link/tests/fake_agy/cli.py#L1-L211) (`mode 100755`). Verified line-by-line against [git-diff.patch](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/git-diff.patch#L1-L2913). |
| **2. Unit Tests:** All 4 test files pass (`0` failures / `0` warnings under `filterwarnings = ["error"]`, `>=95%` branch coverage on every individual touched module). | **PASS** | [unit-test-results.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/unit-test-results.txt#L155-L215): `140 passed in 7.20s`, `EXIT_CODE=0`. Exact 2-decimal branch coverage on touched modules: `agy/__init__.py` (`100.00%`), `cli.py` (`100.00%`), `agy/locks.py` (`98.08%`), `agy/sandbox.py` (`96.81%`), `agy/proc_safety.py` (`95.18%`), `agy/doctor.py` (`95.06%`), aggregate `96.70%`. |
| **3. Build/Lint & Multi-Arch CI:** `check_no_sigkill.py`, `ruff check`, `ruff format --check`, and `mypy --strict` all exit `0`; universal `py3-none-any.whl` builds and installs via `--no-build`; public multi-arch CI green. | **PASS** | [build-check.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/build-check.txt#L1-L65): `check_no_sigkill.py` (`0 violations`, `EXIT_CODE=0`), `ruff check` (`EXIT_CODE=0`), `ruff format --check` (`46 files already formatted`, `EXIT_CODE=0`), `mypy --strict` (`41 source files`, `EXIT_CODE=0`), `uv build --wheel` + `--no-build` + `check_licenses.py` (`EXIT_CODE=0`), GitHub Actions run `50710051691` (`5ddb925`) 6/6 jobs green (`ubuntu-latest` `x86_64` + `ubuntu-24.04-arm` `aarch64`, Python `3.11`/`3.12`/`3.13`). |
| **4. Specialist Reviews:** `api-specialist-review.md` `APPROVED` and `ui-specialist-review.md` literal `N/A - Non-UI Ticket`. | **PASS** | [api-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/api-specialist-review.md#L1-L17) (`Verdict: APPROVED`, reviewing commit `5ddb925`); [ui-specialist-review.md](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/ui-specialist-review.md#L1) (`N/A - Non-UI Ticket`). |
| **5. Proof Packet:** All 7 standard artifacts plus `doctor-probe-output.json` present, non-placeholder, and indexed in `changed-files-manifest.txt`. | **PASS** | [changed-files-manifest.txt](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/changed-files-manifest.txt#L1-L7) lists SHA-256 hashes for all 7 peer proof files including [doctor-probe-output.json](file:///home/adamoutler/gemini-agy-link/docs/qa/AGYLINK-3/doctor-probe-output.json#L1-L12) (live host `landlock_abi: 8`, `euid: 1000`, `healthy: true`, `acp_handshake_ok: true`, `pre_tool_use_ok: true`). |

---

## 3. Adversarial & Security Checks (`adversarial_checks`)

1. **Zero-`SIGKILL` / Zero-`killpg` / `MagicMock().pid == 1` Hazard Defense (`REQ-05`):**
   - [proc_safety.py](file:///home/adamoutler/gemini-agy-link/src/mcp_agy_link/agy/proc_safety.py#L15-L23) enforces `type(pid) is not int or pid <= 1` plus `pid in (os.getpid(), os.getppid())` and `isinstance(proc, subprocess.Popen | asyncio.subprocess.Process)`. Enforced across Ruff `TID251`, `check_no_sigkill.py`, and `tests/conftest.py`.
2. **Linux Landlock LSM ABI v1..v8 Ctypes ABI Alignment, Dynamic Bitmask Clamping & Kernel `EACCES` Proof (`REQ-08`, `REQ-09`):**
   - `_LandlockPathBeneathAttr` sets `_pack_ = 1` (`sizeof == 12`); `_handled_fs_mask_for_abi` clamps bits dynamically across ABI 1..8; kernel enforcement proven in a real forked child receiving `EACCES` on `~/.ssh/id_ed25519`, `~/.aws/credentials`, `state.db`, workspace writes/unlinks, and `.git/` writes while completing `fake_agy acp` + `PRE_TOOL_USE_CMD`.
3. **UID/Inode Split-Brain Short-Circuit & Ancestor Symlink/Ownership Defense (`REQ-05`, `REQ-08`):**
   - `_check_uid_and_db` uses `os.lstat` and walks parent/grandparent profile directories via `os.lstat` when the DB is not yet created. `run_doctor` short-circuits `_run_acp_handshake` when `not uid_ok` (`"skipped: uid/inode check failed"`).
4. **`PresenceLock` TOCTOU, Symlink, FIFO, Path Traversal & `FD_CLOEXEC` Isolation (`REQ-05`):**
   - `PresenceLock.acquire` validates `os.lstat(presence_dir)` (`0o700`), opens `<uuid>.lock` with `O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` (`0o600`), checks `stat.S_ISREG(os.fstat(fd).st_mode)` + `os.fchmod(fd, 0o600)`, verifies `FD_CLOEXEC`, and acquires `LOCK_EX | LOCK_NB`.
5. **Non-Deadlocking `doctor` JSON-RPC Framing & Real `PreToolUse` Hook Probe (`REQ-08`, `REQ-09`):**
   - `_read_rpc_response_by_id` and `_drain_stderr_bounded` use `selectors.DefaultSelector()` with strict monotonic deadlines, `finally:` guarantees `safe_terminate_sync(proc)` teardown, and `_run_pre_tool_use_probe` parses staged `settings.json`/`hooks.json` and executes both `allow` and `deny` `hook-guard` probes inside Landlock.

---

## 4. Final Certification

- **Overall Quality Rating (`Grade`):** `A`
- **Production Readiness (`Verdict`):** `READY` (`decision: "approve"`)
