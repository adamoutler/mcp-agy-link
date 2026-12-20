# Message to Reality Checker — AGYLINK-3

**Ticket:** `AGYLINK-3` (`agy/sandbox.py`, `agy/locks.py`, `agy/doctor.py`, `cli.py doctor`, and `tests/fake_agy/cli.py`)  
**Branch / Commit:** `main` (`2c942ec`, cherry-picked from `feat/agylink-3` `7a22fad`, staged locally)  
**UI Scope:** `N/A - Non-UI Ticket` (see `docs/qa/AGYLINK-3/ui-specialist-review.md`)

## Requirement-to-Implementation & Verification Map

| Requirement / DoD Item | Implementation File & Line Range | Verification / Test Coverage |
| :--- | :--- | :--- |
| **REQ-05 / REQ-09: Kernel Landlock ABI 8 + dynamic bitmask clamping, `bwrap` probe, Seatbelt fallback** | `src/mcp_agy_link/agy/sandbox.py` (L1-307), `src/mcp_agy_link/agy/__init__.py`, `src/mcp_agy_link/agy/GEMINI.md` | `tests/unit/test_landlock_and_sandbox.py` (L1-315), including kernel Landlock `EACCES` enforcement proof on protected paths; `docs/qa/AGYLINK-3/unit-test-results.txt` (20 passed, 95.68% coverage) |
| **REQ-08: UID/inode split-brain guard & BSD `flock` `PresenceLock`** | `src/mcp_agy_link/agy/locks.py` (L1-113) | `tests/unit/test_locks_and_uid_guard.py` (L1-75) |
| **REQ-05 / REQ-09: `doctor` probe & `cli.py doctor` subcommand** | `src/mcp_agy_link/agy/doctor.py` (L1-175), `src/mcp_agy_link/cli.py` (L1-74) | `tests/unit/test_doctor_cli.py` (L1-105), `tests/fake_agy/cli.py` (L1-108), `docs/qa/AGYLINK-3/doctor-probe-output.json` (`"healthy": true`, `"landlock_abi": 8`, `"bwrap_ok": true`, `"acp_handshake_ok": true`) |
| **Lint / Type Gates** | `ruff check`, `mypy --strict` | `docs/qa/AGYLINK-3/build-check.txt` (all exit 0) |

## Proof Artifacts Included in `docs/qa/AGYLINK-3/`
1. `git-diff.patch` — pure `HEAD~1..HEAD` unified diff (zero `docs/qa/` hunks)
2. `unit-test-results.txt` — verbatim `pytest` output (20 passed, 95.68% coverage)
3. `build-check.txt` — verbatim `ruff check` and `mypy --strict` output
4. `doctor-probe-output.json` — live `doctor` probe JSON (`landlock_abi: 8`, `healthy: true`)
5. `api-specialist-review.md` — API specialist review
6. `ui-specialist-review.md` — `N/A - Non-UI Ticket`
7. `message-to-reality-checker.md` — this requirement-to-evidence map
8. `changed-files-manifest.txt` — `sha256sum` manifest verified with `sha256sum -c` (0 failures)
