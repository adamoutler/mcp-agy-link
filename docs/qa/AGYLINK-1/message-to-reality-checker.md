# Message to Reality Checker — AGYLINK-1

**Ticket:** `AGYLINK-1` (Wave 0 Canary: Bootstrap `uvx` package, CI, config, models, and `0600` `StateDB`)  
**Branch / Commit:** `main` (`e500a87`, merged fast-forward from `feat/agylink-1`)  
**UI Scope:** `N/A - Non-UI Ticket` (see `docs/qa/AGYLINK-1/ui-specialist-review.md`)

## Requirement-to-Implementation & Verification Map

| Requirement / DoD Item | Implementation File & Line Range | Verification / Test Coverage |
| :--- | :--- | :--- |
| **REQ-02: Pure-Python `uvx` / `py3-none-any.whl` package (`>=3.11,<3.14`), 5 direct deps, MIT `LICENSE`, `uv.lock`** | `pyproject.toml` (L1-63), `LICENSE` (L1-21), `uv.lock` (L1-942), `src/mcp_agy_link/__init__.py` (L1-5), `src/mcp_agy_link/__main__.py` (L1-10) | `uv build --wheel` exits 0 (`dist/mcp_agy_link-0.1.0-py3-none-any.whl`), `scripts/check_licenses.py` (L1-140) exits 0 (`docs/qa/AGYLINK-1/build-check.txt`) |
| **REQ-05: `AppConfig` (`--default-dir`, `MCP_AGY_DEFAULT_DIR`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `allow_yolo`, `wait_seconds` clamped `0..15`)** | `src/mcp_agy_link/config.py` (`_clamp_wait_seconds` L20-21, `AppConfig` L24-103) | `tests/unit/test_config_and_models.py` (L1-130); `src/mcp_agy_link/config.py` 100% coverage |
| **REQ-06: `ConversationRef.format_canonical()` (`"<Human Title>" (UUID: <uuid>)`) & `provisional_slug()`** | `src/mcp_agy_link/models.py` (`JobStatus` L17-24, `ConversationRef` L27-35, `provisional_slug` L38-47, `JobRecord` L50-61, `ClientAuthContext` L64-70, `RunnerTelemetry` L73-79) | `tests/unit/test_config_and_models.py` (L1-130); `src/mcp_agy_link/models.py` 100% coverage |
| **REQ-07: CLI dispatcher (`doctor`, `hook-guard`, `runnerd`, `stdio`, `up`, `pair`, `auth`, `--version`)** | `src/mcp_agy_link/cli.py` (`_SUBCOMMANDS` L11-19, `build_parser` L22-36, `main` L39-47) | `tests/unit/test_config_and_models.py`; `src/mcp_agy_link/cli.py` 100% coverage |
| **REQ-08: `0600` `StateDB` (`state.db` only, `0700` dir, `0600` file, WAL, `busy_timeout`, `JobRecord` CRUD, OAuth token/client/code persistence)** | `src/mcp_agy_link/store/state_db.py` (L1-374), `src/mcp_agy_link/store/__init__.py` (L1-5), `src/mcp_agy_link/store/GEMINI.md` (L1-17) | `tests/unit/test_state_db.py` (L1-124); `src/mcp_agy_link/store/state_db.py` 99% coverage |
| **CI/CD & Quality Gates (`ruff check`, `ruff format --check`, `mypy --strict`, `pytest --cov-fail-under=95`, `check_licenses.py`)** | `.github/workflows/ci.yml` (L1-61), `scripts/check_licenses.py` (L1-140) | `docs/qa/AGYLINK-1/unit-test-results.txt` (15 passed, 97.15% total coverage, exit 0) & `docs/qa/AGYLINK-1/build-check.txt` (all exit 0) |

## Proof Artifacts Included in `docs/qa/AGYLINK-1/`
1. `git-diff.patch` — pure `56a44f2..e500a87` unified diff (zero `docs/qa/` hunks)
2. `unit-test-results.txt` — verbatim `pytest` output (15 passed, 97.15% coverage)
3. `build-check.txt` — verbatim `ruff check`, `ruff format --check`, `mypy --strict`, `uv build --wheel`, and `check_licenses.py` output
4. `api-specialist-review.md` — API specialist review
5. `ui-specialist-review.md` — `N/A - Non-UI Ticket`
6. `message-to-reality-checker.md` — this requirement-to-evidence map
7. `changed-files-manifest.txt` — `sha256sum` manifest verified with `sha256sum -c` (0 failures)
