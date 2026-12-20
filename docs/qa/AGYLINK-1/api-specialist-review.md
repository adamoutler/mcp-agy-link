# API & Architecture Specialist Review - `AGYLINK-1`

- **Branch:** `feat/agylink-1`
- **Commit:** `e500a87`
- **Reviewer:** Backend Architect (`api-specialist-review`) + Security Engineer (`security-review`)
- **Verdict:** **APPROVED**

## 1. Packaging, Dependencies & CI (`pyproject.toml`, `.github/workflows/ci.yml`, `scripts/check_licenses.py`)
- Pure-Python universal wheel (`py3-none-any.whl`) via `hatchling` with `requires-python = ">=3.11,<3.14"`.
- Direct runtime dependencies match the frozen 5-package surface: `mcp>=1.28.1,<2.0.0`, `starlette`, plain `uvicorn` (no `[standard]`), `httpx`, and `pydantic`.
- Multi-arch CI (`ubuntu-latest`, `ubuntu-24.04-arm` across Python `3.11`, `3.12`, `3.13`) enforces `ruff check`, `ruff format --check`, `mypy --strict`, `pytest -W error` (`>= 95%` coverage), `uv build --wheel`, `--no-build` isolated venv install, and `scripts/check_licenses.py`.

## 2. Core Config, Models & CLI (`src/mcp_agy_link/config.py`, `models.py`, `cli.py`)
- `AppConfig` resolves `default_dir` (defaulting to `cwd`), clamps `wait_seconds` to `0..15` (default `8`), defaults `allow_yolo=True` (with `--no-yolo` / `MCP_AGY_NO_YOLO` opt-out), and configures `trusted_proxies=("127.0.0.1", "::1")`.
- `ConversationRef.format_canonical()` enforces `"<Human Title>" (UUID: <uuid>)` and `provisional_slug()` produces deterministic 5-6 word titles, never `"Untitled"`.
- `cli.py` exposes the expected 7-subcommand surface (`doctor`, `hook-guard`, `runnerd`, `stdio`, `up`, `pair`, `auth`) and `--version`.

## 3. State Persistence (`src/mcp_agy_link/store/state_db.py`, `store/GEMINI.md`)
- `StateDB` enforces `0o700` parent directory, `os.lstat` + `S_ISLNK` symlink rejection, and `O_CREAT | O_RDWR | O_NOFOLLOW` at `0o600` (`fchmod`).
- SQLite `WAL` mode, `busy_timeout = 3000`, `foreign_keys = ON`, parameterized queries, and HMAC-SHA256 `hash_token` digests for `oauth_tokens` and `pairing_sessions`.
- `store/GEMINI.md` accurately documents dependencies, dependents, and security contracts.

## 4. Security Engineer Sign-Off
- `APPROVED` across `state_db.py`, `config.py`, `models.py`, and `scripts/check_licenses.py` (`0o700`/`0o600`, `O_NOFOLLOW`, HMAC-SHA256 digest-only token storage, parameterized SQL, `wait_seconds` clamping, permissive license allowlist).

## 5. Verification Evidence (`docs/qa/AGYLINK-1/`)
- `unit-test-results.txt`: 15/15 unit tests passed, 97.15% total coverage (exceeds 95% gate).
- `build-check.txt`: `ruff`, `mypy --strict`, `py3-none-any.whl` build, and license allowlist check all passed.

**VERDICT: APPROVED**
