# GEMINI.md - `mcp_agy_link` Top-Level Package

## What This Module Is
Top-level package entrypoints, runtime configuration, and shared domain models for `mcp-agy-link`:
- `__init__.py` & `__main__.py`: Package version metadata and `python -P -s -m mcp_agy_link` module entrypoint.
- `cli.py`: Command-line parser and subcommand dispatcher (`doctor`, `hook-guard`, `runnerd`, `stdio`, `up`, `pair`, `auth`).
- `config.py`: Immutable `AppConfig` (including `no_project_dir` and finite `session_idle_timeout_seconds`) and hardened 5-tier default workspace resolver (`resolve_default_workspace_dir`, `validate_safe_workspace_root`, `read_system_default_project_id`, `ensure_no_project_dir`) preventing `$HOME`/vault/tmp overlap and isolating Pathway 1 `no-project` from Pathway 2 `no-project-scratch`.
- `logging_utils.py`: Per-module structured logging (`get_logger`, `configure_logging`, `RedactingLogFilter`) guaranteeing 3-stage `redact()` scrubbing on all formatted messages and tracebacks across stderr and `pytest` `caplog`.
- `models.py`: Shared domain models (`ConversationRef`, `provisional_slug`, `Pathway`, `JobStatus`, `JobRecord`, `ClientAuthContext`, `RunnerTelemetry`).

## What It Depends On
- Python stdlib (`argparse`, `dataclasses`, `enum`, `json`, `os`, `pathlib`, `re`, `sys`, `typing`).
- Subpackages `mcp_agy_link.agy`, `mcp_agy_link.assets`, `mcp_agy_link.mcp_server`, `mcp_agy_link.oauth`, `mcp_agy_link.runner`, `mcp_agy_link.security`, `mcp_agy_link.store`, and `mcp_agy_link.tunnel`.

## What Depends On It
- Console script `mcp-agy-link = "mcp_agy_link.cli:main"` (`pyproject.toml`), `python3 -m mcp_agy_link`, and all internal subpackages.
