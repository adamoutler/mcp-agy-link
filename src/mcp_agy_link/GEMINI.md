# GEMINI.md - `mcp_agy_link` Top-Level Package

## What This Module Is
Top-level package entrypoints, runtime configuration, and shared domain models for `mcp-agy-link`:
- `__init__.py` & `__main__.py`: Package version metadata and `python -P -s -m mcp_agy_link` module entrypoint.
- `cli.py`: Command-line parser and subcommand dispatcher (`doctor`, `hook-guard`, `runnerd`, `stdio`, `up`, `pair`, `auth`).
- `config.py`: Immutable `AppConfig` resolving `--default-dir` / `MCP_AGY_DEFAULT_DIR`, XDG state/cache directories, `--no-yolo` / `MCP_AGY_NO_YOLO`, and `[0, 15]` clamped `wait_seconds`.
- `models.py`: Shared domain models (`ConversationRef`, `provisional_slug`, `Pathway`, `JobStatus`, `JobRecord`, `ClientAuthContext`, `RunnerTelemetry`).

## What It Depends On
- Python stdlib (`argparse`, `dataclasses`, `enum`, `json`, `os`, `pathlib`, `re`, `sys`, `typing`).
- Subpackages `mcp_agy_link.agy`, `mcp_agy_link.assets`, `mcp_agy_link.mcp_server`, `mcp_agy_link.oauth`, `mcp_agy_link.runner`, `mcp_agy_link.security`, `mcp_agy_link.store`, and `mcp_agy_link.tunnel`.

## What Depends On It
- Console script `mcp-agy-link = "mcp_agy_link.cli:main"` (`pyproject.toml`), `python3 -m mcp_agy_link`, and all internal subpackages.
