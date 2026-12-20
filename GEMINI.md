# GEMINI.md - Root Repository Manifest (`mcp-agy-link`)

## What This Module Is
`mcp-agy-link` is an auditable pure-Python (`requires-python = ">=3.11,<3.14"`, `py3-none-any.whl`) Model Context Protocol (MCP) server and local async supervisor (`runnerd`) distributed via `uvx --no-build mcp-agy-link`, `pipx`, `python3 -m mcp_agy_link`, and `docker pull`. Designed for both zero-config Gemini Discord builders (`Persona A`) and self-hosted multi-host power users (`Persona B`, pairing alongside **`👍kanban` MCP**, **Joplin MCP**, and **Dash CI/CD Monitor MCP**), it bridges Google Gemini App (voice and web), Open WebUI, Claude, and OpenAI Codex to a developer's local Google Antigravity (`agy` `v1.5.30+` / `v1.6.1+`) default personal-assistant folder (e.g., `/home/adamoutler/MeatloafBot`), named project workspaces, `brain/` FTS5 knowledge base, and model quota telemetry without disrupting `agy remote-control`.

## What It Depends On
- **Local Antigravity Runtime (`agy >= 1.5.30`):**
  - `agy acp --process-per-session --log-file $XDG_CACHE_HOME/mcp-agy-link/acp-logs/<job_id>.log` (verified against `$UID`/inode split-brain, spawned with `start_new_session=True`, synchronized via BSD `flock` on `~/.gemini/antigravity-cli/presence/<uuid>.lock` including post-`session/new` locking, and reaped via a deterministic PGID escalation ladder on `end_turn` or `cancel_turn`).
  - `agy usage --json` (zero-token quota telemetry bounded by a 20s Python `asyncio` timeout).
  - Configured default folder (`--default-dir` / `MCP_AGY_DEFAULT_DIR`, defaulting to launch `cwd`) when `project` is omitted, plus `~/.gemini/config/projects/<uuid>.json` (and `<default_dir>/active-projects/*`) when `project` is specified.
  - `~/.gemini/antigravity/conversation_summaries.db` and `~/.gemini/antigravity-cli/conversation_summaries.db` (`file:...?mode=ro` + `PRAGMA busy_timeout = 3000; PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;`) plus `brain/<uuid>/*.md` and `transcript.jsonl`.
- **Python Runtime & Prebuilt Wheel Dependencies:**
  - Python `>=3.11,<3.14` stdlib (`sqlite3` FTS5, `asyncio`, `ctypes` Linux Landlock LSM, `hashlib`, `hmac`, `secrets`, `fcntl`, `shlex`) + 5 direct dependencies (`mcp>=1.28.1,<2.0.0`, `starlette`, plain `uvicorn`, `httpx`, `pydantic`).

## What Depends On It
- **Remote Streamable HTTP MCP Clients (`/mcp` + OAuth 2.1 Persistent Linking):** Google Gemini Web & Android mobile app (`gemini.google.com/customize/connectors`), Open WebUI (`v0.6.31+`), and Claude.ai.
- **Local `stdio` MCP Clients (`uvx --no-build mcp-agy-link stdio`):** Claude Code CLI / IDE and OpenAI Codex CLI sharing live job state via `runnerd`.

## Architectural & Security Contracts
1. **Two Pathways (`1. send_msg` Low-Permissions vs. `2. send_msg_yolo` Re-Approved Every Launch):**
   - `send_msg` (`readOnlyHint: true`) runs hands-free inside a fail-closed read-only Landlock/`bwrap`/Seatbelt VFS + `mode="plan"` sandbox (blocking writes and credential vaults like `~/.ssh`, `~/.aws`, `.gnupg`, `.password-store`, `CREDENTIALS*`, `*_key`, `antigravity-oauth-token`, and `.env*`/`*.pem`/`*.key` while allowing workspace context reads and safe read-only `git status|diff|log|show`).
   - `send_msg_yolo` (`readOnlyHint: false, destructiveHint: true`, enabled by default with optional `--no-yolo` opt-out) runs full `always-proceed` unsandboxed `agy acp` (preserving user MCP servers like `👍kanban`/`joplin`/`dash`, subagents, shell/git, and `/browser`) and requires human re-approval on every launch (`destructiveHint: true` / `elicitation/create`).
2. **Deterministic `conversation_id` & `project` Defaults:** Omitting `conversation_id` (`None`) always starts a **new chat** (`session/new`); specifying `conversation_id` continues an **existing chat** (`session/load`). Omitting `project` (`None`) uses `--default-dir`; specifying `project` resolves that named project.
3. **Native Shared History in Antigravity / `agy` / `agy remote-control` & Zero Shadow DBs:** `--gemini-dir` and `--app-data-dir` are never overridden (`--cli_dir_name` is used only for Pathway 1 `settings.json`, and Pathway 2 runs natively with `--dangerously-skip-permissions`), ensuring every conversation and message writes directly into `~/.gemini/antigravity-cli/` and appears immediately in `agy` CLI history and `agy remote-control` (`https://antigravity.google.com`). Bridge state lives strictly in `$XDG_STATE_HOME/mcp-agy-link/state.db` (`0600`); existing manual sidebar titles are never overwritten.
4. **2-Sentence TTS Lead, `"<Human Title>" (UUID: <uuid>)`, `wait_seconds=8`, `cancel_turn`, & Outbound Redaction/Spotlighting:** Every output passes 3-stage secret scrubbing and 128-bit CSPRNG `<untrusted_workspace_data nonce="...">` fencing; strictly single-owner ToS Section 6 compliant.
