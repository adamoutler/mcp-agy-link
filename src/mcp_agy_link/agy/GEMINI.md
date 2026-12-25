# GEMINI.md - `mcp_agy_link.agy`

## What This Module Is
`mcp_agy_link.agy` implements the local Antigravity (`agy`) runtime boundary:
- `proc_safety.py`: Centralized Zero-`SIGKILL`, Zero-`os.killpg` direct-child process termination (`validate_live_child_pid`, `safe_terminate_sync`, `safe_terminate_async`) requiring real `subprocess.Popen` / `asyncio.subprocess.Process` handles with `type(pid) is int and pid > 1 and pid not in (os.getpid(), os.getppid())` and executing `stdin.close()` (EOF) followed by direct-child `proc.terminate()` (`SIGTERM` only).
- `sandbox.py`: Fail-closed Landlock LSM (`ctypes` syscalls 444/445/446 with dynamic ABI bitmask clamping and `O_NOFOLLOW`), `bwrap` user-namespace probing with AppArmor remediation, macOS Seatbelt SBPL generation, and `build_default_sandbox_spec` (Pathway 1 additive allowlist).
- `locks.py`: `$UID` / DB owner / `st_ino` split-brain verification (`verify_uid_and_db_inode`) and non-blocking exclusive BSD `flock` presence locks (`PresenceLock`, `0o700` dir, `0o600` lockfile, `O_NOFOLLOW | O_CLOEXEC`).
- `conv_service.py`: Hardened loopback Connect HTTP+JSON client and post-ACP SQLite/protobuf project binder (`load_cli_server_endpoint`, `is_stampable_project_id`, `stamp_project_id_and_read_title`, `sync_new_conversation_to_daemon`, `sync_resumed_conversation_to_daemon`, `delete_conversation_best_effort`, `delete_conversation_sync_best_effort`) validating ancestor dirs and UID ownership, stamping field 18 `project_id` (stripping fields 1/7/9 and clearing `workspace_uris` for native `outside-of-project`), invoking `LoadTrajectory` + `UpdateConversation` for new chats, and WAL-checkpointing + reconciling `step_count`/`last_modified_time` + idempotent `LoadTrajectory` for resumed chats without overwriting manual titles.
- `doctor.py`: Runtime diagnostics (`run_doctor`, `DoctorReport`) executing UID/inode checks, Landlock & bwrap probes, and a Landlock-confined `acp` JSON-RPC handshake + verified `PreToolUse` sentinel probe with `safe_terminate_sync` timeout handling and automatic `DeleteConversation` probe cleanup.
- `catalog.py`: Default-folder + STT-tolerant project discovery (`discover_projects`, `resolve_project_entry`, `resolve_project_for_workspace`, `resolve_workspace`, reserving `outside-of-project` / `no project` / `no workspace` / `none` ahead of `discover_projects` plus `CLI Project` / `default-cli-project`), dual-home read-only `conversation_summaries.db` catalog (`open_readonly_summary_db`, `list_conversations`), and shared deterministic new-vs-existing conversation resolver (`resolve_conversation`) pinning `outside-of-project` resumes to `ensure_no_project_dir()` and validating stored `workspace_uris`.
- `brain.py`: Dual-home read-only SQLite FTS5 search (`search_brain`, `sanitize_fts5_query`) with `LIKE` + `O_NOFOLLOW` `brain/<uuid>/*.md` fallback and `transcript.jsonl` excerpt hydration passed through `redact()` + `wrap_untrusted()`.
- `quota.py`: Zero-token `agy usage --json` telemetry (`get_quota_status`, 20s timeout via `safe_terminate_async`, 30s TTL cache) merged with `StateDB.get_runner_telemetry()`.
- `overlay.py`: Shared-history two-pathway overlay stager (`stage_overlay`, `build_sanitized_child_env`) that never overrides `--gemini-dir` or `--app-data-dir` (`--cli_dir_name` only for `"low"`, `--dangerously-skip-permissions` for `"yolo"`).
- `acp_worker.py`: Ephemeral per-turn JSON-RPC ACP client (`run_acp_turn`, `AcpTurnRequest`, `AcpTurnResult`) implementing `session/new` (post-return `PresenceLock`) vs `session/load` (pre-spawn `PresenceLock`), gating `agent_message_chunk` (capped at 16 MiB) and `session/request_permission` strictly on `prompt_in_flight` (preventing history replay concatenation and premature allow responses), filtering cross-session `sessionId` updates, running `sync_new_conversation_to_daemon` / `sync_resumed_conversation_to_daemon` under `PresenceLock`, and zero-`SIGKILL` `safe_terminate_async` teardown.

## What It Depends On
- Python stdlib (`asyncio`, `ctypes`, `difflib`, `fcntl`, `json`, `os`, `pathlib`, `shlex`, `sqlite3`, `stat`, `subprocess`, `urllib.parse`).
- `mcp_agy_link.config`, `mcp_agy_link.models`, `mcp_agy_link.security` (`redact`, `wrap_untrusted`), and `mcp_agy_link.store.state_db` (`StateDB`).

## Security & Sandbox Contracts
- **Zero-`SIGKILL` & Zero-`os.killpg` Invariant:** No code in `mcp_agy_link.agy` may ever invoke `SIGKILL`, `os.killpg`, `os.kill`, or `.kill()`. All child timeouts route through `proc_safety.py` (`stdin` EOF -> `proc.terminate()` `SIGTERM`).
- **OAuth Token (`antigravity-oauth-token`):** Landlock permits the `agy` binary itself to access `antigravity-oauth-token` for OAuth refresh, while `overlay.py` `settings.json` + `PreToolUse` `hook_guard.py` block the LLM agent's tools from reading it.
- **Native Shared History:** `--gemini-dir` and `--app-data-dir` are never passed, keeping all sessions visible in `agy` CLI and `agy remote-control`.

## What Depends On It
- `mcp_agy_link.cli` (`doctor`, `hook-guard`, and downstream `runnerd`/`stdio`/`up` subcommands).
- `mcp_agy_link.mcp_server` tools and `runnerd` ACP worker.
