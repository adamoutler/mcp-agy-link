# Message to Reality Checker - AGYLINK-7

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-7` - `[M2-02] Implement 0600 Unix Socket runnerd, Bidirectional presence.lock, Zero-SIGKILL Graceful ACP Teardown, wait_seconds=8, cancel_turn, and Safe Webhooks`
- **Code Commit on `main`:** `b77eb513bc27c1c55d236c5e51cf572bd6e222f4` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50811590328` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage (`149 passed`, `0` warnings, `96.37%` repo aggregate):**
  - `src/mcp_agy_link/agy/acp_worker.py`: `95.28%`
  - `src/mcp_agy_link/agy/proc_safety.py`: `95.58%`
  - `src/mcp_agy_link/agy/sandbox.py`: `97.22%`
  - `src/mcp_agy_link/runner/__init__.py`: `100.00%`
  - `src/mcp_agy_link/runner/client.py`: `96.61%`
  - `src/mcp_agy_link/runner/daemon.py`: `96.79%`
  - `src/mcp_agy_link/runner/scheduler.py`: `98.89%`
  - `src/mcp_agy_link/runner/spool.py`: `96.36%`
  - `src/mcp_agy_link/runner/webhook.py`: `95.68%`
  - `src/mcp_agy_link/store/state_db.py`: `95.45%`
  - `src/mcp_agy_link/cli.py`: `100.00%`

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
1. **`REQ-02` & `REQ-03` (Default Folder + Deterministic `session/new` vs `session/load` + Bidirectional `PresenceLock` + Native Shared History):**
   - `src/mcp_agy_link/agy/acp_worker.py`: `AcpTurnRequest` (`L37-L60`), `run_acp_turn` (`L255-L550`) never overrides `--gemini-dir` or `--app-data-dir`, acquires pre-spawn `PresenceLock` for existing conversations (`L326-L327`) or immediate post-`session/new` `PresenceLock` for new conversations (`L466-L482`), and preserves existing/manual conversation titles untouched (`L267-L271`, `L393-L398`).
   - `src/mcp_agy_link/runner/daemon.py`: `RunnerDaemon.dispatch_turn` (`L354-L473`) resolves omitted `project` to `config.default_dir` via `resolve_workspace(project, self.config)`, routes omitted `conversation_id` (`default_to_new=True`) to `session/new`, clamps `wait_seconds` to `0..15` (`default=8`), and exposes `cancel_turn`, `get_job`, and `telemetry` over `$XDG_STATE_HOME/mcp-agy-link/runnerd.sock` (`0o600`, `SO_PEERCRED` / `LOCAL_PEERCRED` `peer_uid == os.geteuid()`, `1 MiB` NDJSON frame cap, `L49-L97`, `L593-L645`).
   - `src/mcp_agy_link/runner/spool.py`: `0o700` `lstat`-verified `jobs/` directory and `0o600` `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` `jobs/<job_id>.ndjson` spool files (`L26-L118`) with `redact()` scrubbing on titles, chunks, and errors (`daemon.py` `L221-L322`).
2. **`REQ-05` & `REQ-06` (Two-Pathway `low` vs `yolo` + Zero-`SIGKILL` Graceful Teardown + Detached Quarantine + Webhooks):**
   - `src/mcp_agy_link/agy/acp_worker.py`: `_build_low_spawn_spec` (`L202-L249`) wraps `"low"` turns in Landlock LSM, `bwrap --die-with-parent` (`sandbox.py` `L198-L227`), or macOS Seatbelt, escapes leading `/` (`L76-L98`), sets `session/set_mode("plan")` (`L499-L506`), evaluates `session/request_permission` via `evaluate_pre_tool_use` (`L128-L152`, `L399-L421`) with 3-strike abort, sends `session/cancel` strictly as a JSON-RPC notification without `"id"` (`L179-L193`), and calls `safe_terminate_async` (`L283-L306`).
   - `src/mcp_agy_link/agy/proc_safety.py`: `_sever_async_pipe_transports` (`L63-L84`) closes individual fd `0, 1, 2` pipe sub-transports without calling `BaseSubprocessTransport.close()` (avoiding CPython stdlib `self.kill()`), and `RunnerDaemon._spawn_quarantine` (`daemon.py` `L183-L202`) detaches and pins unresponsive children holding `PresenceLock` until natural exit without ever sending `SIGKILL` or blocking `runnerd`.
   - `src/mcp_agy_link/runner/scheduler.py` (`L15-L90`) & `src/mcp_agy_link/runner/webhook.py` (`L58-L181`): `QuotaScheduler` dispatches queued `when_quota_ready=True` turns FIFO on quota availability, and `send_completion_webhook` enforces DNS-pinned IP connections blocking `169.254.169.254`, `fd00:ec2::254`, IPv4-mapped IPv6, loopback, and RFC1918 (unless `MCP_AGY_ALLOW_LAN_WEBHOOK=true`), `follow_redirects=False`, `5.0s` timeout, `64 KiB` cap, and recursive `redact()`.
   - `src/mcp_agy_link/cli.py`: `mcp-agy-link runnerd` (`L75-L93`, `L137-L151`).
   - Verified end-to-end in `tests/integration/test_runnerd_lifecycle_and_locks.py` (`L1-L977`) and `tests/unit/test_webhook_and_scheduler.py` (`L1-L266`).
