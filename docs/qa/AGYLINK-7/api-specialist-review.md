# Specialist Security & Architecture Review - AGYLINK-7 (Revision 2, Commit `01cb47f58b5489fd1307b810bdeff0f5c34c3ce9`)

## Scope & Methodology
Clean-room source and test audit of all modified/added AGYLINK-7 modules and test suites in `/home/adamoutler/gemini-agy-link` at `01cb47f58b5489fd1307b810bdeff0f5c34c3ce9`:
- `src/mcp_agy_link/agy/proc_safety.py`
- `src/mcp_agy_link/agy/sandbox.py`
- `src/mcp_agy_link/agy/acp_worker.py`
- `src/mcp_agy_link/runner/daemon.py`
- `src/mcp_agy_link/runner/client.py`
- `src/mcp_agy_link/runner/spool.py`
- `src/mcp_agy_link/runner/scheduler.py`
- `src/mcp_agy_link/runner/webhook.py`
- `src/mcp_agy_link/store/state_db.py`
- `src/mcp_agy_link/cli.py`
- `tests/fake_agy/cli.py`
- `tests/integration/test_runnerd_lifecycle_and_locks.py`
- `tests/unit/test_webhook_and_scheduler.py`

## Verification Summary
1. **Zero-`SIGKILL` Teardown, Pipe Transport Severing, & Detached Quarantine:** Zero `SIGKILL`, `os.killpg`, `os.kill`, or `proc.kill()` calls anywhere; `_sever_async_pipe_transports()` closes fd `0, 1, 2` pipe sub-transports without `BaseSubprocessTransport.close()`; wedged children ignoring `SIGTERM` are pinned and tracked in detached quarantine holding `PresenceLock` until natural exit.
2. **0600 `SO_PEERCRED` Unix Socket, `O_NOFOLLOW` Spool, & Orphan Reconciliation:** `0o700` `lstat`-verified parent, `0o600` socket, `peer_uid == os.geteuid()`, `1 MiB` frame cap, `0o600` `O_NOFOLLOW` regular-file spools with `redact()`, and deterministic reconciliation of pre-crash orphaned `RUNNING` rows on `RunnerDaemon.start()` and `cancel_turn()`.
3. **Shared-History Two-Pathway Execution & Queued YOLO Persistence:** Zero `--gemini-dir` / `--app-data-dir` overrides; `enable_browser` and `slash_command` persisted in `queued_turns` (with migration-safe `ALTER TABLE`) and restored by `_dispatch_queued_row()`; `request.log_file.parent` explicitly validated against symlinks and included in Pathway 1 `extra_write_paths` without `.parent.parent` coupling; `_next_msg()` tolerates non-JSON stdout banner lines cleanly.
4. **DNS-Pinned SSRF-Safe Webhooks:** Blocks metadata (`169.254.169.254`, `fd00:ec2::254`, IPv4-mapped IPv6), link-local, multicast, unspecified, and (unless `MCP_AGY_ALLOW_LAN_WEBHOOK=true`) loopback/RFC1918/reserved addresses across all DNS answers, pins outbound IP literal while preserving `Host` and TLS `sni_hostname`, disables redirects, caps body at `64 KiB`, enforces `5.0s` timeout, and runs recursive `redact()`.

## Verdict
`APPROVED`
