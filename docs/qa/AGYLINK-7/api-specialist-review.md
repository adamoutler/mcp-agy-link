# Specialist Security & Architecture Review - AGYLINK-7 (`runnerd` Supervisor, ACP Worker, Spool, Scheduler, & Webhook)

## Scope & Methodology
Clean-room source and test audit of all modified/added AGYLINK-7 modules and test suites in `/home/adamoutler/gemini-agy-link`:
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

## Requirement Verification Matrix
1. **Zero-`SIGKILL` Subprocess Teardown, Pipe Transport Severing, & Detached Quarantine:**
   - Zero `SIGKILL`, `os.killpg`, `os.kill`, or `proc.kill()` calls exist anywhere in `src/` or `tests/`. Every PID signaled is validated via `validate_live_child_pid()` (`type(pid) is int`, `pid > 1`, `pid not in (os.getpid(), os.getppid())`) on real `subprocess.Popen` / `asyncio.subprocess.Process` instances.
   - `_sever_async_pipe_transports()` in `proc_safety.py` closes `proc.stdin`, closes individual fd `0, 1, 2` sub-transports via `transport.get_pipe_transport(fd).close()`, and calls `reader.feed_eof()` without calling `BaseSubprocessTransport.close()` (which sends `SIGKILL` in CPython stdlib).
   - Unresponsive children ignoring `SIGTERM` are pinned in `self._quarantined_handles` and tracked in detached `_quarantine_wait_and_release()` tasks holding `PresenceLock` and `OverlayContext` until natural exit without blocking `runnerd`.
2. **Unix Domain Socket (`runnerd.sock`), Peer Credentials, Frame Caps, & Job Spool:**
   - `_ensure_socket_parent()` verifies `0o700` non-symlink parent ownership (`os.lstat().st_uid == os.geteuid()`), `_remove_stale_socket()` unlinks only dead `S_ISSOCK` sockets returning `ECONNREFUSED`/`ENOENT`, and `start()` binds `0o600` `runnerd.sock` under `umask(0o077)` with `_MAX_FRAME_BYTES = 1_048_576` (`1 MiB`).
   - `_handle_connection()` enforces `SO_PEERCRED` (`LOCAL_PEERCRED` / `getpeereid()` fallback) `peer_uid == os.geteuid()`.
   - `spool.py` enforces `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$` `job_id` validation, `0o700` `lstat`-verified `jobs/` directory, `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` `0o600` regular-file opens, `16 MiB` spool cap, and `redact()` scrubbing on titles, chunks, error messages, and webhook payloads.
3. **Shared-History Two-Pathway Execution & ACP Protocol Fidelity:**
   - Zero `--gemini-dir` or `--app-data-dir` overrides (`--cli_dir_name` for `low`, `--dangerously-skip-permissions` for `yolo`).
   - `project=None -> config.default_dir`; `conversation_id=None -> session/new` + immediate post-return `PresenceLock`; `conversation_id=str -> PresenceLock` pre-spawn + `session/load` preserving existing manual titles.
   - `low` enforces Landlock/`bwrap --die-with-parent`/Seatbelt RO VFS, `session/set_mode("plan")`, leading `/` escaping, and 3-strike `session/request_permission` abort; `session/cancel` is sent strictly as a JSON-RPC notification without an `"id"` field.
4. **DNS-Pinned SSRF-Safe Completion Webhook:**
   - Restricts to `http`/`https` without userinfo, resolves DNS once, unwraps IPv4-mapped IPv6, unconditionally blocks `169.254.169.254`, `fd00:ec2::254`, link-local, multicast, and unspecified addresses across all returned records (plus RFC1918/loopback/reserved unless `MCP_AGY_ALLOW_LAN_WEBHOOK=true`), pins outbound connection URL to the validated IP literal while preserving `Host` and TLS `sni_hostname`, disables redirects (`follow_redirects=False`), enforces `5.0s` timeout and `64 KiB` cap, and scrubs payloads via `redact()`.

## Findings
- `0` blocking, high, or medium findings. Informational suggestion to also scrub `job.title` through `redact()` before spooling/persisting/webhooks was incorporated into `RunnerDaemon`.

## Verdict
`APPROVED`
