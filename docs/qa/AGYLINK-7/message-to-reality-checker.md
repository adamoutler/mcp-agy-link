# Message to Reality Checker - AGYLINK-7 (Revision 2)

## Ticket & Commit Metadata
- **Ticket:** `AGYLINK-7` - `[M2-02] Implement 0600 Unix Socket runnerd, Bidirectional presence.lock, Zero-SIGKILL Graceful ACP Teardown, wait_seconds=8, cancel_turn, and Safe Webhooks`
- **Code Commit on `main`:** `01cb47f58b5489fd1307b810bdeff0f5c34c3ce9` (`https://github.com/adamoutler/mcp-agy-link/actions/runs/50812767531` - 6/6 multi-arch jobs passing across `ubuntu-latest` `x86_64` and `ubuntu-24.04-arm` `arm64`, Python `3.11`, `3.12`, `3.13`)
- **2-Decimal Per-Module Coverage (`150 passed`, `0` warnings, `96.39%` repo aggregate):**
  - `src/mcp_agy_link/agy/acp_worker.py`: `95.36%`
  - `src/mcp_agy_link/agy/proc_safety.py`: `95.58%`
  - `src/mcp_agy_link/agy/sandbox.py`: `97.22%`
  - `src/mcp_agy_link/runner/__init__.py`: `100.00%`
  - `src/mcp_agy_link/runner/client.py`: `96.61%`
  - `src/mcp_agy_link/runner/daemon.py`: `96.85%`
  - `src/mcp_agy_link/runner/scheduler.py`: `98.89%`
  - `src/mcp_agy_link/runner/spool.py`: `96.36%`
  - `src/mcp_agy_link/runner/webhook.py`: `95.68%`
  - `src/mcp_agy_link/store/state_db.py`: `95.71%`
  - `src/mcp_agy_link/cli.py`: `100.00%`

## Prior Reality Checker Findings Closed (`5de4fed` + `01cb47f`)
1. **Preserved `enable_browser` and `slash_command` Across Queued `when_quota_ready=True` YOLO Turns:**
   - Added `enable_browser INTEGER NOT NULL DEFAULT 0` and `slash_command TEXT` to `queued_turns` in `src/mcp_agy_link/store/state_db.py` (`L35-L46`), plus idempotent `ALTER TABLE` migration `_migrate_queued_turns_columns()` (`L105`, `L198-L209`) and `enqueue_turn(..., enable_browser=..., slash_command=...)` (`L318-L355`).
   - Updated `RunnerDaemon.dispatch_turn` (`src/mcp_agy_link/runner/daemon.py` `L417-L426`) and `RunnerDaemon._dispatch_queued_row` (`L334-L355`) to persist and restore `enable_browser` and `slash_command` when `QuotaScheduler` dispatches queued turns.
   - Verified end-to-end in `tests/integration/test_runnerd_lifecycle_and_locks.py` (`L977-L1180`: `test_reality_checker_regressions_queued_yolo_custom_cache_and_orphan_reconcile`).
2. **Eliminated `.parent.parent` Cache Path Coupling for Landlock `--log-file` Writes:**
   - Added `extra_write_paths: tuple[Path, ...] = ()` to `build_default_sandbox_spec` (`src/mcp_agy_link/agy/sandbox.py` `L237`, `L313`), updated `_build_low_spawn_spec` (`src/mcp_agy_link/agy/acp_worker.py` `L217-L235`) to reject symlinked `request.log_file.parent` (`PermissionError`) and explicitly include `request.log_file.parent` in `extra_write_paths`, and updated `RunnerDaemon._run_job_task` (`daemon.py` `L266`) to pass `cache_dir=self.config.cache_dir` directly.
3. **Reconciled Orphaned `RUNNING` Jobs on Startup & Cancel + Hardened `_next_msg()` Against Non-JSON Stdout Banners:**
   - Added `StateDB.fail_orphaned_running_jobs()` (`state_db.py` `L558-L576`) invoked on `RunnerDaemon.start()` (`daemon.py` `L661`) and deterministic orphan reconciliation in `RunnerDaemon.cancel_turn` (`daemon.py` `L548-L558`).
   - Hardened `acp_worker.py:_next_msg()` (`L395-L398`) to ignore non-JSON diagnostic/banner lines on child stdout rather than crashing the turn with `JSONDecodeError`.

## Requirement Traceability Map (`docs/03-architecture-and-implementation-plan.md` Table 1)
- **`REQ-02` & `REQ-03`:** `src/mcp_agy_link/agy/acp_worker.py` (`L37-L60`, `L259-L557`), `src/mcp_agy_link/runner/daemon.py` (`L49-L97`, `L330-L711`), `src/mcp_agy_link/runner/spool.py` (`L20-L118`), `src/mcp_agy_link/store/state_db.py` (`L35-L46`, `L318-L355`, `L558-L576`).
- **`REQ-05` & `REQ-06`:** `src/mcp_agy_link/agy/proc_safety.py` (`L63-L120`), `src/mcp_agy_link/agy/sandbox.py` (`L198-L320`), `src/mcp_agy_link/runner/scheduler.py` (`L15-L90`), `src/mcp_agy_link/runner/webhook.py` (`L44-L181`), `src/mcp_agy_link/cli.py` (`L75-L93`, `L137-L151`).
