# GEMINI.md - `mcp_agy_link.runner`

## What This Module Is
Local async supervisor (`runnerd`) serving a `0o600` Unix domain socket (`$XDG_STATE_HOME/mcp-agy-link/runnerd.sock`) with `SO_PEERCRED` / `LOCAL_PEERCRED` UID verification, `0o600` `O_NOFOLLOW` NDJSON job spooling, `when_quota_ready` background scheduling, and DNS-pinned SSRF-safe completion webhooks.

## What It Depends On
- `mcp_agy_link.agy.{acp_worker,catalog,locks,proc_safety,quota}`
- `mcp_agy_link.config.AppConfig` and `mcp_agy_link.models.*`
- `mcp_agy_link.security.redactor.redact`
- `mcp_agy_link.store.state_db.StateDB`
- `httpx` (pinned-IP async webhook POSTs)

## What Depends On It
- `mcp_agy_link.mcp_server.server` (dispatches `send_msg`, `send_msg_yolo`, `get_conversation`, `cancel_turn`)
- `mcp_agy_link.cli` (`mcp-agy-link runnerd`, `stdio`, `up`)

## Behavioral & Security Contracts
- Socket directory is verified `0o700` owned by `os.geteuid()` (no symlinks); stale sockets are unlinked only when `S_ISSOCK` and `connect()` returns `ECONNREFUSED`.
- Incoming NDJSON request lines are capped at `1 MiB` (`1_048_576` bytes); peer UID must equal `os.geteuid()`.
- Zero `SIGKILL`, `os.killpg`, `os.kill`, or `.kill()` anywhere; unresponsive ACP children are quarantined in detached tasks without blocking `runnerd`.
- Webhook delivery resolves DNS once, blocks loopback/RFC1918/link-local/metadata (`169.254.169.254`, `fd00:ec2::254`), disables redirects, caps bodies at `64 KiB`, and runs `redact()`.
