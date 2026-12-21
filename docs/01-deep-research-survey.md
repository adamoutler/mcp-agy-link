# Deep Research Survey: Build vs. Find for `mcp-agy-link`

- **Date:** 2026-12-19
- **Project Name:** `mcp-agy-link` (formerly working title `gemini-agy-link`)
- **Primary Deep Research Run (Gemini App, 229 Cited Sources):** https://gemini.google.com/app/4a969f63861f03c3
- **Initial Exploratory Chat (Gemini App):** https://gemini.google.com/app/11b345ebfddf37f8
- **Visual QA Screenshot Proof:** [gemini-deep-research-proof.png](./qa/gemini-deep-research-proof.png)
- **Local & Remote Runtimes Empirically Audited:**
  - Workstation (`x86_64` Linux): Google Antigravity CLI `v1.6.1` (`antigravity-cli-daemon` / `remote-control serve`)
  - Remote Node `192.168.1.101` (`inferrence1`, `aarch64` Linux): Google Antigravity CLI `v1.5.30` (`agy remote-control serve`, Python `3.12.3`, `uv 0.13.15`)

---

## 1. Executive Verdict: Build `mcp-agy-link` as Auditable Python Source (`uvx` / `python3` / `docker`)

**Do we build or find something?**

We **build `mcp-agy-link`** as an **auditable pure-Python package (`py3-none-any.whl`, `requires-python = ">=3.11,<3.14"`)** with 5 direct dependencies (`mcp`, `starlette`, plain `uvicorn`, `httpx`, `pydantic`) installed from SHA-256 hash-pinned prebuilt wheels (`uvx --no-build mcp-agy-link`, `pipx`, `python3 -m mcp_agy_link`, and `docker pull`), harvesting proven patterns from six MIT-licensed open-source projects. To preserve 2-minute Python source auditability for Discord adopters (`Persona A`) and avoid duplicating external CI credentials or LLM tool routing for power users (`Persona B`), external CI/CD build polling is kept cleanly separated in **[Dash CI/CD Monitor MCP](https://github.com/adamoutler/dash)** (or official GitHub/CI MCP servers).

Across GitHub, npm, PyPI, `pkg.go.dev`, `crates.io`, Glama, LobeHub, `mcpservers.org`, and Open WebUI's integration ecosystem (229 sources surveyed via Gemini App Deep Research), **0 out of 15+ existing Antigravity bridges satisfy all 8 project requirements** (the strongest local `stdio` bridges score **4.5 out of 8**), and **no zero-code gateway composition (`tphakala/agy-mcp` + `supergateway` / `mcpo` / `FastMCP` / Cloudflare Access) scores higher than 4.0 out of 8**.

### Why Auditable Python Source (`uvx` / `docker`) Beats Opaque Compiled Binaries in 2026

While Gemini Deep Research initially suggested a compiled Go binary, evaluating the real-world **2026 MCP / Discord / Open WebUI developer demographic** and testing across our heterogeneous `x86_64` + `aarch64` (`.101`) Linux hosts flipped the verdict decisively to **uncompiled, human-auditable Python 3.11+**:
1. **Supply-Chain Trust in Discord Communities:** Security-conscious developers will not run an opaque compiled project binary shared in a Discord channel when that binary connects an internet-facing tunnel to their local source code and Antigravity sessions. Plaintext `.py` modules (`py3-none-any.whl`) with 5 direct dependencies (`mcp`, `starlette`, `uvicorn`, `httpx`, `pydantic`) backed by SHA-256 hash-pinned prebuilt wheels in `uv.lock` (`--only-binary=:all:`) can be inspected in 2 minutes.
2. **Zero Distro, Architecture, or OS Code-Signing Friction:** Unsigned Go/Rust binaries trigger macOS Gatekeeper quarantine blocks, Windows SmartScreen blocks, and `glibc` vs `musl` / `x86_64` vs `aarch64` packaging matrices. Pure Python runs identically via `uvx mcp-agy-link`, `python3 -m mcp_agy_link`, or `docker pull` across every Linux distro and CPU architecture (`x86_64` workstation and `aarch64` `inferrence1` `.101` verified) with **stdlib `sqlite3` FTS5 built in** (avoiding Node.js `better-sqlite3` `node-gyp` C++ compilation breakage).

---

## 2. Target Requirements Baseline

Every candidate project and composed stack was evaluated against eight concrete requirements:

| ID | Requirement | User Story Summary |
| :--- | :--- | :--- |
| **R1** | **Active `agy` Turn & Task Status** | Ask Gemini App (voice/web) or Open WebUI for active local `agy` `runnerd` turns and `when_quota_ready` queue status (`"<Title>" (UUID: <uuid>)`), while pairing cleanly alongside Dash CI/CD Monitor MCP (or GitHub MCP) without duplicating CI credentials. |
| **R2** | **Local `agy` Brain Search** | Search past conversations, architectural notes, and artifacts in local `agy` `brain/` and `conversation_summaries.db` (`conversations_fts`) from web or phone, always pairing human conversation titles with UUIDs. |
| **R3** | **Existing Chat & Default-Folder / Project Routing** | Specifying a `conversation_id` continues that existing chat (or `"latest"`), while specifying `project` routes to that project and omitting `project` routes to the configured default folder (such as Meatloaf-Bot). |
| **R4** | **Token & Quota Percentage** | Check remaining Antigravity model quota percentages and exact reset countdowns (`agy usage --json`) to plan work. |
| **R5** | **New Chat Kickoff (Default When No ID Passed)** | Omitting `conversation_id` starts a brand-new `agy` conversation under the default folder or named project remotely without disrupting existing `agy remote-control` sessions. |
| **R6** | **Off-Desk Voice & Multi-Turn Dialogue** | Facilitate multi-turn conversations between Gemini App / Gemini Agent / Open WebUI / Claude / Codex and local `agy` via `wait_seconds=8` (`0..15`) short long-polling (`"<Title>" (UUID: <uuid>)`), `cancel_turn`, and async result retrieval. |
| **R7** | **Multi-Client Open Standard** | Zero lock-in: serve Gemini App (`2025-11-25` Streamable HTTP + OAuth 2.1 Persistent Linking), Open WebUI (`Streamable HTTP`), and Claude / Codex (`stdio` and HTTP). |
| **R8** | **Two-Pathway Safety (Low-Perm vs. Per-Launch YOLO)** | 2-minute Python source audit, 60-second `uvx --no-build` / `docker` setup, two clean pathways (`1. send_msg` low-permission hands-free planning vs. `2. send_msg_yolo` full YOLO mode requiring human re-approval on every launch), and December 2026 Antigravity ToS Section 6 compliance. |

---

## 3. Catalog of Existing Antigravity (`agy`) Bridges and Shims

Google Antigravity (`v1.5.30` - `v1.6.1` CLI / `v2.35+` Desktop App) ships full *outbound* MCP client support (`agy mcp`), a first-party web viewer (`agy remote-control` at `antigravity.google.com`), and an editor JSON-RPC server (`agy acp`), plus a local Connect RPC service (`product.v1.ConversationService` on `1.6.0+` shared servers). It does **not** ship an *inbound* MCP server:

| Project | Stack & License | Upstream `agy` Interface | Transport & Auth | Safety Model | Capabilities & Gaps Against R1-R8 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`tphakala/agy-mcp`** (`v2`) | Go 1.27+, MIT | `agy -p` (`stdin` closed), disk job store, `AGY_ERROR:` stderr parser | `stdio`; loopback-only HTTP with static bearer token | Hardcodes `--dangerously-skip-permissions`; optional `isolated` mode | Strong async background job supervisor, `agy_usage` quota check, and `doctor` command. Refuses non-loopback HTTP binds; zero OAuth 2.1; zero `conversations_fts` or `brain/` search; zero named project resolution; zero CI status. |
| **`PyModel/antigravity-mcp`** (`v2.13.0`) | TypeScript / Node 20+, MIT | `agy` CLI subprocesses + `agy models` Gemini 4 chains | `stdio` only (`2025-11-25` + stateless `2026-07-28`) | Read-only default (macOS Seatbelt; git-tree watch on Linux), nonce-fenced output | Mature multi-client `stdio` coding-agent plugin (Claude Code, Codex, Pi, OpenCode), `agy_status` quota cooldowns, and `steer_run`. Zero HTTP or OAuth 2.1; zero `brain/` FTS5 search; zero CI status. |
| **`sshahzaiib/agy-bridge`** (`v0.5.0`) | TypeScript / Node 18+, MIT | `agy` headless + `--log-file` 429 watcher | `stdio` only | Direct CLI delegation (`AGY_SKIP_PERMISSIONS=true` default) | 6 task tools (`analyze_files`, `deep_search`, `follow_up`, etc.) and 429 failover. Synchronous blocking requires 10-minute client timeouts (`MCP_TOOL_TIMEOUT=600000`), which fail over cloud HTTP tunnels. |
| **`varadfromeast/codex-agy-bridge`** (`v0.1.12`) | Python 3.11+, MIT | Interactive/headless `agy` inside `tmux` PTYs | `stdio` only | Cursor-guarded `agy_run_input` | Persistent `tmux` sessions and `transcript.jsonl` reader. Requires `tmux` and local GUI terminal launcher; zero HTTP/OAuth, FTS5 search, or quota telemetry. |
| **`x51xxx/antigravity-mcp-server`** (`v0.3.0`) | TypeScript / Node 18+, MIT | `agy` CLI in isolated Git worktrees | `stdio` only | Defaults background/delegate runs to `--dangerously-skip-permissions` | Git worktree isolation and Linux `--settings` experiments. In-memory 50-session map; zero HTTP/OAuth, FTS5 search, quota, or CI status. |
| **`sandraschi/agy-mcp`** | Python 3.11+ (FastMCP), MIT | `~/.agents/` + `product.v1.ConversationService` | `stdio` only | Requires injected `ANTIGRAVITY_LS_ADDRESS` & `ANTIGRAVITY_CSRF_TOKEN` | Skill CRUD and `agy_conversations` RPC wrapper. Cannot start/stream agent turns outside an active Antigravity parent environment; zero HTTP/OAuth or FTS5 search. |
| **`SinanTufekci/agent-intern`** (`v0.21.1`) | Python, MIT | Multi-CLI router (`agy -p`, Codex, Copilot, Cursor) | `stdio` only | Unbounded `agy -p` execution | `antigravity_ask`, `antigravity_continue`, `agent_swarm`. Built for local CLI-to-CLI delegation; zero remote HTTP/OAuth or `brain/` search. |
| **`rhishi99/agy-headless-bridge`** | Python 3.9+, MIT | POSIX `pty` / Windows ConPTY around `agy -p` | `stdio` & CLI | Idle-timer reaper | Solves legacy PTY stdout buffering (`agy < 1.2.11`). Minimal one-shot scope. |
| **`bangya96/agycli-mcp`** | Node/MCP, OSS | `agy` CLI with `conversation_id` | `stdio` only | Clean 3-mode split: `plan` -> review -> `edit`, plus `ask` | Validates separating safe calls from mutating calls, but lacks HTTP/OAuth, OS sandboxing, FTS5 search, projects, quota, and CI status. |
| **`simonepri/refined-antigravity-acp`** | TypeScript, MIT | Hardening proxy around `agy acp` | ACP over `stdio` (not MCP) | Preserves native ACP tool approvals | Heals fatal SQLite `"could not find doneCh for checkpoint"` panics near 128k tokens on `agy acp`. Valuable donor pattern for our ACP worker. |
| **`theorionic/mcp-acp-bridge`** & **`Oortonaut/mcacp`** | TypeScript, MIT | Generic ACP server (`agy acp`, `gemini --acp`) | `stdio` MCP | Manual tool approval queue or MCP elicitation | Proves that driving `agy acp` over JSON-RPC eliminates `--dangerously-skip-permissions`. Lacks HTTP/OAuth, `agy` project discovery, FTS5 search, quota, and CI status. |
| **`kuasha420-crosstalk`** (`find-my-session`) | Python skill | Read-only `conversation_summaries.db` (`conversations_fts`) + `transcript_full.jsonl` | Local skill (not remote MCP) | Opens SQLite with `?mode=ro` + `PRAGMA query_only = ON` | Gold-standard Python reference for dual-home (`~/.gemini/antigravity` + `~/.gemini/antigravity-cli`) FTS5 search. |
| **`google-antigravity` Python SDK** (`antigravity-sdk-python`) | Official Google Python 3.10+ SDK + bundled binary | Spawns fresh SDK-managed local or cloud agent trajectories | Outbound Python library (not an inbound MCP server) | Read-only default (`CapabilitiesConfig` opt-in); `BudgetConfig` | Authenticates via `GEMINI_API_KEY` or Gemini Enterprise Agent Platform rather than reusing consumer `agy` CLI `oauth-personal` threads, projects, or `agy usage` quotas; exposes no inbound HTTP/OAuth MCP endpoint. |
| **`tphakala/agy-openai-shim`** & **`CLIProxyAPI`** | Go / HTTP | Ephemeral `agy` runs behind `/v1/chat/completions` | OpenAI REST (not MCP) | Ephemeral temp workspace per request | Pollutes conversation lists with thousands of temp dirs and **violates Section 6 of the December 2026 Antigravity Terms of Service** (prohibiting subscription quota proxying). |

---

## 4. Why Wrapping an Existing Bridge in an Off-the-Shelf Gateway Fails

| Gateway / Proxy | Transport Translation | Why Composition Fails for `mcp-agy-link` |
| :--- | :--- | :--- |
| **`open-webui/mcpo`** (`v0.0.20`) | `stdio`/MCP -> **OpenAPI REST** | One-way conversion to OpenAPI REST. Gemini App Custom Connectors, Claude, and Codex require MCP JSON-RPC (`Streamable HTTP`), and Open WebUI `v0.6.31+` speaks Streamable HTTP MCP natively without `mcpo`. |
| **`supercorp-ai/supergateway`** (`v3.4+` / `v4.x`) | `stdio` <-> Streamable HTTP (`2025-11-25` & `2026-07-28`) | No built-in OAuth 2.1 Authorization Server, no Dynamic Client Registration (`/register`), and no Persistent Linking. Requires an external enterprise IdP (Auth0, Okta, Entra), plus documented orphan child-process leaks in stateful mode (`#141`). |
| **`FastMCP OAuthProxy`** | Python Streamable HTTP + upstream OAuth bridge | Requires every user to register their own OAuth App in Google Cloud Console or GitHub first, rotates refresh tokens by default (breaking Gemini Persistent Linking unless patched), and earlier `OAuthProxy` builds carried audience-confusion advisory **CVE-2025-69196** (we implement `mcp.server.auth.provider.OAuthAuthorizationServerProvider` directly instead). |
| **Cloudflare Access + Tunnel** | Edge SSO + HTTPS tunnel | Edge browser redirects clash with Gemini App's strict RFC 9728 / RFC 8414 JSON discovery probes and rotating JWT lifetimes. |
| **`luckfu/gemini-hands`** & **`pedroliu1999/actual-mcp`** | Streamable HTTP + embedded single-owner OAuth 2.1 + Tailscale Funnel / Cloudflare Tunnel | **Proves the exact ingress & OAuth 2.1 pattern for Gemini App**, including 6-URI DCR and non-rotating 365-day Persistent Linking refresh tokens, **but has zero Antigravity awareness**. |

### Five Gemini Custom Connector Wire Rules Verified by Research

Any remote MCP server added under `https://gemini.google.com/customize/connectors` (`+ Custom`) must satisfy five strict protocol behaviors:
1. **Strict Primary Discovery (`RFC 8414` First):** After receiving `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="..."` and reading `/.well-known/oauth-protected-resource`, Gemini probes `/.well-known/oauth-authorization-server` first. Any `404`, soft-404 HTML page, or `500` aborts registration immediately without falling back to `/.well-known/openid-configuration`.
2. **Multi-URI Dynamic Client Registration (`>= 6` Redirect URIs):** Google's `OpenAuth` client submits 6 redirect URIs across `https://oauth-redirect*.googleusercontent.com` (`/r/*`, `/a/*`, `-sandbox`, `-test`, and `user_bound_custom-mcp-...`). Supporting both `POST /oauth/register` (`<= 16` allowlisted URIs) and static Client ID + Secret fallback under `Additional settings` covers all client builds.
3. **S256 PKCE + ~1.4 KB `state` Echo:** `GET /oauth/authorize` receives an ~1,400-character `state` parameter that must be echoed byte-for-byte on redirect without truncation.
4. **Persistent Linking (Non-Rotating Refresh Tokens):** `POST /oauth/token` (`grant_type=refresh_token`) must return a fresh short-lived `access_token` while preserving the **exact same `refresh_token`** and extending its sliding expiry.
5. **MCP `2025-11-25` Text-Serialized Payloads + Tool Hints:** Gemini Connected Apps requires `2025-11-25` Streamable HTTP framing, ignores `structuredContent` unless mirrored in `TextContent`, requires Google Account **Gemini Apps Activity (History)** enabled, and relies on `readOnlyHint: true` (`send_msg` low permissions) vs `readOnlyHint: false, destructiveHint: true` (`send_msg_yolo` YOLO mode) to run hands-free for planning or force explicit human re-approval on every YOLO launch.

---

## 5. Scorecard Across All Eight Requirements

Scoring legend: `Full = 1.0`, `Partial = 0.5`, `None = 0.0` (maximum score `8.0 / 8`).

| Candidate | R1: Active `agy` & Queue Status | R2: `brain/` + FTS5 Search | R3: Latest Project Thread | R4: Token Quota % | R5: New Project Thread | R6: Multi-Turn Dialogue | R7: Multi-Client OAuth + `stdio` | R8: Community Trust & Safety | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `tphakala/agy-mcp` | Partial | None | Partial | Full | Partial | Full | Partial | Partial | **4.5 / 8** |
| `PyModel/antigravity-mcp` | Partial | None | Partial | Full | Partial | Full | Partial | Partial | **4.5 / 8** |
| `kuasha420-crosstalk` | None | Full | Partial | None | None | None | None | Partial | **2.0 / 8** |
| `luckfu/gemini-hands` | None | None | None | None | None | None | Full | Partial | **1.5 / 8** |
| Composed (`agy-mcp` + `supergateway` + `forgejo-mcp`) | Partial | None | Partial | Full | Partial | Full | Partial | None | **4.0 / 8** |
| **`mcp-agy-link` (Proposed Python/`uvx` Build)** | **Full** | **Full** | **Full** | **Full** | **Full** | **Full** | **Full** | **Full** | **8.0 / 8** |

---

## 6. Empirical Ground-Truth Findings Across Workstation (`1.6.1`) and Remote `.101` (`1.5.30`)

Direct forensic inspection and live non-destructive ACP testing on `192.168.1.101` (`inferrence1`, `aarch64` Ubuntu running `agy 1.5.30` with active `agy remote-control serve` PID 3473) plus local `x86_64` `agy 1.6.1` established seven hard engineering facts:

1. **Live Proof: `agy acp` Coexists Safely with `agy remote-control serve` (`.101` Verified):**
   - Spawning `agy acp --process-per-session --log-file <isolated-log>` on `.101` while `antigravity-cli-daemon.service` (`agy remote-control serve`) was active produced **zero disruption** to the remote-control daemon before, during, or after active ACP turns (`Daemon status: active`, `cli.log` symlink untouched, `remote-control-serve-telemetry.json` untouched, zero systemd journal errors).
   - `agy acp` streamed `session/update` notifications including `session_info_update` with the generated human conversation title (`"title": "System Command Test Response"`) and `available_commands_update` (confirming native ACP support for `/browser`, `/goal`, `/plan`, `/boost`, `/compact`), and committed the session row cleanly to `conversation_summaries.db`.
2. **Critical `.101` Gotcha - `agy acp` Directory Flags Reject Absolute Paths & `--cli_dir_name` Works Cross-Platform:**
   - Passing an absolute path to `--gemini-dir` or `--app-data-dir` fails `session/new` with JSON-RPC `-32603` (`"language server failed to start: must not be absolute"`). All three directory flags (`--gemini-dir`, `--app-data-dir`, `--cli_dir_name`) are resolved relative to `$HOME` / `app_data_dir`.
   - Passing a relative `--cli_dir_name` (or home-relative `--gemini-dir .cache/mcp-agy-link/overlays/...`) cleanly isolates `settings.json` while keeping cached `antigravity-oauth-token`, `conversations/`, `brain/`, and `conversation_summaries.db` shared and intact.
3. **Critical `.101` Gotcha - `agy acp` `session/load` Lacks Cross-Process File Locks & `session/list` Echoes Caller `cwd`:**
   - On `.101`, calling `session/load` in `agy acp` did **not** create `presence/<uuid>.lock` and allowed a second `agy acp` process to `session/load` the exact same `sessionId` simultaneously; additionally, `agy acp` `session/list` falsely echoed the caller's `cwd` onto unrelated threads, and `agy 1.5.30` has no `~/.gemini/antigravity-cli/daemon/cli-server.json` directory (`agy server` was not enabled by default until `1.6.0`).
   - **Required Mitigations:** (a) Use `conversation_summaries.db` (`?mode=ro` + `PRAGMA busy_timeout = 3000; PRAGMA query_only = ON;`) as the primary catalog across `1.5.30+` and `1.6.1+` (never `agy acp` `session/list`, and verified identical `conversations_fts` schema across `.101` `1.5.30` and `.133` `1.6.1`); (b) hold an exclusive BSD `flock` (`FLOCK ADVISORY WRITE`, verified via `/proc/locks`) on `~/.gemini/antigravity-cli/presence/<uuid>.lock` (`O_CLOEXEC`) during active turns to block both forward and reverse collisions with `agy remote-control`; and (c) shut down `agy acp --process-per-session` cleanly via `session/cancel` -> `stdin.close()` (EOF) -> `2s` -> validated direct-child `proc.terminate()` (`SIGTERM` only; zero `SIGKILL`, zero `os.killpg`) on `stopReason == "end_turn"` or `cancel_turn`.
4. **Native Zero-Config Project Discovery (`~/.gemini/config/projects/<uuid>.json`):**
   - Antigravity stores every user project in `~/.gemini/config/projects/<uuid>.json` (`id`, `name`, `projectResources.resources[].folderUri`), alongside synthetic placeholder files (`default-cli-project.json`, `outside-of-project.json`) lacking `folderUri` that must be skipped.
5. **SQLite `conversation_summaries` & FTS5 (`conversations_fts`) vs. Protobuf `conversations/<id>.db`:**
   - Per-session `conversations/<id>.db` files store binary protobuf `BLOB`s (`steps.step_payload`), whereas `conversation_summaries.db` maintains plain-UTF-8 `conversation_summaries` (`conversation_id`, `title`, `preview`, `last_modified_time`, `workspace_uris`, `status`, `project_id`, `parent_conversation_id`, `nesting_depth`, `not_fully_idle`) and FTS5 `conversations_fts`, paired with `brain/<id>/*.md` and `brain/<id>/.system_generated/logs/transcript.jsonl`. Filtering `COALESCE(parent_conversation_id, '') = '' AND COALESCE(nesting_depth, 0) = 0` prevents `"latest"` from targeting `/swarm` worktree subagents without dropping `NULL` rows.
6. **The `--mode plan --disable-slash-commands` Bypass (`tphakala/agy-mcp#219`), `antigravity-oauth-token` Isolation, & Ubuntu 24.04 AppArmor (`bwrap` vs. Landlock ABI v8 on `.101`):**
   - Because `agy -p --mode plan --disable-slash-commands` ignores `--mode plan` on `1.6.1` and users often set `"toolPermission": "always-proceed"` / `AGENT_PERMISSION_PRESET_TURBO`, `send_msg` enforces fail-closed read-only safety and blocks agent `read_file` exfiltration of `antigravity-oauth-token` via `"allowNonWorkspaceAccess": false`, `permissions.deny` on `read_file(~/.gemini/**)`, a `PreToolUse` (`matcher: "*"`) realpath guard, ACP `session/set_mode("plan")` + permission hard-denial, and kernel VFS sandboxing.
   - Live kernel testing on `.101` (`Ubuntu 24.04.5 LTS`, `aarch64`) confirmed `kernel.apparmor_restrict_unprivileged_userns = 1` blocks unprofiled `bwrap` (`setting up uid map: Permission denied`), **while unprivileged Linux Landlock LSM ABI v8 works out of the box via Python stdlib `ctypes` (`SYS_landlock_create_ruleset = 444`) with zero `sudo`**. `mcp-agy-link` enforces Landlock LSM automatically on Ubuntu 24.04 while `doctor` prints the optional `/etc/apparmor.d/bwrap` profile for stacked `bwrap` + Landlock isolation.
7. **Quota (`agy usage --json`) & Clean External CI Separation (2-Minute Auditability & Least Privilege):**
   - `agy usage --json` (under a 20s async timeout) returns dynamic `command.data.groups[].buckets[]` across Pro/Ultra (4 buckets), Free/Plus (weekly), Workspace/PAYG, and API-key modes. Keeping external CI adapters out of `mcp-agy-link` prevents ambient `gh`/CI token exposure over internet tunnels for `Persona A` (who can pair official GitHub MCP or Dash MCP when desired) and eliminates duplicate CI credentials and LLM tool-router conflicts for `Persona B` running **Dash CI/CD Monitor MCP** (`https://github.com/adamoutler/dash`), while active `runnerd` turn/queue telemetry lives natively in `get_quota_status` and `list_conversations`.

---

## 7. December 2026 Antigravity Terms of Service (Section 6) Boundaries

Under Google's December 1 and December 5, 2026 Section 6 Terms of Service guidance:
- **Prohibited on Personal Subscriptions (`oauth-personal`):** Multi-user quota sharing, `/v1/chat/completions` OpenAI proxies (`agy-openai-shim`, `CLIProxyAPI`), direct Google OAuth token extraction, or outer harnesses replacing Antigravity's system prompt and agent loop.
- **Permitted:** Single-owner thin delegation clients where **Antigravity remains the agent** via `agy acp` (as well as `GEMINI_API_KEY` or `AGY_ADC_AUTH` sessions). `mcp-agy-link` stays strictly inside this boundary.
