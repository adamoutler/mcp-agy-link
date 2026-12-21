# `mcp-agy-link`: Unwavering Requirements, Security Architecture, and Implementation Plan

- **Status:** Pre-`M0` Frozen - Aligned to Two-Pathway (`1. Low Permissions` / `2. YOLO Re-Approved Every Launch`), Default-Folder (`Meatloaf-Bot` / `cwd`), & New-vs-Existing Chat Semantics
- **Date:** 2026-12-20
- **Project Name:** `mcp-agy-link`
- **Target Personas:** **Persona A** (Security-conscious Gemini Discord builder: 2-minute Python source audit + 60-second `uvx --no-build mcp-agy-link pair` setup) and **Persona B** (Self-hosted multi-host systems architect: Meatloaf-Bot personal assistant `--default-dir`, `.101` `agy remote-control` coexistence, Nginx Proxy Manager, Open WebUI, **`👍kanban` MCP**, **Dash CI/CD Monitor MCP**, Home Assistant / `.101:8090` webhooks)
- **Target Runtime:** Pure Python (`requires-python = ">=3.11,<3.14"`, `py3-none-any.whl` via `uvx --no-build mcp-agy-link`, `pipx`, `python3 -m mcp_agy_link`, `docker pull`), 5 direct dependencies (`mcp>=1.28.1,<2.0.0`, `starlette`, plain `uvicorn` without `[standard]`, `httpx`, `pydantic`), stdlib `sqlite3` (FTS5), stdlib `asyncio`, stdlib `ctypes` (Linux Landlock LSM)
- **License Target:** MIT

---

## 1. Unwavering Requirements Specification

Every milestone, pull request, and release of `mcp-agy-link` must satisfy nine non-negotiable functional and security requirements:

| ID | Requirement | Unwavering Acceptance Contract |
| :--- | :--- | :--- |
| **REQ-01** | **Read-Only Local `agy` Brain Search** | `search_brain` (`readOnlyHint: true`) queries SQLite FTS5 (`conversations_fts` across `~/.gemini/antigravity/conversation_summaries.db` and `~/.gemini/antigravity-cli/conversation_summaries.db` via `file:...?mode=ro` with `PRAGMA busy_timeout = 3000; PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;` - never `immutable=1`), gracefully degrades to `LIKE` + `brain/<uuid>/*.md` (`O_RDONLY \| O_NOFOLLOW`), hydrates `transcript.jsonl` excerpts, and always prints `"<Human Title>" (UUID: <uuid>)`. |
| **REQ-02** | **Deterministic `conversation_id` (Omitted = New Chat) & `project` (Omitted = Default Folder) Semantics** | On both `send_msg` and `send_msg_yolo`: (1) **omitting `conversation_id` (`None` or `""`) always starts a NEW `agy` conversation (`session/new`)**, while **providing `conversation_id` resumes/messages that existing conversation (`session/load`)**; (2) **omitting `project` (`None` or `""`) uses the configured default folder (`--default-dir` / `MCP_AGY_DEFAULT_DIR`, defaulting to launch `cwd`, e.g., `/home/adamoutler/MeatloafBot`)**, while **providing `project` resolves that named project** from `~/.gemini/config/projects/<uuid>.json` (or `<default_dir>/active-projects/<slug>`) with STT-tolerant hyphen/space/case normalization. |
| **REQ-03** | **Off-Desk Voice `wait_seconds=8`, Tokenized Lookup, `cancel_turn` & Webhooks** | `send_msg`, `send_msg_yolo`, and `get_conversation` default to `wait_seconds: int = 8` (`0..15`), front-load a 2-sentence TTS-clean summary (no em-dashes, no Markdown table pipes), never overwrite existing/manual titles (5-6 word provisional slug on new chats until `session_info_update` + optional `MCP_AGY_NEW_PREFIX`), support `when_quota_ready=True` and optional `MCP_AGY_WEBHOOK_URL` JSON POST notifications, resolve existing `conversation_id` values by full UUID, `"<Title>" (UUID: <uuid>)`, 8+ char UUID prefix, exact title, substring, multi-word title tokens, or explicit `"latest"`, and pair with dedicated `cancel_turn`. |
| **REQ-04** | **Zero-Token Quota & Runner Telemetry** | `get_quota_status` (`readOnlyHint: true`) runs `agy usage --json` under `asyncio.wait_for(..., timeout=20.0)` (0 tokens spent) across Personal AI Pro/Ultra, Free/Plus, Workspace/PAYG, and `GEMINI_API_KEY` modes, plus active `runnerd` turn telemetry (`"<Title>" (UUID: <uuid>)`) and `when_quota_ready` queue depth. |
| **REQ-05** | **Native `agy` / `agy remote-control` History Visibility, `presence.lock` & Zero-`SIGKILL` Graceful ACP Teardown** | Every conversation and message created or continued via `send_msg` or `send_msg_yolo` **MUST appear natively inside Antigravity, `agy` (`agy conversations list` / `agy -r <uuid>`), and `agy remote-control` (`https://antigravity.google.com` / `ConversationService/ListConversations`)**: `--gemini-dir` and `--app-data-dir` are **never** overridden (keeping `conversations/<uuid>.db`, `brain/<uuid>/`, and `conversation_summaries.db` in the real `~/.gemini/antigravity-cli/` store; Pathway 1 isolates only `settings.json` via `--cli_dir_name`, and Pathway 2 runs natively with `--dangerously-skip-permissions`). Verified against `$UID`/inode split-brain, synchronized via BSD `flock` (`LOCK_EX \| LOCK_NB`, `O_CLOEXEC`) on `~/.gemini/antigravity-cli/presence/<uuid>.lock`, and shut down via `session/cancel` -> `stdin.close()` (EOF) -> `2s` -> validated direct-child `proc.terminate()` (`SIGTERM` only; zero `SIGKILL`, zero `os.killpg`). |
| **REQ-06** | **Two-Pathway Execution: `1. send_msg` (Low Permissions) & `2. send_msg_yolo` (YOLO Re-Approved Every Launch)** | Both pathways are enabled out of the box (with optional `--no-yolo` opt-out): (1) **`send_msg` (`readOnlyHint: true`, scope `agy:read`)** runs hands-free inside a fail-closed read-only VFS + `mode="plan"` sandbox so Meatloaf-Bot / `agy` safely researches and creates plans without mutating files; (2) **`send_msg_yolo` (`readOnlyHint: false, destructiveHint: true`, scope `agy:yolo`)** launches full `always-proceed` (`TURBO`) unsandboxed `agy acp` (preserving user MCP servers like `👍kanban`/`joplin`/`dash`, subagents, shell/git, and `/browser`) and **enforces human re-approval on every launch** via native client `destructiveHint: true` confirmation (and server `elicitation/create` when supported by the client). |
| **REQ-07** | **Multi-Client Open Standard & Persistent Ingress Checks** | Serves local `stdio` (`5s` zero-tunnel setup) and remote Streamable HTTP `/mcp` (**MCP `2025-11-25`** & **`2026-07-28`**), backed by direct `OAuthAuthorizationServerProvider` Persistent Linking (`agy:read` + `agy:yolo`, RFC 9728/8414/7009) and `pair` guidance recommending Named Cloudflare Tunnels (`--http-host-header`) or Tailscale Funnel over ephemeral quick-tunnels. |
| **REQ-08** | **Ubuntu 24.04/26.04 (`.101`) Landlock LSM & Live `agy acp` Pre-Flight** | `requires-python = ">=3.11,<3.14"` + plain `uvicorn` guarantees prebuilt wheels under `uvx --no-build`. On Ubuntu 24.04/26.04 where AppArmor restricts `bwrap`, `runnerd` enforces unprivileged **Linux Landlock LSM (ABI v8 verified on `.101` via stdlib `ctypes`)** out of the box, and **both `pair` and `doctor`** run a live `agy acp` `initialize` + `session/new` & `PreToolUse` hook test inside Landlock upfront. |
| **REQ-09** | **Secret Isolation in Low-Perm `send_msg`, Hardened RO `git`, Redaction & ToS** | In low-permission `send_msg`, Landlock/`bwrap`/Seatbelt + `permissions.deny` + `PreToolUse` (`matcher: "*"`) `os.path.realpath()` block workspace writes and reads of host/workspace secret vaults (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.password-store`, `<workspace>/.gnupg`, `<workspace>/.password-store`, `CREDENTIALS*`, `*_key`, `antigravity-oauth-token`, `.env*`/`*.pem`/`*.key`, `$XDG_STATE_HOME/mcp-agy-link`) while permitting safe read-only `git status\|diff\|log\|show`; all outputs pass 3-stage redaction + 128-bit nonce spotlighting; single-owner ToS Section 6 compliant. |

---

## 2. System Topology and Two-Pathway Process Architecture

```mermaid
flowchart LR
    subgraph RemoteClients["Remote HTTPS MCP Clients"]
        GVoice["Gemini App (Android Auto, Shop Voice & Web)"]
        GAgent["Gemini Agent / Task Mode"]
        OWUI["Open WebUI (v0.6.31+)"]
        ClaudeWeb["Claude.ai Connectors"]
    end

    subgraph LocalClients["Local Stdio MCP Clients (5s Zero-Tunnel)"]
        CC["Claude Code CLI / IDE"]
        Codex["OpenAI Codex CLI"]
    end

    subgraph Edge["Persistent HTTPS Ingress (Pick One)"]
        TS["Tailscale Funnel"]
        CF["Named Cloudflare Tunnel (--http-host-header)"]
        NPM["Reverse Proxy (Nginx / Caddy)"]
    end

    subgraph Host["mcp-agy-link (Pure Python >=3.11,<3.14 via uvx / python3 / docker)"]
        UP["mcp-agy-link up (127.0.0.1:8787 + OAuth 2.1 AS + --default-dir)"]
        STDIO["mcp-agy-link stdio"]
        RUNNER["mcp-agy-link runnerd (0600 Unix Socket + UID Guard + Graceful SIGTERM Teardown)"]
        STATEDB[("$XDG_STATE_HOME/mcp-agy-link/state.db + jobs/*.ndjson (0600)")]
    end

    subgraph LocalAgy["Local Antigravity Runtime (Meatloaf-Bot Default Folder & Named Projects)"]
        LOW_ACP["Pathway 1: send_msg (Low Permissions)\nLandlock/bwrap RO VFS + mode=plan + RO git"]
        YOLO_ACP["Pathway 2: send_msg_yolo (YOLO Mode - Re-Approved Every Launch)\nUnsandboxed always-proceed + Kanban/Joplin/Dash MCP + /browser"]
        PLOCK["presence/<uuid>.lock (Bidirectional BSD flock)"]
        FTS[("conversation_summaries.db (?mode=ro, busy_timeout=3000) + brain/<uuid>/")]
        QUOTA["agy usage --json (20s timeout)"]
    end

    GVoice & GAgent & OWUI & ClaudeWeb -->|"HTTPS Streamable HTTP + OAuth 2.1"| Edge
    Edge -->|"Loopback HTTP"| UP
    CC & Codex -->|"JSON-RPC stdio"| STDIO
    UP & STDIO -->|"0600 Unix Socket NDJSON"| RUNNER
    RUNNER --> STATEDB
    RUNNER -->|"Acquire flock during turn"| PLOCK
    RUNNER -->|"Hands-Free Plan/Research"| LOW_ACP
    RUNNER -->|"Re-Approved Per Launch"| YOLO_ACP
    RUNNER -->|"sqlite3 ?mode=ro"| FTS
    RUNNER --> QUOTA
```

---

## 3. End-to-End Two-Pathway Sequence (Meatloaf-Bot Plan -> Re-Approved YOLO Launch)

```mermaid
sequenceDiagram
    participant User as "User + Gemini App"
    participant Bridge as "mcp-agy-link (up + runnerd)"
    participant LowAgy as "Meatloaf-Bot (Pathway 1: Low-Perm agy acp)"
    participant YoloAgy as "Meatloaf-Bot (Pathway 2: YOLO agy acp)"

    Note over User,Bridge: Step 1: Idea strikes -> Check tokens & kick off new Low-Perm plan in Default Folder
    User->>Bridge: send_msg(message="Turn this prototype proposal into an execution plan.") [project=None, conversation_id=None]
    Bridge->>LowAgy: Spawn RO-sandboxed agy acp in --default-dir (/home/adamoutler/MeatloafBot) -> session/new -> mode="plan"
    LowAgy-->>Bridge: Plan created in "'Prototype Execution Plan' (UUID: <uuid>)" -> stdin EOF / SIGTERM teardown + release presence.lock
    Bridge-->>User: 2-sentence TTS lead + "'Prototype Execution Plan' (UUID: <uuid>)" + fenced plan

    Note over User,Bridge: Step 2: Kick Meatloaf-Bot off to work in YOLO mode (Re-Approval Required Every Launch)
    User->>User: Gemini App prompts human re-approval (destructiveHint=true / elicitation) -> User taps Allow
    User->>Bridge: send_msg_yolo(conversation_id="<uuid>", message="Execute the plan, run tests, and update tickets.") [project=None]
    Bridge->>YoloAgy: Spawn unsandboxed YOLO agy acp (always-proceed) in --default-dir -> flock + session/load(<uuid>)
    YoloAgy-->>Bridge: Full execution (code, tests, Kanban/Joplin MCP, /browser) -> stdin EOF / SIGTERM teardown + optional webhook
    Bridge-->>User: Completed result (or <8s running ack) for "'Prototype Execution Plan' (UUID: <uuid>)"
```

---

## 4. The 7-Tool `agy`-Native MCP Catalog

### 4.1 Deterministic `project` & `conversation_id` Resolution Rules

1. **`project: str | None = None`:**
   - **Omitted (`None` or `""`):** Resolves directly to `AppConfig.default_dir` (`--default-dir` / `MCP_AGY_DEFAULT_DIR`, defaulting to launch `os.getcwd()`, e.g., `/home/adamoutler/MeatloafBot`).
   - **Provided (`"kanban"`, `"mcp agy link"`, `"towerforge"`):** Normalizes STT hyphens/spaces/case and matches `~/.gemini/config/projects/*.json` (skipping placeholder JSONs without `folderUri`) and `<default_dir>/active-projects/*`, failing closed with candidate names if ambiguous.
2. **`conversation_id` on `send_msg` and `send_msg_yolo` (`str | None = None`):**
   - **Omitted (`None` or `""`, or `"new"`):** **Always starts a brand-new `agy` conversation (`session/new`)** in the target folder (`default_dir` or `project`).
   - **Provided (`"<uuid>"`, `"<Title>" (UUID: <uuid>)`, 8+ char UUID prefix, exact title, substring, multi-word title tokens, or explicit `"latest"`):** **Continues that existing conversation (`session/load`)** (failing closed with top 3 `"<Title>" (UUID: <uuid>)` candidates if a prefix or title query is ambiguous).

### 4.2 Complete 7-Tool Specification

| # | Tool Name | Pathway & Scope | MCP `ToolAnnotations` | Parameters | Behavior & Security Contract |
| :- | :--- | :--- | :--- | :--- | :--- |
| 1 | `send_msg` | **Pathway 1: Low Permissions** (`agy:read`) | `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: false` | `message`, `conversation_id?=null`, `project?=null`, `wait_seconds?=8`, `when_quota_ready?=false` | **Hands-free low-permission planning/chat.** `conversation_id=null` starts a **new chat**; specifying `conversation_id` continues an **existing chat**. `project=null` uses `--default-dir` (e.g. Meatloaf-Bot); specifying `project` uses that project. Runs inside fail-closed read-only Landlock/`bwrap`/Seatbelt + `mode="plan"` (workspace files + safe RO `git status\|diff\|log\|show` readable; writes and secret vaults blocked). |
| 2 | `send_msg_yolo` | **Pathway 2: YOLO Mode - Re-Approved Every Launch** (`agy:yolo`, enabled by default; `--no-yolo` opt-out) | `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true` | `message`, `conversation_id?=null`, `project?=null`, `enable_browser?=false`, `slash_command?=null`, `wait_seconds?=8`, `when_quota_ready?=false` | **Full YOLO execution (`always-proceed` / `TURBO`), re-approved on every launch.** `conversation_id=null` starts a **new YOLO chat**; specifying `conversation_id` kicks off/continues an **existing chat** (e.g. executing a plan Meatloaf-Bot created in `send_msg`). `project=null` uses `--default-dir`; specifying `project` uses that project. Preserves user MCP tools (`👍kanban`, `joplin`, `dash`, `chrome-devtools`), shell/git, subagents, and `/browser` (`enable_browser=True` or `slash_command`), forcing per-launch human approval via `destructiveHint: true` (and `elicitation/create` when client declares elicitation). |
| 3 | `get_conversation` | Read (`agy:read`) | `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false` | `conversation_id?="latest"`, `project?=null`, `wait_seconds?=8`, `max_turns?=3` | Pure side-effect-free read in `project` (or `--default-dir` when `project=null`); resolves UUID, prefix, title/tokens, or `"latest"`; short-polls up to `wait_seconds` (`0..15`) and returns 2-sentence TTS lead + redacted, nonce-fenced turns for `"<Title>" (UUID: <uuid>)`. |
| 4 | `cancel_turn` | Control (`agy:read`) | `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false` | `conversation_id?="latest"`, `project?=null` | Aborts a queued `when_quota_ready=True` job or stops an active `runnerd`-spawned turn gracefully via ACP `session/cancel` + `stdin` EOF + direct-child `SIGTERM` (zero `SIGKILL`, zero `os.killpg`) without touching external `agy remote-control` sessions. |
| 5 | `list_conversations` | Read (`agy:read`) | `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false` | `project?=null`, `limit?=10` | Lists configured `--default-dir`, auto-discovered projects (`~/.gemini/config/projects/*.json`), and top-level non-archived user threads (`"<Title>" (UUID: <uuid>)`) from `conversation_summaries.db` (`?mode=ro`, `busy_timeout=3000`). |
| 6 | `search_brain` | Read (`agy:read`) | `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false` | `query`, `project?=null`, `limit?=5` | Queries dual-home `conversations_fts` (`?mode=ro`, `busy_timeout=3000`, with `LIKE` + `brain/<uuid>/*.md` fallback), returning `"<Title>" (UUID: <uuid>)` + redacted, nonce-fenced excerpts. |
| 7 | `get_quota_status` | Read (`agy:read`) | `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false` | *(none)* | Runs `agy usage --json` (20s timeout, 30s cache) across plan tiers plus active `runnerd` turn telemetry (`"<Title>" (UUID: <uuid>)`) and `when_quota_ready` queue depth. |

---

## 5. Security Architecture: Pathway 1 Low-Perm Sandbox vs. Pathway 2 Per-Launch YOLO

### 5.1 Pathway 1 (`send_msg` Low Permissions) Secret & Write Isolation

1. **Kernel VFS (`bwrap` / Linux Landlock LSM ABI v8 / macOS Seatbelt):**
   - `handled_access_fs` omits external `$HOME` secrets (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.password-store`, `~/.config`, `~/.kube`, `~/.docker`, `daemon/`, `$XDG_STATE_HOME/mcp-agy-link`) from the read allowlist, grants read-only access (`READ_FILE | READ_DIR | EXECUTE`, zero write bits) to the target workspace (`--default-dir` or `<project_root>`), and grants write access strictly to `~/.gemini/antigravity-cli/{conversations,brain,annotations,antigravity-oauth-token}`, `conversation_summaries.db*`, `acp-logs/`, and `/tmp`.
2. **Application & Personal-Assistant Vault Guard (`--cli_dir_name` `settings.json` + `PreToolUse` `matcher: "*"` - Zero `--gemini-dir` Split):**
   - Empirical verification on `.133` (`agy 1.6.1`) proved that overriding `--gemini-dir` or `--app-data-dir` hides conversations from `agy` and `agy remote-control`, whereas passing `--cli_dir_name .mcp-agy-link-low-<id>` isolates **only** `settings.json` and `cache/` while writing `conversations/<uuid>.db`, `brain/<uuid>/`, and `conversation_summaries.db` directly into `~/.gemini/antigravity-cli/` (`Visible in remote-control ListConversations: True`). Therefore, `--gemini-dir` and `--app-data-dir` are **strictly forbidden** in `overlay.py`.
   - Because personal assistant folders like `/home/adamoutler/MeatloafBot` can contain in-folder credential stores (`.gnupg/`, `.password-store/`, `CREDENTIALS.md`, `*_key`, `.env*`), staged low-permission `settings.json` and `hook_guard.py` (`os.path.realpath()`) deny reads to `~/.gemini/**` (`antigravity-oauth-token`), `**/.gnupg/**`, `**/.password-store/**`, `**/CREDENTIALS*`, `**/*_key`, `**/.env*`, `**/*.pem`, and `**/*.key`, while permitting normal workspace docs (`AGENTS.md`, `SOUL.md`, `MEMORY.md`, `active-projects/**`, `docs/qa/**`) and 4-vector hardened read-only `git status|diff|log|show` (`env.pop("GIT_EXTERNAL_DIFF", ...)`, `GIT_OPTIONAL_LOCKS=0`, `GIT_CONFIG_COUNT=3`, clean `.git/config` check, positive pre-`--` flag allowlist, and pathspec/`rev:path` secret check).

### 5.2 Pathway 2 (`send_msg_yolo` YOLO Mode) Full Execution, Shared History & Per-Launch Re-Approval

- **No Crippling of `agy`, Meatloaf-Bot, or Shared History:** `send_msg_yolo` runs unsandboxed `agy acp --process-per-session --dangerously-skip-permissions` directly against the user's native `~/.gemini/antigravity-cli/` (zero `--gemini-dir`, `--app-data-dir`, or `--cli_dir_name` overrides) in the target folder (`--default-dir` or `project`), inheriting the user's configured MCP servers (`👍kanban`, `joplin`, `dash`, `chrome-devtools`), skills, subagents, and `/browser` (`enable_browser=True` / `slash_command`), so every message and conversation appears live in Antigravity, `agy`, and `agy remote-control` (`https://antigravity.google.com`) while protecting `$XDG_STATE_HOME/mcp-agy-link/state.db` (`0600`).
- **Re-Approval on Every Launch:**
  - Declares `readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true` so Gemini App (Android & Web) and MCP UIs prompt the user to approve **every individual YOLO launch**.
  - When a connected MCP client declares `elicitation` in `initialize` capabilities, the server additionally sends a per-call `elicitation/create` confirmation card showing target folder/project, chat (`"New Chat"` or `"<Title>" (UUID: <uuid>)`), and message preview before spawning `agy acp`.
  - OAuth 2.1 `pair` grants `agy:read` and `agy:yolo` by default (owner can uncheck `agy:yolo` on the consent page if pairing a read-only-only client, or pass `--no-yolo` at server startup).

---

## 6. Pure-Python Package Layout (`src/mcp_agy_link/`)

```text
mcp-agy-link/
├── GEMINI.md
├── README.md
├── pyproject.toml                      # Hatchling (py3-none-any.whl), requires-python >=3.11,<3.14, plain uvicorn
├── uv.lock
├── Dockerfile
├── docs/
│   ├── 01-deep-research-survey.md
│   ├── 02-brainstorm.md
│   ├── 03-architecture-and-implementation-plan.md
│   └── qa/
├── src/
│   └── mcp_agy_link/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py                      # up (--default-dir, --no-yolo), stdio (--default-dir, --no-yolo), pair, doctor, runnerd, hook-guard, auth
│       ├── config.py                   # default_dir (cwd / MeatloafBot), allow_yolo=True, wait_seconds=8 (0..15)
│       ├── models.py                   # ConversationRef, provisional_slug, JobRecord, ClientAuthContext
│       ├── assets/                     # icon.svg, icon-64/192/512.png, favicon.ico
│       ├── agy/                        # catalog.py (default_dir + projects/*.json + new-vs-existing resolver), brain.py, quota.py, overlay.py, sandbox.py, locks.py, acp_worker.py
│       ├── mcp_server/                 # server.py (send_msg + send_msg_yolo + 5 read/control tools), yolo_gate.py, formatting.py, http_app.py
│       ├── oauth/                      # endpoints.py, pairing.py, consent_ui.py
│       ├── runner/                     # daemon.py, client.py, spool.py, scheduler.py, webhook.py
│       ├── security/                   # redactor.py, spotlight.py, hook_guard.py
│       ├── store/                      # state_db.py ($XDG_STATE_HOME/mcp-agy-link/state.db 0600 WAL)
│       └── tunnel/                     # detect.py
└── tests/
    ├── fake_agy/
    ├── unit/
    └── integration/
```

---

## 7. Streamlined 5-Milestone Roadmap (`M0` - `M4`)

| Milestone | Scope | Public CI & QA Gate (`>= 85%` `pytest` Coverage) |
| :--- | :--- | :--- |
| **M0 (`AGYLINK-1..3`): Bootstrap, Security Core & Live Landlock `doctor`** | `pyproject.toml`, `uv.lock`, CI/license gate, `AppConfig` (`default_dir`, `allow_yolo=True`, `wait_seconds=8`), `StateDB` (`0600`), 3-stage `redactor.py`, 128-bit `spotlight.py`, 2-sentence TTS formatter, `ctypes` Landlock ABI v8, `$UID` split-brain guard, `PresenceLock`, `fake_agy`, and `doctor`. | Multi-arch CI green, Landlock `EACCES` + `flock` proven, `uvx --no-build` verified. |
| **M1 (`AGYLINK-4..5`): Default-Folder + Project Catalog, Lookup, Brain FTS5 & Quota** | `catalog.py` (`project=None -> default_dir`, `conversation_id=None -> new chat`, `conversation_id=<id> -> existing chat`, STT slug + token/prefix lookup), `brain.py` (FTS5 + fallback), and `quota.py` (`agy usage --json`). | `.101` (`1.5.30`) & `.133` (`1.6.1`) SQLite WAL tests, `default_dir` & new-vs-existing resolution tests. |
| **M2 (`AGYLINK-6..7`): Low-Perm vs. YOLO Overlays, `PreToolUse` Guard & `runnerd`** | `overlay.py` (`low` read-only plan vs. `yolo` full `always-proceed` preserving user MCPs), `hook_guard.py` (vault/secret block + 4-vector RO `git`), `0600` `runnerd` (`SO_PEERCRED`, post-`session/new` `presence.lock`, zero-`SIGKILL` graceful ACP `SIGTERM` teardown, `wait_seconds=8`, `cancel_turn`, `when_quota_ready`, safe webhooks). | Adversarial symlink/Git escape tests, YOLO MCP preservation tests, zero-`SIGKILL` graceful `SIGTERM` teardown tests. |
| **M3 (`AGYLINK-8..9`): `send_msg` + `send_msg_yolo` MCP Server, `stdio` & OAuth 2.1** | 7-tool MCP server (`send_msg` Low-Perm + `send_msg_yolo` per-launch re-approval), `stdio` transport, Starlette/Uvicorn `/mcp` (`2025-11-25` & `2026-07-28`), direct `OAuthAuthorizationServerProvider` (`agy:read` + `agy:yolo`, 16-URI DCR, S256 PKCE, 1.4 KB `state`, Persistent Linking). | Protocol & OAuth Persistent Linking suite verifying new/existing chat, default folder, and per-launch YOLO re-approval. |
| **M4 (`AGYLINK-10..12`): `pair` Wizard, Custom Icon, Mobile Consent UI & Live Gemini Chat Proof** | `mcp-agy-link pair` + rootless `Dockerfile` (`AGYLINK-10`), custom `mcp-agy-link` SVG/PNG icon + 375px `/oauth/authorize` UI + Kanban project icon (`AGYLINK-11`), and live hookup to Google Gemini App confirming icon display and real chat kickoff (`AGYLINK-12`). | Annotated Playwright + live Gemini App visual QA screenshots & coexistence proof. |
