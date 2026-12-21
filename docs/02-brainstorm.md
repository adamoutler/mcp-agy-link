# Brainstorm: Setting the Product and Architectural Tone for `mcp-agy-link`

- **Date:** 2026-12-20
- **Project Name:** `mcp-agy-link`
- **Goal:** Let Google Gemini App (voice and web), Open WebUI, Claude, and Codex seamlessly kick off and collaborate with local Google Antigravity (`agy`) personal assistants (like **Meatloaf-Bot**) and project workspaces through two clean pathways - **1. Low Permissions (`send_msg`)** and **2. YOLO Mode (`send_msg_yolo`, re-approved on every launch)** - using 2-minute-auditable Python source (`uvx` / `python3` / `docker`) and 60-second setup for the Gemini Discord community.

---

## 1. The Core Workflow: Idea Strikes -> Tickets/Proposal -> Personal Assistant Plan -> YOLO Execution

`agy remote-control` (`antigravity.google.com`) mirrors a desktop IDE into a mobile browser, which breaks down when your hands or eyes are occupied (driving on Android Auto, wearing mSLA resin gloves in the shop, holding probes at the electronics workbench, or walking the dogs).

Here is the actual high-leverage loop `mcp-agy-link` is built for:
1. **Ideation & Quota Check:** You and Gemini App are talking through an idea. Gemini App checks `get_quota_status()` and sees you have available `agy` tokens.
2. **Tickets / Proposal + Low-Permission Kickoff (`send_msg`):** Gemini App creates tickets via your `👍kanban` MCP (or drafts a proposal) and calls `send_msg(message="...")`:
   - **No `project` specified -> Default Folder:** Automatically launches in your configured default folder (`--default-dir`, such as `/home/adamoutler/MeatloafBot`, your personal assistant workspace, or the folder where `uvx mcp-agy-link` was started). Specifying `project="kanban"` targets that named project instead.
   - **No `conversation_id` specified -> New Chat:** Automatically kicks off a **brand-new `agy` conversation** (`session/new`). Specifying a `conversation_id` continues that existing chat (`session/load`).
   - **Pathway 1 (Low Permissions, Hands-Free):** Runs in read-only planning mode (`readOnlyHint: true`). Even if Gemini App considers its prompt a finished plan, Meatloaf-Bot (or `agy`) safely inspects the codebase/context without mutating files and builds its own grounded execution plan, returning `"<Human Title>" (UUID: <uuid>)`.
3. **Kick Off to Work (`send_msg_yolo` - Re-Approved Every Launch):** Once ready to execute, Gemini App calls `send_msg_yolo(conversation_id="<uuid>", message="Go execute the plan.")` (or omits `conversation_id` to launch a brand-new YOLO session directly). **YOLO mode requires human re-approval on every launch** (`readOnlyHint: false, destructiveHint: true` / MCP `elicitation/create`) and gives `agy` full `always-proceed` (`TURBO`) autonomy (file edits, shell/tests, subagents, `👍kanban`/`joplin`/`dash` MCP tools, and `/browser`) to build, test, and ship the prototype.

---

## 2. Personas We Are Designing For

### Persona A: The Security-Conscious Gemini Discord Builder ("2-Minute Source Audit & Zero-to-Paired via `uvx` in 60 Seconds")
- **Environment & 2026 Mindset:** Stock Ubuntu 24.04+/26.04, macOS, or Windows desktop/laptop; uses `agy` CLI or Antigravity App on a Google AI Pro or Ultra plan; uses Gemini App on Android/iOS plus Claude Code or Cursor. Skeptical of downloading opaque compiled binaries from Discord links when opening an HTTPS tunnel to local code.
- **What Makes Them Bounce:**
  - Opaque unsigned binaries triggering macOS Gatekeeper or Windows SmartScreen popups.
  - Requiring manual `projects.toml` files, Google Cloud Console OAuth setup, or bureaucratic 4-flag/double-checkbox lockouts ("human-in-the-middle-of-human-in-the-middle") just to kick off work they explicitly asked for.
  - Hitting Ubuntu 24.04/26.04 AppArmor `bwrap` crashes on first mobile test, or watching an ephemeral `cloudflared tunnel --url` rotate hostnames on reboot and break Gemini Persistent Linking.
- **What Makes Them Star & Share the Repo:**
  1. **60-Second `uvx --no-build mcp-agy-link pair`:** Runs small, dependency-light `.py` source (`py3-none-any.whl`), sets their current directory (or `--default-dir`) as the default folder, auto-discovers all `~/.gemini/config/projects/*.json` projects and `brain/` FTS5 history, and runs a live Landlock/`bwrap`/`$UID` pre-flight check right at setup.
  2. **Intuitive Defaults:** No `conversation_id` = new chat; `conversation_id` = existing chat; no `project` = default folder; `project` = named project; `send_msg` = low-permission hands-free planning; `send_msg_yolo` = full YOLO execution with per-launch confirmation.
  3. **Honest Tunnel Guidance:** `--stdio` works locally in 5 seconds with zero tunnel; **Named Cloudflare Tunnel** (`--http-host-header`) or **Tailscale Funnel** provides persistent mobile voice without reboot URL rotation.

### Persona B: The Self-Hosted Systems Architect ("Meatloaf-Bot + Multi-Host Power User")
- **Environment:** Dedicated `x86_64` Linux workstation (`/home/adamoutler/MeatloafBot` personal assistant + multi-repo projects) and `aarch64` homelab nodes (`inferrence1` `.101` running Ubuntu 24.04.5 LTS and `agy remote-control serve`), Nginx Proxy Manager TLS edge, **Open WebUI** (`v0.6.31+`), **`👍kanban` MCP**, **Joplin Vector Memory MCP**, **Dash CI/CD Monitor MCP**, and Home Assistant / `.101:8090` TTS alerts.
- **What They Demand:**
  1. **Direct Personal-Assistant Handoff (`--default-dir /home/adamoutler/MeatloafBot`):** Omitting `project` drops proposals straight into Meatloaf-Bot; Meatloaf-Bot plans in Low-Permissions `send_msg` and executes in full `always-proceed` YOLO mode (keeping all his MCP tools: `👍kanban`, `joplin`, `dash`, `chrome-devtools`, `/browser`) on `send_msg_yolo` after a single per-launch confirmation tap.
  2. **Proven `agy` & `agy remote-control` Shared History & Coexistence:** Every chat and message sent via `send_msg` or `send_msg_yolo` writes directly into the real `~/.gemini/antigravity-cli/` store (never isolated behind `--gemini-dir` or `--app-data-dir` overrides) so conversations and full message history appear immediately in Antigravity, `agy` (`agy conversations list` / `agy -r <uuid>`), and `agy remote-control` (`https://antigravity.google.com`, empirically verified via `ConversationService/ListConversations` on `.133`), protected by bidirectional BSD `flock` on `presence/<uuid>.lock`, `$UID`/inode split-brain checks, and graceful zero-`SIGKILL` direct-child `SIGTERM` worker teardown.
  3. **Zero CI Tool-Router Collision:** External CI stays cleanly in **Dash CI/CD Monitor MCP** and ticket creation stays cleanly in **`👍kanban` MCP**.
  4. **Off-Desk Ergonomics:** `wait_seconds=8` short long-polling, 2-sentence TTS lead summaries, STT-tolerant project/title lookup, `when_quota_ready=True` deferred launches, `cancel_turn`, and `MCP_AGY_WEBHOOK_URL` completion alerts.

---

## 3. Five Architectural Crossroads

### Crossroad 1: Runtime & Distribution (Auditable Python `uvx` / `docker` vs. Compiled Go Binary)
- *Winner - Auditable Pure Python (`py3-none-any.whl`, `requires-python = ">=3.11,<3.14"`):* 5 direct dependencies (`mcp`, `starlette`, plain `uvicorn`, `httpx`, `pydantic`) from SHA-256 hash-pinned prebuilt wheels (`uvx --no-build`), stdlib `sqlite3` FTS5 (`?mode=ro` + `PRAGMA busy_timeout = 3000`), and stdlib `ctypes` Linux Landlock LSM (verified at **Landlock ABI v8** on `.101`).

### Crossroad 2: Two Clean Pathways (`send_msg` Low-Permissions vs. `send_msg_yolo` Re-Approved Every Launch)
- *Avoiding "Human-in-the-Middle-of-Human-in-the-Middle" Plan-Collapse:* Hiding YOLO mode behind default-OFF startup flags plus dual OAuth meta-checkboxes breaks the primary reason to link Gemini App to `agy` when tokens are sitting idle. Instead, both pathways are enabled out of the box with crisp, structural separation:
  1. **Pathway 1 - `send_msg` (Low Permissions, `readOnlyHint: true`):** Hands-free (zero confirmation popup). Runs `agy acp` in `mode="plan"` inside a read-only workspace VFS (Landlock/`bwrap`/Seatbelt blocking file writes and masking host/workspace credential vaults such as `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.password-store`, `<workspace>/.gnupg`, `<workspace>/.password-store`, `CREDENTIALS*`, `*_key`, `antigravity-oauth-token`, and `.env*`/`*.pem`/`*.key`), while allowing workspace reads (`AGENTS.md`, `SOUL.md`, `MEMORY.md`, `docs/qa/**`) and scrubbed read-only `git status|diff|log|show` so Meatloaf-Bot can formulate thorough plans.
  2. **Pathway 2 - `send_msg_yolo` (YOLO Mode, `readOnlyHint: false, destructiveHint: true`):** Full `always-proceed` (`TURBO`) unsandboxed `agy acp` execution preserving the user's configured MCP servers (`👍kanban`, `joplin`, `dash`, `chrome-devtools`), subagents, git/shell tools, and `/browser` (`enable_browser=True`), masking only `mcp-agy-link`'s own `state.db`. **Requires re-approval on every single launch** via Gemini App's native `destructiveHint: true` per-call confirmation prompt (and server-side MCP `elicitation/create` on clients supporting elicitation). An optional `--no-yolo` flag is available for operators who explicitly want a read-only-only deployment.

### Crossroad 3: Deterministic `conversation_id` & `project` Defaults
- **`conversation_id` Omitted -> New Chat; `conversation_id` Provided -> Existing Chat:**
  - `conversation_id=None` (default on both `send_msg` and `send_msg_yolo`) **always starts a new chat** (`session/new`).
  - Passing `conversation_id` (UUID, `"<Title>" (UUID: <uuid>)`, 8+ char UUID prefix, case-insensitive title/multi-word token match, or explicit `"latest"`) **continues that existing chat** (`session/load`).
- **`project` Omitted -> Default Folder; `project` Provided -> Named Project:**
  - `project=None` (default) targets `--default-dir` (`MCP_AGY_DEFAULT_DIR`, e.g., `/home/adamoutler/MeatloafBot`, defaulting to launch `cwd`).
  - Passing `project="kanban"` resolves that named Antigravity project from `~/.gemini/config/projects/*.json` (or `<default_dir>/active-projects/<project>`).

### Crossroad 4: Zero-IdP OAuth 2.1 Pairing Window + `"<Human Title>" (UUID: <uuid>)` Everywhere
- `POST /oauth/register` and `/oauth/authorize` stay **closed (`403 Pairing Window Closed`)** outside an active 10-minute `uvx mcp-agy-link pair` window, issuing non-rotating `HMAC-SHA256` refresh tokens (`agy:read` + `agy:yolo` checked by default during owner pairing; `agy:yolo` uncheckable for read-only guest clients).
- Every tool response front-loads a 2-sentence TTS-clean summary and pairs `"<Human Title>" (UUID: <full-uuid>)` (using a 5-6 word provisional title on new chats until `session_info_update` arrives, without ever overwriting existing manual titles).

### Crossroad 5: `wait_seconds=8` Short Long-Poll, `cancel_turn`, Webhooks & `presence` Locking
- `wait_seconds=8` (`0..15`) lets quick replies speak in one press while long Meatloaf-Bot planning/YOLO runs return `"running"` + `"<Title>" (UUID: <uuid>)` cleanly under 9s and fire optional `MCP_AGY_WEBHOOK_URL` completion alerts; `cancel_turn` aborts queued `when_quota_ready=True` or hung runs; BSD `flock` on `presence/<uuid>.lock` + graceful `stdin` EOF / direct-child `SIGTERM` teardown protects `agy remote-control`.

---

## 4. Mapping the End-to-End User Journeys (7-Tool Surface)

1. **"Check if I have available tokens in agy."** -> `get_quota_status()` (`readOnlyHint: true`, 0 tokens spent).
2. **"Create tickets in kanban (via `👍kanban` MCP) and send this prototype idea to Meatloaf-Bot to plan out."** -> `send_msg(message="Review these tickets and build an execution plan...")` (`project` omitted -> default folder `/home/adamoutler/MeatloafBot`; `conversation_id` omitted -> **new chat**; low permissions -> hands-free). Returns `"<Plan Title>" (UUID: <uuid>)`.
3. **"Check how Meatloaf-Bot's plan came out."** -> `get_conversation(conversation_id="<uuid or title tokens>")` (`readOnlyHint: true`).
4. **"Kick Meatloaf-Bot off to work on that plan in YOLO mode."** -> `send_msg_yolo(conversation_id="<uuid>", message="Approved - execute the plan and run the test suite.")` (**re-approval prompt on launch** -> full YOLO execution in that existing conversation).
5. **"Kick off a brand-new conversation in project `mcp-agy-link` (low-perm or YOLO)."** -> `send_msg(project="mcp-agy-link", message="...")` or `send_msg_yolo(project="mcp-agy-link", message="...")` (`conversation_id` omitted -> **new chat** in `mcp-agy-link`).
6. **"Search my agy brain for how we fixed PKCE."** -> `search_brain(query="PKCE fix")` (`readOnlyHint: true`).
7. **"Queue a YOLO build kickoff when tokens refresh (or cancel it if plans change)."** -> `send_msg_yolo(project="kanban", conversation_id="latest", message="...", when_quota_ready=True)` + `cancel_turn(...)`.

---

## 5. Explicit Non-Goals

1. **No Bureaucratic Multi-Gate Lockouts on Owner YOLO Mode:** YOLO mode (`send_msg_yolo`) works out of the box and relies on clean per-launch re-approval (`destructiveHint: true` / `elicitation/create`) rather than default-OFF flags or nested confirmation tokens.
2. **No Opaque Compiled Project Binary & No Duplicate CI/Kanban Tools:** Pure Python (`py3-none-any.whl`) pairing cleanly alongside **`👍kanban` MCP** and **Dash CI/CD Monitor MCP**.
3. **No `/v1/chat/completions` Quota Proxy & No Lingering `agy acp` Daemons:** Single-owner ToS Section 6 compliant with graceful zero-`SIGKILL` ACP worker teardown on every turn.
