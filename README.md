# <img src="src/mcp_agy_link/assets/icon.svg" width="36" height="36" alt="mcp-agy-link icon" align="top"> `mcp-agy-link`

Auditable pure-Python **Model Context Protocol (MCP)** bridge (`uvx --no-build mcp-agy-link` / `python3` / `docker pull`) connecting **Google Gemini App** (Web, Task/Agent mode, Android Auto, and off-desk voice), **Open WebUI**, **Claude / Claude Code**, and **OpenAI Codex** to your local **Google Antigravity (`agy`)** personal assistant folder (such as **Meatloaf-Bot**), named project workspaces, `brain/` FTS5 knowledge base, and model quotas.

---

## Core Design: Two Clean Pathways & Zero-Friction Defaults

When an idea strikes while chatting with Gemini App and you have available `agy` tokens (`get_quota_status`):
1. **Pathway 1 - Low Permissions (`send_msg`, `readOnlyHint: true`):** Hands-free planning and research inside a kernel read-only VFS + `mode="plan"` sandbox. Send a proposal or ticket list to your personal assistant (like Meatloaf-Bot) so it safely inspects context and builds a grounded plan without mutating files.
2. **Pathway 2 - YOLO Mode (`send_msg_yolo`, `readOnlyHint: false, destructiveHint: true`):** Enabled out of the box and **re-approved on every single launch**. Gives `agy` full `always-proceed` (`TURBO`) permissions (code edits, tests, subagents, `👍kanban` / `joplin` / `dash` MCP servers, and `/browser`) to kick off and finish the work.
3. **Intuitive `conversation_id` & `project` Defaults:**
   - **Omit `conversation_id` -> Starts a brand-new `agy` chat.**
   - **Specify `conversation_id` -> Continues that existing `agy` chat** (accepting UUID, `"<Human Title>" (UUID: <uuid>)`, 8+ char UUID prefix, title tokens, or `"latest"`).
   - **Omit `project` -> Uses your default folder** (`--default-dir` / `MCP_AGY_DEFAULT_DIR`, e.g., `/home/adamoutler/MeatloafBot`, or launch `cwd`).
   - **Specify `project` -> Uses that named Antigravity project** (`~/.gemini/config/projects/*.json`).
4. **Native History in Antigravity, `agy`, and `agy remote-control`:** Never isolates conversations in shadow `--gemini-dir` folders - every chat and message created or continued from Gemini App appears directly in `agy conversations list`, `agy -r <uuid>`, and `agy remote-control` (`https://antigravity.google.com`).

---

## 60-Second Quickstart (`uvx` / `pipx` / `python3`)

1. **Verify local Antigravity runtime, `$UID` alignment, and Landlock VFS sandbox:**
   ```bash
   uvx --no-build mcp-agy-link doctor --workspace ~/MeatloafBot
   ```
2. **Expose a persistent HTTPS origin for OAuth 2.1 Persistent Linking:**
   - **Tailscale Funnel:** `tailscale funnel --bg 8787` (`https://<node>.<tailnet>.ts.net`)
   - **Named Cloudflare Tunnel:** Configure `originRequest.httpHostHeader: <fqdn>` (or `--http-host-header <fqdn>`) -> `http://127.0.0.1:8787`. Avoid ephemeral `*.trycloudflare.com` quick tunnels because hostname rotation invalidates the OAuth 2.1 issuer on reboot.
   - **Nginx Proxy Manager / Caddy:** Forward `Host` and `X-Forwarded-Proto: https` to `127.0.0.1:8787` and pass `--trusted-proxy <proxy-ip>` to `mcp-agy-link up`.
3. **Start the Streamable HTTP `/mcp` server and open the 10-minute pairing window:**
   ```bash
   # Terminal 1: Start Streamable HTTP /mcp + OAuth 2.1 Persistent Linking server
   uvx --no-build mcp-agy-link up \
     --public-url https://agy.example.com \
     --default-dir ~/MeatloafBot \
     --bind 127.0.0.1 --port 8787

   # Terminal 2: Run pre-flight checks and issue a single-use XXXX-XXXX pairing code
   uvx --no-build mcp-agy-link pair \
     --public-url https://agy.example.com \
     --default-dir ~/MeatloafBot
   ```
4. **Link Google Gemini App (`https://gemini.google.com/devmode` or Connected Apps):**
   - Add custom MCP connector URL `https://<your-domain>/mcp`.
   - Enter the `XXXX-XXXX` code on the 375px mobile `/oauth/authorize` consent page and tap **Approve** (`agy:read` + `agy:yolo`, or uncheck `agy:yolo` for read-only linking).
   - Inspect or revoke linked OAuth 2.1 clients anytime via `mcp-agy-link auth list` and `mcp-agy-link auth revoke {<client_id>|--all}`.

---

## 5-Second Local `stdio` Mode (Zero Tunnel - Claude Code & OpenAI Codex)

```bash
claude mcp add agy-link -- uvx --no-build mcp-agy-link stdio --default-dir ~/MeatloafBot
```

Local `stdio` clients share live job state, `when_quota_ready` scheduling, and `~/.gemini/antigravity-cli/presence/<uuid>.lock` coordination through the `0600` local `runnerd` Unix socket.

---

## Rootless Docker & Jenkins CI/CD Deployment (`USER 1000:1000`)

Use [docker-compose.yml](./docker-compose.yml) (`--restart unless-stopped`, `network_mode: host`, `cap_drop: [ALL]`) to run `mcp-agy-link` continuously with 1:1 host paths (`~/.gemini`, `~/.agents`, `~/.local/state/mcp-agy-link`, and your default workspace) so conversations created from Gemini App share native `agy` history and Linux Landlock ABI v8 sandboxing without `file://` URI split-brain:

```bash
docker compose up -d --build
docker exec mcp-agy-link mcp-agy-link doctor --workspace ~/MeatloafBot
```

Automated validation, container rebuild, HTTP/OAuth 2.1 readiness checks, and in-container `doctor` verification are defined in [Jenkinsfile](./Jenkinsfile).

Standalone `docker run` alternative:

```bash
docker build -t mcp-agy-link:local .

docker run -d --name mcp-agy-link \
  --restart unless-stopped \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:8787:8787 \
  -e MCP_AGY_PUBLIC_URL="https://agy.example.com" \
  -e MCP_AGY_TRUSTED_PROXIES="172.17.0.1" \
  -v "$HOME/.gemini:/home/agylink/.gemini" \
  -v "$(which agy):/usr/local/bin/agy:ro" \
  -v "$HOME/MeatloafBot:/workspace" \
  -v mcp-agy-link-state:/var/lib/mcp-agy-link/state \
  mcp-agy-link:local \
  up --bind 0.0.0.0 --port 8787 --public-url https://agy.example.com
```

---

## The 7-Tool `agy`-Native Surface

1. **`send_msg` (Pathway 1 - Low Permissions, `readOnlyHint: true`):** Hands-free read-only planning/chat (`conversation_id=None` -> new chat; `conversation_id=<id>` -> existing chat; `project=None` -> default folder; `project=<name>` -> named project; `wait_seconds=8`).
2. **`send_msg_yolo` (Pathway 2 - YOLO Mode, `destructiveHint: true`):** Re-approved on every launch; runs full `always-proceed` `agy acp` (with `/browser`, subagents, and user MCP tools) in a new chat (`conversation_id=None`) or existing chat (`conversation_id=<id>`), inside the default folder (`project=None`) or named `project`.
3. **`get_conversation` (`readOnlyHint: true`):** Reads status and 2-sentence TTS lead + redacted, nonce-fenced turns for `"<Human Title>" (UUID: <uuid>)` (`wait_seconds=8`).
4. **`cancel_turn` (`destructiveHint: false, idempotentHint: true`):** Cancels a queued `when_quota_ready=True` launch or stops an active `runnerd`-owned turn gracefully via ACP `session/cancel` + `stdin` EOF + direct-child `SIGTERM` (zero `SIGKILL`, zero `os.killpg`).
5. **`list_conversations` (`readOnlyHint: true`):** Lists `--default-dir`, discovered projects, and top-level user threads (`"<Human Title>" (UUID: <uuid>)`).
6. **`search_brain` (`readOnlyHint: true`):** Dual-home SQLite FTS5 (`conversations_fts` + `brain/*.md` fallback) returning `"<Human Title>" (UUID: <uuid>)` excerpts.
7. **`get_quota_status` (`readOnlyHint: true`):** Zero-token `agy usage --json` remaining percentages, reset countdowns, active `runnerd` turns, and `when_quota_ready` queue depth.

---

## Design Documents & Verification Gates

- **[01 - Deep Research Survey (Build vs. Find)](./docs/01-deep-research-survey.md)**
- **[02 - Product & Architecture Brainstorm (Personas A & B + Two-Pathway Flow)](./docs/02-brainstorm.md)**
- **[03 - Unwavering Requirements, Security Architecture & Implementation Plan](./docs/03-architecture-and-implementation-plan.md)**
- **Local Verification Suite:**
  ```bash
  uv run python scripts/check_no_sigkill.py
  uv run python scripts/check_licenses.py --include-dev
  uv run ruff check src tests scripts && uv run ruff format --check src tests scripts
  uv run mypy --strict src tests scripts
  uv run pytest -W error --cov=mcp_agy_link --cov=scripts --cov-branch
  uv run python scripts/verify_live_e2e.py docs/qa/AGYLINK-12
  ```
