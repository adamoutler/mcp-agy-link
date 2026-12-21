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

## Design Documents

1. **[01 - Deep Research Survey (Build vs. Find)](./docs/01-deep-research-survey.md)**
   - 229-source ecosystem survey, `.101` `agy remote-control` coexistence proofs, `/proc/locks` bidirectional `presence/<uuid>.lock` (`FLOCK`) discovery, Ubuntu 24.04 AppArmor `bwrap` vs. Landlock ABI v8 findings, and Antigravity ToS Section 6 boundaries.
2. **[02 - Product & Architecture Brainstorm (Personas A & B + Two-Pathway Flow)](./docs/02-brainstorm.md)**
   - **Persona A** (60-second `uvx` Discord builder) and **Persona B** (Meatloaf-Bot + multi-host self-hosted architect), Low-Permissions vs. per-launch-approved YOLO mode, new-vs-existing chat and default-folder rules, and off-desk voice UX (`wait_seconds=8`, 2-sentence TTS lead, `MCP_AGY_WEBHOOK_URL`).
3. **[03 - Unwavering Requirements, Security Architecture & Implementation Plan](./docs/03-architecture-and-implementation-plan.md)**
   - `REQ-01` through `REQ-09`, the 7-tool `agy`-native MCP catalog, Low-Perm Landlock/vault isolation vs. full YOLO MCP-preserving execution, OAuth 2.1 Persistent Linking, `src/mcp_agy_link/` layout, and Milestones `M0` through `M4` (`AGYLINK-1`..`AGYLINK-12`).

---

## The 7-Tool `agy`-Native Surface

1. **`send_msg` (Pathway 1 - Low Permissions, `readOnlyHint: true`):** Hands-free read-only planning/chat (`conversation_id=None` -> new chat; `conversation_id=<id>` -> existing chat; `project=None` -> default folder; `project=<name>` -> named project; `wait_seconds=8`).
2. **`send_msg_yolo` (Pathway 2 - YOLO Mode, `destructiveHint: true`):** Re-approved on every launch; runs full `always-proceed` `agy acp` (with `/browser`, subagents, and user MCP tools) in a new chat (`conversation_id=None`) or existing chat (`conversation_id=<id>`), inside the default folder (`project=None`) or named `project`.
3. **`get_conversation` (`readOnlyHint: true`):** Reads status and 2-sentence TTS lead + redacted, nonce-fenced turns for `"<Human Title>" (UUID: <uuid>)` (`wait_seconds=8`).
4. **`cancel_turn` (`destructiveHint: false, idempotentHint: true`):** Cancels a queued `when_quota_ready=True` launch or stops an active `runnerd`-owned turn gracefully via ACP `session/cancel` + `stdin` EOF + direct-child `SIGTERM` (zero `SIGKILL`, zero `os.killpg`).
5. **`list_conversations` (`readOnlyHint: true`):** Lists `--default-dir`, discovered projects, and top-level user threads (`"<Human Title>" (UUID: <uuid>)`).
6. **`search_brain` (`readOnlyHint: true`):** Dual-home SQLite FTS5 (`conversations_fts` + `brain/*.md` fallback) returning `"<Human Title>" (UUID: <uuid>)` excerpts.
7. **`get_quota_status` (`readOnlyHint: true`):** Zero-token `agy usage --json` remaining percentages, reset countdowns, active `runnerd` turns, and `when_quota_ready` queue depth.
