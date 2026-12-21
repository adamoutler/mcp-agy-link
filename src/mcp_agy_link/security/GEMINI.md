# GEMINI.md - `mcp_agy_link.security`

## What This Module Is
Security boundary primitives for `mcp-agy-link`:
- `redactor.py`: Linear-time (`O(N)`) 3-stage outbound secret redactor (`redact`, `contains_unredacted_secret`).
- `spotlight.py`: 128-bit CSPRNG nonce fencing (`wrap_untrusted`) for untrusted workspace/transcript payloads.
- `hook_guard.py`: Universal `PreToolUse` realpath vault guard and 4-vector hardened read-only `git` command scrubber (`evaluate_pre_tool_use`).

## What It Depends On
- Python stdlib (`base64`, `binascii`, `collections`, `html`, `math`, `os`, `pathlib`, `re`, `secrets`, `shlex`) and `mcp_agy_link.models.Pathway`.

## What Depends On It
- `mcp_agy_link.mcp_server.formatting` and `mcp_agy_link.agy.brain` (redact and spotlight untrusted outputs).
- `mcp_agy_link.cli` (`mcp-agy-link hook-guard`, invoked by `PreToolUse` hooks staged by `mcp_agy_link.agy.overlay`).

## Behavioral Contracts
- `redact(text)` executes in `O(N)` linear time across 3 stages: known token/header/URL prefixes, single-pass PEM (`BEGIN..END` and truncated-to-EOF)/JSON/escaped-JSON/URL-encoded/Base64 credential payloads, and high-entropy (`> 4.2 bits/char`, `len >= 20`) `KEY=VALUE` assignments while preserving UUIDv4s and labeled commit/SHA-1/256/512 hashes.
- `wrap_untrusted(payload, source_label)` generates a fresh 128-bit (`secrets.token_hex(16)`) nonce per call, neutralizes both opening and closing `untrusted_workspace_data` breakout attempts, and escapes `source_label` attributes.
- `evaluate_pre_tool_use(payload, workspace_root, pathway)` always blocks resolved `os.path.realpath()` accesses into `$XDG_STATE_HOME/mcp-agy-link/**` across both `"low"` and `"yolo"`, and in `"low"` mode denies mutating tools, paths outside `workspace_root`, `~/.gemini/**`, secret files (`CREDENTIALS*`, `*_key`, `.env*`, `*.pem`, `*.key`, `.gnupg`, `.password-store`, `.git/config`), and any command outside the 4-vector read-only `git status|diff|log|show` allowlist.
