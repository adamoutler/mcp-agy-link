"""Per-launch authorization and uncached MCP elicitation gate for send_msg_yolo."""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import time
import unicodedata
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

import mcp.types as types
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.lowlevel.server import Server
from mcp.server.session import ServerSession

from mcp_agy_link.config import AppConfig
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.models import ClientAuthContext
from mcp_agy_link.security.redactor import redact, strip_ansi_and_invisibles

if TYPE_CHECKING:
    from mcp_agy_link.store.state_db import StateDB

logger = get_logger(__name__)

READ_SCOPE = "agy:read"
YOLO_SCOPE = "agy:yolo"

_STDIO_FULL_SCOPES: frozenset[str] = frozenset({READ_SCOPE, YOLO_SCOPE})
_STDIO_READ_ONLY_SCOPES: frozenset[str] = frozenset({READ_SCOPE})
_STDIO_TOKEN_FAMILY = "stdio:local"  # noqa: S105
_SAFE_SLASH_COMMAND_RE = re.compile(r"^/?[A-Za-z0-9][A-Za-z0-9:_-]{0,63}$")
_ALLOWED_SLASH_COMMANDS: frozenset[str] = frozenset(
    {"/plan", "/ask", "/fast", "/browser", "/help", "/status", "/clear"}
)
_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|[PX^_][^\x1b]*(?:\x1b\\)|[ -/]+[@-~]|[@-Z\\-_])"
    r"|\x9b[0-?]*[ -/]*[@-~])"
)
_EXTRA_INVISIBLE_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u3164\uffa0\ufff9-\ufffb]"
)
_SAFE_NONCE_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
_PROOF_DOMAIN_TAG = b"mcp-agy-link:yolo-approval-proof:v2"
_DEFAULT_PROOF_TTL_SECONDS = 120
_MAX_PROOF_TTL_SECONDS = 600
_PREVIEW_HEAD_CHARS = 200
_PREVIEW_TAIL_CHARS = 120
_KEEP_NEWLINES_AND_TAB = frozenset("\n\r\t")

_AUTH_CTX_VAR: contextvars.ContextVar[ClientAuthContext | None] = contextvars.ContextVar(
    "mcp_agy_client_auth_ctx",
    default=None,
)

YOLO_CONFIRM_SCHEMA: types.ElicitRequestedSchema = {
    "type": "object",
    "properties": {
        "approved": {
            "type": "boolean",
            "title": "Approve unsandboxed YOLO execution for this turn",
            "description": (
                "Confirm running Antigravity with --dangerously-skip-permissions "
                "(full file, shell, git, subagent, and MCP access) for this single launch."
            ),
            "default": False,
        }
    },
    "required": ["approved"],
    "additionalProperties": False,
}


def _safe_log_token(raw: str | None) -> str:
    """Strip ANSI/C1/Cc/Cf/variation-selector characters and bound length for safe `%r` logging."""
    if not raw:
        return ""
    stripped = strip_ansi_and_invisibles(raw, space_ansi=False, preserve_newlines=True)
    cleaned = "".join(ch for ch in stripped if unicodedata.category(ch) not in ("Cc", "Cf")).strip()
    return cleaned[:128]


def pin_directory_stat(path: Path) -> tuple[int, int] | None:
    """Return ``(st_dev, st_ino)`` via ``O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK`` + ``os.fstat``."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            return None
        return (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


def _derive_proof_subkey(hmac_key: bytes) -> bytes:
    if not isinstance(hmac_key, bytes) or len(hmac_key) < 32:
        raise ValueError("hmac_key must be at least 32 bytes.")
    return hmac.new(hmac_key, _PROOF_DOMAIN_TAG, hashlib.sha256).digest()


def build_yolo_approval_proof(
    hmac_key: bytes,
    *,
    message: str,
    workspace_root: str,
    st_dev: int | None,
    st_ino: int | None,
    conversation_id: str | None,
    enable_browser: bool,
    slash_command: str | None,
    caller_client_id: str | None = None,
    caller_token_family: str | None = None,
    pinned_project_id: str | None = None,
    when_quota_ready: bool = False,
    wait_seconds: int = 8,
    ttl_seconds: int = _DEFAULT_PROOF_TTL_SECONDS,
    exp: int | None = None,
    nonce: str | None = None,
) -> str:
    """Bind a YOLO approval to canonical JSON parameters, non-null inode, caller, and TTL."""
    subkey = _derive_proof_subkey(hmac_key)
    if type(st_dev) is not int or type(st_ino) is not int or st_dev < 0 or st_ino <= 0:
        raise ValueError("st_dev and st_ino must be valid positive directory stat integers.")
    if type(wait_seconds) is not int or wait_seconds < 0 or wait_seconds > 15:
        raise ValueError("wait_seconds must be an integer in [0, 15].")
    tok_nonce = nonce if nonce is not None else secrets.token_hex(16)
    if not _SAFE_NONCE_RE.fullmatch(tok_nonce):
        raise ValueError("Invalid approval proof nonce.")
    if exp is not None:
        if type(exp) is not int or exp <= 0:
            raise ValueError("exp must be a positive integer timestamp.")
        exp_ts = exp
    else:
        if type(ttl_seconds) is not int or ttl_seconds < 1 or ttl_seconds > _MAX_PROOF_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be in [1, {_MAX_PROOF_TTL_SECONDS}].")
        exp_ts = int(time.time()) + ttl_seconds

    msg_sha = hashlib.sha256(message.encode("utf-8", errors="replace")).hexdigest()
    canonical_obj = {
        "caller_client_id": caller_client_id,
        "caller_token_family": caller_token_family,
        "conversation_id": conversation_id,
        "enable_browser": bool(enable_browser),
        "exp": exp_ts,
        "msg_sha256": msg_sha,
        "nonce": tok_nonce,
        "pinned_project_id": pinned_project_id,
        "slash_command": slash_command,
        "st_dev": st_dev,
        "st_ino": st_ino,
        "v": 2,
        "wait_seconds": wait_seconds,
        "when_quota_ready": bool(when_quota_ready),
        "workspace_root": workspace_root,
    }
    canonical_json = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"))
    sig = hmac.new(subkey, canonical_json.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{tok_nonce}.{exp_ts}:{sig}"


def verify_yolo_approval_proof_with_exp(
    hmac_key: bytes,
    proof: str,
    *,
    message: str,
    workspace_root: str,
    st_dev: int | None,
    st_ino: int | None,
    conversation_id: str | None,
    enable_browser: bool,
    slash_command: str | None,
    caller_client_id: str | None = None,
    caller_token_family: str | None = None,
    pinned_project_id: str | None = None,
    when_quota_ready: bool = False,
    wait_seconds: int = 8,
    now_ts: int | None = None,
) -> tuple[str, int] | None:
    """Verify *proof* against exact dispatch parameters and TTL; return ``(nonce, exp)``."""
    if not isinstance(proof, str) or ":" not in proof:
        return None
    if type(st_dev) is not int or type(st_ino) is not int or st_dev < 0 or st_ino <= 0:
        return None
    header, sig = proof.split(":", 1)
    if "." not in header or not sig or len(sig) != 64:
        return None
    nonce, exp_str = header.split(".", 1)
    if (
        not _SAFE_NONCE_RE.fullmatch(nonce)
        or not exp_str
        or len(exp_str) > 16
        or not exp_str.isascii()
        or not exp_str.isdigit()
    ):
        return None
    try:
        exp_ts = int(exp_str)
    except ValueError:
        return None
    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    if exp_ts < cur_ts or exp_ts > cur_ts + _MAX_PROOF_TTL_SECONDS + 60:
        return None
    try:
        expected = build_yolo_approval_proof(
            hmac_key,
            message=message,
            workspace_root=workspace_root,
            st_dev=st_dev,
            st_ino=st_ino,
            conversation_id=conversation_id,
            enable_browser=enable_browser,
            slash_command=slash_command,
            caller_client_id=caller_client_id,
            caller_token_family=caller_token_family,
            pinned_project_id=pinned_project_id,
            when_quota_ready=when_quota_ready,
            wait_seconds=wait_seconds,
            exp=exp_ts,
            nonce=nonce,
        )
    except ValueError:
        return None
    return (nonce, exp_ts) if hmac.compare_digest(proof, expected) else None


def verify_yolo_approval_proof(
    hmac_key: bytes,
    proof: str,
    *,
    message: str,
    workspace_root: str,
    st_dev: int | None,
    st_ino: int | None,
    conversation_id: str | None,
    enable_browser: bool,
    slash_command: str | None,
    caller_client_id: str | None = None,
    caller_token_family: str | None = None,
    pinned_project_id: str | None = None,
    when_quota_ready: bool = False,
    wait_seconds: int = 8,
    now_ts: int | None = None,
) -> str | None:
    """Verify *proof* against exact dispatch parameters; return nonce if valid, else None."""
    res = verify_yolo_approval_proof_with_exp(
        hmac_key,
        proof,
        message=message,
        workspace_root=workspace_root,
        st_dev=st_dev,
        st_ino=st_ino,
        conversation_id=conversation_id,
        enable_browser=enable_browser,
        slash_command=slash_command,
        caller_client_id=caller_client_id,
        caller_token_family=caller_token_family,
        pinned_project_id=pinned_project_id,
        when_quota_ready=when_quota_ready,
        wait_seconds=wait_seconds,
        now_ts=now_ts,
    )
    return res[0] if res is not None else None


class YoloGateDeniedError(PermissionError):
    """Raised when send_msg_yolo is disabled, out of scope, or declined via elicitation."""


def default_stdio_auth_context(config: AppConfig) -> ClientAuthContext:
    """Build the default local stdio ClientAuthContext respecting --no-yolo."""
    scopes = _STDIO_FULL_SCOPES if config.allow_yolo else _STDIO_READ_ONLY_SCOPES
    return ClientAuthContext(
        client_id="stdio-local",
        scopes=scopes,
        supports_elicitation=False,
        token_family=_STDIO_TOKEN_FAMILY,
    )


@contextmanager
def bind_client_auth_context(ctx: ClientAuthContext) -> Iterator[None]:
    """Bind an explicit ClientAuthContext for the current async task or request."""
    token = _AUTH_CTX_VAR.set(ctx)
    try:
        yield
    finally:
        _AUTH_CTX_VAR.reset(token)


def session_supports_form_elicitation(session: ServerSession | None) -> bool:
    """Return True if the connected MCP client declared form elicitation support."""
    if session is None or session.client_params is None:
        return False
    elic = session.client_params.capabilities.elicitation
    if elic is None:
        return False
    return elic.form is not None or (elic.form is None and elic.url is None)


def _derive_oauth_token_family(oauth_token: Any, state_db: StateDB | None = None) -> str | None:
    explicit_grant = getattr(oauth_token, "grant_id", None)
    if isinstance(explicit_grant, str) and explicit_grant:
        return f"grant:{explicit_grant}"
    tok_val = getattr(oauth_token, "token", None)
    if isinstance(tok_val, str) and tok_val:
        if state_db is not None:
            hmac_key = getattr(state_db, "hmac_key", None)
            lookup = getattr(state_db, "get_oauth_token_by_digest", None)
            if isinstance(hmac_key, bytes) and callable(lookup):
                digest = hmac.new(hmac_key, tok_val.encode("utf-8"), hashlib.sha256).hexdigest()
                row = lookup(digest)
                if isinstance(row, dict) and row.get("grant_id"):
                    return f"grant:{row['grant_id']}"
                return f"digest:{digest}"
        return f"tok:{hashlib.sha256(tok_val.encode('utf-8')).hexdigest()}"
    return None


def resolve_client_auth_context(
    config: AppConfig,
    *,
    server: Server[object, object] | None = None,
    fallback: ClientAuthContext | None = None,
    state_db: StateDB | None = None,
) -> ClientAuthContext:
    """Resolve active ClientAuthContext from override ContextVar, OAuth AccessToken, or stdio."""
    session: ServerSession | None = None
    if server is not None:
        try:
            session = server.request_context.session
        except LookupError:
            session = None
    supports_elic = session_supports_form_elicitation(session)

    explicit = _AUTH_CTX_VAR.get()
    if explicit is not None:
        return ClientAuthContext(
            client_id=explicit.client_id,
            scopes=explicit.scopes,
            supports_elicitation=explicit.supports_elicitation or supports_elic,
            token_family=explicit.token_family,
        )

    oauth_token = None
    scope_token_family: str | None = None
    has_http_request = False
    if server is not None:
        try:
            req_obj = server.request_context.request
            if req_obj is not None:
                has_http_request = True
            scope_obj = getattr(req_obj, "scope", None)
            if isinstance(scope_obj, Mapping):
                raw_fam = scope_obj.get("mcp_token_family")
                if isinstance(raw_fam, str) and raw_fam:
                    scope_token_family = raw_fam
                user_obj = scope_obj.get("user")
            else:
                user_obj = None
            live_tok = getattr(user_obj, "access_token", None)
            if (
                live_tok is not None
                and hasattr(live_tok, "client_id")
                and hasattr(live_tok, "scopes")
            ):
                oauth_token = live_tok
        except LookupError:
            oauth_token = None

    if has_http_request and oauth_token is None:
        return ClientAuthContext(
            client_id="unauthenticated-http",
            scopes=frozenset(),
            supports_elicitation=supports_elic,
            token_family=None,
        )

    if oauth_token is None:
        oauth_token = get_access_token()
    if oauth_token is not None:
        tok_fam = scope_token_family or _derive_oauth_token_family(oauth_token, state_db=state_db)
        return ClientAuthContext(
            client_id=oauth_token.client_id,
            scopes=frozenset(oauth_token.scopes),
            supports_elicitation=supports_elic,
            token_family=tok_fam,
        )

    base = fallback if fallback is not None else default_stdio_auth_context(config)
    return ClientAuthContext(
        client_id=base.client_id,
        scopes=base.scopes,
        supports_elicitation=base.supports_elicitation or supports_elic,
        token_family=base.token_family,
    )


def _strip_invisibles_join(text: str) -> str:
    """Strip ANSI/C1/ISO-2022 escapes, U+034F, Cf, and non-line Cc with '' (keep LF/CR/TAB)."""
    return strip_ansi_and_invisibles(text, space_ansi=False, preserve_newlines=True)


def _sanitize_prompt_text(text: str) -> str:
    """Strip ANSI escapes and Unicode Cc/Cf/U+034F with '' (no token split) and collapse ws."""
    joined = _strip_invisibles_join(text)
    return " ".join(joined.split())


def _redact_and_sanitize_prompt(text: str) -> str:
    """Redact raw newline-preserving text first, strip invisibles with '', re-redact, and clean."""
    if not text:
        return ""
    step1 = redact(text)
    step2 = redact(_strip_invisibles_join(step1))
    return redact(_sanitize_prompt_text(step2))


def validate_slash_command(
    slash_command: str | None,
    *,
    enable_browser: bool = False,
) -> str | None:
    """Validate optional slash_command token against allowlist, redacting before slicing."""
    if slash_command is None:
        return None
    cleaned = slash_command.strip()
    if not cleaned:
        return None
    if not _SAFE_SLASH_COMMAND_RE.fullmatch(cleaned):
        redacted = redact(cleaned)
        snippet = f"{redacted[:40]}..." if len(redacted) > 40 else redacted
        raise YoloGateDeniedError(f"Invalid slash_command token: {snippet!r}")
    normalized = f"/{cleaned.lstrip('/')}"
    low_norm = normalized.lower()
    if not enable_browser and low_norm.startswith("/browser"):
        redacted = redact(normalized)
        snippet = f"{redacted[:40]}..." if len(redacted) > 40 else redacted
        raise YoloGateDeniedError(
            f"slash_command={snippet!r} is forbidden when enable_browser=False."
        )
    if low_norm not in _ALLOWED_SLASH_COMMANDS:
        redacted = redact(normalized)
        snippet = f"{redacted[:40]}..." if len(redacted) > 40 else redacted
        raise YoloGateDeniedError(f"Unsupported slash_command token: {snippet!r}")
    return low_norm


def is_yolo_visible(config: AppConfig, auth_ctx: ClientAuthContext) -> bool:
    """Return True iff YOLO is enabled in AppConfig AND authorized in client scopes."""
    return bool(
        config.allow_yolo and (READ_SCOPE in auth_ctx.scopes) and (YOLO_SCOPE in auth_ctx.scopes)
    )


async def enforce_yolo_launch_gate(
    *,
    config: AppConfig,
    auth_ctx: ClientAuthContext,
    session: ServerSession | None,
    related_request_id: types.RequestId | None,
    target_workspace_label: str,
    target_chat_label: str,
    message: str,
    enable_browser: bool = False,
    slash_command: str | None = None,
    wait_seconds: int = 8,
    when_quota_ready: bool = False,
    elicitation_timeout_seconds: float = 120.0,
    pinned_project_id: str | None = None,
) -> None:
    """Enforce config, scope, and uncached per-call elicitation/create before YOLO dispatch.

    Never caches approval across turns or conversations. Raises YoloGateDeniedError on refusal.
    """
    log_cid = _safe_log_token(auth_ctx.client_id)
    log_pid = _safe_log_token(pinned_project_id)
    if not config.allow_yolo:
        logger.warning(
            "mcp.yolo.denied reason=disabled client_id=%r project_id=%r",
            log_cid,
            log_pid,
        )
        raise YoloGateDeniedError("send_msg_yolo is disabled on this server (--no-yolo).")
    if READ_SCOPE not in auth_ctx.scopes or YOLO_SCOPE not in auth_ctx.scopes:
        logger.warning(
            "mcp.yolo.denied reason=missing_scope client_id=%r project_id=%r", log_cid, log_pid
        )
        raise YoloGateDeniedError(f"Client {log_cid!r} lacks required '{YOLO_SCOPE}' scope.")
    clean_slash = (
        validate_slash_command(slash_command, enable_browser=enable_browser)
        if slash_command is not None
        else None
    )

    should_elicit = session is not None and (
        session_supports_form_elicitation(session) or auth_ctx.supports_elicitation
    )
    if not should_elicit or session is None:
        if config.allow_unattended_yolo:
            logger.info(
                "mcp.yolo.approved mode=unattended client_id=%r project_id=%r",
                log_cid,
                log_pid,
            )
            return
        logger.warning(
            "mcp.yolo.denied reason=no_elicitation client_id=%r project_id=%r", log_cid, log_pid
        )
        raise YoloGateDeniedError(
            "Client does not support MCP elicitation/create; send_msg_yolo failed closed "
            "because --require-yolo-elicitation or MCP_AGY_ALLOW_UNATTENDED_YOLO=0 is set."
        )

    # Redact raw newline-preserving text FIRST, then strip invisibles/ANSI with '' and re-redact.
    clean_msg = _redact_and_sanitize_prompt(message)
    msg_sha256 = hashlib.sha256(message.encode("utf-8", errors="replace")).hexdigest()
    raw_chars = len(message)
    total_chars = len(clean_msg)
    if total_chars > (_PREVIEW_HEAD_CHARS + _PREVIEW_TAIL_CHARS):
        omitted = total_chars - (_PREVIEW_HEAD_CHARS + _PREVIEW_TAIL_CHARS)
        preview = (
            f"{clean_msg[:_PREVIEW_HEAD_CHARS]} "
            f"[truncated {omitted} of {total_chars} chars, showing head+tail] "
            f"{clean_msg[-_PREVIEW_TAIL_CHARS:]}"
        )
    else:
        preview = clean_msg

    extras: list[str] = [
        f"wait_seconds={wait_seconds}",
        f"when_quota_ready={when_quota_ready}",
    ]
    if enable_browser:
        extras.append("enable_browser=True")
    if clean_slash:
        safe_slash = _redact_and_sanitize_prompt(clean_slash)
        extras.append(f"slash_command={safe_slash!r}")
    extra_line = f"\nOptions: {', '.join(extras)}"

    safe_ws = _redact_and_sanitize_prompt(target_workspace_label)
    safe_chat = _redact_and_sanitize_prompt(target_chat_label)
    outside_warn = (
        "\nWARNING: Outside-of-Project directory is UNSANDBOXED."
        if pinned_project_id == "outside-of-project"
        else ""
    )
    prompt = (
        f"Approve YOLO launch in {safe_ws} ({safe_chat})?\n"
        f"WARNING: Unsandboxed --dangerously-skip-permissions execution "
        f"(full file, shell, git, subagent, and MCP access).{outside_warn}{extra_line}\n"
        f"Payload metadata: sha256={msg_sha256} raw_chars={raw_chars} chars={total_chars}\n"
        f"Message preview: {preview}"
    )
    try:
        result = await asyncio.wait_for(
            session.elicit_form(
                message=prompt,
                requestedSchema=YOLO_CONFIRM_SCHEMA,
                related_request_id=related_request_id,
            ),
            timeout=elicitation_timeout_seconds,
        )
    except TimeoutError as exc:
        logger.warning(
            "mcp.yolo.timeout client_id=%r project_id=%r sha256=%s",
            log_cid,
            log_pid,
            msg_sha256[:12],
        )
        raise YoloGateDeniedError(
            f"YOLO elicitation confirmation timed out: {redact(str(exc))}"
        ) from exc
    except Exception as exc:
        if isinstance(exc, asyncio.CancelledError):
            raise
        logger.warning(
            "mcp.yolo.error client_id=%r project_id=%r err=%s",
            log_cid,
            log_pid,
            type(exc).__name__,
        )
        raise YoloGateDeniedError(
            f"YOLO elicitation confirmation failed: {redact(str(exc))}"
        ) from exc

    confirmed = (
        result.action == "accept"
        and isinstance(result.content, Mapping)
        and set(result.content.keys()) == {"approved"}
        and result.content.get("approved") is True
    )
    if not confirmed:
        safe_action = _safe_log_token(str(result.action))
        logger.warning(
            "mcp.yolo.denied reason=user_declined action=%r client_id=%r project_id=%r sha256=%s",
            safe_action,
            log_cid,
            log_pid,
            msg_sha256[:12],
        )
        raise YoloGateDeniedError(
            f"YOLO launch was not approved by user (action={result.action!r})."
        )
    logger.info(
        "mcp.yolo.approved mode=elicitation client_id=%r project_id=%r sha256=%s",
        log_cid,
        log_pid,
        msg_sha256[:12],
    )
