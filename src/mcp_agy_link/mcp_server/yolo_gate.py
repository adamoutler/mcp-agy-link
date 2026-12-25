"""Per-launch authorization and uncached MCP elicitation gate for send_msg_yolo."""

from __future__ import annotations

import asyncio
import contextvars
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager

import mcp.types as types
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.lowlevel.server import Server
from mcp.server.session import ServerSession
from mcp.shared.exceptions import McpError

from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import ClientAuthContext
from mcp_agy_link.security.redactor import redact

READ_SCOPE = "agy:read"
YOLO_SCOPE = "agy:yolo"

_STDIO_FULL_SCOPES: frozenset[str] = frozenset({READ_SCOPE, YOLO_SCOPE})
_STDIO_READ_ONLY_SCOPES: frozenset[str] = frozenset({READ_SCOPE})
_SAFE_SLASH_COMMAND_RE = re.compile(r"^/?[A-Za-z0-9][A-Za-z0-9:_-]{0,63}$")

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
}


class YoloGateDeniedError(PermissionError):
    """Raised when send_msg_yolo is disabled, out of scope, or declined via elicitation."""


def default_stdio_auth_context(config: AppConfig) -> ClientAuthContext:
    """Build the default local stdio ClientAuthContext respecting --no-yolo."""
    scopes = _STDIO_FULL_SCOPES if config.allow_yolo else _STDIO_READ_ONLY_SCOPES
    return ClientAuthContext(client_id="stdio-local", scopes=scopes, supports_elicitation=False)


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


def resolve_client_auth_context(
    config: AppConfig,
    *,
    server: Server[object, object] | None = None,
    fallback: ClientAuthContext | None = None,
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
        )

    oauth_token = None
    has_http_request = False
    if server is not None:
        try:
            req_obj = server.request_context.request
            if req_obj is not None:
                has_http_request = True
            scope_obj = getattr(req_obj, "scope", None)
            user_obj = scope_obj.get("user") if isinstance(scope_obj, Mapping) else None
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
        )

    if oauth_token is None:
        oauth_token = get_access_token()
    if oauth_token is not None:
        return ClientAuthContext(
            client_id=oauth_token.client_id,
            scopes=frozenset(oauth_token.scopes),
            supports_elicitation=supports_elic,
        )

    base = fallback if fallback is not None else default_stdio_auth_context(config)
    return ClientAuthContext(
        client_id=base.client_id,
        scopes=base.scopes,
        supports_elicitation=base.supports_elicitation or supports_elic,
    )


def validate_slash_command(slash_command: str | None) -> str | None:
    """Validate optional slash_command token against newline or argument injection."""
    if slash_command is None:
        return None
    cleaned = slash_command.strip()
    if not cleaned:
        return None
    if not _SAFE_SLASH_COMMAND_RE.fullmatch(cleaned):
        raise YoloGateDeniedError(f"Invalid slash_command token: {redact(cleaned[:40])!r}")
    return f"/{cleaned.lstrip('/')}"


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
    elicitation_timeout_seconds: float = 120.0,
) -> None:
    """Enforce config, scope, and uncached per-call elicitation/create before YOLO dispatch.

    Never caches approval across turns or conversations. Raises YoloGateDeniedError on refusal.
    """
    if not config.allow_yolo:
        raise YoloGateDeniedError("send_msg_yolo is disabled on this server (--no-yolo).")
    if READ_SCOPE not in auth_ctx.scopes or YOLO_SCOPE not in auth_ctx.scopes:
        raise YoloGateDeniedError(
            f"Client {auth_ctx.client_id!r} lacks required '{YOLO_SCOPE}' scope."
        )

    should_elicit = session is not None and (
        session_supports_form_elicitation(session) or auth_ctx.supports_elicitation
    )
    if not should_elicit or session is None:
        if config.allow_unattended_yolo:
            return
        raise YoloGateDeniedError(
            "Client does not support MCP elicitation/create; send_msg_yolo fails closed "
            "unless --allow-unattended-yolo is explicitly enabled on the server."
        )

    preview = redact(" ".join(message.split())[:160])
    extras: list[str] = []
    if enable_browser:
        extras.append("enable_browser=True")
    if slash_command:
        extras.append(f"slash_command={redact(slash_command[:40])!r}")
    extra_line = f"\nOptions: {', '.join(extras)}" if extras else ""
    prompt = (
        f"Approve YOLO launch in {redact(target_workspace_label)} "
        f"({redact(target_chat_label)})?{extra_line}\n"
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
    except (TimeoutError, McpError, OSError) as exc:
        raise YoloGateDeniedError(f"YOLO elicitation confirmation failed: {exc}") from exc

    confirmed = (
        result.action == "accept"
        and isinstance(result.content, Mapping)
        and (result.content.get("approved") is True or result.content.get("confirm_yolo") is True)
    )
    if not confirmed:
        raise YoloGateDeniedError(
            f"YOLO launch was not approved by user (action={result.action!r})."
        )
