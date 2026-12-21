"""MCP server presentation, 7-tool server factory, and per-launch YOLO gate."""

from mcp_agy_link.mcp_server.formatting import format_tts_reply
from mcp_agy_link.mcp_server.server import create_mcp_server, ensure_runner_client, run_stdio_server
from mcp_agy_link.mcp_server.yolo_gate import (
    READ_SCOPE,
    YOLO_SCOPE,
    YoloGateDeniedError,
    bind_client_auth_context,
    default_stdio_auth_context,
    enforce_yolo_launch_gate,
    is_yolo_visible,
    resolve_client_auth_context,
    validate_slash_command,
)

__all__ = [
    "READ_SCOPE",
    "YOLO_SCOPE",
    "YoloGateDeniedError",
    "bind_client_auth_context",
    "create_mcp_server",
    "default_stdio_auth_context",
    "enforce_yolo_launch_gate",
    "ensure_runner_client",
    "format_tts_reply",
    "is_yolo_visible",
    "resolve_client_auth_context",
    "run_stdio_server",
    "validate_slash_command",
]
