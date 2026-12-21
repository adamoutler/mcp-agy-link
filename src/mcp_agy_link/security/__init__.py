"""Security primitives: outbound redaction, untrusted spotlighting, and PreToolUse hook guard."""

from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use
from mcp_agy_link.security.redactor import contains_unredacted_secret, redact
from mcp_agy_link.security.spotlight import wrap_untrusted

__all__ = [
    "contains_unredacted_secret",
    "evaluate_pre_tool_use",
    "redact",
    "wrap_untrusted",
]
