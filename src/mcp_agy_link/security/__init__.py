"""Security primitives for outbound redaction and untrusted data spotlighting."""

from mcp_agy_link.security.redactor import contains_unredacted_secret, redact
from mcp_agy_link.security.spotlight import wrap_untrusted

__all__ = [
    "contains_unredacted_secret",
    "redact",
    "wrap_untrusted",
]
