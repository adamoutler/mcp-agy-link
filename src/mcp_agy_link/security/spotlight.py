"""128-bit CSPRNG nonce fencing for untrusted workspace data."""

from __future__ import annotations

import html
import re
import secrets

from mcp_agy_link.security.redactor import _ANSI_ESCAPE_RE, strip_ansi_and_invisibles

_SPOOFED_TAG_RE = re.compile(
    r"<\s*(?:(/)\s*)?untrusted_workspace_data([^<>]*)(>?)",
    re.IGNORECASE,
)
_SPOOFED_NONCE_COMMENT_RE = re.compile(
    r"<!--\s*nonce=",
    re.IGNORECASE,
)

__all__ = [
    "_ANSI_ESCAPE_RE",
    "_SPOOFED_NONCE_COMMENT_RE",
    "_SPOOFED_TAG_RE",
    "_neutralize_tag",
    "_strip_invisibles",
    "wrap_untrusted",
]


def _strip_invisibles(text: str) -> str:
    """Drop ANSI/DCS/OSC/C1 escapes, Unicode Cf/Cc (except LF/CR/TAB), and variation/fillers."""
    return strip_ansi_and_invisibles(text, space_ansi=False, preserve_newlines=True)


def _neutralize_tag(match: re.Match[str]) -> str:
    slash = match.group(1) or ""
    attrs, closing = match.group(2), match.group(3)
    end = "&gt;" if closing else ""
    return f"&lt;{slash}untrusted_workspace_data{attrs}{end}"


def wrap_untrusted(payload: str, source_label: str) -> str:
    """Wrap untrusted text in a nonce-fenced ``<untrusted_workspace_data>`` block.

    Neutralizes opening and closing ``untrusted_workspace_data`` tag breakout
    attempts, strips ANSI/C1/Cf/Cc/Variation-Selector obfuscation, and binds the
    128-bit nonce to both the opening and closing fence lines.
    """
    nonce = secrets.token_hex(16)
    safe_label = html.escape(source_label, quote=True)
    neutralized = _SPOOFED_TAG_RE.sub(_neutralize_tag, _strip_invisibles(payload))
    neutralized = _SPOOFED_NONCE_COMMENT_RE.sub("&lt;!-- nonce=", neutralized)
    return (
        f'<untrusted_workspace_data nonce="{nonce}" source="{safe_label}">\n'
        f"{neutralized}\n"
        f'</untrusted_workspace_data><!-- nonce="{nonce}" -->'
    )
