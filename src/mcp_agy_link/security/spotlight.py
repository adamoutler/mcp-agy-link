"""128-bit CSPRNG nonce fencing for untrusted workspace data."""

from __future__ import annotations

import html
import re
import secrets

_SPOOFED_TAG_RE = re.compile(
    r"<\s*(?:(/)\s*)?untrusted_workspace_data([^>\r\n]*)(>?)",
    re.IGNORECASE,
)


def _neutralize_tag(match: re.Match[str]) -> str:
    slash = match.group(1) or ""
    attrs, closing = match.group(2), match.group(3)
    end = "&gt;" if closing else ""
    return f"&lt;{slash}untrusted_workspace_data{attrs}{end}"


def wrap_untrusted(payload: str, source_label: str) -> str:
    """Wrap untrusted text in a nonce-fenced ``<untrusted_workspace_data>`` block.

    Neutralizes opening and closing ``untrusted_workspace_data`` tag breakout
    attempts and escapes attribute quotes in ``source_label``.
    """
    nonce = secrets.token_hex(16)
    safe_label = html.escape(source_label, quote=True)
    neutralized = _SPOOFED_TAG_RE.sub(_neutralize_tag, payload)
    return (
        f'<untrusted_workspace_data nonce="{nonce}" source="{safe_label}">\n'
        f"{neutralized}\n"
        f"</untrusted_workspace_data>"
    )
