"""128-bit CSPRNG nonce fencing for untrusted workspace data."""

from __future__ import annotations

import html
import re
import secrets

_CLOSING_TAG_RE = re.compile(r"<\s*/\s*untrusted_workspace_data", re.IGNORECASE)


def wrap_untrusted(payload: str, source_label: str) -> str:
    """Wrap untrusted text in a nonce-fenced ``<untrusted_workspace_data>`` block.

    Neutralizes closing-tag breakout attempts and escapes attribute quotes in
    ``source_label``.
    """
    nonce = secrets.token_hex(16)
    safe_label = html.escape(source_label, quote=True)
    neutralized = _CLOSING_TAG_RE.sub("&lt;/untrusted_workspace_data", payload)
    return (
        f'<untrusted_workspace_data nonce="{nonce}" source="{safe_label}">\n'
        f"{neutralized}\n"
        f"</untrusted_workspace_data>"
    )
