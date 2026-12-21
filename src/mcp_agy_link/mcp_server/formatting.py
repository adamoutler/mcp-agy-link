"""TTS-friendly lead formatting and canonical conversation reference rendering."""

from __future__ import annotations

import re

from mcp_agy_link.models import ConversationRef
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.security.spotlight import wrap_untrusted

# Linear-time fenced code block removal (handles single-line, multiline, and mid-line fences).
_TILDE_FENCED_BLOCK_RE = re.compile(r"(?s)~~~.*?(?:~~~|\Z)")
_BACKTICK_FENCED_BLOCK_RE = re.compile(r"(?s)```.*?(?:```|\Z)")
_CODE_FENCE_RE = re.compile(r"```[a-zA-Z0-9_-]*|~~~[a-zA-Z0-9_-]*")

# Linear-time Markdown table row, table separator, and horizontal rule patterns.
_TABLE_ROW_RE = re.compile(r"(?m)^[ \t]*\|.*\|[ \t]*$")
_TABLE_SEP_RE = re.compile(
    r"(?m)^[ \t]*(?:\|[ \t]*)?:?-{3,}:?[ \t]*(?:\|[ \t]*:?-{3,}:?[ \t]*)+(?:\|[ \t]*)?$"
)
_HRULE_RE = re.compile(r"(?m)^[ \t]*-{3,}[ \t]*$")
_WHITESPACE_RE = re.compile(r"\s+")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_MAX_LEAD_CHARS = 280
_MAX_LEAD_SENTENCES = 2


def _strip_markdown_tables(text: str) -> str:
    """Strip single or multiple GFM tables (with or without outer pipes) in O(N) time."""
    if "|" not in text:
        return text
    lines = text.splitlines()
    drop: list[bool] = [bool(_TABLE_ROW_RE.match(line)) for line in lines]
    for idx, line in enumerate(lines):
        if _TABLE_SEP_RE.match(line):
            drop[idx] = True
            if idx > 0 and "|" in lines[idx - 1]:
                drop[idx - 1] = True
            j = idx + 1
            while j < len(lines) and "|" in lines[j]:
                drop[j] = True
                j += 1
    return "\n".join(" " if drop[i] else lines[i] for i in range(len(lines)))


def _clean_lead(lead_summary: str) -> str:
    """Redact, normalize dashes, drop fenced code/tables, and cap to <=2 sentences / <=280 chars."""
    cleaned = redact(lead_summary)
    cleaned = _BACKTICK_FENCED_BLOCK_RE.sub(" ", cleaned)
    cleaned = _TILDE_FENCED_BLOCK_RE.sub(" ", cleaned)
    cleaned = _CODE_FENCE_RE.sub(" ", cleaned)
    cleaned = _strip_markdown_tables(cleaned)
    cleaned = _HRULE_RE.sub(" ", cleaned)
    cleaned = cleaned.replace("\u2014", " - ").replace("\u2013", " - ")
    cleaned = cleaned.replace("|", " ")
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if not cleaned:
        return ""

    sentences = _SENTENCE_SPLIT_RE.split(cleaned)
    capped = " ".join(sentences[:_MAX_LEAD_SENTENCES]).strip()
    if len(capped) > _MAX_LEAD_CHARS:
        capped = capped[: _MAX_LEAD_CHARS - 3].rstrip() + "..."
    return capped


def format_tts_reply(
    lead_summary: str,
    ref: ConversationRef,
    untrusted_body: str | None = None,
) -> str:
    """Format a TTS-friendly reply with canonical conversation ref and spotlighted body."""
    lead = _clean_lead(lead_summary)
    safe_ref = ConversationRef(uuid=ref.uuid, title=redact(ref.title))
    canonical = safe_ref.format_canonical()
    header = f"{lead}\n\n{canonical}" if lead else canonical
    if untrusted_body is None:
        return header
    redacted_body = redact(untrusted_body)
    fenced_body = wrap_untrusted(redacted_body, source_label="workspace")
    return f"{header}\n\n{fenced_body}"
