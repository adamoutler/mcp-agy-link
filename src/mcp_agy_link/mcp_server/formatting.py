"""TTS-friendly lead formatting and canonical conversation reference rendering."""

from __future__ import annotations

import re

from mcp_agy_link.models import ConversationRef
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.security.spotlight import wrap_untrusted

# Linear-time 3+ backtick/tilde fenced code block removal (possessive opener prevents backtracking).
_TILDE_FENCED_BLOCK_RE = re.compile(r"(?s)(~{3,}+).*?(?:\1|\Z)")
_BACKTICK_FENCED_BLOCK_RE = re.compile(r"(?s)(`{3,}+).*?(?:\1|\Z)")
_CODE_FENCE_RE = re.compile(r"`{3,}[a-zA-Z0-9_-]*|~{3,}[a-zA-Z0-9_-]*|`+")

# C-level linear-time Markdown table patterns (outer-piped rows + outer-pipeless GFM tables).
# All intra-line quantifiers are possessive (*+ / ++) with zero character-class overlap (CWE-1333).
_TABLE_ROW_RE = re.compile(r"(?m)^[ \t]*+\|(?:[^\n|]*+\|)++[ \t]*+$")
_GFM_PIPELESS_TABLE_RE = re.compile(
    r"(?m)(?:^[^\n|]*+\|[^\n]*+\n)?"
    r"^[ \t]*+(?:\|[ \t]*+)?+:?-{3,}+:?[ \t]*+(?:\|[ \t]*+:?-{3,}+:?[ \t]*+)++(?:\|[ \t]*+)?+"
    r"(?:\n[^\n|]*+\|[^\n]*+)*+$"
)
_HRULE_RE = re.compile(r"(?m)^[ \t]*+-{3,}+[ \t]*+$")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_MAX_LEAD_CHARS = 280
_MAX_LEAD_SENTENCES = 2


def _strip_markdown_tables(text: str) -> str:
    """Strip single or multiple GFM tables (with or without outer pipes) in C-level O(N) time."""
    if "|" not in text:
        return text
    out = _TABLE_ROW_RE.sub(" ", text)
    if "-" in out and "|" in out:
        out = _GFM_PIPELESS_TABLE_RE.sub(" ", out)
    return out


def _clean_lead(lead_summary: str) -> str:
    """Redact, normalize dashes, drop fenced code/tables, and cap to <=2 sentences / <=280 chars."""
    cleaned = redact(lead_summary)
    if "```" in cleaned:
        cleaned = _BACKTICK_FENCED_BLOCK_RE.sub(" ", cleaned)
    if "~~~" in cleaned:
        cleaned = _TILDE_FENCED_BLOCK_RE.sub(" ", cleaned)
    if "`" in cleaned:
        cleaned = _CODE_FENCE_RE.sub(" ", cleaned)
    cleaned = _strip_markdown_tables(cleaned)
    if "---" in cleaned:
        cleaned = _HRULE_RE.sub(" ", cleaned)
    if "\u2014" in cleaned or "\u2013" in cleaned:
        cleaned = cleaned.replace("\u2014", " - ").replace("\u2013", " - ")
    if "|" in cleaned:
        cleaned = cleaned.replace("|", " ")
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return ""

    sentences = _SENTENCE_SPLIT_RE.split(cleaned, maxsplit=_MAX_LEAD_SENTENCES)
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
