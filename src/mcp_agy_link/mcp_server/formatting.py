"""TTS-friendly lead formatting and canonical conversation reference rendering."""

from __future__ import annotations

import re

from mcp_agy_link.models import ConversationRef
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.security.spotlight import wrap_untrusted

_CODE_FENCE_RE = re.compile(r"```[a-zA-Z0-9_-]*|~~~[a-zA-Z0-9_-]*")
_WHITESPACE_RE = re.compile(r"\s+")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_MAX_LEAD_CHARS = 280
_MAX_LEAD_SENTENCES = 2


def _clean_lead(lead_summary: str) -> str:
    """Normalize dashes, strip Markdown pipes/fences, and cap to <=2 sentences / <=280 chars."""
    cleaned = lead_summary.replace("\u2014", " - ").replace("\u2013", " - ")
    cleaned = _CODE_FENCE_RE.sub(" ", cleaned)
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
    canonical = ref.format_canonical()
    header = f"{lead}\n\n{canonical}" if lead else canonical
    if untrusted_body is None:
        return header
    redacted_body = redact(untrusted_body)
    fenced_body = wrap_untrusted(redacted_body, source_label="workspace")
    return f"{header}\n\n{fenced_body}"
