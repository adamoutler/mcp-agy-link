"""TTS-friendly lead formatting and canonical conversation reference rendering."""

from __future__ import annotations

import re

from mcp_agy_link.models import ConversationRef
from mcp_agy_link.security.redactor import (
    redact_unclosed_secrets,
    strip_ansi_and_invisibles,
)
from mcp_agy_link.security.spotlight import wrap_untrusted

_CODE_FENCE_RE = re.compile(r"`{3,}[a-zA-Z0-9_-]*|~{3,}[a-zA-Z0-9_-]*|`+")
_BT_RUN_RE = re.compile(r"`{3,}")
_TL_RUN_RE = re.compile(r"~{3,}")
_CLOSED_3BT_RE = re.compile(r"```[\s\S]*?```")
_CLOSED_3TL_RE = re.compile(r"~~~[\s\S]*?~~~")
_SPOOFED_TAG_RE = re.compile(
    r"<\s*(?:(/)\s*)?untrusted_workspace_data([^<>]*)(>?)",
    re.IGNORECASE,
)
_SAFE_UUID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_TITLE_CHARS = 160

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


def _strip_fenced_blocks(text: str, fence_char: str) -> str:
    """Remove closed 3+ backtick/tilde fenced code blocks in strictly linear O(N) time."""
    opener_prefix = fence_char * 3
    if opener_prefix not in text:
        return text
    if (fence_char * 4) not in text:
        closed_re = _CLOSED_3BT_RE if fence_char == "`" else _CLOSED_3TL_RE
        return closed_re.sub(" ", text)

    run_re = _BT_RUN_RE if fence_char == "`" else _TL_RUN_RE
    runs = [(m.start(), m.end() - m.start()) for m in run_re.finditer(text)]
    n_runs = len(runs)
    if n_runs < 2:
        return text

    # Pareto monotonic stack computes first j > i with runs[j].len >= runs[i].len in O(n_runs).
    next_ge = [-1] * n_runs
    stack: list[int] = []
    for i in range(n_runs - 1, -1, -1):
        cur_len = runs[i][1]
        while stack and runs[stack[-1]][1] < cur_len:
            stack.pop()
        if stack:
            next_ge[i] = stack[-1]
        if stack and runs[stack[-1]][1] == cur_len:
            stack.pop()
        stack.append(i)

    parts: list[str] = []
    pos = 0
    idx = 0
    while idx < n_runs:
        start_i, _len_i = runs[idx]
        close_j = next_ge[idx]
        if close_j == -1:
            idx += 1
            continue
        close_start, close_len = runs[close_j]
        parts.append(text[pos:start_i])
        parts.append(" ")
        pos = close_start + close_len
        idx = close_j + 1
    parts.append(text[pos:])
    return "".join(parts)


def _strip_obfuscation_preserving_lines(
    text: str,
    *,
    preserve_line_breaks: bool = False,
) -> str:
    """Remove ANSI/C1/ISO-2022 escapes, Variation Selectors, Cf, and non-line Cc with ''."""
    return strip_ansi_and_invisibles(
        text,
        space_ansi=False,
        preserve_newlines=True,
        preserve_line_breaks=preserve_line_breaks,
    )


def _redact_preserving_lines(text: str) -> str:
    """Redact raw newline-preserving text first, then strip invisibles with '' and re-redact."""
    if not text:
        return text
    first = redact_unclosed_secrets(text)
    joined = _strip_obfuscation_preserving_lines(first, preserve_line_breaks=True)
    if joined == first:
        return first
    return redact_unclosed_secrets(joined)


def _strip_controls_and_tags(text: str) -> str:
    """Remove ANSI/DCS escapes, Unicode Cc/Cf/U+034F chars, and neutralize spotlight tags."""
    no_invis = _strip_obfuscation_preserving_lines(text)
    single_line = no_invis.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    neutralized = _SPOOFED_TAG_RE.sub(
        lambda m: (
            f"&lt;{m.group(1) or ''}untrusted_workspace_data"
            f"{m.group(2)}{'&gt;' if m.group(3) else ''}"
        ),
        single_line,
    )
    return neutralized.replace("<", "&lt;").replace(">", "&gt;")


def _sanitize_title(raw_title: str) -> str:
    """Redact raw title first, strip controls/tags without splitting tokens, and bound length."""
    cleaned = _redact_preserving_lines(raw_title)
    cleaned = redact_unclosed_secrets(_strip_controls_and_tags(cleaned))
    cleaned = cleaned.replace('"', "'")
    cleaned = redact_unclosed_secrets(cleaned)
    collapsed = " ".join(cleaned.split())
    if len(collapsed) > _MAX_TITLE_CHARS:
        return collapsed[: _MAX_TITLE_CHARS - 3].rstrip() + "..."
    return collapsed or "Untitled"


def _sanitize_uuid(raw_uuid: str) -> str:
    """Ensure conversation UUID contains only safe identifier characters."""
    cleaned = raw_uuid.strip()
    if _SAFE_UUID_RE.fullmatch(cleaned):
        return cleaned
    return "00000000-0000-0000-0000-000000000000"


def _clean_lead(lead_summary: str) -> str:
    """Redact raw lead first, strip fenced code/tables in O(N), strip controls/tags, and cap."""
    first_redacted = _redact_preserving_lines(lead_summary)
    cleaned = first_redacted
    if "```" in cleaned:
        cleaned = _strip_fenced_blocks(cleaned, "`")
    if "~~~" in cleaned:
        cleaned = _strip_fenced_blocks(cleaned, "~")
    if "`" in cleaned or "~" in cleaned:
        cleaned = _CODE_FENCE_RE.sub(" ", cleaned)
    cleaned = _strip_markdown_tables(cleaned)
    if "---" in cleaned:
        cleaned = _HRULE_RE.sub(" ", cleaned)
    cleaned = _strip_controls_and_tags(cleaned)
    if "\u2014" in cleaned or "\u2013" in cleaned:
        cleaned = cleaned.replace("\u2014", " - ").replace("\u2013", " - ")
    if "|" in cleaned:
        cleaned = cleaned.replace("|", " ")
    if cleaned != first_redacted:
        cleaned = redact_unclosed_secrets(cleaned)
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
    safe_ref = ConversationRef(uuid=_sanitize_uuid(ref.uuid), title=_sanitize_title(ref.title))
    canonical = safe_ref.format_canonical()
    header = f"{lead}\n\n{canonical}" if lead else canonical
    if untrusted_body is None:
        return header
    redacted_body = _redact_preserving_lines(untrusted_body)
    fenced_body = wrap_untrusted(redacted_body, source_label="workspace")
    return f"{header}\n\n{fenced_body}"
