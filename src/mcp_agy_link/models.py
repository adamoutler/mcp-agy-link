"""Domain models and deterministic helpers for mcp-agy-link."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

Pathway = Literal["low", "yolo"]

_PUNCT_AND_SPACE_RE = re.compile(r"[^\w\s-]+", flags=re.UNICODE)
_WHITESPACE_RE = re.compile(r"\s+")
_DEFAULT_CHAT_TITLE = "New Antigravity Chat"


class JobStatus(StrEnum):
    """Lifecycle states for an Antigravity turn job."""

    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


@dataclass(frozen=True, slots=True)
class ConversationRef:
    """Reference to an Antigravity conversation with canonical formatting."""

    uuid: str
    title: str

    def format_canonical(self) -> str:
        """Return the canonical ``"<Human Title>" (UUID: <uuid>)`` representation."""
        return f'"{self.title}" (UUID: {self.uuid})'


def provisional_slug(message: str) -> str:
    """Derive a deterministic 5-6 word title from a user message, never 'Untitled'."""
    from mcp_agy_link.security.redactor import redact

    safe_message = redact(message)
    cleaned = _PUNCT_AND_SPACE_RE.sub(" ", safe_message.replace("\r", " ").replace("\n", " "))
    words = [w for w in _WHITESPACE_RE.split(cleaned.strip()) if any(ch.isalnum() for ch in w)]
    if not words:
        return _DEFAULT_CHAT_TITLE
    selected = words[:6]
    title = " ".join(selected)
    if title.lower() == "untitled":
        return _DEFAULT_CHAT_TITLE
    if len(title) > 80:
        title = title[:80].rstrip()
    return title


@dataclass(frozen=True, slots=True)
class JobRecord:
    """Persistent record of a dispatched Antigravity turn job."""

    job_id: str
    conversation_uuid: str | None
    title: str
    pathway: Pathway
    status: JobStatus
    project: str | None = None
    created_at: str = ""
    updated_at: str = ""
    error_message: str | None = None
    caller_client_id: str | None = None
    caller_token_family: str | None = None


@dataclass(frozen=True, slots=True)
class ClientAuthContext:
    """Authenticated OAuth/stdio client context."""

    client_id: str
    scopes: frozenset[str]
    supports_elicitation: bool = False
    token_family: str | None = None


@dataclass(frozen=True, slots=True)
class RunnerTelemetry:
    """Snapshot of active and queued turns from the local state store."""

    active_turns: tuple[ConversationRef, ...] = ()
    queued_count: int = 0
    active_job_ids: tuple[str, ...] = ()
