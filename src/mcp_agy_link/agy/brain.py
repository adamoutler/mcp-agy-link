"""FTS5 search and bounded hydration across Antigravity ``brain/`` artifacts."""

from __future__ import annotations

import os
import re
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path

from mcp_agy_link.agy.catalog import open_readonly_summary_db
from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import ConversationRef
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.security.spotlight import wrap_untrusted

_MAX_READ_BYTES = 256 * 1024  # 256 KiB per file
_MAX_EXCERPT_CHARS = 600
_TOKEN_RE = re.compile(r"\S+")


@dataclass(frozen=True, slots=True)
class BrainSearchHit:
    """Single search hit from Antigravity FTS5 or fallback brain scan."""

    ref: ConversationRef
    excerpt: str
    source: str
    score: float


def sanitize_fts5_query(raw_query: str) -> str:
    """Sanitize an arbitrary user query into a safe FTS5 ``MATCH`` expression.

    Every whitespace-delimited token is double-quoted with internal double
    quotes doubled so FTS5 operators (``NEAR``, ``OR``, ``*``, ``--``) and
    unbalanced quotes never raise ``sqlite3.OperationalError``.
    """
    tokens = _TOKEN_RE.findall(raw_query.strip())
    if not tokens:
        return ""
    quoted = ['"' + tok.replace('"', '""') + '"' for tok in tokens]
    return " ".join(quoted)


def _read_regular_file_bounded(path: Path, max_bytes: int = _MAX_READ_BYTES) -> str | None:
    """Read up to ``max_bytes`` from a regular, non-symlink file."""
    if path.is_symlink():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _extract_snippet(text: str, terms: list[str], max_chars: int = _MAX_EXCERPT_CHARS) -> str:
    """Extract a bounded snippet centered around the first matching term."""
    cleaned = " ".join(text.split())
    if not cleaned:
        return ""
    lower = cleaned.lower()
    idx = -1
    for term in terms:
        pos = lower.find(term.lower())
        if pos != -1:
            idx = pos
            break
    if idx == -1:
        return cleaned[:max_chars]
    start = max(0, idx - max_chars // 3)
    end = min(len(cleaned), start + max_chars)
    return cleaned[start:end]


def _hydrate_excerpt(
    brain_dir: Path,
    conversation_id: str,
    terms: list[str],
    fallback_text: str,
) -> str:
    """Hydrate an excerpt from ``brain/<uuid>/*.md`` or ``transcript.jsonl``."""
    conv_dir = brain_dir / conversation_id
    if conv_dir.is_dir() and not conv_dir.is_symlink():
        for md_file in sorted(conv_dir.glob("*.md")):
            content = _read_regular_file_bounded(md_file)
            if content:
                snippet = _extract_snippet(content, terms)
                if snippet:
                    return snippet
        transcript = conv_dir / ".system_generated" / "logs" / "transcript.jsonl"
        if transcript.exists():
            content = _read_regular_file_bounded(transcript)
            if content:
                snippet = _extract_snippet(content, terms)
                if snippet:
                    return snippet
    return _extract_snippet(fallback_text, terms)


def _project_matches(
    project_filter: str | None,
    row_project: str | None,
    row_workspace: str | None,
) -> bool:
    """Verify workspace/project scoping when ``project`` is specified."""
    if project_filter is None:
        return True
    target = project_filter.strip().lower()
    if not target:
        return True
    if row_project and target == row_project.strip().lower():
        return True
    return bool(row_workspace and target in row_workspace.strip().lower())


def _search_single_db(
    db_path: Path,
    brain_dir: Path,
    source_label: str,
    fts_query: str,
    terms: list[str],
    project: str | None,
    limit: int,
) -> list[BrainSearchHit]:
    """Search one ``conversation_summaries.db`` with FTS5 and LIKE+scan fallback."""
    if not db_path.exists() or not db_path.is_file():
        return []

    hits: list[BrainSearchHit] = []
    conn: sqlite3.Connection | None = None
    try:
        conn = open_readonly_summary_db(db_path)
        try:
            rows = conn.execute(
                """
                SELECT conversation_id, title, workspace, project, user_body, agent_body,
                       bm25(conversations_fts) AS rank
                FROM conversations_fts
                WHERE conversations_fts MATCH ?
                ORDER BY rank ASC
                LIMIT ?
                """,
                (fts_query, max(limit * 3, limit)),
            ).fetchall()
            for row in rows:
                if not _project_matches(project, row["project"], row["workspace"]):
                    continue
                conv_id = str(row["conversation_id"])
                title = str(row["title"] or conv_id)
                fallback = f"{row['user_body'] or ''} {row['agent_body'] or ''}".strip()
                raw_excerpt = _hydrate_excerpt(brain_dir, conv_id, terms, fallback)
                safe_excerpt = wrap_untrusted(redact(raw_excerpt), source_label="brain")
                rank = float(row["rank"]) if row["rank"] is not None else 0.0
                hits.append(
                    BrainSearchHit(
                        ref=ConversationRef(uuid=conv_id, title=title),
                        excerpt=safe_excerpt,
                        source=source_label,
                        score=-rank,
                    )
                )
            return hits[:limit]
        except sqlite3.DatabaseError:
            # Degrade to parameterized LIKE on conversation_summaries + bounded brain scan
            like_pattern = f"%{terms[0]}%" if terms else "%"
            try:
                rows = conn.execute(
                    """
                    SELECT conversation_id, title, workspace
                    FROM conversation_summaries
                    WHERE title LIKE ? OR workspace LIKE ?
                    LIMIT ?
                    """,
                    (like_pattern, like_pattern, max(limit * 3, limit)),
                ).fetchall()
            except sqlite3.DatabaseError:
                rows = []

            seen_ids: set[str] = set()
            for row in rows:
                if not _project_matches(project, None, row["workspace"]):
                    continue
                conv_id = str(row["conversation_id"])
                seen_ids.add(conv_id)
                title = str(row["title"] or conv_id)
                raw_excerpt = _hydrate_excerpt(brain_dir, conv_id, terms, title)
                safe_excerpt = wrap_untrusted(redact(raw_excerpt), source_label="brain")
                hits.append(
                    BrainSearchHit(
                        ref=ConversationRef(uuid=conv_id, title=title),
                        excerpt=safe_excerpt,
                        source=f"{source_label}_fallback",
                        score=0.5,
                    )
                )

            if len(hits) < limit and brain_dir.is_dir() and not brain_dir.is_symlink():
                for conv_dir in sorted(brain_dir.iterdir()):
                    if len(hits) >= limit:
                        break
                    if not conv_dir.is_dir() or conv_dir.is_symlink():
                        continue
                    conv_id = conv_dir.name
                    if conv_id in seen_ids:
                        continue
                    if project is not None:
                        continue
                    for md_file in sorted(conv_dir.glob("*.md")):
                        content = _read_regular_file_bounded(md_file)
                        if content and any(t.lower() in content.lower() for t in terms):
                            snippet = _extract_snippet(content, terms)
                            safe_excerpt = wrap_untrusted(redact(snippet), source_label="brain")
                            hits.append(
                                BrainSearchHit(
                                    ref=ConversationRef(uuid=conv_id, title=conv_id),
                                    excerpt=safe_excerpt,
                                    source=f"{source_label}_scan",
                                    score=0.25,
                                )
                            )
                            seen_ids.add(conv_id)
                            break
            return hits[:limit]
    finally:
        if conn is not None:
            conn.close()


def search_brain(
    query: str,
    config: AppConfig,
    *,
    project: str | None = None,
    limit: int = 5,
    cli_db_path: Path | None = None,
    desktop_db_path: Path | None = None,
    cli_brain_dir: Path | None = None,
    desktop_brain_dir: Path | None = None,
) -> list[BrainSearchHit]:
    """Search CLI and Desktop ``conversation_summaries.db`` and ``brain/`` artifacts."""
    del config  # Reserved for workspace-root resolution extensions
    if limit <= 0:
        return []
    fts_query = sanitize_fts5_query(query)
    if not fts_query:
        return []
    terms = _TOKEN_RE.findall(query.strip())

    resolved_cli_db = (
        cli_db_path
        if cli_db_path is not None
        else Path.home() / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )
    resolved_desktop_db = (
        desktop_db_path
        if desktop_db_path is not None
        else Path.home() / ".gemini" / "antigravity" / "conversation_summaries.db"
    )
    resolved_cli_brain = (
        cli_brain_dir
        if cli_brain_dir is not None
        else Path.home() / ".gemini" / "antigravity-cli" / "brain"
    )
    resolved_desktop_brain = (
        desktop_brain_dir
        if desktop_brain_dir is not None
        else Path.home() / ".gemini" / "antigravity" / "brain"
    )

    combined: dict[str, BrainSearchHit] = {}
    for db_path, b_dir, label in (
        (resolved_cli_db, resolved_cli_brain, "cli"),
        (resolved_desktop_db, resolved_desktop_brain, "desktop"),
    ):
        for hit in _search_single_db(db_path, b_dir, label, fts_query, terms, project, limit):
            existing = combined.get(hit.ref.uuid)
            if existing is None or hit.score > existing.score:
                combined[hit.ref.uuid] = hit

    ranked = sorted(combined.values(), key=lambda h: h.score, reverse=True)
    return ranked[:limit]
