"""FTS5 search and bounded hydration across Antigravity ``brain/`` artifacts."""

from __future__ import annotations

import os
import re
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path

from mcp_agy_link.agy.catalog import (
    CatalogError,
    _normalize_name,
    _parse_workspace_uris,
    _uri_to_path,
    open_readonly_summary_db,
    resolve_project_entry,
)
from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import ConversationRef
from mcp_agy_link.security.redactor import redact
from mcp_agy_link.security.spotlight import wrap_untrusted

_MAX_READ_BYTES = 256 * 1024  # 256 KiB per file
_MAX_EXCERPT_CHARS = 600
_TOKEN_RE = re.compile(r"\S+")
_WORD_RE = re.compile(r"\w+")
_SAFE_CONV_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

_FTS_SELECT_WITH_ARCHIVED_SQL = """
    SELECT conversation_id, title, workspace, project, user_body, agent_body,
           bm25(conversations_fts) AS rank
      FROM conversations_fts
     WHERE conversations_fts MATCH ?
       AND COALESCE(archived, 0) = 0
     ORDER BY rank ASC
     LIMIT ?
"""

_FTS_SELECT_NO_ARCHIVED_SQL = """
    SELECT conversation_id, title, workspace, project, user_body, agent_body,
           bm25(conversations_fts) AS rank
      FROM conversations_fts
     WHERE conversations_fts MATCH ?
     ORDER BY rank ASC
     LIMIT ?
"""

_LIKE_FALLBACK_WITH_KILLED_SQL = """
    SELECT conversation_id, title, preview, workspace_uris, project_id
      FROM conversation_summaries
     WHERE COALESCE(parent_conversation_id, '') = ''
       AND COALESCE(nesting_depth, 0) = 0
       AND COALESCE(killed, 0) = 0
       AND (
            title LIKE ? ESCAPE '\\'
         OR preview LIKE ? ESCAPE '\\'
         OR workspace_uris LIKE ? ESCAPE '\\'
       )
     ORDER BY last_modified_time DESC
     LIMIT ?
"""

_LIKE_FALLBACK_NO_KILLED_SQL = """
    SELECT conversation_id, title, preview, workspace_uris, project_id
      FROM conversation_summaries
     WHERE COALESCE(parent_conversation_id, '') = ''
       AND COALESCE(nesting_depth, 0) = 0
       AND (
            title LIKE ? ESCAPE '\\'
         OR preview LIKE ? ESCAPE '\\'
         OR workspace_uris LIKE ? ESCAPE '\\'
       )
     ORDER BY last_modified_time DESC
     LIMIT ?
"""

_ALL_TOP_SUMMARIES_WITH_KILLED_SQL = """
    SELECT conversation_id, title, workspace_uris, project_id
      FROM conversation_summaries
     WHERE COALESCE(parent_conversation_id, '') = ''
       AND COALESCE(nesting_depth, 0) = 0
       AND COALESCE(killed, 0) = 0
"""

_ALL_TOP_SUMMARIES_NO_KILLED_SQL = """
    SELECT conversation_id, title, workspace_uris, project_id
      FROM conversation_summaries
     WHERE COALESCE(parent_conversation_id, '') = ''
       AND COALESCE(nesting_depth, 0) = 0
"""


@dataclass(frozen=True, slots=True)
class BrainSearchHit:
    """Single search hit from Antigravity FTS5 or fallback brain scan."""

    ref: ConversationRef
    excerpt: str
    source: str
    score: float

    def format_canonical(self) -> str:
        """Return the canonical ``"<Title>" (UUID: <uuid>)`` conversation reference."""
        return self.ref.format_canonical()


def sanitize_fts5_query(raw_query: str) -> str:
    """Sanitize an arbitrary user query into a safe FTS5 ``MATCH`` expression.

    Drops standalone punctuation-only tokens (such as ``-``, ``/``, ``&``, ``*``, ``--``)
    that would otherwise compile to 0-term ``unicode61`` phrases (``bEof = 1``) and
    silently poison implicit-``AND`` ``MATCH`` queries to return zero rows.
    """
    tokens = [tok for tok in _TOKEN_RE.findall(raw_query.strip()) if _WORD_RE.search(tok)]
    if not tokens:
        return ""
    quoted = ['"' + tok.replace('"', '""') + '"' for tok in tokens]
    return " ".join(quoted)


def _extract_search_terms(raw_query: str) -> list[str]:
    """Extract normalized word terms for snippet matching/centering and LIKE fallback."""
    seen: set[str] = set()
    terms: list[str] = []
    for match in _WORD_RE.finditer(raw_query):
        word = match.group(0)
        low = word.lower()
        if low not in seen:
            seen.add(low)
            terms.append(word)
    return terms


def _escape_like_pattern(term: str) -> str:
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _safe_conv_dir(brain_dir: Path, conversation_id: str) -> Path | None:
    """Validate ``conversation_id`` against CWE-22 traversal and symlink escapes."""
    if not _SAFE_CONV_ID_RE.fullmatch(conversation_id):
        return None
    if not brain_dir.is_dir() or brain_dir.is_symlink():
        return None
    candidate = brain_dir / conversation_id
    if candidate.is_symlink() or not candidate.is_dir():
        return None
    real_brain = brain_dir.resolve()
    real_candidate = candidate.resolve()
    if real_candidate == real_brain or not _is_within(real_candidate, real_brain):
        return None
    return candidate


def _read_regular_file_bounded(path: Path, max_bytes: int = _MAX_READ_BYTES) -> str | None:
    """Read up to ``max_bytes`` from a regular, non-symlink file."""
    if path.is_symlink():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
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


def _has_term_match(text: str, terms: list[str]) -> bool:
    if not text:
        return False
    lower = text.lower()
    return any(term.lower() in lower for term in terms)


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


def _read_transcript_safe(conv_dir: Path) -> str | None:
    """Read ``.system_generated/logs/transcript.jsonl`` rejecting intermediate symlinks."""
    sys_dir = conv_dir / ".system_generated"
    if sys_dir.is_symlink() or not sys_dir.is_dir():
        return None
    logs_dir = sys_dir / "logs"
    if logs_dir.is_symlink() or not logs_dir.is_dir():
        return None
    transcript = logs_dir / "transcript.jsonl"
    if not transcript.exists():
        return None
    return _read_regular_file_bounded(transcript)


def _hydrate_excerpt(
    brain_dir: Path,
    conversation_id: str,
    terms: list[str],
    fallback_text: str,
) -> str:
    """Hydrate an excerpt prioritizing files that actually match search terms."""
    conv_dir = _safe_conv_dir(brain_dir, conversation_id)
    first_nonempty_md: str = ""
    transcript_content: str | None = None

    if conv_dir is not None:
        for md_file in sorted(conv_dir.glob("*.md")):
            content = _read_regular_file_bounded(md_file)
            if not content:
                continue
            if not first_nonempty_md:
                first_nonempty_md = content
            if _has_term_match(content, terms):
                return _extract_snippet(content, terms)

        transcript_content = _read_transcript_safe(conv_dir)
        if transcript_content and _has_term_match(transcript_content, terms):
            return _extract_snippet(transcript_content, terms)

    if fallback_text and _has_term_match(fallback_text, terms):
        return _extract_snippet(fallback_text, terms)
    if first_nonempty_md:
        return _extract_snippet(first_nonempty_md, terms)
    if transcript_content:
        return _extract_snippet(transcript_content, terms)
    return _extract_snippet(fallback_text, terms)


def _project_matches(
    project_filter: str | None,
    resolved_project_path: Path | None,
    resolved_project_id: str | None,
    row_project: str | None,
    row_workspace_raw: str | None,
    *,
    project_id_only: bool = False,
) -> bool:
    """Verify workspace/project scoping using canonical path boundaries and normalized names."""
    if project_filter is None or not project_filter.strip():
        return True
    norm_filter = _normalize_name(project_filter)

    if row_project:
        if _normalize_name(row_project) == norm_filter:
            return True
        if resolved_project_id and _normalize_name(row_project) == _normalize_name(
            resolved_project_id
        ):
            return True

    if project_id_only:
        if resolved_project_id == "outside-of-project" and not row_project:
            return not _parse_workspace_uris(row_workspace_raw)
        if row_project:
            return False

    uris = _parse_workspace_uris(row_workspace_raw)
    for uri in uris:
        uri_path = _uri_to_path(uri)
        if uri_path is None:
            continue
        if resolved_project_path is not None and uri_path == resolved_project_path:
            return True
        if _normalize_name(uri_path.name) == norm_filter:
            return True
    return False


def _search_single_db(
    db_path: Path,
    brain_dir: Path,
    source_label: str,
    fts_query: str,
    terms: list[str],
    project: str | None,
    resolved_project_path: Path | None,
    resolved_project_id: str | None,
    project_id_only: bool,
    limit: int,
) -> list[BrainSearchHit]:
    """Search one ``conversation_summaries.db`` with FTS5 and real-schema LIKE+scan fallback."""
    if not db_path.exists() or not db_path.is_file():
        return []

    conn: sqlite3.Connection | None = None
    try:
        conn = open_readonly_summary_db(db_path)
        try:
            fts_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(conversations_fts);").fetchall()
            }
            if not fts_cols:
                raise sqlite3.OperationalError("conversations_fts missing")
            fts_sql = (
                _FTS_SELECT_WITH_ARCHIVED_SQL
                if "archived" in fts_cols
                else _FTS_SELECT_NO_ARCHIVED_SQL
            )
            rows = conn.execute(fts_sql, (fts_query, max(limit * 10, 50))).fetchall()

            best_by_id: dict[str, BrainSearchHit] = {}
            for row in rows:
                if not _project_matches(
                    project,
                    resolved_project_path,
                    resolved_project_id,
                    row["project"],
                    row["workspace"],
                    project_id_only=project_id_only,
                ):
                    continue
                conv_id = str(row["conversation_id"])
                if not _SAFE_CONV_ID_RE.fullmatch(conv_id):
                    continue
                rank = float(row["rank"]) if row["rank"] is not None else 0.0
                score = -rank
                prev = best_by_id.get(conv_id)
                if prev is not None and prev.score >= score:
                    continue
                title = str(row["title"] or conv_id)
                fallback = f"{row['user_body'] or ''} {row['agent_body'] or ''}".strip()
                raw_excerpt = _hydrate_excerpt(brain_dir, conv_id, terms, fallback)
                safe_excerpt = wrap_untrusted(redact(raw_excerpt), source_label="brain")
                best_by_id[conv_id] = BrainSearchHit(
                    ref=ConversationRef(uuid=conv_id, title=title),
                    excerpt=safe_excerpt,
                    source=source_label,
                    score=score,
                )
            ranked = sorted(best_by_id.values(), key=lambda h: h.score, reverse=True)
            return ranked[:limit]
        except sqlite3.DatabaseError:
            like_pattern = _escape_like_pattern(terms[0]) if terms else "%"
            sum_cols: set[str] = set()
            try:
                sum_cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(conversation_summaries);").fetchall()
                }
                if sum_cols:
                    like_sql = (
                        _LIKE_FALLBACK_WITH_KILLED_SQL
                        if "killed" in sum_cols
                        else _LIKE_FALLBACK_NO_KILLED_SQL
                    )
                    rows = conn.execute(
                        like_sql,
                        (like_pattern, like_pattern, like_pattern, max(limit * 5, 25)),
                    ).fetchall()
                else:
                    rows = []
            except sqlite3.DatabaseError:
                rows = []

            hits: list[BrainSearchHit] = []
            seen_ids: set[str] = set()
            for row in rows:
                conv_id = str(row["conversation_id"])
                if not _SAFE_CONV_ID_RE.fullmatch(conv_id):
                    continue
                if not _project_matches(
                    project,
                    resolved_project_path,
                    resolved_project_id,
                    row["project_id"],
                    row["workspace_uris"],
                    project_id_only=project_id_only,
                ):
                    continue
                seen_ids.add(conv_id)
                title = str(row["title"] or conv_id)
                fallback = f"{title} {row['preview'] or ''}".strip()
                raw_excerpt = _hydrate_excerpt(brain_dir, conv_id, terms, fallback)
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
                summary_meta: dict[str, tuple[str, str, str]] = {}
                if sum_cols:
                    all_sql = (
                        _ALL_TOP_SUMMARIES_WITH_KILLED_SQL
                        if "killed" in sum_cols
                        else _ALL_TOP_SUMMARIES_NO_KILLED_SQL
                    )
                    try:
                        for srow in conn.execute(all_sql).fetchall():
                            summary_meta[str(srow["conversation_id"])] = (
                                str(srow["title"] or srow["conversation_id"]),
                                str(srow["project_id"] or ""),
                                str(srow["workspace_uris"] or ""),
                            )
                    except sqlite3.DatabaseError:
                        summary_meta = {}

                has_project_filter = bool(project and project.strip())
                for child in sorted(brain_dir.iterdir()):
                    if len(hits) >= limit:
                        break
                    conv_dir = _safe_conv_dir(brain_dir, child.name)
                    if conv_dir is None:
                        continue
                    conv_id = conv_dir.name
                    if conv_id in seen_ids:
                        continue
                    meta = summary_meta.get(conv_id)
                    if has_project_filter:
                        if meta is None:
                            continue
                        if not _project_matches(
                            project,
                            resolved_project_path,
                            resolved_project_id,
                            meta[1],
                            meta[2],
                            project_id_only=project_id_only,
                        ):
                            continue
                    conv_title = meta[0] if meta is not None else conv_id
                    matched_snippet: str | None = None
                    for md_file in sorted(conv_dir.glob("*.md")):
                        content = _read_regular_file_bounded(md_file)
                        if content and _has_term_match(content, terms):
                            matched_snippet = _extract_snippet(content, terms)
                            break
                    if matched_snippet is None:
                        t_content = _read_transcript_safe(conv_dir)
                        if t_content and _has_term_match(t_content, terms):
                            matched_snippet = _extract_snippet(t_content, terms)
                    if matched_snippet is not None:
                        safe_excerpt = wrap_untrusted(redact(matched_snippet), source_label="brain")
                        hits.append(
                            BrainSearchHit(
                                ref=ConversationRef(uuid=conv_id, title=conv_title),
                                excerpt=safe_excerpt,
                                source=f"{source_label}_scan",
                                score=0.25,
                            )
                        )
                        seen_ids.add(conv_id)
            return hits[:limit]
    finally:
        if conn is not None:
            conn.close()


def search_brain(
    query: str,
    project: str | None = None,
    limit: int = 5,
    *,
    config: AppConfig | None = None,
    cli_db_path: Path | None = None,
    desktop_db_path: Path | None = None,
    cli_brain_dir: Path | None = None,
    desktop_brain_dir: Path | None = None,
    projects_dir: Path | None = None,
) -> list[BrainSearchHit]:
    """Search CLI and Desktop ``conversation_summaries.db`` and ``brain/`` artifacts."""
    if limit <= 0:
        return []
    fts_query = sanitize_fts5_query(query)
    if not fts_query:
        return []
    terms = _extract_search_terms(query)

    norm_project = project.strip() if project and project.strip() else None
    resolved_project_path: Path | None = None
    resolved_project_id: str | None = None
    project_id_only = False
    if norm_project is not None:
        active_cfg = config if config is not None else AppConfig.from_env()
        try:
            entry = resolve_project_entry(
                norm_project,
                active_cfg,
                projects_dir=projects_dir,
            )
            if entry is not None:
                resolved_project_path = entry.path
                resolved_project_id = entry.project_id
                project_id_only = entry.source in ("default_cli", "outside_of_project")
        except CatalogError:
            resolved_project_path = None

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
        for hit in _search_single_db(
            db_path,
            b_dir,
            label,
            fts_query,
            terms,
            norm_project,
            resolved_project_path,
            resolved_project_id,
            project_id_only,
            limit,
        ):
            existing = combined.get(hit.ref.uuid)
            if existing is None or hit.score > existing.score:
                combined[hit.ref.uuid] = hit

    ranked = sorted(combined.values(), key=lambda h: h.score, reverse=True)
    return ranked[:limit]
