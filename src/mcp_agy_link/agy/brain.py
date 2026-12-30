"""FTS5 search and bounded hydration across Antigravity ``brain/`` artifacts."""

from __future__ import annotations

import os
import re
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path

from mcp_agy_link.agy.catalog import (
    DEFAULT_CLI_PROJECT_ID,
    OUTSIDE_OF_PROJECT_ID,
    CatalogError,
    _parse_workspace_uris,
    _uri_to_path,
    _validate_catalog_workspace_root,
    open_readonly_summary_db,
    resolve_project_entry,
)
from mcp_agy_link.agy.locks import _has_symlink_ancestor
from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import ConversationRef, Pathway
from mcp_agy_link.security.redactor import (
    _ANSI_ESCAPE_RE,
    _scrub_unclosed_multi_escaped_json,
    _scrub_unclosed_quoted_env,
    _scrub_unclosed_quoted_json,
    _scrub_unclosed_urlencoded_json,
    has_ansi_escape,
    redact_unclosed_secrets,
)
from mcp_agy_link.security.spotlight import (
    _SPOOFED_NONCE_COMMENT_RE,
    _SPOOFED_TAG_RE,
    _neutralize_tag,
    _strip_invisibles,
    wrap_untrusted,
)

__all__ = [
    "BrainSearchHit",
    "_has_symlink_ancestor",
    "_redact_unclosed_secrets",
    "_scrub_unclosed_multi_escaped_json",
    "_scrub_unclosed_quoted_env",
    "_scrub_unclosed_quoted_json",
    "_scrub_unclosed_urlencoded_json",
    "sanitize_fts5_query",
    "search_brain",
]

_MAX_READ_BYTES = 256 * 1024  # 256 KiB per file
_MAX_EXCERPT_CHARS = 600
_MAX_TITLE_CHARS = 200
_MAX_SEARCH_LIMIT = 50
_MAX_QUERY_CHARS = 512
_MAX_QUERY_TOKENS = 20
_TOKEN_RE = re.compile(r"\S+")
_WORD_RE = re.compile(r"\w+")
_SAFE_CONV_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

_redact_unclosed_secrets = redact_unclosed_secrets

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


def _clean_query_input(raw_query: str) -> str:
    if not raw_query:
        return ""
    no_surrogates = _SURROGATE_RE.sub("", raw_query)
    return no_surrogates.replace("\x00", " ").strip()[:_MAX_QUERY_CHARS]


def sanitize_fts5_query(raw_query: str) -> str:
    """Sanitize an arbitrary user query into a safe, bounded FTS5 ``MATCH`` expression.

    Strips embedded NUL bytes (which raise ``ValueError`` in ``sqlite3.execute``), caps raw
    query length and token count, and drops standalone punctuation-only tokens.
    """
    cleaned = _clean_query_input(raw_query)
    if not cleaned:
        return ""
    tokens = [tok for tok in _TOKEN_RE.findall(cleaned) if _WORD_RE.search(tok)][:_MAX_QUERY_TOKENS]
    if not tokens:
        return ""
    quoted = ['"' + tok.replace('"', '""') + '"' for tok in tokens]
    return " ".join(quoted)


def _extract_search_terms(raw_query: str) -> list[str]:
    """Extract normalized word terms for snippet matching/centering and LIKE fallback."""
    cleaned = _clean_query_input(raw_query)
    seen: set[str] = set()
    terms: list[str] = []
    for match in _WORD_RE.finditer(cleaned):
        word = match.group(0)
        low = word.lower()
        if low not in seen:
            seen.add(low)
            terms.append(word)
            if len(terms) >= _MAX_QUERY_TOKENS:
                break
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
    """Validate ``conversation_id`` and ``brain_dir`` against CWE-22 traversal and symlinks."""
    if not _SAFE_CONV_ID_RE.fullmatch(conversation_id):
        return None
    if _has_symlink_ancestor(brain_dir):
        return None
    euid = os.geteuid()
    try:
        b_st = os.lstat(brain_dir)
    except OSError:
        return None
    if (
        stat.S_ISLNK(b_st.st_mode)
        or not stat.S_ISDIR(b_st.st_mode)
        or b_st.st_uid != euid
        or (b_st.st_mode & 0o022) != 0
    ):
        return None
    candidate = brain_dir / conversation_id
    try:
        c_st = os.lstat(candidate)
    except OSError:
        return None
    if (
        stat.S_ISLNK(c_st.st_mode)
        or not stat.S_ISDIR(c_st.st_mode)
        or c_st.st_uid != euid
        or (c_st.st_mode & 0o022) != 0
    ):
        return None
    real_brain = brain_dir.resolve()
    real_candidate = candidate.resolve()
    if real_candidate == real_brain or not _is_within(real_candidate, real_brain):
        return None
    return candidate


def _read_regular_file_bounded_ex(
    path: Path, max_bytes: int = _MAX_READ_BYTES
) -> tuple[str, bool] | None:
    """Read up to ``max_bytes`` from a regular, owned, sealed non-symlink file."""
    if _has_symlink_ancestor(path):
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o022) != 0
            or st.st_nlink != 1
        ):
            return None
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        truncated = remaining == 0 and bool(os.read(fd, 1))
        return b"".join(chunks).decode("utf-8", errors="replace"), truncated
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_regular_file_bounded(path: Path, max_bytes: int = _MAX_READ_BYTES) -> str | None:
    """Read up to ``max_bytes`` from a regular, non-symlink file."""
    res = _read_regular_file_bounded_ex(path, max_bytes=max_bytes)
    return res[0] if res is not None else None


def _has_term_match(text: str, terms: list[str]) -> bool:
    if not text:
        return False
    lower = text.lower()
    if len(terms) > 1:
        return all(term.lower() in lower for term in terms)
    return any(term.lower() in lower for term in terms)


def _redact_bounded_text(text: str, *, truncated: bool = False) -> str:
    """Redact *text* including unclosed/long/backslash/URL-encoded secrets regardless of flag."""
    _ = truncated
    return redact_unclosed_secrets(text)


def _safe_title(raw_title: str) -> str:
    """Redact secrets, strip invisibles/ANSI/control chars, and neutralize spotlight tags."""
    redacted = redact_unclosed_secrets(raw_title)
    no_ansi = _ANSI_ESCAPE_RE.sub(" ", redacted) if has_ansi_escape(redacted) else redacted
    stripped = _strip_invisibles(no_ansi)
    cleaned = _CTRL_RE.sub(" ", stripped).strip()
    neutralized = _SPOOFED_TAG_RE.sub(_neutralize_tag, cleaned)
    neutralized = _SPOOFED_NONCE_COMMENT_RE.sub("&lt;!-- nonce=", neutralized)
    return neutralized[:_MAX_TITLE_CHARS]


def _extract_snippet(
    text: str,
    terms: list[str],
    max_chars: int = _MAX_EXCERPT_CHARS,
    *,
    truncated: bool = False,
) -> str:
    """Redact full bounded text first, then extract a snippet around the first matching term."""
    redacted = _redact_bounded_text(text, truncated=truncated)
    cleaned = " ".join(redacted.split())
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


def _read_transcript_safe_ex(conv_dir: Path) -> tuple[str, bool] | None:
    """Read ``.system_generated/logs/transcript.jsonl`` rejecting intermediate symlinks."""
    sys_dir = conv_dir / ".system_generated"
    if sys_dir.is_symlink() or not sys_dir.is_dir():
        return None
    logs_dir = sys_dir / "logs"
    if logs_dir.is_symlink() or not logs_dir.is_dir():
        return None
    transcript = logs_dir / "transcript.jsonl"
    try:
        os.lstat(transcript)
    except FileNotFoundError:
        return None
    return _read_regular_file_bounded_ex(transcript)


def _read_transcript_safe(conv_dir: Path) -> str | None:
    """Read ``.system_generated/logs/transcript.jsonl`` rejecting intermediate symlinks."""
    res = _read_transcript_safe_ex(conv_dir)
    return res[0] if res is not None else None


def _hydrate_excerpt_ex(
    brain_dir: Path,
    conversation_id: str,
    terms: list[str],
    fallback_text: str,
) -> tuple[str, str]:
    """Hydrate ``(excerpt, full_bounded_redacted_text)`` matching strictly on REDACTED text."""
    conv_dir = _safe_conv_dir(brain_dir, conversation_id)
    first_nonempty_md_redacted: str | None = None
    transcript_redacted: str | None = None

    if conv_dir is not None:
        for md_file in sorted(conv_dir.glob("*.md")):
            res = _read_regular_file_bounded_ex(md_file)
            if not res or not res[0]:
                continue
            redacted_md = _redact_bounded_text(res[0], truncated=res[1])
            if first_nonempty_md_redacted is None:
                first_nonempty_md_redacted = redacted_md
            if _has_term_match(redacted_md, terms):
                return _extract_snippet(redacted_md, terms), redacted_md

        transcript_res = _read_transcript_safe_ex(conv_dir)
        if transcript_res and transcript_res[0]:
            transcript_redacted = _redact_bounded_text(
                transcript_res[0], truncated=transcript_res[1]
            )
            if _has_term_match(transcript_redacted, terms):
                return _extract_snippet(transcript_redacted, terms), transcript_redacted

    redacted_fallback = _redact_bounded_text(fallback_text)
    if redacted_fallback and _has_term_match(redacted_fallback, terms):
        return _extract_snippet(redacted_fallback, terms), redacted_fallback
    if first_nonempty_md_redacted is not None:
        return _extract_snippet(first_nonempty_md_redacted, terms), first_nonempty_md_redacted
    if transcript_redacted is not None:
        return _extract_snippet(transcript_redacted, terms), transcript_redacted
    return _extract_snippet(redacted_fallback, terms), redacted_fallback


def _hydrate_excerpt(
    brain_dir: Path,
    conversation_id: str,
    terms: list[str],
    fallback_text: str,
) -> str:
    """Hydrate an excerpt prioritizing files that actually match search terms post-redaction."""
    excerpt, _ = _hydrate_excerpt_ex(brain_dir, conversation_id, terms, fallback_text)
    return excerpt


def _uris_exclusively_equal(
    uris: tuple[str, ...],
    expected_path: Path,
    *,
    home_dir: Path | None = None,
) -> bool:
    if not uris:
        return False
    target = expected_path.resolve()
    for uri in uris:
        try:
            uri_path = _uri_to_path(uri, home_dir=home_dir)
        except ValueError:
            return False
        if uri_path is None or uri_path != target:
            return False
    return True


def _project_matches(
    project_filter: str | None,
    resolved_project_path: Path | None,
    resolved_project_id: str | None,
    row_project: str | None,
    row_workspace_raw: str | None,
    *,
    project_id_only: bool = False,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
    registered_named_paths: frozenset[Path] = frozenset(),
) -> bool:
    """Verify workspace/project scoping via exact canonical IDs (never folding '-'/'_')."""
    _ = registered_named_paths
    if project_filter is None or not project_filter.strip():
        return True
    canon_row_proj = row_project.strip().lower() if row_project and row_project.strip() else ""
    canon_res_id = (
        resolved_project_id.strip().lower()
        if resolved_project_id and resolved_project_id.strip()
        else ""
    )
    outside_id = OUTSIDE_OF_PROJECT_ID.strip().lower()
    default_cli_id = DEFAULT_CLI_PROJECT_ID.strip().lower()
    uris = _parse_workspace_uris(row_workspace_raw)

    if project_id_only:
        if canon_res_id == outside_id:
            return not uris and canon_row_proj in ("", outside_id)
        if canon_res_id != default_cli_id or canon_row_proj == outside_id:
            return False
        validated_default: Path | None = None
        if resolved_project_path is not None:
            try:
                validated_default = _validate_catalog_workspace_root(
                    resolved_project_path,
                    home_dir=home_dir,
                    state_dir=state_dir,
                    cache_dir=cache_dir,
                )
            except (ValueError, OSError):
                return False
        if uris:
            if validated_default is None or not _uris_exclusively_equal(
                uris, validated_default, home_dir=home_dir
            ):
                return False
            return canon_row_proj in ("", default_cli_id)
        if resolved_project_path is None:
            return False
        return canon_row_proj == default_cli_id

    if resolved_project_path is None or canon_row_proj == outside_id:
        return False
    allowed_row_projs = {"", default_cli_id}
    if canon_res_id:
        allowed_row_projs.add(canon_res_id)
    if uris:
        if canon_row_proj not in allowed_row_projs:
            return False
        return _uris_exclusively_equal(uris, resolved_project_path, home_dir=home_dir)

    return bool(canon_res_id and canon_row_proj == canon_res_id)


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
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
    registered_named_paths: frozenset[Path] = frozenset(),
) -> list[BrainSearchHit]:
    """Search one summary DB, failing closed when ``conversation_summaries`` is absent/empty."""
    _ = registered_named_paths
    try:
        os.lstat(db_path)
    except FileNotFoundError:
        return []

    effective_limit = min(max(1, limit), _MAX_SEARCH_LIMIT)
    conn: sqlite3.Connection | None = None
    try:
        conn = open_readonly_summary_db(db_path)
        try:
            sum_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(conversation_summaries);").fetchall()
            }
        except sqlite3.DatabaseError:
            return []
        if not sum_cols:
            return []

        all_sql = (
            _ALL_TOP_SUMMARIES_WITH_KILLED_SQL
            if "killed" in sum_cols
            else _ALL_TOP_SUMMARIES_NO_KILLED_SQL
        )
        summary_meta: dict[str, tuple[str, str, str]] = {}
        try:
            for srow in conn.execute(all_sql).fetchall():
                raw_scid = srow["conversation_id"]
                if not isinstance(raw_scid, str) or not raw_scid.strip():
                    continue
                scid = raw_scid.strip()
                summary_meta[scid.lower()] = (
                    str(srow["title"] or scid),
                    str(srow["project_id"] or ""),
                    str(srow["workspace_uris"] or ""),
                )
        except sqlite3.DatabaseError:
            return []
        if not summary_meta:
            return []
        allowed_ids = set(summary_meta.keys())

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
            has_proj = bool(project and project.strip())
            fts_limit = (
                max(effective_limit * 50, 1000) if has_proj else max(effective_limit * 10, 50)
            )
            rows = conn.execute(fts_sql, (fts_query, fts_limit)).fetchall()

            best_by_id: dict[str, BrainSearchHit] = {}
            for row in rows:
                raw_cid = row["conversation_id"]
                if not isinstance(raw_cid, str):
                    continue
                conv_id = raw_cid.strip()
                conv_key = conv_id.lower()
                meta = summary_meta.get(conv_key)
                if meta is None:
                    continue
                if not _project_matches(
                    project,
                    resolved_project_path,
                    resolved_project_id,
                    meta[1],
                    meta[2],
                    project_id_only=project_id_only,
                    home_dir=home_dir,
                    state_dir=state_dir,
                    cache_dir=cache_dir,
                ):
                    continue
                if not _SAFE_CONV_ID_RE.fullmatch(conv_id):
                    continue
                rank = float(row["rank"]) if row["rank"] is not None else 0.0
                score = -rank
                prev = best_by_id.get(conv_key)
                if prev is not None and prev.score >= score:
                    continue
                title = _safe_title(str(meta[0] or row["title"] or conv_id)) or conv_id
                fts_title_safe = _safe_title(str(row["title"] or ""))
                fallback = f"{row['user_body'] or ''} {row['agent_body'] or ''}".strip()
                redacted_fallback = _redact_bounded_text(fallback)
                redacted_meta = _redact_bounded_text(f"{meta[2]} {meta[1]}")
                raw_excerpt, full_redacted = _hydrate_excerpt_ex(
                    brain_dir, conv_id, terms, fallback
                )
                if terms and not _has_term_match(
                    f"{title} {fts_title_safe} {redacted_meta} {redacted_fallback} {full_redacted}",
                    terms,
                ):
                    continue
                safe_excerpt = wrap_untrusted(
                    _redact_bounded_text(raw_excerpt), source_label="brain"
                )
                best_by_id[conv_key] = BrainSearchHit(
                    ref=ConversationRef(uuid=conv_id, title=title),
                    excerpt=safe_excerpt,
                    source=source_label,
                    score=score,
                )
            ranked = sorted(best_by_id.values(), key=lambda h: h.score, reverse=True)
            return ranked[:effective_limit]
        except sqlite3.DatabaseError:
            has_proj = bool(project and project.strip())
            like_pattern = _escape_like_pattern(terms[0]) if terms else "%"
            like_limit = (
                max(effective_limit * 20, 200) if has_proj else max(effective_limit * 5, 25)
            )
            try:
                like_sql = (
                    _LIKE_FALLBACK_WITH_KILLED_SQL
                    if "killed" in sum_cols
                    else _LIKE_FALLBACK_NO_KILLED_SQL
                )
                rows = conn.execute(
                    like_sql,
                    (like_pattern, like_pattern, like_pattern, like_limit),
                ).fetchall()
            except sqlite3.DatabaseError:
                return []

            hits: list[BrainSearchHit] = []
            seen_ids: set[str] = set()
            for row in rows:
                conv_id = str(row["conversation_id"])
                conv_key = conv_id.lower()
                if conv_key not in allowed_ids or not _SAFE_CONV_ID_RE.fullmatch(conv_id):
                    continue
                if not _project_matches(
                    project,
                    resolved_project_path,
                    resolved_project_id,
                    row["project_id"],
                    row["workspace_uris"],
                    project_id_only=project_id_only,
                    home_dir=home_dir,
                    state_dir=state_dir,
                    cache_dir=cache_dir,
                ):
                    continue
                title = _safe_title(str(row["title"] or conv_id)) or conv_id
                redacted_preview = _redact_bounded_text(str(row["preview"] or ""))
                redacted_ws = _redact_bounded_text(str(row["workspace_uris"] or ""))
                fallback = f"{title} {redacted_preview}".strip()
                raw_excerpt, full_text = _hydrate_excerpt_ex(brain_dir, conv_id, terms, fallback)
                if terms and not _has_term_match(f"{fallback} {redacted_ws} {full_text}", terms):
                    continue
                seen_ids.add(conv_key)
                safe_excerpt = wrap_untrusted(
                    _redact_bounded_text(raw_excerpt), source_label="brain"
                )
                hits.append(
                    BrainSearchHit(
                        ref=ConversationRef(uuid=conv_id, title=title),
                        excerpt=safe_excerpt,
                        source=f"{source_label}_fallback",
                        score=0.5,
                    )
                )

            if (
                len(hits) < effective_limit
                and not _has_symlink_ancestor(brain_dir)
                and brain_dir.is_dir()
                and not brain_dir.is_symlink()
            ):
                for child in sorted(brain_dir.iterdir()):
                    if len(hits) >= effective_limit:
                        break
                    conv_dir = _safe_conv_dir(brain_dir, child.name)
                    if conv_dir is None:
                        continue
                    conv_id = conv_dir.name
                    conv_key = conv_id.lower()
                    if conv_key in seen_ids or conv_key not in summary_meta:
                        continue
                    meta = summary_meta[conv_key]
                    if has_proj and not _project_matches(
                        project,
                        resolved_project_path,
                        resolved_project_id,
                        meta[1],
                        meta[2],
                        project_id_only=project_id_only,
                        home_dir=home_dir,
                        state_dir=state_dir,
                        cache_dir=cache_dir,
                    ):
                        continue
                    conv_title = _safe_title(meta[0]) or conv_id
                    matched_snippet: str | None = None
                    for md_file in sorted(conv_dir.glob("*.md")):
                        res = _read_regular_file_bounded_ex(md_file)
                        if res and res[0]:
                            red_md = _redact_bounded_text(res[0], truncated=res[1])
                            if _has_term_match(red_md, terms):
                                matched_snippet = _extract_snippet(red_md, terms)
                                break
                    if matched_snippet is None:
                        t_res = _read_transcript_safe_ex(conv_dir)
                        if t_res and t_res[0]:
                            red_tx = _redact_bounded_text(t_res[0], truncated=t_res[1])
                            if _has_term_match(red_tx, terms):
                                matched_snippet = _extract_snippet(red_tx, terms)
                    if matched_snippet is not None:
                        safe_excerpt = wrap_untrusted(
                            _redact_bounded_text(matched_snippet), source_label="brain"
                        )
                        hits.append(
                            BrainSearchHit(
                                ref=ConversationRef(uuid=conv_id, title=conv_title),
                                excerpt=safe_excerpt,
                                source=f"{source_label}_scan",
                                score=0.25,
                            )
                        )
                        seen_ids.add(conv_key)
            return hits[:effective_limit]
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
    pathway: Pathway = "low",
) -> list[BrainSearchHit]:
    """Search CLI and Desktop ``conversation_summaries.db`` and ``brain/`` artifacts."""
    if pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway: {pathway!r}")
    if limit <= 0:
        return []
    cleaned_query = _clean_query_input(query)
    if not cleaned_query or _redact_unclosed_secrets(cleaned_query) != cleaned_query:
        return []
    effective_limit = min(limit, _MAX_SEARCH_LIMIT)
    fts_query = sanitize_fts5_query(cleaned_query)
    if not fts_query:
        return []
    terms = _extract_search_terms(cleaned_query)

    eff_home = (
        config.home_dir.expanduser()
        if (config is not None and config.home_dir is not None)
        else Path.home().expanduser()
    )

    norm_project = project.strip() if project and project.strip() else None
    resolved_project_path: Path | None = None
    resolved_project_id: str | None = None
    project_id_only = False
    eff_state_dir = config.state_dir if config is not None else None
    eff_cache_dir = config.cache_dir if config is not None else None
    if norm_project is not None:
        if config is not None:
            active_cfg = config
        else:
            state_dir = eff_home / ".local" / "state" / "mcp-agy-link"
            agy_dir = eff_home / "Antigravity"
            default_dir = agy_dir if agy_dir.is_dir() and not agy_dir.is_symlink() else eff_home
            if default_dir == eff_home:
                return []
            active_cfg = AppConfig(
                default_dir=default_dir,
                state_dir=state_dir,
                state_db_path=state_dir / "state.db",
                cache_dir=eff_home / ".cache" / "mcp-agy-link",
                home_dir=eff_home,
            )
        eff_state_dir = active_cfg.state_dir
        eff_cache_dir = active_cfg.cache_dir
        try:
            entry = resolve_project_entry(
                norm_project,
                active_cfg,
                projects_dir=projects_dir,
                pathway=pathway,
            )
            if entry is not None:
                resolved_project_path = entry.path
                resolved_project_id = entry.project_id
                project_id_only = entry.source in ("default_cli", "outside_of_project")
        except CatalogError:
            return []

    resolved_cli_db = (
        cli_db_path
        if cli_db_path is not None
        else eff_home / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )
    resolved_desktop_db = (
        desktop_db_path
        if desktop_db_path is not None
        else eff_home / ".gemini" / "antigravity" / "conversation_summaries.db"
    )
    resolved_cli_brain = (
        cli_brain_dir
        if cli_brain_dir is not None
        else eff_home / ".gemini" / "antigravity-cli" / "brain"
    )
    resolved_desktop_brain = (
        desktop_brain_dir
        if desktop_brain_dir is not None
        else eff_home / ".gemini" / "antigravity" / "brain"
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
            effective_limit,
            home_dir=eff_home,
            state_dir=eff_state_dir,
            cache_dir=eff_cache_dir,
        ):
            key = hit.ref.uuid.lower()
            existing = combined.get(key)
            if existing is None or hit.score > existing.score:
                combined[key] = hit

    ranked = sorted(combined.values(), key=lambda h: h.score, reverse=True)
    return ranked[:effective_limit]
