"""Project discovery, read-only conversation catalog, and target resolution."""

from __future__ import annotations

import difflib
import json
import os
import re
import sqlite3
import stat
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from mcp_agy_link.config import (
    AppConfig,
    no_project_dir_path,
    validate_safe_workspace_root,
)
from mcp_agy_link.models import ConversationRef, JobStatus

if TYPE_CHECKING:
    from mcp_agy_link.store.state_db import StateDB

DEFAULT_CLI_PROJECT_ID = "default-cli-project"
OUTSIDE_OF_PROJECT_ID = "outside-of-project"
_CLI_PROJECT_ALIASES: frozenset[str] = frozenset({"default cli project", "cli project"})
_OUTSIDE_PROJECT_ALIASES: frozenset[str] = frozenset(
    {"outside of project", "none", "no project", "no workspace", "unscoped"}
)

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_CANONICAL_UUID_RE = re.compile(
    r"\(UUID:\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\)\s*$",
    re.IGNORECASE,
)
_HEX_PREFIX_RE = re.compile(r"^[0-9a-f][0-9a-f-]{7,}$", re.IGNORECASE)
_SEP_RE = re.compile(r"[-_\s]+")
_MAX_PROJECT_JSON_BYTES = 256 * 1024


class CatalogError(Exception):
    """Base exception for catalog discovery and resolution errors."""


class UnknownProjectError(CatalogError):
    """Raised when a requested project name cannot be resolved."""


class AmbiguousProjectError(CatalogError):
    """Raised when a project name matches multiple candidates."""

    def __init__(self, candidates: list[str] | tuple[str, ...]) -> None:
        self.candidates: tuple[str, ...] = tuple(candidates)
        super().__init__(f"Ambiguous project name; candidates: {', '.join(self.candidates)}")


class AmbiguousConversationError(CatalogError):
    """Raised when a conversation query matches multiple candidates."""

    def __init__(self, candidates: list[str] | tuple[str, ...]) -> None:
        self.candidates: tuple[str, ...] = tuple(candidates)
        super().__init__(
            f"Ambiguous conversation query; top candidates: {', '.join(self.candidates)}"
        )


class ConversationNotFoundError(CatalogError):
    """Raised when a conversation query matches no known conversation."""


class ProjectConversationMismatchError(CatalogError):
    """Raised when an explicit project conflicts with a conversation's workspace."""


@dataclass(frozen=True, slots=True)
class ProjectEntry:
    """Discovered Antigravity project workspace."""

    project_id: str
    name: str
    path: Path
    source: str


@dataclass(frozen=True, slots=True)
class ConversationSummary:
    """Read-only summary of an Antigravity conversation."""

    conversation_id: str
    title: str
    preview: str
    last_modified_time: str
    workspace_uris: tuple[str, ...]
    project_id: str
    status: str
    active_job_status: str | None = None

    def to_ref(self) -> ConversationRef:
        """Convert this summary to a canonical ``ConversationRef``."""
        return ConversationRef(uuid=self.conversation_id, title=self.title or self.conversation_id)


@dataclass(frozen=True, slots=True)
class NewConversationTarget:
    """Resolved target for starting a new conversation."""

    workspace_root: Path
    project_name: str | None
    project_id: str | None = None


@dataclass(frozen=True, slots=True)
class ExistingConversationTarget:
    """Resolved target for continuing an existing conversation."""

    ref: ConversationRef
    workspace_root: Path
    workspace_uris: tuple[str, ...]
    project_id: str = ""


def _normalize_name(raw: str) -> str:
    return _SEP_RE.sub(" ", raw.strip().lower()).strip()


def _uri_to_path(uri: str) -> Path | None:
    if not uri:
        return None
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme:
        if parsed.scheme.lower() != "file":
            return None
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            return None
        decoded = urllib.parse.unquote(parsed.path)
        return Path(decoded).expanduser().resolve() if decoded else None
    return Path(uri).expanduser().resolve()


def _read_json_nofollow(path: Path) -> dict[str, object] | None:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_PROJECT_JSON_BYTES:
            os.close(fd)
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            raw = handle.read(_MAX_PROJECT_JSON_BYTES + 1)
        if len(raw.encode("utf-8")) > _MAX_PROJECT_JSON_BYTES:
            return None
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _extract_folder_uris(data: dict[str, object]) -> list[str]:
    proj_res = data.get("projectResources")
    if not isinstance(proj_res, dict):
        return []
    resources = proj_res.get("resources")
    if not isinstance(resources, list):
        return []
    uris: list[str] = []
    for res in resources:
        if not isinstance(res, dict):
            continue
        direct = res.get("folderUri")
        if isinstance(direct, str) and direct.strip():
            uris.append(direct.strip())
        git_folder = res.get("gitFolder")
        if isinstance(git_folder, dict):
            nested = git_folder.get("folderUri")
            if isinstance(nested, str) and nested.strip():
                uris.append(nested.strip())
    return uris


def discover_projects(
    projects_dir: Path,
    default_dir: Path | None = None,
) -> list[ProjectEntry]:
    """Discover projects from ``~/.gemini/config/projects/*.json`` and ``active-projects/*``."""
    entries: list[ProjectEntry] = []
    seen_paths: set[Path] = set()

    if projects_dir.is_dir():
        for json_path in sorted(projects_dir.glob("*.json")):
            data = _read_json_nofollow(json_path)
            if data is None:
                continue
            uris = _extract_folder_uris(data)
            if not uris:
                continue
            resolved: Path | None = None
            for uri in uris:
                cand = _uri_to_path(uri)
                if cand is not None:
                    try:
                        resolved = validate_safe_workspace_root(cand)
                        break
                    except ValueError:
                        continue
            if resolved is None or resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_name = data.get("name")
            name = (
                raw_name.strip()
                if isinstance(raw_name, str) and raw_name.strip()
                else resolved.name
            )
            entries.append(
                ProjectEntry(
                    project_id=json_path.stem,
                    name=name,
                    path=resolved,
                    source="projects_json",
                )
            )

    if default_dir is not None:
        active_dir = default_dir / "active-projects"
        if active_dir.is_dir():
            for child in sorted(active_dir.iterdir()):
                if child.is_symlink() or not child.is_dir():
                    continue
                try:
                    resolved = validate_safe_workspace_root(child)
                except ValueError:
                    continue
                if resolved in seen_paths:
                    continue
                seen_paths.add(resolved)
                entries.append(
                    ProjectEntry(
                        project_id=child.name,
                        name=child.name,
                        path=resolved,
                        source="active_projects",
                    )
                )

    return entries


def resolve_project_for_workspace(
    workspace_root: Path,
    projects_dir: Path | None = None,
) -> ProjectEntry | None:
    """Return the registered ``projects_json`` ProjectEntry matching *workspace_root*, if any."""
    target_dir = (
        projects_dir
        if projects_dir is not None
        else Path.home() / ".gemini" / "config" / "projects"
    )
    resolved_ws = workspace_root.expanduser().resolve()
    for entry in discover_projects(target_dir):
        if entry.source == "projects_json" and entry.path == resolved_ws:
            return entry
    return None


def resolve_project_entry(
    project: str | None,
    config: AppConfig,
    projects_dir: Path | None = None,
) -> ProjectEntry | None:
    """Resolve an optional *project* name/ID to a ``ProjectEntry`` (including ``CLI Project``)."""
    if project is None or not project.strip():
        return resolve_project_for_workspace(config.default_dir, projects_dir=projects_dir)

    norm_query = _normalize_name(project)
    if norm_query in _OUTSIDE_PROJECT_ALIASES:
        return ProjectEntry(
            project_id=OUTSIDE_OF_PROJECT_ID,
            name="Outside of Project",
            path=no_project_dir_path(config, pathway="low"),
            source="outside_of_project",
        )
    if norm_query in _CLI_PROJECT_ALIASES:
        return ProjectEntry(
            project_id=DEFAULT_CLI_PROJECT_ID,
            name="CLI Project",
            path=config.default_dir,
            source="default_cli",
        )

    target_dir = (
        projects_dir
        if projects_dir is not None
        else Path.home() / ".gemini" / "config" / "projects"
    )
    projects = discover_projects(target_dir, default_dir=config.default_dir)
    if not projects:
        raise UnknownProjectError(f"Unknown project: {project!r}")

    exact_matches = [
        p
        for p in projects
        if _normalize_name(p.name) == norm_query or _normalize_name(p.project_id) == norm_query
    ]
    if len(exact_matches) == 1:
        return exact_matches[0]
    if len(exact_matches) > 1:
        raise AmbiguousProjectError([p.name for p in exact_matches])

    norm_to_entries: dict[str, list[ProjectEntry]] = {}
    for entry in projects:
        key = _normalize_name(entry.name)
        norm_to_entries.setdefault(key, []).append(entry)

    close_keys = difflib.get_close_matches(
        norm_query,
        list(norm_to_entries.keys()),
        n=5,
        cutoff=0.82,
    )
    if not close_keys:
        raise UnknownProjectError(f"Unknown project: {project!r}")

    matched_entries: list[ProjectEntry] = []
    for key in close_keys:
        matched_entries.extend(norm_to_entries[key])

    if len(matched_entries) == 1:
        return matched_entries[0]
    raise AmbiguousProjectError([p.name for p in matched_entries])


def resolve_workspace(
    project: str | None,
    config: AppConfig,
    projects_dir: Path | None = None,
) -> Path:
    """Resolve an optional project name to a workspace ``Path``."""
    if project is None or not project.strip():
        return config.default_dir
    entry = resolve_project_entry(project, config, projects_dir=projects_dir)
    return entry.path if entry is not None else config.default_dir


def open_readonly_summary_db(db_path: Path) -> sqlite3.Connection:
    """Open ``conversation_summaries.db`` strictly read-only without ``immutable=1``."""
    st = os.lstat(db_path)
    if stat.S_ISLNK(st.st_mode):
        raise OSError(f"Refusing to open symlinked summary DB: {db_path}")

    uri = f"file:{urllib.parse.quote(str(db_path))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 3000;")
        conn.execute("PRAGMA query_only = ON;")
        conn.execute("PRAGMA trusted_schema = OFF;")
    except Exception:
        conn.close()
        raise
    return conn


def _parse_workspace_uris(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, str):
        return ()
    text = raw.strip()
    if not text:
        return ()
    if text.startswith("["):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, list):
                return tuple(str(item).strip() for item in loaded if str(item).strip())
        except json.JSONDecodeError:
            pass
    return tuple(part.strip() for part in text.split(",") if part.strip())


def _workspace_matches(workspace_uris: tuple[str, ...], workspace_root: Path) -> bool:
    if not workspace_uris:
        return False
    target = workspace_root.resolve()
    for uri in workspace_uris:
        uri_path = _uri_to_path(uri)
        if uri_path is not None and uri_path == target:
            return True
    return False


_SELECT_SUMMARIES_WITH_KILLED_SQL = """
    SELECT conversation_id, title, preview, last_modified_time,
           workspace_uris, project_id, status
      FROM conversation_summaries
     WHERE COALESCE(parent_conversation_id, '') = ''
       AND COALESCE(nesting_depth, 0) = 0
       AND COALESCE(killed, 0) = 0
"""

_SELECT_SUMMARIES_NO_KILLED_SQL = """
    SELECT conversation_id, title, preview, last_modified_time,
           workspace_uris, project_id, status
      FROM conversation_summaries
     WHERE COALESCE(parent_conversation_id, '') = ''
       AND COALESCE(nesting_depth, 0) = 0
"""


def _query_db_conversations(db_path: Path) -> list[ConversationSummary]:
    if not db_path.exists():
        return []
    conn = open_readonly_summary_db(db_path)
    try:
        cols = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(conversation_summaries);").fetchall()
        }
        sql = (
            _SELECT_SUMMARIES_WITH_KILLED_SQL
            if "killed" in cols
            else _SELECT_SUMMARIES_NO_KILLED_SQL
        )
        rows = conn.execute(sql).fetchall()
    finally:
        conn.close()

    results: list[ConversationSummary] = []
    for row in rows:
        results.append(
            ConversationSummary(
                conversation_id=str(row["conversation_id"]),
                title=str(row["title"] or ""),
                preview=str(row["preview"] or ""),
                last_modified_time=str(row["last_modified_time"] or ""),
                workspace_uris=_parse_workspace_uris(row["workspace_uris"]),
                project_id=str(row["project_id"] or ""),
                status=str(row["status"] or ""),
            )
        )
    return results


def _conversation_matches_project(
    conv: ConversationSummary,
    project_entry: ProjectEntry | None,
    workspace_filter: Path | None,
) -> bool:
    if project_entry is not None:
        if project_entry.source == "outside_of_project":
            return conv.project_id == OUTSIDE_OF_PROJECT_ID or (
                not conv.project_id and not conv.workspace_uris
            )
        if project_entry.source == "default_cli":
            if conv.project_id == project_entry.project_id:
                return True
            return not conv.project_id and _workspace_matches(
                conv.workspace_uris, project_entry.path
            )
        if project_entry.source == "projects_json":
            return conv.project_id == project_entry.project_id or _workspace_matches(
                conv.workspace_uris, project_entry.path
            )
    if workspace_filter is not None:
        return _workspace_matches(conv.workspace_uris, workspace_filter)
    return True


def list_conversations(
    config: AppConfig,
    *,
    project: str | None = None,
    limit: int = 10,
    cli_db_path: Path | None = None,
    desktop_db_path: Path | None = None,
    state_db: StateDB | None = None,
    projects_dir: Path | None = None,
) -> list[ConversationSummary]:
    """List top-level, non-killed conversations across CLI and optional Desktop DBs."""
    cli_path = (
        cli_db_path
        if cli_db_path is not None
        else Path.home() / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )
    desktop_path = (
        desktop_db_path
        if desktop_db_path is not None
        else Path.home() / ".gemini" / "antigravity" / "conversation_summaries.db"
    )

    project_entry: ProjectEntry | None = None
    workspace_filter: Path | None = None
    if project is not None and project.strip():
        project_entry = resolve_project_entry(project, config, projects_dir=projects_dir)
        workspace_filter = project_entry.path if project_entry is not None else config.default_dir

    by_id: dict[str, ConversationSummary] = {}
    for db_path in (cli_path, desktop_path):
        for item in _query_db_conversations(db_path):
            existing = by_id.get(item.conversation_id)
            if existing is None or item.last_modified_time > existing.last_modified_time:
                by_id[item.conversation_id] = item

    active_uuids: set[str] = set()
    if state_db is not None:
        telemetry = state_db.get_runner_telemetry()
        active_uuids = {ref.uuid for ref in telemetry.active_turns}

    items = list(by_id.values())
    if project_entry is not None or workspace_filter is not None:
        items = [
            c for c in items if _conversation_matches_project(c, project_entry, workspace_filter)
        ]

    if active_uuids:
        items = [
            ConversationSummary(
                conversation_id=c.conversation_id,
                title=c.title,
                preview=c.preview,
                last_modified_time=c.last_modified_time,
                workspace_uris=c.workspace_uris,
                project_id=c.project_id,
                status=c.status,
                active_job_status=(
                    JobStatus.RUNNING.value
                    if c.conversation_id in active_uuids
                    else c.active_job_status
                ),
            )
            for c in items
        ]

    items.sort(key=lambda c: c.last_modified_time, reverse=True)
    return items[: max(0, limit)]


def _extract_uuid_query(query: str) -> str | None:
    stripped = query.strip()
    if _UUID_RE.match(stripped):
        return stripped.lower()
    canonical = _CANONICAL_UUID_RE.search(stripped)
    if canonical:
        return canonical.group(1).lower()
    return None


def _to_existing_target(
    summary: ConversationSummary,
    fallback_workspace: Path,
    *,
    config: AppConfig | None = None,
) -> ExistingConversationTarget:
    is_outside = summary.project_id == OUTSIDE_OF_PROJECT_ID or (
        not summary.project_id and not summary.workspace_uris
    )
    if is_outside and config is not None:
        return ExistingConversationTarget(
            ref=summary.to_ref(),
            workspace_root=no_project_dir_path(config, pathway="low"),
            workspace_uris=(),
            project_id=OUTSIDE_OF_PROJECT_ID,
        )
    workspace_root = fallback_workspace
    if summary.workspace_uris:
        parsed = _uri_to_path(summary.workspace_uris[0])
        if parsed is not None:
            try:
                workspace_root = validate_safe_workspace_root(
                    parsed,
                    state_dir=config.state_dir if config is not None else None,
                )
            except ValueError:
                workspace_root = fallback_workspace
    return ExistingConversationTarget(
        ref=summary.to_ref(),
        workspace_root=workspace_root,
        workspace_uris=summary.workspace_uris,
        project_id=summary.project_id,
    )


def resolve_conversation(
    query: str | None,
    config: AppConfig,
    *,
    project: str | None = None,
    default_to_new: bool = False,
    cli_db_path: Path | None = None,
    desktop_db_path: Path | None = None,
    state_db: StateDB | None = None,
    projects_dir: Path | None = None,
) -> NewConversationTarget | ExistingConversationTarget:
    """Resolve a conversation query to a New or Existing conversation target.

    When ``project`` is ``None``, ``"latest"`` and non-scoped queries search across all
    discovered conversations; when ``project`` is provided, results are scoped to that workspace.
    """
    stripped = query.strip() if query is not None else ""
    if default_to_new and (stripped == "" or stripped.lower() == "new"):
        norm_project = project.strip() if project and project.strip() else None
        entry = resolve_project_entry(norm_project, config, projects_dir=projects_dir)
        workspace = (
            entry.path if (norm_project is not None and entry is not None) else config.default_dir
        )
        resolved_project_id = (
            entry.project_id
            if entry is not None
            and entry.source in ("projects_json", "outside_of_project", "default_cli")
            else DEFAULT_CLI_PROJECT_ID
        )
        return NewConversationTarget(
            workspace_root=workspace,
            project_name=entry.name if entry is not None else norm_project,
            project_id=resolved_project_id,
        )

    if not stripped:
        raise ConversationNotFoundError("Conversation query is empty.")

    explicit_entry: ProjectEntry | None = None
    explicit_workspace: Path | None = None
    if project is not None and project.strip():
        explicit_entry = resolve_project_entry(project, config, projects_dir=projects_dir)
        explicit_workspace = (
            explicit_entry.path if explicit_entry is not None else config.default_dir
        )

    all_convs = list_conversations(
        config,
        project=None,
        limit=10_000,
        cli_db_path=cli_db_path,
        desktop_db_path=desktop_db_path,
        state_db=state_db,
        projects_dir=projects_dir,
    )

    scoped_convs = (
        [
            c
            for c in all_convs
            if _conversation_matches_project(c, explicit_entry, explicit_workspace)
        ]
        if (explicit_entry is not None or explicit_workspace is not None)
        else all_convs
    )

    if stripped.lower() == "latest":
        if not scoped_convs:
            raise ConversationNotFoundError("No conversations found.")
        return _to_existing_target(
            scoped_convs[0], explicit_workspace or config.default_dir, config=config
        )

    exact_uuid = _extract_uuid_query(stripped)
    if exact_uuid is not None:
        matches = [c for c in all_convs if c.conversation_id.lower() == exact_uuid]
        if not matches:
            raise ConversationNotFoundError(f"Conversation not found: {exact_uuid}")
        chosen = matches[0]
        if (
            explicit_entry is not None or explicit_workspace is not None
        ) and not _conversation_matches_project(chosen, explicit_entry, explicit_workspace):
            raise ProjectConversationMismatchError(
                f"Conversation {chosen.conversation_id} does not belong to project {project!r}."
            )
        return _to_existing_target(chosen, explicit_workspace or config.default_dir, config=config)

    if _HEX_PREFIX_RE.match(stripped):
        prefix = stripped.lower()
        matches = [c for c in scoped_convs if c.conversation_id.lower().startswith(prefix)]
        if len(matches) == 1:
            return _to_existing_target(
                matches[0], explicit_workspace or config.default_dir, config=config
            )
        if len(matches) > 1:
            raise AmbiguousConversationError([c.to_ref().format_canonical() for c in matches[:3]])

    lowered = stripped.lower()
    exact_title_matches = [c for c in scoped_convs if c.title.strip().lower() == lowered]
    if len(exact_title_matches) == 1:
        return _to_existing_target(
            exact_title_matches[0], explicit_workspace or config.default_dir, config=config
        )
    if len(exact_title_matches) > 1:
        raise AmbiguousConversationError(
            [c.to_ref().format_canonical() for c in exact_title_matches[:3]]
        )

    substring_matches = [c for c in scoped_convs if lowered in c.title.lower()]
    if len(substring_matches) == 1:
        return _to_existing_target(
            substring_matches[0], explicit_workspace or config.default_dir, config=config
        )
    if len(substring_matches) > 1:
        raise AmbiguousConversationError(
            [c.to_ref().format_canonical() for c in substring_matches[:3]]
        )

    tokens = [tok for tok in lowered.split() if tok]
    token_matches = [c for c in scoped_convs if all(tok in c.title.lower() for tok in tokens)]
    if len(token_matches) == 1:
        return _to_existing_target(
            token_matches[0], explicit_workspace or config.default_dir, config=config
        )
    if len(token_matches) > 1:
        raise AmbiguousConversationError([c.to_ref().format_canonical() for c in token_matches[:3]])

    raise ConversationNotFoundError(f"Conversation not found for query: {query!r}")
