"""Project discovery, read-only conversation catalog, and target resolution."""

from __future__ import annotations

import contextlib
import difflib
import json
import os
import re
import sqlite3
import stat
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from mcp_agy_link.agy.locks import _has_symlink_ancestor, _verify_trusted_ancestor_chain
from mcp_agy_link.config import (
    AppConfig,
    WorkspaceNotFoundError,
    no_project_dir_path,
    validate_safe_workspace_root,
)
from mcp_agy_link.models import ConversationRef, JobStatus, Pathway
from mcp_agy_link.security.redactor import (
    _ANSI_ESCAPE_RE,
    has_ansi_escape,
    redact_unclosed_secrets,
)
from mcp_agy_link.security.spotlight import (
    _SPOOFED_NONCE_COMMENT_RE,
    _SPOOFED_TAG_RE,
    _neutralize_tag,
    _strip_invisibles,
)

if TYPE_CHECKING:
    from mcp_agy_link.store.state_db import StateDB

DEFAULT_CLI_PROJECT_ID = "default-cli-project"
OUTSIDE_OF_PROJECT_ID = "outside-of-project"
_RESERVED_PROJECT_IDS: frozenset[str] = frozenset(
    {DEFAULT_CLI_PROJECT_ID, OUTSIDE_OF_PROJECT_ID, ".", ".."}
)
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CLI_PROJECT_ALIASES: frozenset[str] = frozenset({"default cli project", "cli project"})
_OUTSIDE_PROJECT_ALIASES: frozenset[str] = frozenset(
    {"outside of project", "none", "no project", "no workspace", "unscoped"}
)
_FORBIDDEN_SYSTEM_SUBTREE_ROOTS: tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/root",
    "/boot",
    "/sbin",
    "/usr",
    "/bin",
    "/lib",
    "/lib64",
    "/var/log",
    "/opt",
)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIGIT_RE = re.compile(r"\d+")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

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
_MAX_CATALOG_TITLE_CHARS = 200
_MAX_CATALOG_PREVIEW_CHARS = 1024


def _sanitize_catalog_text(raw: str, *, max_len: int = _MAX_CATALOG_TITLE_CHARS) -> str:
    """Redact secrets, strip invisibles/ANSI/control chars, and neutralize spotlight tags."""
    if not raw:
        return ""
    redacted = redact_unclosed_secrets(raw)
    no_ansi = _ANSI_ESCAPE_RE.sub(" ", redacted) if has_ansi_escape(redacted) else redacted
    no_invis = _strip_invisibles(no_ansi)
    cleaned = _CTRL_RE.sub(" ", no_invis).strip()
    neutralized = _SPOOFED_TAG_RE.sub(_neutralize_tag, cleaned)
    return _SPOOFED_NONCE_COMMENT_RE.sub("&lt;!-- nonce=", neutralized)[:max_len]


def _effective_home(home_dir: Path | None) -> Path:
    return (home_dir if home_dir is not None else Path.home()).expanduser()


class CatalogError(Exception):
    """Base exception for catalog discovery and resolution errors."""


class UnknownProjectError(CatalogError):
    """Raised when a requested project name cannot be resolved."""

    def __init__(self, message: str, *, suggestions: Sequence[str] = ()) -> None:
        self.suggestions: tuple[str, ...] = tuple(
            _sanitize_catalog_text(s, max_len=128) for s in suggestions
        )
        super().__init__(_sanitize_catalog_text(message, max_len=512))


class AmbiguousProjectError(CatalogError):
    """Raised when a project name matches multiple candidates."""

    def __init__(self, candidates: list[str] | tuple[str, ...]) -> None:
        self.candidates: tuple[str, ...] = tuple(
            _sanitize_catalog_text(c, max_len=128) for c in candidates
        )
        super().__init__(f"Ambiguous project name; candidates: {', '.join(self.candidates)}")


class AmbiguousConversationError(CatalogError):
    """Raised when a conversation query matches multiple candidates."""

    def __init__(self, candidates: list[str] | tuple[str, ...]) -> None:
        self.candidates: tuple[str, ...] = tuple(
            _sanitize_catalog_text(c, max_len=256) for c in candidates
        )
        super().__init__(
            f"Ambiguous conversation query; top candidates: {', '.join(self.candidates)}"
        )


class ConversationNotFoundError(CatalogError):
    """Raised when a conversation query matches no known conversation."""

    def __init__(self, message: str) -> None:
        super().__init__(_sanitize_catalog_text(message, max_len=512))


class ProjectConversationMismatchError(CatalogError):
    """Raised when an explicit project conflicts with a conversation's workspace."""

    def __init__(self, message: str) -> None:
        super().__init__(_sanitize_catalog_text(message, max_len=512))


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

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "conversation_id",
            _sanitize_catalog_text(self.conversation_id, max_len=128),
        )
        object.__setattr__(
            self,
            "title",
            _sanitize_catalog_text(self.title, max_len=_MAX_CATALOG_TITLE_CHARS),
        )
        object.__setattr__(
            self,
            "preview",
            _sanitize_catalog_text(self.preview, max_len=_MAX_CATALOG_PREVIEW_CHARS),
        )
        object.__setattr__(
            self,
            "last_modified_time",
            _sanitize_catalog_text(self.last_modified_time, max_len=64),
        )
        object.__setattr__(
            self,
            "workspace_uris",
            tuple(
                cleaned
                for u in self.workspace_uris
                if (cleaned := _sanitize_catalog_text(u, max_len=1024))
            ),
        )
        object.__setattr__(
            self,
            "project_id",
            _sanitize_catalog_text(self.project_id, max_len=128),
        )
        object.__setattr__(
            self,
            "status",
            _sanitize_catalog_text(self.status, max_len=64),
        )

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


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _validate_catalog_workspace_root(
    candidate: Path,
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
    require_exists: bool = True,
) -> Path:
    """Validate *candidate* against ``validate_safe_workspace_root`` plus OS subtrees & keyrings."""
    resolved = validate_safe_workspace_root(
        candidate,
        home_dir=home_dir,
        state_dir=state_dir,
        cache_dir=cache_dir,
        require_exists=False,
    )
    if cache_dir is not None:
        for protected_cache in (cache_dir, cache_dir.parent / "tmp"):
            real_cache = Path(os.path.realpath(protected_cache))
            if _is_within(resolved, real_cache) or _is_within(real_cache, resolved):
                raise ValueError(
                    f"Workspace root overlaps cache/tmp directory ({real_cache}): {resolved}"
                )
    for raw_root in _FORBIDDEN_SYSTEM_SUBTREE_ROOTS:
        p_root = Path(raw_root)
        if p_root.exists():
            real_sys = p_root.resolve()
            if resolved == real_sys or _is_within(resolved, real_sys):
                raise ValueError(
                    f"Workspace root cannot be inside protected OS root ({real_sys}): {resolved}"
                )
    real_home = _effective_home(home_dir).resolve()
    keyrings = Path(os.path.realpath(real_home / ".local" / "share" / "keyrings"))
    if _is_within(resolved, keyrings) or _is_within(keyrings, resolved):
        raise ValueError(
            f"Workspace root overlaps protected keyring vault ({keyrings}): {resolved}"
        )
    if require_exists:
        try:
            st = os.stat(resolved)
        except FileNotFoundError as exc:
            raise WorkspaceNotFoundError(f"Workspace root does not exist: {resolved}") from exc
        except OSError as exc:
            raise ValueError(f"Cannot access workspace root {resolved}: {exc}") from exc
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Workspace root is not a directory: {resolved}")
    return resolved


def _parse_iso_timestamp(raw: str) -> datetime:
    """Parse ISO-8601 timestamps (with 'T' or space separator) into UTC-aware datetime."""
    text = raw.strip()
    if not text:
        return datetime.min.replace(tzinfo=UTC)
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _normalize_name(raw: str) -> str:
    return _SEP_RE.sub(" ", raw.strip().lower()).strip()


def _expand_tilde_safe(raw: str, *, home_dir: Path | None = None) -> Path:
    if raw.startswith("~") and raw != "~" and not raw.startswith("~/"):
        raise ValueError(f"Unsupported ~user expansion in workspace URI: {raw!r}")
    if home_dir is not None and (raw == "~" or raw.startswith("~/")):
        base_home = home_dir.expanduser()
        target = base_home if raw == "~" else base_home / raw[2:]
    else:
        target = Path(raw).expanduser()
    if ".." in target.parts:
        raise ValueError(f"Traversal '..' segment not allowed in workspace URI: {raw!r}")
    return target.resolve()


def _uri_to_path(uri: str, *, home_dir: Path | None = None) -> Path | None:
    if not uri or "\x00" in uri:
        return None
    stripped = uri.strip()
    if not stripped:
        return None
    parsed = urllib.parse.urlparse(stripped)
    if parsed.scheme:
        if parsed.scheme.lower() != "file":
            return None
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            return None
        decoded = urllib.parse.unquote(parsed.path)
        if not decoded or "\x00" in decoded:
            return None
        if not (decoded.startswith("/") or decoded == "~" or decoded.startswith("~/")):
            return None
        return _expand_tilde_safe(decoded, home_dir=home_dir)
    if not (stripped.startswith("/") or stripped == "~" or stripped.startswith("~/")):
        return None
    return _expand_tilde_safe(stripped, home_dir=home_dir)


def _read_json_nofollow(
    path: Path,
    *,
    dir_fd: int | None = None,
) -> dict[str, object] | None:
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    target: Path | str = path.name if dir_fd is not None else path
    try:
        fd = os.open(target, flags, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o022) != 0
            or st.st_nlink != 1
            or st.st_size > _MAX_PROJECT_JSON_BYTES
        ):
            return None
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_PROJECT_JSON_BYTES:
            chunk = os.read(fd, _MAX_PROJECT_JSON_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_PROJECT_JSON_BYTES:
            return None
        raw = b"".join(chunks).decode("utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    finally:
        os.close(fd)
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


def _open_trusted_dir_fd(dir_path: Path, euid: int) -> int | None:
    if _has_symlink_ancestor(dir_path):
        return None
    try:
        _verify_trusted_ancestor_chain(dir_path, expected_uid=euid, require_strict_leaf=True)
        dir_fd = os.open(dir_path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != euid or (st.st_mode & 0o022) != 0:
            os.close(dir_fd)
            return None
    except OSError:
        os.close(dir_fd)
        return None
    return dir_fd


def discover_projects(
    projects_dir: Path,
    default_dir: Path | None = None,
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
) -> list[ProjectEntry]:
    """Discover projects from ``~/.gemini/config/projects/*.json`` and ``active-projects/*``."""
    entries: list[ProjectEntry] = []
    seen_paths: set[Path] = set()
    euid = os.geteuid()

    proj_fd = _open_trusted_dir_fd(projects_dir, euid)
    if proj_fd is not None:
        try:
            with os.scandir(proj_fd) as it:
                json_names = sorted(e.name for e in it if e.name.endswith(".json"))
            for fname in json_names:
                stem = fname[:-5]
                if stem.lower() in _RESERVED_PROJECT_IDS or not _SAFE_PROJECT_ID_RE.fullmatch(stem):
                    continue
                data = _read_json_nofollow(Path(fname), dir_fd=proj_fd)
                if data is None:
                    continue
                uris = _extract_folder_uris(data)
                if not uris:
                    continue
                resolved: Path | None = None
                for uri in uris:
                    try:
                        cand = _uri_to_path(uri, home_dir=home_dir)
                    except ValueError:
                        continue
                    if cand is not None:
                        try:
                            resolved = _validate_catalog_workspace_root(
                                cand,
                                home_dir=home_dir,
                                state_dir=state_dir,
                                cache_dir=cache_dir,
                            )
                            break
                        except ValueError:
                            continue
                if resolved is None or resolved in seen_paths:
                    continue
                seen_paths.add(resolved)
                raw_name = data.get("name")
                raw_name_str = (
                    raw_name.strip()
                    if isinstance(raw_name, str) and raw_name.strip()
                    else resolved.name
                )
                name = _sanitize_catalog_text(raw_name_str, max_len=128) or resolved.name
                entries.append(
                    ProjectEntry(
                        project_id=stem,
                        name=name,
                        path=resolved,
                        source="projects_json",
                    )
                )
        finally:
            os.close(proj_fd)

    if default_dir is not None:
        active_dir = default_dir / "active-projects"
        act_fd = _open_trusted_dir_fd(active_dir, euid)
        if act_fd is not None:
            try:
                with os.scandir(act_fd) as it:
                    child_names = sorted(e.name for e in it)
                for cname in child_names:
                    if cname.lower() in _RESERVED_PROJECT_IDS or not _SAFE_PROJECT_ID_RE.fullmatch(
                        cname
                    ):
                        continue
                    try:
                        child_st = os.lstat(cname, dir_fd=act_fd)
                    except OSError:
                        continue
                    if (
                        stat.S_ISLNK(child_st.st_mode)
                        or not stat.S_ISDIR(child_st.st_mode)
                        or child_st.st_uid != euid
                        or (child_st.st_mode & 0o022) != 0
                    ):
                        continue
                    child_path = active_dir / cname
                    try:
                        resolved = _validate_catalog_workspace_root(
                            child_path,
                            home_dir=home_dir,
                            state_dir=state_dir,
                            cache_dir=cache_dir,
                        )
                    except ValueError:
                        continue
                    if resolved in seen_paths:
                        continue
                    seen_paths.add(resolved)
                    entries.append(
                        ProjectEntry(
                            project_id=cname,
                            name=_sanitize_catalog_text(cname, max_len=128) or cname,
                            path=resolved,
                            source="active_projects",
                        )
                    )
            finally:
                os.close(act_fd)

    return entries


def resolve_project_for_workspace(
    workspace_root: Path,
    projects_dir: Path | None = None,
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
) -> ProjectEntry | None:
    """Return the registered ``projects_json`` ProjectEntry matching *workspace_root*, if any."""
    target_dir = (
        projects_dir
        if projects_dir is not None
        else _effective_home(home_dir) / ".gemini" / "config" / "projects"
    )
    resolved_ws = workspace_root.expanduser().resolve()
    for entry in discover_projects(
        target_dir,
        home_dir=home_dir,
        state_dir=state_dir,
        cache_dir=cache_dir,
    ):
        if entry.source == "projects_json" and entry.path == resolved_ws:
            return entry
    return None


def resolve_project_entry(
    project: str | None,
    config: AppConfig,
    projects_dir: Path | None = None,
    *,
    pathway: Pathway = "low",
) -> ProjectEntry | None:
    """Resolve an optional *project* name/ID to a ``ProjectEntry`` (including ``CLI Project``)."""
    if pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway: {pathway!r}")
    if project is None or not project.strip():
        return resolve_project_for_workspace(
            config.default_dir,
            projects_dir=projects_dir,
            home_dir=config.home_dir,
            state_dir=config.state_dir,
            cache_dir=config.cache_dir,
        )

    norm_query = _normalize_name(project)
    if norm_query in _OUTSIDE_PROJECT_ALIASES:
        return ProjectEntry(
            project_id=OUTSIDE_OF_PROJECT_ID,
            name="Outside of Project",
            path=no_project_dir_path(config, pathway=pathway),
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
        else _effective_home(config.home_dir) / ".gemini" / "config" / "projects"
    )
    projects = discover_projects(
        target_dir,
        default_dir=config.default_dir,
        home_dir=config.home_dir,
        state_dir=config.state_dir,
        cache_dir=config.cache_dir,
    )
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

    query_digits = _DIGIT_RE.findall(norm_query)
    eligible_keys = [k for k in norm_to_entries if _DIGIT_RE.findall(k) == query_digits]
    close_keys = difflib.get_close_matches(
        norm_query,
        eligible_keys,
        n=5,
        cutoff=0.82,
    )
    suggestions: list[str] = []
    for key in close_keys:
        suggestions.extend(p.name for p in norm_to_entries[key])
    if suggestions:
        raise UnknownProjectError(
            f"Unknown project: {project!r}. Did you mean: {', '.join(suggestions)}?",
            suggestions=suggestions,
        )
    raise UnknownProjectError(f"Unknown project: {project!r}")


def resolve_workspace(
    project: str | None,
    config: AppConfig,
    projects_dir: Path | None = None,
    *,
    pathway: Pathway = "low",
) -> Path:
    """Resolve an optional project name to a workspace ``Path``."""
    if pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway: {pathway!r}")
    if project is None or not project.strip():
        return config.default_dir
    entry = resolve_project_entry(project, config, projects_dir=projects_dir, pathway=pathway)
    return entry.path if entry is not None else config.default_dir


def _validate_ro_sidecar_stat(
    sc_st: os.stat_result,
    sc_path: Path,
    euid: int,
) -> tuple[int, int]:
    if stat.S_ISLNK(sc_st.st_mode) or not stat.S_ISREG(sc_st.st_mode):
        raise OSError(f"Refusing unsafe summary DB sidecar: {sc_path}")
    if sc_st.st_uid != euid:
        raise OSError(f"Summary DB sidecar owned by uid={sc_st.st_uid}, expected {euid}")
    if (sc_st.st_mode & 0o022) != 0:
        raise OSError(f"Summary DB sidecar is group- or world-writable: {sc_path}")
    if sc_st.st_nlink != 1:
        raise OSError(f"Refusing hardlinked summary DB sidecar: {sc_path}")
    return (sc_st.st_dev, sc_st.st_ino)


def open_readonly_summary_db(db_path: Path) -> sqlite3.Connection:
    """Open ``conversation_summaries.db`` strictly read-only without ``immutable=1``."""
    euid = os.geteuid()
    if _has_symlink_ancestor(db_path.parent) or ".." in db_path.parts or "\x00" in str(db_path):
        raise OSError(f"Refusing symlinked ancestor for summary DB: {db_path}")
    abs_db = db_path if db_path.is_absolute() else Path(os.getcwd()) / db_path
    _verify_trusted_ancestor_chain(abs_db.parent, expected_uid=euid, require_strict_leaf=True)

    parent_fd = os.open(abs_db.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    db_fd: int | None = None
    try:
        parent_st = os.fstat(parent_fd)
        if not stat.S_ISDIR(parent_st.st_mode):
            raise OSError(f"Refusing non-directory summary DB parent: {abs_db.parent}")
        if parent_st.st_uid != euid:
            raise OSError(f"Summary DB parent owned by uid={parent_st.st_uid}, expected {euid}")
        if (parent_st.st_mode & 0o022) != 0:
            raise OSError(f"Summary DB parent is group- or world-writable: {abs_db.parent}")

        st = os.lstat(abs_db)
        fd_lst = os.lstat(abs_db.name, dir_fd=parent_fd)
        if stat.S_ISLNK(st.st_mode) or stat.S_ISLNK(fd_lst.st_mode):
            raise OSError(f"Refusing to open symlinked summary DB: {db_path}")
        if (st.st_dev, st.st_ino) != (fd_lst.st_dev, fd_lst.st_ino):
            raise OSError(f"Summary DB path diverged from parent_fd: {db_path}")
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing non-regular summary DB: {db_path}")
        if st.st_uid != euid:
            raise OSError(f"Summary DB owned by uid={st.st_uid}, expected {euid}")
        if (st.st_mode & 0o022) != 0:
            raise OSError(f"Summary DB is group- or world-writable: {db_path}")
        if st.st_nlink != 1:
            raise OSError(f"Refusing hardlinked summary DB: {db_path}")

        pre_sidecars: dict[str, tuple[int, int]] = {}
        for sidecar in ("-wal", "-shm", "-journal"):
            sc_name = f"{abs_db.name}{sidecar}"
            sc_path = Path(f"{abs_db}{sidecar}")
            try:
                sc_st = os.lstat(sc_name, dir_fd=parent_fd)
            except FileNotFoundError:
                continue
            pre_sidecars[sc_name] = _validate_ro_sidecar_stat(sc_st, sc_path, euid)

        db_fd = os.open(
            abs_db.name,
            os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            dir_fd=parent_fd,
        )
        fst = os.fstat(db_fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_uid != euid
            or (fst.st_mode & 0o022) != 0
            or fst.st_nlink != 1
            or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
        ):
            raise OSError(f"Summary DB failed descriptor validation: {db_path}")

        uri = f"file:{urllib.parse.quote(str(abs_db))}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 3000;")
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("PRAGMA trusted_schema = OFF;")
            with contextlib.suppress(sqlite3.DatabaseError):
                conn.execute("PRAGMA schema_version;").fetchone()
            post_parent = os.lstat(abs_db.parent)
            post_st = os.lstat(abs_db)
            post_fd_st = os.lstat(abs_db.name, dir_fd=parent_fd)
            if (
                (post_parent.st_dev, post_parent.st_ino) != (parent_st.st_dev, parent_st.st_ino)
                or (post_st.st_dev, post_st.st_ino) != (st.st_dev, st.st_ino)
                or (post_fd_st.st_dev, post_fd_st.st_ino) != (st.st_dev, st.st_ino)
            ):
                raise OSError(f"Summary DB changed during open: {db_path}")
            if (
                not stat.S_ISREG(post_st.st_mode)
                or post_st.st_uid != euid
                or (post_st.st_mode & 0o022) != 0
                or post_st.st_nlink != 1
            ):
                raise OSError(f"Summary DB attributes changed during open: {db_path}")
            for sidecar in ("-wal", "-shm", "-journal"):
                sc_name = f"{abs_db.name}{sidecar}"
                sc_path = Path(f"{abs_db}{sidecar}")
                try:
                    post_sc = os.lstat(sc_name, dir_fd=parent_fd)
                except FileNotFoundError:
                    continue
                post_id = _validate_ro_sidecar_stat(post_sc, sc_path, euid)
                if sc_name in pre_sidecars and post_id != pre_sidecars[sc_name]:
                    raise OSError(f"Summary DB sidecar changed during open: {sc_path}")
        except Exception:
            conn.close()
            raise
        return conn
    finally:
        if db_fd is not None:
            os.close(db_fd)
        os.close(parent_fd)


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
        except (json.JSONDecodeError, RecursionError):
            pass
    return tuple(part.strip() for part in text.split(",") if part.strip())


def _workspace_matches(
    workspace_uris: tuple[str, ...],
    workspace_root: Path,
    *,
    home_dir: Path | None = None,
) -> bool:
    """Return True iff *workspace_uris* is non-empty and ALL entries resolve to *workspace_root*."""
    if not workspace_uris:
        return False
    target = workspace_root.resolve()
    for uri in workspace_uris:
        try:
            uri_path = _uri_to_path(uri, home_dir=home_dir)
        except ValueError:
            return False
        if uri_path is None or uri_path != target:
            return False
    return True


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


def _query_db_conversations(
    db_path: Path,
    *,
    exact_uuid: str | None = None,
) -> list[ConversationSummary]:
    try:
        os.lstat(db_path)
    except FileNotFoundError:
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
        if exact_uuid is not None:
            sql = f"{sql} AND LOWER(conversation_id) = ?"
            rows = conn.execute(sql, (exact_uuid.lower(),)).fetchall()
        else:
            rows = conn.execute(sql).fetchall()
    finally:
        conn.close()

    results: list[ConversationSummary] = []
    for row in rows:
        raw_cid = row["conversation_id"]
        if not isinstance(raw_cid, str):
            continue
        cid = raw_cid.strip()
        if (
            not cid
            or cid.lower() in (".", "..")
            or not (_UUID_RE.fullmatch(cid) or _SAFE_PROJECT_ID_RE.fullmatch(cid))
        ):
            continue
        raw_uris = _parse_workspace_uris(row["workspace_uris"])
        safe_uris = tuple(
            cleaned for u in raw_uris if (cleaned := _sanitize_catalog_text(u, max_len=1024))
        )
        results.append(
            ConversationSummary(
                conversation_id=cid,
                title=_sanitize_catalog_text(
                    str(row["title"] or ""), max_len=_MAX_CATALOG_TITLE_CHARS
                ),
                preview=_sanitize_catalog_text(
                    str(row["preview"] or ""), max_len=_MAX_CATALOG_PREVIEW_CHARS
                ),
                last_modified_time=_sanitize_catalog_text(
                    str(row["last_modified_time"] or ""), max_len=64
                ),
                workspace_uris=safe_uris,
                project_id=_sanitize_catalog_text(str(row["project_id"] or ""), max_len=128),
                status=_sanitize_catalog_text(str(row["status"] or ""), max_len=64),
            )
        )
    return results


def _conversation_matches_project(
    conv: ConversationSummary,
    project_entry: ProjectEntry | None,
    workspace_filter: Path | None,
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
    registered_named_paths: frozenset[Path] = frozenset(),
) -> bool:
    _ = registered_named_paths
    conv_pid = conv.project_id.strip().lower()
    if project_entry is not None:
        entry_pid = project_entry.project_id.strip().lower()
        if project_entry.source == "outside_of_project":
            if conv.workspace_uris:
                return False
            return conv_pid in ("", OUTSIDE_OF_PROJECT_ID)
        if project_entry.source == "default_cli":
            if conv_pid == OUTSIDE_OF_PROJECT_ID:
                return False
            try:
                validated_default = _validate_catalog_workspace_root(
                    project_entry.path,
                    home_dir=home_dir,
                    state_dir=state_dir,
                    cache_dir=cache_dir,
                )
            except (ValueError, OSError):
                return False
            if conv.workspace_uris:
                if conv_pid and conv_pid != entry_pid:
                    return False
                return _workspace_matches(conv.workspace_uris, validated_default, home_dir=home_dir)
            return conv_pid == entry_pid
        if project_entry.source in ("projects_json", "active_projects"):
            if conv_pid == OUTSIDE_OF_PROJECT_ID:
                return False
            if conv_pid and conv_pid not in (entry_pid, DEFAULT_CLI_PROJECT_ID):
                return False
            if conv.workspace_uris:
                return _workspace_matches(
                    conv.workspace_uris, project_entry.path, home_dir=home_dir
                )
            return conv_pid == entry_pid
    if workspace_filter is not None:
        if conv_pid == OUTSIDE_OF_PROJECT_ID:
            return False
        return _workspace_matches(conv.workspace_uris, workspace_filter, home_dir=home_dir)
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
    pathway: Pathway = "low",
    require_workspace_exists: bool = True,
) -> list[ConversationSummary]:
    """List top-level, non-killed conversations across CLI and optional Desktop DBs."""
    if pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway: {pathway!r}")
    base_home = _effective_home(config.home_dir)
    cli_path = (
        cli_db_path
        if cli_db_path is not None
        else base_home / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )
    desktop_path = (
        desktop_db_path
        if desktop_db_path is not None
        else base_home / ".gemini" / "antigravity" / "conversation_summaries.db"
    )

    project_entry: ProjectEntry | None = None
    workspace_filter: Path | None = None
    if project is not None and project.strip():
        project_entry = resolve_project_entry(
            project, config, projects_dir=projects_dir, pathway=pathway
        )
        workspace_filter = project_entry.path if project_entry is not None else config.default_dir

    by_id: dict[str, ConversationSummary] = {}
    for db_path in (cli_path, desktop_path):
        for item in _query_db_conversations(db_path):
            key = item.conversation_id.lower()
            existing = by_id.get(key)
            if existing is None or (
                _parse_iso_timestamp(item.last_modified_time)
                > _parse_iso_timestamp(existing.last_modified_time)
            ):
                by_id[key] = item

    active_uuids: set[str] = set()
    if state_db is not None:
        telemetry = state_db.get_runner_telemetry()
        active_uuids = {ref.uuid.lower() for ref in telemetry.active_turns}

    items = list(by_id.values())
    if project_entry is not None or workspace_filter is not None:
        items = [
            c
            for c in items
            if _conversation_matches_project(
                c,
                project_entry,
                workspace_filter,
                home_dir=config.home_dir,
                state_dir=config.state_dir,
                cache_dir=config.cache_dir,
            )
        ]

    explicit_ws = (
        workspace_filter
        if (project_entry is None or project_entry.source != "outside_of_project")
        else None
    )
    explicit_pid = project_entry.project_id if project_entry is not None else None
    valid_items: list[ConversationSummary] = []
    for c in items:
        try:
            _to_existing_target(
                c,
                workspace_filter or config.default_dir,
                config=config,
                pathway=pathway,
                explicit_workspace=explicit_ws,
                explicit_project_id=explicit_pid,
                require_workspace_exists=require_workspace_exists,
            )
        except ProjectConversationMismatchError:
            continue
        valid_items.append(c)
    items = valid_items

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
                    if c.conversation_id.lower() in active_uuids
                    else c.active_job_status
                ),
            )
            for c in items
        ]
    items.sort(key=lambda c: _parse_iso_timestamp(c.last_modified_time), reverse=True)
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
    pathway: Pathway = "low",
    explicit_workspace: Path | None = None,
    explicit_project_id: str | None = None,
    require_workspace_exists: bool = True,
) -> ExistingConversationTarget:
    if pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway: {pathway!r}")
    summary_pid_low = summary.project_id.strip().lower()
    explicit_pid_low = explicit_project_id.strip().lower() if explicit_project_id else None
    if summary_pid_low == OUTSIDE_OF_PROJECT_ID and summary.workspace_uris:
        raise ProjectConversationMismatchError(
            f"Conversation {summary.conversation_id} has conflicting outside-of-project "
            "project_id and non-empty workspace_uris."
        )
    is_outside = summary_pid_low == OUTSIDE_OF_PROJECT_ID or (
        not summary_pid_low and not summary.workspace_uris
    )
    if is_outside and config is not None:
        if explicit_workspace is not None and explicit_pid_low != OUTSIDE_OF_PROJECT_ID:
            raise ProjectConversationMismatchError(
                f"Conversation {summary.conversation_id} is outside-of-project "
                f"and conflicts with requested workspace {explicit_workspace.resolve()}."
            )
        return ExistingConversationTarget(
            ref=summary.to_ref(),
            workspace_root=no_project_dir_path(config, pathway=pathway),
            workspace_uris=(),
            project_id=OUTSIDE_OF_PROJECT_ID,
        )
    if explicit_pid_low == OUTSIDE_OF_PROJECT_ID and not is_outside:
        raise ProjectConversationMismatchError(
            f"Conversation {summary.conversation_id} belongs to a workspace "
            "and conflicts with outside-of-project."
        )
    workspace_root = fallback_workspace
    eff_home = config.home_dir if config is not None else None
    if summary.workspace_uris:
        validated_roots: list[Path] = []
        for raw_uri in summary.workspace_uris:
            try:
                parsed = _uri_to_path(raw_uri, home_dir=eff_home)
            except ValueError as exc:
                raise ProjectConversationMismatchError(
                    f"Conversation {summary.conversation_id} has invalid workspace URI."
                ) from exc
            if parsed is None:
                raise ProjectConversationMismatchError(
                    f"Conversation {summary.conversation_id} has unsupported workspace URI."
                )
            try:
                validated_roots.append(
                    _validate_catalog_workspace_root(
                        parsed,
                        home_dir=eff_home,
                        state_dir=config.state_dir if config is not None else None,
                        cache_dir=config.cache_dir if config is not None else None,
                        require_exists=require_workspace_exists,
                    )
                )
            except WorkspaceNotFoundError as exc:
                raise ProjectConversationMismatchError(
                    f"Conversation {summary.conversation_id} workspace directory does not exist "
                    "or is not mounted in this environment."
                ) from exc
            except ValueError as exc:
                raise ProjectConversationMismatchError(
                    f"Conversation {summary.conversation_id} points to unsafe workspace root."
                ) from exc
        if len(set(validated_roots)) > 1:
            raise ProjectConversationMismatchError(
                f"Conversation {summary.conversation_id} contains conflicting workspace URIs."
            )
        workspace_root = validated_roots[0]
        if explicit_workspace is not None and explicit_pid_low != OUTSIDE_OF_PROJECT_ID:
            exp_resolved = explicit_workspace.resolve()
            if any(root != exp_resolved for root in validated_roots):
                raise ProjectConversationMismatchError(
                    f"Conversation {summary.conversation_id} workspace {workspace_root} "
                    f"conflicts with requested workspace {exp_resolved}."
                )
    raw_summary_pid = summary.project_id.strip()
    if raw_summary_pid and not _SAFE_PROJECT_ID_RE.fullmatch(raw_summary_pid):
        raise ProjectConversationMismatchError(
            f"Conversation {summary.conversation_id} has invalid project_id."
        )
    return ExistingConversationTarget(
        ref=summary.to_ref(),
        workspace_root=workspace_root,
        workspace_uris=summary.workspace_uris,
        project_id=(
            OUTSIDE_OF_PROJECT_ID if summary_pid_low == OUTSIDE_OF_PROJECT_ID else raw_summary_pid
        ),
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
    pathway: Pathway = "low",
    require_workspace_exists: bool = True,
) -> NewConversationTarget | ExistingConversationTarget:
    """Resolve a conversation query to a New or Existing conversation target.

    When ``project`` is ``None``, ``"latest"`` and non-scoped queries search across all
    discovered conversations; when ``project`` is provided, results are scoped to that workspace.
    """
    if pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway: {pathway!r}")
    stripped = query.strip() if query is not None else ""
    if default_to_new and (stripped == "" or stripped.lower() == "new"):
        norm_project = project.strip() if project and project.strip() else None
        entry = resolve_project_entry(
            norm_project, config, projects_dir=projects_dir, pathway=pathway
        )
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
        explicit_entry = resolve_project_entry(
            project, config, projects_dir=projects_dir, pathway=pathway
        )
        explicit_workspace = (
            explicit_entry.path if explicit_entry is not None else config.default_dir
        )
    explicit_project_id = explicit_entry.project_id if explicit_entry is not None else None

    exact_uuid = _extract_uuid_query(stripped)
    if exact_uuid is not None:
        base_home = _effective_home(config.home_dir)
        cli_path = (
            cli_db_path
            if cli_db_path is not None
            else base_home / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
        )
        desktop_path = (
            desktop_db_path
            if desktop_db_path is not None
            else base_home / ".gemini" / "antigravity" / "conversation_summaries.db"
        )
        direct_by_id: dict[str, ConversationSummary] = {}
        for db_path in (cli_path, desktop_path):
            for item in _query_db_conversations(db_path, exact_uuid=exact_uuid):
                key = item.conversation_id.lower()
                existing = direct_by_id.get(key)
                if existing is None or _parse_iso_timestamp(
                    item.last_modified_time
                ) > _parse_iso_timestamp(existing.last_modified_time):
                    direct_by_id[key] = item
        if not direct_by_id:
            raise ConversationNotFoundError(f"Conversation not found: {exact_uuid}")
        chosen = next(iter(direct_by_id.values()))
        if (
            explicit_entry is not None or explicit_workspace is not None
        ) and not _conversation_matches_project(
            chosen,
            explicit_entry,
            explicit_workspace,
            home_dir=config.home_dir,
            state_dir=config.state_dir,
            cache_dir=config.cache_dir,
        ):
            safe_proj = _sanitize_catalog_text(project or "", max_len=128)
            raise ProjectConversationMismatchError(
                f"Conversation {chosen.conversation_id} does not belong to project {safe_proj!r}."
            )
        return _to_existing_target(
            chosen,
            explicit_workspace or config.default_dir,
            config=config,
            pathway=pathway,
            explicit_workspace=explicit_workspace,
            explicit_project_id=explicit_project_id,
            require_workspace_exists=require_workspace_exists,
        )

    all_convs = list_conversations(
        config,
        project=project,
        limit=10_000,
        cli_db_path=cli_db_path,
        desktop_db_path=desktop_db_path,
        state_db=state_db,
        projects_dir=projects_dir,
        pathway=pathway,
        require_workspace_exists=False,
    )

    scoped_convs = (
        [
            c
            for c in all_convs
            if _conversation_matches_project(
                c,
                explicit_entry,
                explicit_workspace,
                home_dir=config.home_dir,
                state_dir=config.state_dir,
                cache_dir=config.cache_dir,
            )
        ]
        if (explicit_entry is not None or explicit_workspace is not None)
        else all_convs
    )

    if stripped.lower() == "latest":
        if not scoped_convs:
            raise ConversationNotFoundError("No conversations found.")
        return _to_existing_target(
            scoped_convs[0],
            explicit_workspace or config.default_dir,
            config=config,
            pathway=pathway,
            explicit_workspace=explicit_workspace,
            explicit_project_id=explicit_project_id,
            require_workspace_exists=require_workspace_exists,
        )

    if _HEX_PREFIX_RE.match(stripped):
        prefix = stripped.lower()
        matches = [c for c in scoped_convs if c.conversation_id.lower().startswith(prefix)]
        if len(matches) == 1:
            return _to_existing_target(
                matches[0],
                explicit_workspace or config.default_dir,
                config=config,
                pathway=pathway,
                explicit_workspace=explicit_workspace,
                explicit_project_id=explicit_project_id,
                require_workspace_exists=require_workspace_exists,
            )
        if len(matches) > 1:
            raise AmbiguousConversationError([c.to_ref().format_canonical() for c in matches[:3]])

    lowered = stripped.lower()
    exact_title_matches = [c for c in scoped_convs if c.title.strip().lower() == lowered]
    if len(exact_title_matches) == 1:
        return _to_existing_target(
            exact_title_matches[0],
            explicit_workspace or config.default_dir,
            config=config,
            pathway=pathway,
            explicit_workspace=explicit_workspace,
            explicit_project_id=explicit_project_id,
            require_workspace_exists=require_workspace_exists,
        )
    if len(exact_title_matches) > 1:
        raise AmbiguousConversationError(
            [c.to_ref().format_canonical() for c in exact_title_matches[:3]]
        )

    substring_matches = [c for c in scoped_convs if lowered in c.title.lower()]
    if len(substring_matches) == 1:
        return _to_existing_target(
            substring_matches[0],
            explicit_workspace or config.default_dir,
            config=config,
            pathway=pathway,
            explicit_workspace=explicit_workspace,
            explicit_project_id=explicit_project_id,
            require_workspace_exists=require_workspace_exists,
        )
    if len(substring_matches) > 1:
        raise AmbiguousConversationError(
            [c.to_ref().format_canonical() for c in substring_matches[:3]]
        )

    tokens = [tok for tok in lowered.split() if tok]
    token_matches = [c for c in scoped_convs if all(tok in c.title.lower() for tok in tokens)]
    if len(token_matches) == 1:
        return _to_existing_target(
            token_matches[0],
            explicit_workspace or config.default_dir,
            config=config,
            pathway=pathway,
            explicit_workspace=explicit_workspace,
            explicit_project_id=explicit_project_id,
            require_workspace_exists=require_workspace_exists,
        )
    if len(token_matches) > 1:
        raise AmbiguousConversationError([c.to_ref().format_canonical() for c in token_matches[:3]])

    safe_query = _sanitize_catalog_text(stripped, max_len=128)
    raise ConversationNotFoundError(f"Conversation not found for query: {safe_query!r}")
