"""Runtime configuration and hardened default-workspace resolution for mcp-agy-link."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import stat
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_DEFAULT_PROJECT_ID_BYTES = 256
_MAX_PROJECT_JSON_BYTES = 256 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_FORBIDDEN_EXACT_SYSTEM_ROOTS: frozenset[str] = frozenset(
    {
        "/",
        "/home",
        "/Users",
        "/root",
        "/tmp",  # noqa: S108
        "/var",
        "/var/tmp",  # noqa: S108
        "/private",
        "/private/tmp",
        "/private/var",
        "/private/var/tmp",
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/sys",
        "/dev",
        "/run",
    }
)


def _parse_bool(raw: str | None, *, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in _TRUTHY_VALUES


def _clamp_wait_seconds(value: int) -> int:
    return max(0, min(15, value))


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def validate_safe_workspace_root(
    candidate: Path,
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
) -> Path:
    """Validate that *candidate* is an existing directory disjoint from $HOME and vaults.

    Prevents Pathway 1 additive Landlock/bwrap/Seatbelt rules from ever collapsing onto
    ``$HOME`` (or any ancestor of ``$HOME`` or credential vaults like ``~/.ssh``,
    ``~/.aws``, ``~/.gnupg``, ``~/.config/gcloud``, ``~/.kube``, or ``state_dir``).
    """
    resolved = candidate.expanduser().resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise ValueError(f"default_dir does not exist or is not a directory: {resolved}")

    forbidden_exact = {Path(p) for p in _FORBIDDEN_EXACT_SYSTEM_ROOTS}
    for raw_root in ("/tmp", "/var/tmp", "/etc", "/var"):  # noqa: S108
        p_root = Path(raw_root)
        if p_root.exists():
            forbidden_exact.add(p_root.resolve())
    if resolved in forbidden_exact:
        raise ValueError(f"Workspace root cannot be an OS or shared temp root: {resolved}")

    real_home = (home_dir if home_dir is not None else Path.home()).expanduser().resolve()
    if resolved == real_home or _is_within(real_home, resolved):
        raise ValueError(
            f"Workspace root cannot be $HOME or an ancestor of $HOME ({real_home}): {resolved}"
        )

    home_vaults: tuple[Path, ...] = (
        real_home / ".gemini",
        real_home / ".ssh",
        real_home / ".aws",
        real_home / ".gnupg",
        real_home / ".password-store",
        real_home / ".kube",
        real_home / ".docker",
        real_home / ".config" / "gcloud",
        real_home / ".config" / "gh",
        real_home / ".local" / "state" / "mcp-agy-link",
    )
    for vault in home_vaults:
        real_vault = Path(os.path.realpath(vault))
        if _is_within(resolved, real_vault) or _is_within(real_vault, resolved):
            raise ValueError(
                f"Workspace root overlaps protected credential/state vault ({real_vault}): "
                f"{resolved}"
            )

    state_candidates: list[Path] = []
    if state_dir is not None:
        state_candidates.append(Path(os.path.realpath(state_dir.expanduser())))
    env_xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    if env_xdg and Path(env_xdg).is_absolute():
        state_candidates.append(Path(os.path.realpath(Path(env_xdg) / "mcp-agy-link")))

    for real_state in state_candidates:
        if _is_within(resolved, real_state) or _is_within(real_state, resolved):
            raise ValueError(f"Workspace root overlaps state_dir ({real_state}): {resolved}")

    return resolved


def read_system_default_project_id(home_dir: Path | None = None) -> str:
    """Read Antigravity's ``~/.gemini/antigravity-cli/cache/default_project_id.txt`` safely."""
    base_home = (home_dir if home_dir is not None else Path.home()).expanduser()
    cache_file = base_home / ".gemini" / "antigravity-cli" / "cache" / "default_project_id.txt"
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    try:
        fd = os.open(cache_file, flags)
    except OSError:
        return "default-cli-project"
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_size <= 0
            or st.st_size > _MAX_DEFAULT_PROJECT_ID_BYTES
        ):
            return "default-cli-project"
        raw = os.read(fd, _MAX_DEFAULT_PROJECT_ID_BYTES).decode("utf-8", errors="replace").strip()
    finally:
        os.close(fd)
    if _SAFE_PROJECT_ID_RE.fullmatch(raw) and raw not in {".", ".."}:
        return raw
    return "default-cli-project"


def _read_default_project_folder(home_dir: Path) -> Path | None:
    """Return configured folderUri from the system default project JSON, if any."""
    proj_id = read_system_default_project_id(home_dir)
    json_path = home_dir / ".gemini" / "config" / "projects" / f"{proj_id}.json"
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    try:
        fd = os.open(json_path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _MAX_PROJECT_JSON_BYTES:
            return None
        data = json.loads(os.read(fd, _MAX_PROJECT_JSON_BYTES).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    finally:
        os.close(fd)

    if not isinstance(data, dict):
        return None
    proj_res = data.get("projectResources")
    if not isinstance(proj_res, dict):
        return None
    resources = proj_res.get("resources")
    if not isinstance(resources, list):
        return None
    for res in resources:
        if not isinstance(res, dict):
            continue
        uri = res.get("folderUri")
        if not isinstance(uri, str) or not uri.strip():
            gf = res.get("gitFolder")
            uri = gf.get("folderUri") if isinstance(gf, dict) else None
        if isinstance(uri, str) and uri.strip():
            parsed = urllib.parse.urlparse(uri.strip())
            if parsed.scheme.lower() == "file" and parsed.netloc in ("", "localhost"):
                decoded = urllib.parse.unquote(parsed.path)
                if decoded:
                    return Path(decoded)
    return None


def _ensure_bounded_home_workspace(home_dir: Path) -> Path:
    """Ensure ``~/Antigravity`` exists as a 0o700 non-symlink directory owned by euid."""
    fallback = home_dir / "Antigravity"
    if not fallback.exists() and not fallback.is_symlink():
        fallback.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(fallback)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Refusing symlinked or non-directory fallback workspace: {fallback}")
    if st.st_uid != os.geteuid():
        raise ValueError(
            f"Fallback workspace {fallback} owned by uid={st.st_uid}, expected {os.geteuid()}"
        )
    return fallback.resolve()


def resolve_default_workspace_dir(
    default_dir: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Resolve the pinned default workspace directory using 5-tier hardened precedence.

    1. Explicit ``default_dir`` argument (``--default-dir``).
    2. Explicit ``MCP_AGY_DEFAULT_DIR`` environment variable.
    3. Antigravity system default project's ``folderUri`` (``default_project_id.txt``).
    4. Launch ``cwd`` when it is a safe bounded project folder (not ``$HOME`` or ``/``).
    5. Dedicated ``~/Antigravity`` bounded workspace directory (``0700``).
    """
    environ = os.environ if env is None else env
    real_home = (home_dir if home_dir is not None else Path.home()).expanduser().resolve()

    if default_dir is not None:
        return validate_safe_workspace_root(
            Path(default_dir), home_dir=real_home, state_dir=state_dir
        )

    env_default = environ.get("MCP_AGY_DEFAULT_DIR")
    if env_default and env_default.strip():
        return validate_safe_workspace_root(
            Path(env_default.strip()), home_dir=real_home, state_dir=state_dir
        )

    proj_folder = _read_default_project_folder(real_home)
    if proj_folder is not None:
        try:
            return validate_safe_workspace_root(
                proj_folder, home_dir=real_home, state_dir=state_dir
            )
        except ValueError:
            pass

    active_cwd = cwd if cwd is not None else Path.cwd()
    try:
        return validate_safe_workspace_root(active_cwd, home_dir=real_home, state_dir=state_dir)
    except ValueError:
        pass

    bounded = _ensure_bounded_home_workspace(real_home)
    return validate_safe_workspace_root(bounded, home_dir=real_home, state_dir=state_dir)


def no_project_dir_path(config: AppConfig, *, pathway: str = "low") -> Path:
    """Return the normalized target directory path for ``outside-of-project`` without I/O."""
    if pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway for no-project dir: {pathway!r}")
    if config.no_project_dir is not None:
        raw = config.no_project_dir.expanduser()
        if not raw.is_absolute() or ".." in raw.parts or raw == Path("/"):
            raise ValueError(f"no_project_dir must be an absolute non-root path: {raw}")
        base = raw
    else:
        base = config.cache_dir.parent / "no-project"
    return base if pathway == "low" else base.parent / f"{base.name}-scratch"


def ensure_no_project_dir(
    config: AppConfig,
    *,
    pathway: str = "low",
    home_dir: Path | None = None,
) -> Path:
    """Ensure and validate the isolated empty workspace directory for ``outside-of-project``.

    Pathway 1 (``low``) receives a strictly empty directory (read-only inside Landlock/bwrap)
    while Pathway 2 (``yolo``) receives a separate sibling ``-scratch`` directory so YOLO
    writes can never plant ``GEMINI.md`` or ``.gemini`` files into Pathway 1's clean root.
    """
    target = no_project_dir_path(config, pathway=pathway)
    parent = target.parent
    if not parent.exists() and not parent.is_symlink():
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _O_NOFOLLOW | _O_CLOEXEC
    try:
        parent_fd = os.open(parent, dir_flags)
    except OSError as exc:
        raise ValueError(f"Refusing unsafe no-project parent {parent}: {exc}") from exc
    try:
        parent_st = os.fstat(parent_fd)
        if not stat.S_ISDIR(parent_st.st_mode):
            raise ValueError(f"No-project parent is not a directory: {parent}")
        if parent_st.st_uid != os.geteuid():
            raise ValueError(
                f"No-project parent {parent} owned by uid={parent_st.st_uid}, "
                f"expected {os.geteuid()}"
            )
        if (parent_st.st_mode & 0o022) != 0:
            raise ValueError(f"No-project parent {parent} must not be group- or world-writable")

        with contextlib.suppress(FileExistsError):
            os.mkdir(target.name, mode=0o700, dir_fd=parent_fd)

        try:
            fd = os.open(target.name, dir_flags, dir_fd=parent_fd)
        except OSError as exc:
            raise ValueError(f"Refusing unsafe no-project directory {target}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"No-project path is not a directory: {target}")
            if st.st_uid != os.geteuid():
                raise ValueError(
                    f"No-project dir {target} owned by uid={st.st_uid}, expected {os.geteuid()}"
                )
            os.fchmod(fd, 0o700)
            if pathway == "low" and os.listdir(fd):
                raise ValueError(f"Refusing non-empty Pathway 1 no-project directory: {target}")
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)

    resolved = validate_safe_workspace_root(target, home_dir=home_dir, state_dir=config.state_dir)
    for other_label, other_path in (
        ("default_dir", config.default_dir),
        ("cache_dir", config.cache_dir),
    ):
        real_other = Path(os.path.realpath(other_path))
        if _is_within(resolved, real_other) or _is_within(real_other, resolved):
            raise ValueError(f"No-project dir {resolved} overlaps {other_label} ({real_other})")

    return resolved


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Immutable application configuration resolved from arguments and environment."""

    default_dir: Path
    state_dir: Path
    state_db_path: Path
    cache_dir: Path
    allow_yolo: bool = True
    allow_unattended_yolo: bool = False
    wait_seconds: int = 8
    new_title_prefix: str = ""
    webhook_url: str | None = None
    public_url: str | None = None
    logo_url: str | None = None
    trusted_proxies: tuple[str, ...] = ("127.0.0.1", "::1")
    no_project_dir: Path | None = None
    session_idle_timeout_seconds: float = 86400.0

    def __post_init__(self) -> None:
        resolved_default = validate_safe_workspace_root(
            self.default_dir,
            state_dir=self.state_dir,
        )
        object.__setattr__(self, "default_dir", resolved_default)
        object.__setattr__(self, "wait_seconds", _clamp_wait_seconds(self.wait_seconds))
        if (
            not math.isfinite(self.session_idle_timeout_seconds)
            or self.session_idle_timeout_seconds <= 0.0
        ):
            raise ValueError(
                f"session_idle_timeout_seconds must be finite and > 0, "
                f"got {self.session_idle_timeout_seconds!r}"
            )

    @classmethod
    def from_env(
        cls,
        *,
        default_dir: Path | str | None = None,
        no_yolo: bool = False,
        allow_unattended_yolo: bool = False,
        wait_seconds: int | None = None,
        logo_url: str | None = None,
        env: Mapping[str, str] | None = None,
        home_dir: Path | None = None,
        cwd: Path | None = None,
    ) -> AppConfig:
        """Build an ``AppConfig`` from explicit overrides and environment variables."""
        environ = os.environ if env is None else env
        base_home = (home_dir if home_dir is not None else Path.home()).expanduser()

        xdg_state = environ.get("XDG_STATE_HOME")
        state_base = (
            Path(xdg_state)
            if xdg_state and Path(xdg_state).is_absolute()
            else base_home / ".local" / "state"
        )
        state_dir = state_base / "mcp-agy-link"

        xdg_cache = environ.get("XDG_CACHE_HOME")
        cache_base = (
            Path(xdg_cache) if xdg_cache and Path(xdg_cache).is_absolute() else base_home / ".cache"
        )
        cache_dir = cache_base / "mcp-agy-link" / "acp-logs"

        resolved_default_dir = resolve_default_workspace_dir(
            default_dir,
            env=environ,
            home_dir=base_home,
            state_dir=state_dir,
            cwd=cwd,
        )

        env_no_yolo = _parse_bool(environ.get("MCP_AGY_NO_YOLO"), default=False)
        allow_yolo = not (no_yolo or env_no_yolo)
        env_unattended = _parse_bool(environ.get("MCP_AGY_ALLOW_UNATTENDED_YOLO"), default=False)
        effective_unattended = allow_yolo and (allow_unattended_yolo or env_unattended)

        if wait_seconds is None:
            raw_wait = environ.get("MCP_AGY_WAIT_SECONDS", "8")
            try:
                parsed_wait = int(raw_wait)
            except ValueError as exc:
                raise ValueError(f"Invalid MCP_AGY_WAIT_SECONDS: {raw_wait!r}") from exc
        else:
            parsed_wait = wait_seconds

        raw_proxies = environ.get("MCP_AGY_TRUSTED_PROXIES")
        if raw_proxies is not None:
            trusted_proxies = tuple(p.strip() for p in raw_proxies.split(",") if p.strip())
        else:
            trusted_proxies = ("127.0.0.1", "::1")

        raw_no_proj = environ.get("MCP_AGY_NO_PROJECT_DIR", "").strip()
        no_project_dir = Path(raw_no_proj) if raw_no_proj else None

        raw_idle = environ.get("MCP_AGY_SESSION_IDLE_TIMEOUT_SECONDS", "86400").strip()
        try:
            idle_timeout = float(raw_idle)
        except ValueError as exc:
            raise ValueError(f"Invalid MCP_AGY_SESSION_IDLE_TIMEOUT_SECONDS: {raw_idle!r}") from exc

        return cls(
            default_dir=resolved_default_dir,
            state_dir=state_dir,
            state_db_path=state_dir / "state.db",
            cache_dir=cache_dir,
            allow_yolo=allow_yolo,
            allow_unattended_yolo=effective_unattended,
            wait_seconds=_clamp_wait_seconds(parsed_wait),
            new_title_prefix=(
                environ.get("MCP_AGY_NEW_PREFIX") or environ.get("MCP_AGY_NEW_TITLE_PREFIX") or ""
            ),
            webhook_url=environ.get("MCP_AGY_WEBHOOK_URL") or None,
            public_url=environ.get("MCP_AGY_PUBLIC_URL") or None,
            logo_url=logo_url or environ.get("MCP_AGY_LOGO_URL") or None,
            trusted_proxies=trusted_proxies,
            no_project_dir=no_project_dir,
            session_idle_timeout_seconds=idle_timeout,
        )
