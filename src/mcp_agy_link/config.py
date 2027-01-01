"""Runtime configuration and hardened default-workspace resolution for mcp-agy-link."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import os
import re
import stat
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSY_VALUES: frozenset[str] = frozenset({"0", "false", "no", "off"})
_MAX_SESSION_IDLE_SECONDS = 31_536_000.0
_MAX_TITLE_PREFIX_LEN = 64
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
        "/tmp",  # noqa: S108
        "/var",
        "/var/tmp",  # noqa: S108
        "/private",
        "/private/tmp",
        "/private/var",
        "/private/var/tmp",
        "/opt",
    }
)

_FORBIDDEN_SUBTREE_OS_ROOTS: tuple[str, ...] = (
    "/etc",
    "/private/etc",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/root",
    "/var/run",
    "/var/log",
    "/var/lib",
    "/var/backups",
    "/var/spool",
    "/var/mail",
    "/opt",
    "/mnt",
    "/media",
)


def _parse_bool(raw: str | None, *, default: bool = False, strict: bool = False) -> bool:
    if raw is None:
        return default
    norm = raw.strip().lower()
    if not norm:
        return default
    if norm in _TRUTHY_VALUES:
        return True
    if norm in _FALSY_VALUES:
        return False
    if strict:
        raise ValueError(f"Invalid boolean value: {raw!r}")
    return False


_MAX_URL_LEN = 2048
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})


def parse_trusted_proxy_networks(
    entries: Sequence[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse and canonicalize trusted proxy IPs/CIDRs, unwrapping IPv4-mapped IPv6 first."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    seen: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for raw in entries:
        tok = raw.strip()
        if not tok:
            continue
        if "%" in tok:
            raise ValueError(f"IPv6 zone ID is forbidden in trusted proxy: {tok!r}")
        if "/" in tok:
            net = ipaddress.ip_network(tok, strict=False)
        else:
            addr = ipaddress.ip_address(tok)
            prefix = 32 if isinstance(addr, ipaddress.IPv4Address) else 128
            net = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)

        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None:
            mapped_prefix = net.prefixlen - 96
            net = ipaddress.ip_network(
                f"{net.network_address.ipv4_mapped}/{mapped_prefix}",
                strict=False,
            )

        if net.prefixlen == 0:
            raise ValueError(f"Wildcard /0 trusted proxy CIDR is forbidden: {tok!r}")
        if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < 8:
            raise ValueError(f"Overly broad IPv4 trusted proxy CIDR (< /8) is forbidden: {tok!r}")
        if isinstance(net, ipaddress.IPv6Network):
            if net.prefixlen < 32:
                raise ValueError(
                    f"Overly broad IPv6 trusted proxy CIDR (< /32) is forbidden: {tok!r}"
                )
            loopback_v6 = ipaddress.IPv6Network("::1/128")
            if net != loopback_v6 and (
                net.overlaps(ipaddress.IPv6Network("::/96"))
                or net.overlaps(ipaddress.IPv6Network("::ffff:0:0/96"))
            ):
                raise ValueError(
                    "Deprecated or ambiguous IPv4-compatible/mapped IPv6 CIDR is "
                    f"forbidden: {tok!r}"
                )

        if net not in seen:
            seen.add(net)
            nets.append(net)
    return tuple(nets)


def validate_trusted_proxies(entries: Sequence[str]) -> tuple[str, ...]:
    """Validate trusted proxy IPs/CIDRs, rejecting wildcard and overly broad networks."""
    nets = parse_trusted_proxy_networks(entries)
    out: list[str] = []
    for net in nets:
        if net.prefixlen == net.max_prefixlen:
            out.append(str(net.network_address))
        else:
            out.append(str(net))
    return tuple(out)


def _validate_http_url(
    url: str | None,
    *,
    field_name: str,
    require_https: bool = False,
    allow_loopback_http: bool = True,
) -> str | None:
    if url is None:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"{field_name} must not contain control characters")
    clean = url.strip()
    if not clean:
        return None
    if len(clean) > _MAX_URL_LEN:
        raise ValueError(f"{field_name} exceeds maximum length of {_MAX_URL_LEN} characters")
    if any(ch.isspace() for ch in clean):
        raise ValueError(f"{field_name} must not contain whitespace")
    parsed = urllib.parse.urlsplit(clean)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{field_name} must be an http/https URL with host, got {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field_name} must not contain userinfo (username/password)")
    if parsed.fragment:
        raise ValueError(f"{field_name} must not contain a URL fragment")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"{field_name} must contain a valid hostname")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} has an invalid port") from exc
    if scheme != "https":
        if require_https:
            raise ValueError(f"{field_name} must use https://")
        if not (allow_loopback_http and hostname.lower() in _LOOPBACK_HOSTS):
            raise ValueError(f"{field_name} must use https:// for non-loopback hosts")
    return clean


def _clamp_wait_seconds(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"wait_seconds must be an integer, not {type(value).__name__}")
    return max(0, min(15, value))


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def get_protected_vaults(
    home_dir: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, ...]:
    """Return the canonical tuple of protected credential/state vaults for *home_dir*."""
    real_home = (home_dir if home_dir is not None else Path.home()).expanduser().resolve()
    environ = os.environ if env is None else env
    vaults: list[Path] = [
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
        real_home / ".local" / "share" / "keyrings",
        real_home / ".local" / "share" / "antigravity",
        real_home / ".agents",
        real_home / ".pki",
        real_home / ".npmrc",
        real_home / ".netrc",
        real_home / ".pypirc",
        real_home / ".git-credentials",
        real_home / ".azure",
        real_home / ".cargo",
        real_home / ".config" / "op",
        real_home / ".config" / "1Password",
        real_home / ".mozilla",
        real_home / ".config" / "google-chrome",
        real_home / ".config" / "chromium",
    ]
    xdg_config = (environ.get("XDG_CONFIG_HOME") or "").strip()
    if xdg_config and Path(xdg_config).is_absolute():
        cfg_base = Path(xdg_config)
        for sub in ("gcloud", "gh", "op", "1Password", "google-chrome", "chromium"):
            vaults.append(cfg_base / sub)
    xdg_data = (environ.get("XDG_DATA_HOME") or "").strip()
    if xdg_data and Path(xdg_data).is_absolute():
        data_base = Path(xdg_data)
        for sub in ("keyrings", "antigravity"):
            vaults.append(data_base / sub)
    return tuple(dict.fromkeys(vaults))


def _check_temp_subdir_ownership(resolved: Path) -> None:
    """For paths inside shared temp roots (/tmp, /var/tmp, /var), require euid & non-0o022."""
    temp_roots: list[Path] = []
    for raw_tmp in ("/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/var"):  # noqa: S108
        p_tmp = Path(raw_tmp)
        temp_roots.append(p_tmp)
        if p_tmp.exists():
            temp_roots.append(p_tmp.resolve())
    for t_root in temp_roots:
        if _is_within(resolved, t_root) and resolved != t_root:
            euid = os.geteuid()
            try:
                rel_parts = resolved.relative_to(t_root).parts
            except ValueError:
                continue
            cur = t_root
            for part in rel_parts:
                cur = cur / part
                try:
                    st = cur.lstat()
                except FileNotFoundError:
                    continue
                except PermissionError:
                    if cur == resolved:
                        raise ValueError(
                            f"Cannot stat temp workspace component {cur}: permission denied"
                        ) from None
                    continue
                except OSError as exc:
                    raise ValueError(f"Cannot stat temp workspace component {cur}: {exc}") from exc
                if stat.S_ISLNK(st.st_mode):
                    raise ValueError(
                        f"Workspace root under temp root cannot traverse symlink: {cur}"
                    )
                if st.st_uid != euid:
                    raise ValueError(
                        f"Workspace root under temp root ({cur}) owned by uid={st.st_uid}, "
                        f"expected {euid}"
                    )
                if (st.st_mode & 0o022) != 0:
                    raise ValueError(
                        f"Workspace root under temp root ({cur}) must not be group/world-writable"
                    )
            break


def _validate_workspace_root_rules(
    resolved: Path,
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Validate that *resolved* is disjoint from OS roots, $HOME, and credential vaults."""
    forbidden_exact = {Path(p) for p in _FORBIDDEN_EXACT_SYSTEM_ROOTS}
    for raw_root in ("/tmp", "/var/tmp", "/var"):  # noqa: S108
        p_root = Path(raw_root)
        if p_root.exists():
            forbidden_exact.add(p_root.resolve())
    if resolved in forbidden_exact:
        raise ValueError(f"Workspace root cannot be an OS or shared temp root: {resolved}")

    for raw_sub in _FORBIDDEN_SUBTREE_OS_ROOTS:
        os_root = Path(raw_sub)
        roots_to_check = [os_root]
        if os_root.exists():
            roots_to_check.append(os_root.resolve())
        for root_cand in roots_to_check:
            if _is_within(resolved, root_cand):
                raise ValueError(
                    f"Workspace root cannot be inside protected OS root ({root_cand}): {resolved}"
                )

    _check_temp_subdir_ownership(resolved)

    try:
        real_home = (home_dir if home_dir is not None else Path.home()).expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Cannot resolve home directory: {exc}") from exc
    if resolved == real_home or _is_within(real_home, resolved):
        raise ValueError(
            f"Workspace root cannot be $HOME or an ancestor of $HOME ({real_home}): {resolved}"
        )

    environ = os.environ if env is None else env
    home_vaults = get_protected_vaults(real_home, env=environ)
    resolved_stat: os.stat_result | None = None
    with contextlib.suppress(OSError):
        resolved_stat = resolved.stat()

    for vault in home_vaults:
        for vault_cand in (vault, Path(os.path.realpath(vault))):
            if _is_within(resolved, vault_cand) or _is_within(vault_cand, resolved):
                raise ValueError(
                    f"Workspace root overlaps protected credential/state vault ({vault_cand}): "
                    f"{resolved}"
                )
            # Case-fold check on case-insensitive filesystems
            if (
                str(resolved).casefold() == str(vault_cand).casefold()
                and vault_cand.exists()
                and resolved.exists()
                and os.path.samefile(resolved, vault_cand)
            ):
                raise ValueError(
                    f"Workspace root matches protected vault ({vault_cand}): {resolved}"
                )
            # Bind-mount / hardlink (st_dev, st_ino) alias check
            if resolved_stat is not None:
                with contextlib.suppress(OSError):
                    vst = vault_cand.stat()
                    if (vst.st_dev, vst.st_ino) == (resolved_stat.st_dev, resolved_stat.st_ino):
                        raise ValueError(
                            f"Workspace root aliases protected vault inode ({vault_cand}): "
                            f"{resolved}"
                        )

    state_candidates: list[Path] = []
    if state_dir is not None:
        state_candidates.append(Path(os.path.realpath(state_dir.expanduser())))
    env_xdg = environ.get("XDG_STATE_HOME", "").strip()
    if env_xdg and Path(env_xdg).is_absolute():
        state_candidates.append(Path(os.path.realpath(Path(env_xdg) / "mcp-agy-link")))

    for real_state in state_candidates:
        if _is_within(resolved, real_state) or _is_within(real_state, resolved):
            raise ValueError(f"Workspace root overlaps state_dir ({real_state}): {resolved}")

    cache_candidates: list[Path] = []
    if cache_dir is not None:
        real_cache = Path(os.path.realpath(cache_dir.expanduser()))
        cache_candidates.append(real_cache)
        if real_cache.name == "acp-logs" and real_cache.parent.name == "mcp-agy-link":
            cache_candidates.append(real_cache.parent / "tmp")
        else:
            cache_candidates.append(real_cache / "mcp-agy-link" / "acp-logs")
            cache_candidates.append(real_cache / "mcp-agy-link" / "tmp")
    env_cache = environ.get("XDG_CACHE_HOME", "").strip()
    if env_cache and Path(env_cache).is_absolute():
        xdg_base = Path(os.path.realpath(Path(env_cache) / "mcp-agy-link"))
        cache_candidates.append(xdg_base / "acp-logs")
        cache_candidates.append(xdg_base / "tmp")
    for real_c in cache_candidates:
        if _is_within(resolved, real_c) or _is_within(real_c, resolved):
            raise ValueError(f"Workspace root overlaps cache/tmp dir ({real_c}): {resolved}")

    return resolved


class WorkspaceNotFoundError(ValueError):
    """Raised when a safe workspace root path does not exist on disk."""


def validate_safe_workspace_root(
    candidate: Path,
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    require_exists: bool = True,
) -> Path:
    """Validate that *candidate* is disjoint from $HOME, OS roots, and vaults.

    When ``require_exists=True`` (the default), *candidate* must also exist on disk as a
    directory (raising :class:`WorkspaceNotFoundError` if absent). When
    ``require_exists=False``, all safety rules still run and any existing non-directory or
    inaccessible path is still rejected.

    Prevents Pathway 1 additive Landlock/bwrap/Seatbelt rules from ever collapsing onto
    ``$HOME`` (or any ancestor of ``$HOME`` or credential vaults like ``~/.ssh``,
    ``~/.aws``, ``~/.gnupg``, ``~/.config/gcloud``, ``~/.kube``, or ``state_dir``).
    """
    try:
        resolved = candidate.expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Cannot resolve workspace root {candidate}: {exc}") from exc

    validated = _validate_workspace_root_rules(
        resolved, home_dir=home_dir, state_dir=state_dir, cache_dir=cache_dir, env=env
    )

    try:
        st = os.stat(validated)
    except FileNotFoundError as exc:
        if require_exists:
            raise WorkspaceNotFoundError(
                f"default_dir does not exist or is not a directory: {validated}"
            ) from exc
        return validated
    except OSError as exc:
        raise ValueError(f"Cannot access workspace root {validated}: {exc}") from exc

    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"default_dir does not exist or is not a directory: {validated}")
    return validated


_BIDI_AND_C1_RE = re.compile(r"[\x80-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _expand_user_with_home(path: Path, home_dir: Path | None) -> Path:
    """Expand leading ``~`` using *home_dir* when provided rather than process ``HOME``."""
    raw_str = str(path)
    if raw_str == "~" or raw_str.startswith("~/") or raw_str.startswith("~\\"):
        base_home = (home_dir if home_dir is not None else Path.home()).expanduser()
        rel = raw_str[2:] if len(raw_str) > 2 else ""
        return base_home / rel if rel else base_home
    return path.expanduser()


def read_system_default_project_id(home_dir: Path | None = None) -> str:
    """Read Antigravity's ``~/.gemini/antigravity-cli/cache/default_project_id.txt`` safely."""
    if os.name == "posix" and (_O_NOFOLLOW == 0 or _O_CLOEXEC == 0):
        return "default-cli-project"
    try:
        base_home = (home_dir if home_dir is not None else Path.home()).expanduser()
    except (OSError, RuntimeError):
        return "default-cli-project"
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
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o022) != 0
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
    if os.name == "posix" and (_O_NOFOLLOW == 0 or _O_CLOEXEC == 0):
        return None
    proj_id = read_system_default_project_id(home_dir)
    json_path = home_dir / ".gemini" / "config" / "projects" / f"{proj_id}.json"
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    try:
        fd = os.open(json_path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o022) != 0
            or st.st_size <= 0
            or st.st_size > _MAX_PROJECT_JSON_BYTES
        ):
            return None
        data = json.loads(os.read(fd, _MAX_PROJECT_JSON_BYTES).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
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
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _O_NOFOLLOW | _O_CLOEXEC
    try:
        fd = os.open(fallback, dir_flags)
    except OSError as exc:
        raise ValueError(
            f"Refusing symlinked or non-directory fallback workspace: {fallback}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Refusing symlinked or non-directory fallback workspace: {fallback}")
        if st.st_uid != os.geteuid():
            raise ValueError(
                f"Fallback workspace {fallback} owned by uid={st.st_uid}, expected {os.geteuid()}"
            )
        if (st.st_mode & 0o7777) != 0o700:
            os.fchmod(fd, 0o700)
        resolved = fallback.resolve()
        post_st = os.lstat(resolved)
        if (post_st.st_dev, post_st.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError(f"Fallback workspace changed identity during resolution: {fallback}")
    finally:
        os.close(fd)
    return resolved


def resolve_default_workspace_dir(
    default_dir: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    cache_dir: Path | None = None,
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
    try:
        real_home = (home_dir if home_dir is not None else Path.home()).expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Cannot resolve home directory: {exc}") from exc

    if default_dir is not None:
        if str(default_dir).strip() == "":
            raise ValueError("default_dir cannot be blank")
        return validate_safe_workspace_root(
            _expand_user_with_home(Path(default_dir), real_home),
            home_dir=real_home,
            state_dir=state_dir,
            cache_dir=cache_dir,
            env=environ,
        )

    env_default = environ.get("MCP_AGY_DEFAULT_DIR")
    if env_default is not None and env_default.strip():
        return validate_safe_workspace_root(
            _expand_user_with_home(Path(env_default.strip()), real_home),
            home_dir=real_home,
            state_dir=state_dir,
            cache_dir=cache_dir,
            env=environ,
        )

    proj_folder = _read_default_project_folder(real_home)
    if proj_folder is not None:
        try:
            return validate_safe_workspace_root(
                proj_folder,
                home_dir=real_home,
                state_dir=state_dir,
                cache_dir=cache_dir,
                env=environ,
            )
        except (ValueError, OSError):
            # Configured Tier 3 project is invalid/unsafe: skip Tier 4 cwd and
            # isolate directly to Tier 5 ~/Antigravity.
            try:
                bounded = _ensure_bounded_home_workspace(real_home)
                return validate_safe_workspace_root(
                    bounded,
                    home_dir=real_home,
                    state_dir=state_dir,
                    cache_dir=cache_dir,
                    env=environ,
                )
            except (OSError, RuntimeError) as exc:
                raise ValueError(f"Cannot initialize fallback workspace: {exc}") from exc

    try:
        active_cwd = cwd if cwd is not None else Path.cwd()
        return validate_safe_workspace_root(
            active_cwd,
            home_dir=real_home,
            state_dir=state_dir,
            cache_dir=cache_dir,
            env=environ,
        )
    except (ValueError, OSError, RuntimeError):
        pass

    try:
        bounded = _ensure_bounded_home_workspace(real_home)
        return validate_safe_workspace_root(
            bounded,
            home_dir=real_home,
            state_dir=state_dir,
            cache_dir=cache_dir,
            env=environ,
        )
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Cannot initialize fallback workspace: {exc}") from exc


def no_project_dir_path(config: AppConfig, *, pathway: str = "low") -> Path:
    """Return the normalized target directory path for ``outside-of-project`` without I/O."""
    if pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway for no-project dir: {pathway!r}")
    if config.no_project_dir is not None:
        raw = _expand_user_with_home(config.no_project_dir, config.home_dir)
        if not raw.is_absolute() or ".." in raw.parts or raw == Path("/"):
            raise ValueError(f"no_project_dir must be an absolute non-root path: {raw}")
        base = raw
    else:
        base = config.cache_dir.parent / "no-project"
    return base if pathway == "low" else base.parent / f"{base.name}-scratch"


def _clean_scratch_dir_contents(dir_path: Path, expected_dev_ino: tuple[int, int]) -> None:
    """Remove stale files/subdirs from Pathway 2 ``-scratch`` without following symlinks."""
    import shutil

    st = os.lstat(dir_path)
    if (st.st_dev, st.st_ino) != expected_dev_ino:
        raise ValueError(f"Scratch directory changed identity before cleanup: {dir_path}")
    with os.scandir(dir_path) as it:
        for entry in it:
            entry_path = Path(entry.path)
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                os.unlink(entry_path)
            else:
                shutil.rmtree(entry_path)


def _open_verified_no_project_parent(parent: Path, *, o_dir: int) -> int:
    """Walk every ancestor of *parent* with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC, creating as needed."""
    parts = parent.parts
    if not parts or parts[0] != "/":
        raise ValueError(f"No-project parent must be absolute: {parent}")
    dir_flags = os.O_RDONLY | o_dir | _O_NOFOLLOW | _O_CLOEXEC
    euid = os.geteuid()
    cur_fd: int | None = None
    try:
        cur_fd = os.open("/", dir_flags)
        for seg in parts[1:]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise ValueError(f"Refusing unsafe no-project parent {parent}: {exc}") from exc
                os.fchmod(next_fd, 0o700)
            except OSError as exc:
                raise ValueError(f"Refusing unsafe no-project parent {parent}: {exc}") from exc
            st = os.fstat(next_fd)
            if not stat.S_ISDIR(st.st_mode):
                os.close(next_fd)
                raise ValueError(f"No-project ancestor is not a directory: {parent}")
            if st.st_uid not in (0, euid):
                os.close(next_fd)
                raise ValueError(
                    f"No-project ancestor under {parent} owned by uid={st.st_uid}, expected {euid}"
                )
            is_sticky_tmp = (
                st.st_uid == 0 and (st.st_mode & stat.S_ISVTX) != 0 and (st.st_mode & 0o022) != 0
            )
            if not is_sticky_tmp and (st.st_mode & 0o022) != 0:
                os.close(next_fd)
                raise ValueError(f"No-project parent {parent} must not be group- or world-writable")
            os.close(cur_fd)
            cur_fd = next_fd
        parent_st = os.fstat(cur_fd)
        if parent_st.st_uid != euid:
            raise ValueError(
                f"No-project parent {parent} owned by uid={parent_st.st_uid}, expected {euid}"
            )
        if (parent_st.st_mode & 0o022) != 0:
            raise ValueError(f"No-project parent {parent} must not be group- or world-writable")
        result_fd = cur_fd
        cur_fd = None
        return result_fd
    finally:
        if cur_fd is not None:
            os.close(cur_fd)


def ensure_no_project_dir(
    config: AppConfig,
    *,
    pathway: str = "low",
    home_dir: Path | None = None,
    clean_contents: bool = True,
) -> Path:
    """Ensure and validate the isolated empty workspace directory for ``outside-of-project``.

    Pathway 1 (``low``) receives a strictly empty directory (read-only inside Landlock/bwrap)
    while Pathway 2 (``yolo``) receives a separate sibling ``-scratch`` directory whose
    stale contents are cleared before reuse so YOLO writes never persist across turns.
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    if os.name == "posix" and (_O_NOFOLLOW == 0 or o_dir == 0 or _O_CLOEXEC == 0):
        raise ValueError("Refusing no-project dir without POSIX O_NOFOLLOW/O_DIRECTORY/O_CLOEXEC")

    effective_home = home_dir if home_dir is not None else config.home_dir
    target = no_project_dir_path(config, pathway=pathway)
    pre_resolved = Path(os.path.realpath(_expand_user_with_home(target, effective_home)))
    _validate_workspace_root_rules(
        pre_resolved,
        home_dir=effective_home,
        state_dir=config.state_dir,
        cache_dir=config.cache_dir,
        env={},
    )
    for other_label, other_path in (
        ("default_dir", config.default_dir),
        ("cache_dir", config.cache_dir),
        ("private_tmp_dir", config.cache_dir.parent / "tmp"),
    ):
        real_other = Path(os.path.realpath(other_path))
        if _is_within(pre_resolved, real_other) or _is_within(real_other, pre_resolved):
            raise ValueError(f"No-project dir {pre_resolved} overlaps {other_label} ({real_other})")

    dir_flags = os.O_RDONLY | o_dir | _O_NOFOLLOW | _O_CLOEXEC
    parent_fd = _open_verified_no_project_parent(target.parent, o_dir=o_dir)
    try:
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
            if pathway == "low" and os.listdir(fd):
                raise ValueError(f"Refusing non-empty Pathway 1 no-project directory: {target}")
            if (st.st_mode & 0o7777) != 0o700:
                os.fchmod(fd, 0o700)
            if pathway == "yolo" and clean_contents and os.listdir(fd):
                _clean_scratch_dir_contents(target, (st.st_dev, st.st_ino))
            expected_dev_ino = (st.st_dev, st.st_ino)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)

    validated = validate_safe_workspace_root(
        target,
        home_dir=effective_home,
        state_dir=config.state_dir,
        cache_dir=config.cache_dir,
        env={},
    )
    post_st = os.lstat(validated)
    if (post_st.st_dev, post_st.st_ino) != expected_dev_ino:
        raise ValueError(f"No-project dir changed identity during validation: {target}")
    return validated


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Immutable application configuration resolved from arguments and environment."""

    default_dir: Path
    state_dir: Path
    state_db_path: Path
    cache_dir: Path
    allow_yolo: bool = True
    allow_unattended_yolo: bool = True
    wait_seconds: int = 8
    new_title_prefix: str = ""
    webhook_url: str | None = None
    allow_lan_webhook: bool = False
    webhook_secret: str | None = None
    public_url: str | None = None
    logo_url: str | None = None
    trusted_proxies: tuple[str, ...] = ("127.0.0.1", "::1")
    no_project_dir: Path | None = None
    session_idle_timeout_seconds: float = 86400.0
    home_dir: Path | None = None

    def __post_init__(self) -> None:
        resolved_default = validate_safe_workspace_root(
            self.default_dir,
            home_dir=self.home_dir,
            state_dir=self.state_dir,
            cache_dir=self.cache_dir,
            env={},
        )
        object.__setattr__(self, "default_dir", resolved_default)
        if not self.allow_yolo and self.allow_unattended_yolo:
            object.__setattr__(self, "allow_unattended_yolo", False)
        object.__setattr__(self, "wait_seconds", _clamp_wait_seconds(self.wait_seconds))
        object.__setattr__(self, "trusted_proxies", validate_trusted_proxies(self.trusted_proxies))
        if (
            isinstance(self.session_idle_timeout_seconds, bool)
            or not math.isfinite(self.session_idle_timeout_seconds)
            or self.session_idle_timeout_seconds <= 0.0
            or self.session_idle_timeout_seconds > _MAX_SESSION_IDLE_SECONDS
        ):
            raise ValueError(
                "session_idle_timeout_seconds must be finite and in "
                f"(0, {_MAX_SESSION_IDLE_SECONDS}], got {self.session_idle_timeout_seconds!r}"
            )
        if (
            len(self.new_title_prefix) > _MAX_TITLE_PREFIX_LEN
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in self.new_title_prefix)
            or _BIDI_AND_C1_RE.search(self.new_title_prefix)
        ):
            raise ValueError(
                "new_title_prefix must be <= 64 chars with no control or BiDi override characters"
            )
        object.__setattr__(
            self, "webhook_url", _validate_http_url(self.webhook_url, field_name="webhook_url")
        )
        object.__setattr__(
            self, "public_url", _validate_http_url(self.public_url, field_name="public_url")
        )
        object.__setattr__(
            self,
            "logo_url",
            _validate_http_url(self.logo_url, field_name="logo_url", require_https=True),
        )
        if self.no_project_dir is not None:
            for pw in ("low", "yolo"):
                np_target = no_project_dir_path(self, pathway=pw)
                np_resolved = Path(
                    os.path.realpath(_expand_user_with_home(np_target, self.home_dir))
                )
                _validate_workspace_root_rules(
                    np_resolved,
                    home_dir=self.home_dir,
                    state_dir=self.state_dir,
                    env={},
                )

    @classmethod
    def from_env(
        cls,
        *,
        default_dir: Path | str | None = None,
        no_yolo: bool = False,
        allow_unattended_yolo: bool | None = None,
        wait_seconds: int | None = None,
        logo_url: str | None = None,
        env: Mapping[str, str] | None = None,
        home_dir: Path | None = None,
        cwd: Path | None = None,
    ) -> AppConfig:
        """Build an ``AppConfig`` from explicit overrides and environment variables."""
        environ = os.environ if env is None else env
        try:
            base_home = (home_dir if home_dir is not None else Path.home()).expanduser()
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"Cannot resolve home directory: {exc}") from exc

        xdg_state = (environ.get("XDG_STATE_HOME") or "").strip()
        state_base = (
            Path(xdg_state)
            if xdg_state and Path(xdg_state).is_absolute()
            else base_home / ".local" / "state"
        )
        state_dir = state_base / "mcp-agy-link"

        xdg_cache = (environ.get("XDG_CACHE_HOME") or "").strip()
        cache_base = (
            Path(xdg_cache) if xdg_cache and Path(xdg_cache).is_absolute() else base_home / ".cache"
        )
        cache_dir = cache_base / "mcp-agy-link" / "acp-logs"

        resolved_default_dir = resolve_default_workspace_dir(
            default_dir,
            env=environ,
            home_dir=base_home,
            state_dir=state_dir,
            cache_dir=cache_dir,
            cwd=cwd,
        )

        env_no_yolo = _parse_bool(environ.get("MCP_AGY_NO_YOLO"), default=False, strict=True)
        allow_yolo = not (no_yolo or env_no_yolo)
        env_unattended = _parse_bool(
            environ.get("MCP_AGY_ALLOW_UNATTENDED_YOLO"),
            default=True,
            strict=True,
        )
        resolved_unattended = (
            env_unattended if allow_unattended_yolo is None else bool(allow_unattended_yolo)
        )
        effective_unattended = allow_yolo and resolved_unattended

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
            trusted_proxies = validate_trusted_proxies(raw_proxies.split(","))
        else:
            trusted_proxies = ("127.0.0.1", "::1")

        raw_no_proj = environ.get("MCP_AGY_NO_PROJECT_DIR", "").strip()
        no_project_dir = Path(raw_no_proj) if raw_no_proj else None

        raw_idle = environ.get("MCP_AGY_SESSION_IDLE_TIMEOUT_SECONDS", "86400").strip()
        try:
            idle_timeout = float(raw_idle)
        except ValueError as exc:
            raise ValueError(f"Invalid MCP_AGY_SESSION_IDLE_TIMEOUT_SECONDS: {raw_idle!r}") from exc

        allow_lan_webhook = _parse_bool(environ.get("MCP_AGY_ALLOW_LAN_WEBHOOK"), default=False)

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
            allow_lan_webhook=allow_lan_webhook,
            webhook_secret=environ.get("MCP_AGY_WEBHOOK_SECRET") or None,
            public_url=environ.get("MCP_AGY_PUBLIC_URL") or None,
            logo_url=logo_url or environ.get("MCP_AGY_LOGO_URL") or None,
            trusted_proxies=trusted_proxies,
            no_project_dir=no_project_dir,
            session_idle_timeout_seconds=idle_timeout,
            home_dir=base_home,
        )
