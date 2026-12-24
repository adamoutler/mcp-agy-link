"""Runtime configuration for mcp-agy-link."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})


def _parse_bool(raw: str | None, *, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in _TRUTHY_VALUES


def _clamp_wait_seconds(value: int) -> int:
    return max(0, min(15, value))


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

    def __post_init__(self) -> None:
        resolved_default = self.default_dir.expanduser().resolve()
        if not resolved_default.exists() or not resolved_default.is_dir():
            raise ValueError(
                f"default_dir does not exist or is not a directory: {resolved_default}"
            )
        object.__setattr__(self, "default_dir", resolved_default)
        object.__setattr__(self, "wait_seconds", _clamp_wait_seconds(self.wait_seconds))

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
    ) -> AppConfig:
        """Build an ``AppConfig`` from explicit overrides and environment variables."""
        environ = os.environ if env is None else env

        raw_default_dir = (
            str(default_dir)
            if default_dir is not None
            else environ.get("MCP_AGY_DEFAULT_DIR") or str(Path.cwd())
        )
        resolved_default_dir = Path(raw_default_dir).expanduser().resolve()

        xdg_state = environ.get("XDG_STATE_HOME")
        state_base = (
            Path(xdg_state)
            if xdg_state and Path(xdg_state).is_absolute()
            else Path.home() / ".local" / "state"
        )
        state_dir = state_base / "mcp-agy-link"

        xdg_cache = environ.get("XDG_CACHE_HOME")
        cache_base = (
            Path(xdg_cache)
            if xdg_cache and Path(xdg_cache).is_absolute()
            else Path.home() / ".cache"
        )
        cache_dir = cache_base / "mcp-agy-link" / "acp-logs"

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
        )
