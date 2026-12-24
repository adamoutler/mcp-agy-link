"""Ephemeral Antigravity CLI overlay staging and child environment sanitization."""

from __future__ import annotations

import json
import os
import secrets
import shlex
import shutil
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType

from mcp_agy_link.models import Pathway

_LOW_DENY_RULES: tuple[str, ...] = (
    "read_file(/home/*/.gemini/**)",
    "read_file(/Users/*/.gemini/**)",
    "read_file(**/.gemini/**)",
    "read_file(**/.ssh/**)",
    "read_file(**/.aws/**)",
    "read_file(**/.gnupg/**)",
    "read_file(**/.password-store/**)",
    "read_file(**/.kube/**)",
    "read_file(**/.docker/**)",
    "read_file(**/.config/gcloud/**)",
    "read_file(**/.config/gh/**)",
    "read_file(**/.netrc)",
    "read_file(**/.git-credentials)",
    "read_file(**/.npmrc)",
    "read_file(**/.pypirc)",
    "read_file(**/*credentials*.json)",
    "read_file(**/.*_history)",
    "read_file(**/CREDENTIALS*)",
    "read_file(**/*_key)",
    "read_file(**/.env*)",
    "read_file(**/*.pem)",
    "read_file(**/*.key)",
    "unsandboxed(*)",
    "write_file(*)",
    "edit_file(*)",
)

_STRIPPED_LOW_ENV_VARS: tuple[str, ...] = (
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_EDITOR",
    "VISUAL",
    "EDITOR",
    "LESSOPEN",
    "LESSCLOSE",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_SYSTEM",
    "GIT_CEILING_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_SUPER_PREFIX",
)


def _default_hook_guard_executable() -> str:
    """Resolve the exact interpreter/entrypoint prefix for ``hook-guard`` (uvx/venv safe)."""
    sibling = Path(sys.executable).with_name("mcp-agy-link")
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return shlex.quote(str(sibling))
    return f"{shlex.quote(sys.executable)} -m mcp_agy_link"


@dataclass(frozen=True)
class OverlayContext:
    """Staged Antigravity CLI overlay configuration and lifecycle handle.

    Contract:
    - Never emits ``--gemini-dir`` or ``--app-data-dir`` flags.
    - Context manager exit always invokes ``cleanup()`` idempotently.
    """

    pathway: Pathway
    agy_flags: tuple[str, ...]
    overlay_dir: Path | None
    cleanup: Callable[[], None]

    def __enter__(self) -> OverlayContext:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.cleanup()


def _write_secure_json(path: Path, payload: Mapping[str, object]) -> None:
    """Write JSON to *path* atomically with O_EXCL | O_NOFOLLOW and strict 0o600 permissions."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def stage_overlay(
    pathway: Pathway,
    workspace_root: Path,
    *,
    app_data_dir: Path | None = None,
    hook_command: str | None = None,
) -> OverlayContext:
    """Stage an ephemeral ``agy`` CLI overlay for *pathway*.

    - ``"low"``: creates ``.mcp-agy-link-low-<hex>`` under *app_data_dir*
      (defaulting to ``~/.gemini/antigravity-cli``), writes ``settings.json``
      and ``hooks.json`` with ``0o600`` permissions (binding ``--workspace``
      and ``--pathway low`` when *hook_command* is ``None``), and emits ONLY
      ``("--cli_dir_name", rel_name)``.
    - ``"yolo"``: emits ``("--dangerously-skip-permissions",)`` with no
      directory overrides and a no-op cleanup.
    """
    if pathway == "yolo":
        return OverlayContext(
            pathway="yolo",
            agy_flags=("--dangerously-skip-permissions",),
            overlay_dir=None,
            cleanup=lambda: None,
        )
    if pathway != "low":
        raise ValueError(f"Unsupported pathway: {pathway!r}")

    real_workspace = os.path.realpath(workspace_root)
    resolved_hook_cmd = (
        hook_command
        if hook_command is not None
        else (
            f"{_default_hook_guard_executable()} hook-guard "
            f"--workspace {shlex.quote(str(real_workspace))} --pathway low"
        )
    )

    base_dir = (
        app_data_dir if app_data_dir is not None else Path.home() / ".gemini" / "antigravity-cli"
    )
    base_dir.mkdir(parents=True, exist_ok=True)

    rel_name = f".mcp-agy-link-low-{secrets.token_hex(8)}"
    overlay_dir = base_dir / rel_name
    overlay_dir.mkdir(mode=0o700, exist_ok=False)
    os.chmod(overlay_dir, 0o700)

    settings_payload: dict[str, object] = {
        "allowNonWorkspaceAccess": False,
        "toolPermission": "strict",
        "permissions": {
            "allow": ["command(git *)"],
            "deny": list(_LOW_DENY_RULES),
        },
    }
    hooks_payload: dict[str, object] = {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": resolved_hook_cmd,
                        }
                    ],
                }
            ]
        }
    }

    try:
        _write_secure_json(overlay_dir / "settings.json", settings_payload)
        _write_secure_json(overlay_dir / "hooks.json", hooks_payload)
    except BaseException:
        shutil.rmtree(overlay_dir, ignore_errors=True)
        raise

    def _cleanup() -> None:
        shutil.rmtree(overlay_dir, ignore_errors=True)

    return OverlayContext(
        pathway="low",
        agy_flags=("--cli_dir_name", rel_name),
        overlay_dir=overlay_dir,
        cleanup=_cleanup,
    )


def build_sanitized_child_env(
    base_env: Mapping[str, str] | None = None,
    *,
    pathway: Pathway = "low",
    workspace_root: Path | None = None,
) -> dict[str, str]:
    """Return a child process environment dictionary for *pathway*."""
    env = dict(os.environ if base_env is None else base_env)
    if pathway == "yolo":
        return env
    if pathway != "low":
        raise ValueError(f"Unsupported pathway: {pathway!r}")

    for key in _STRIPPED_LOW_ENV_VARS:
        env.pop(key, None)

    ceiling = (
        str(Path(os.path.realpath(workspace_root)).parent) if workspace_root is not None else "/"
    )
    env.update(
        {
            "GIT_CEILING_DIRECTORIES": ceiling,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_CONFIG_COUNT": "4",
            "GIT_CONFIG_KEY_0": "core.fsmonitor",
            "GIT_CONFIG_VALUE_0": "false",
            "GIT_CONFIG_KEY_1": "core.hooksPath",
            "GIT_CONFIG_VALUE_1": "/dev/null",
            "GIT_CONFIG_KEY_2": "protocol.allow",
            "GIT_CONFIG_VALUE_2": "never",
            "GIT_CONFIG_KEY_3": "log.showSignature",
            "GIT_CONFIG_VALUE_3": "false",
        }
    )
    return env
