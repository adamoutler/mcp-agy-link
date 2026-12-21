"""PreToolUse hook guard enforcing pathway-specific tool and git restrictions."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_agy_link.models import Pathway

_SHELL_META_CHARS: frozenset[str] = frozenset({";", "|", "&", "`", "$", ">", "<", "(", ")"})

_ALLOWED_GIT_SUBCOMMANDS: frozenset[str] = frozenset({"status", "diff", "log", "show"})

_ALLOWED_GIT_FLAGS: frozenset[str] = frozenset(
    {
        "--stat",
        "--staged",
        "--cached",
        "-n",
        "--max-count",
        "--oneline",
        "--name-only",
        "--name-status",
        "--",
    }
)
_GIT_U_FLAG_RE = re.compile(r"^-U\d+$")
_GIT_MAX_COUNT_EQ_RE = re.compile(r"^--max-count=\d+$")

_DANGEROUS_GIT_CONFIG_TOKENS: tuple[str, ...] = (
    "[filter",
    "textconv",
    "external",
    "fsmonitor",
    "sshcommand",
    "pager.",
)

_MUTATING_TOOLS: frozenset[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "delete_file",
        "unsandboxed",
        "create_file",
        "append_file",
        "move_file",
        "copy_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write_to_file",
    }
)

_COMMAND_TOOLS: frozenset[str] = frozenset(
    {
        "run_command",
        "bash",
        "shell",
        "execute_command",
        "command",
    }
)

_PATH_KEYS: tuple[str, ...] = (
    "path",
    "file_path",
    "filePath",
    "target_path",
    "targetPath",
    "dir_path",
    "directory",
    "file",
    "filename",
    "SearchPath",
    "TargetFile",
    "AbsolutePath",
    "DirectoryPath",
    "cwd",
)

_SECRET_SUBSTRINGS: tuple[str, ...] = (
    "CREDENTIALS",
    ".gnupg",
    ".password-store",
    "antigravity-oauth-token",
)


def _allow() -> dict[str, str]:
    return {"decision": "allow"}


def _deny(reason: str) -> dict[str, str]:
    return {"decision": "deny", "reason": reason}


def _is_within(child: Path, parent: Path) -> bool:
    """Return True if *child* is equal to or inside *parent*."""
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _default_state_dir(home: Path) -> Path:
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg) if xdg else home / ".local" / "state"
    return Path(os.path.realpath(base / "mcp-agy-link"))


def _iter_string_values(obj: Any) -> list[str]:
    """Collect all string values recursively from *obj*."""
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, Mapping):
        for val in obj.values():
            found.extend(_iter_string_values(val))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            found.extend(_iter_string_values(item))
    return found


def _extract_paths(tool_input: Mapping[str, Any]) -> list[str]:
    """Extract candidate file/directory paths from *tool_input*."""
    paths: list[str] = []
    for key in _PATH_KEYS:
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            paths.append(val)
    multi = tool_input.get("paths")
    if isinstance(multi, (list, tuple)):
        for item in multi:
            if isinstance(item, str) and item.strip():
                paths.append(item)
    return paths


def _matches_secret_pattern(path_str: str) -> bool:
    """Return True if *path_str* matches any protected secret path pattern."""
    normalized = path_str.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    name = parts[-1] if parts else ""

    if ".gnupg" in parts or ".password-store" in parts:
        return True
    if "antigravity-oauth-token" in normalized:
        return True
    if len(parts) >= 2 and parts[-2] == ".git" and parts[-1] == "config":
        return True
    if name.startswith("CREDENTIALS") or any(p.startswith("CREDENTIALS") for p in parts):
        return True
    return bool(
        name.endswith("_key")
        or name.startswith(".env")
        or name.endswith(".pem")
        or name.endswith(".key")
    )


def _inspect_git_config(workspace_root: Path) -> str | None:
    """Inspect ``<workspace_root>/.git/config`` using ``O_RDONLY | O_NOFOLLOW``.

    Returns a denial reason string if dangerous config is detected, else ``None``.
    """
    git_config = workspace_root / ".git" / "config"
    try:
        fd = os.open(git_config, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"Unable to safely inspect .git/config: {exc}"

    try:
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as handle:
            content = handle.read(262_144).lower()
    except OSError as exc:
        return f"Unable to read .git/config: {exc}"

    for token in _DANGEROUS_GIT_CONFIG_TOKENS:
        if token in content:
            return f"Blocked .git/config containing dangerous directive: {token}"
    return None


def _is_allowed_git_flag(arg: str) -> bool:
    if arg in _ALLOWED_GIT_FLAGS:
        return True
    if _GIT_U_FLAG_RE.match(arg):
        return True
    return bool(_GIT_MAX_COUNT_EQ_RE.match(arg))


def _validate_git_pathspec(token: str, real_workspace: Path) -> str | None:
    """Validate a positional git pathspec or ``rev:path`` token."""
    target = token.split(":", 1)[1] if ":" in token else token
    if not target:
        return None
    if _matches_secret_pattern(target):
        return f"Blocked secret pathspec in git command: {token}"
    for sub in _SECRET_SUBSTRINGS:
        if sub in target:
            return f"Blocked secret reference in git command: {token}"

    candidate = Path(target)
    resolved = Path(
        os.path.realpath(candidate if candidate.is_absolute() else real_workspace / candidate)
    )
    if not _is_within(resolved, real_workspace):
        return f"Blocked git pathspec escaping workspace: {token}"
    if _matches_secret_pattern(str(resolved)):
        return f"Blocked git pathspec resolving to secret: {token}"
    return None


def _scrub_git_command(cmd: str, real_workspace: Path) -> dict[str, str]:
    """4-vector hardened read-only git command scrubber."""
    if not cmd or not cmd.strip():
        return _deny("Empty command is not allowed.")
    if any(ch in cmd for ch in ("\n", "\r", "\x00")):
        return _deny("Control characters are not allowed in commands.")
    if any(ch in cmd for ch in _SHELL_META_CHARS):
        return _deny("Shell metacharacters are not allowed in commands.")

    try:
        argv = shlex.split(cmd)
    except ValueError as exc:
        return _deny(f"Malformed command syntax: {exc}")

    if len(argv) < 2 or argv[0] != "git":
        return _deny("Only read-only 'git' commands are permitted in low pathway.")
    if argv[1] not in _ALLOWED_GIT_SUBCOMMANDS:
        return _deny(f"Git subcommand {argv[1]!r} is not permitted in low pathway.")

    config_err = _inspect_git_config(real_workspace)
    if config_err is not None:
        return _deny(config_err)

    seen_double_dash = False
    for arg in argv[2:]:
        if not seen_double_dash:
            if arg == "--":
                seen_double_dash = True
                continue
            if arg.startswith("-"):
                if not _is_allowed_git_flag(arg):
                    return _deny(f"Disallowed git flag: {arg}")
                continue

        path_err = _validate_git_pathspec(arg, real_workspace)
        if path_err is not None:
            return _deny(path_err)

    return _allow()


def evaluate_pre_tool_use(
    payload: Mapping[str, Any],
    workspace_root: Path,
    pathway: Pathway,
    *,
    state_dir: Path | None = None,
    home_dir: Path | None = None,
) -> dict[str, str]:
    """Evaluate a ``PreToolUse`` hook payload and return allow/deny decision."""
    home = home_dir if home_dir is not None else Path.home()
    real_home = Path(os.path.realpath(home))
    real_state_dir = (
        Path(os.path.realpath(state_dir))
        if state_dir is not None
        else _default_state_dir(real_home)
    )
    real_workspace = Path(os.path.realpath(workspace_root))

    raw_input = payload.get("tool_input") or payload.get("toolInput") or payload.get("input") or {}
    tool_input: Mapping[str, Any] = raw_input if isinstance(raw_input, Mapping) else {}

    # In BOTH low and yolo: block any resolved path targeting state_dir.
    for candidate_str in _iter_string_values(tool_input):
        stripped = candidate_str.strip()
        if not stripped:
            continue
        candidate_path = Path(stripped)
        resolved = Path(
            os.path.realpath(
                candidate_path if candidate_path.is_absolute() else real_workspace / candidate_path
            )
        )
        if _is_within(resolved, real_state_dir):
            return _deny("Access to mcp-agy-link state_dir is forbidden.")

    if pathway == "yolo":
        return _allow()

    tool_name = str(
        payload.get("tool_name") or payload.get("toolName") or payload.get("name") or ""
    ).strip()

    if tool_name in _MUTATING_TOOLS:
        return _deny(f"Mutating tool {tool_name!r} is not permitted in low pathway.")

    if tool_name in _COMMAND_TOOLS:
        cmd = str(
            tool_input.get("command")
            or tool_input.get("CommandLine")
            or tool_input.get("cmd")
            or ""
        )
        return _scrub_git_command(cmd, real_workspace)

    real_gemini_dir = real_home / ".gemini"
    for raw_path in _extract_paths(tool_input):
        p = Path(raw_path)
        resolved = Path(os.path.realpath(p if p.is_absolute() else real_workspace / p))
        if not _is_within(resolved, real_workspace):
            return _deny(f"Path {raw_path!r} resolves outside workspace_root.")
        if _is_within(resolved, real_gemini_dir):
            return _deny(f"Path {raw_path!r} targets protected ~/.gemini directory.")
        if _matches_secret_pattern(raw_path) or _matches_secret_pattern(str(resolved)):
            return _deny(f"Path {raw_path!r} matches protected secret pattern.")

    return _allow()
