"""PreToolUse hook guard enforcing fail-closed pathway tool, vault, and git restrictions."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_agy_link.models import Pathway

_SHELL_META_CHARS: frozenset[str] = frozenset(
    {";", "|", "&", "`", "$", ">", "<", "(", ")", "*", "?", "[", "]", "{", "}", "~"}
)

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
_MAX_GIT_CONFIG_BYTES = 262_144

_DANGEROUS_GIT_CONFIG_TOKENS: tuple[str, ...] = (
    "[filter",
    "[include",
    "textconv",
    "external",
    "fsmonitor",
    "sshcommand",
    "pager.",
)

_COMMAND_TOOLS_LOWER: frozenset[str] = frozenset(
    {
        "run_command",
        "run_shell_command",
        "run_terminal_cmd",
        "bash",
        "shell",
        "execute_command",
        "command",
    }
)

_READONLY_FILE_TOOLS_LOWER: frozenset[str] = frozenset(
    {
        "read_file",
        "read_many_files",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "list_dir",
        "list_directory",
        "find_by_name",
        "glob",
        "grep_search",
        "grep",
        "codebase_search",
    }
)

_STRICT_PATH_REQUIRED_TOOLS_LOWER: frozenset[str] = frozenset(
    {
        "read_file",
        "read_many_files",
        "view_file",
        "view_file_outline",
        "view_code_item",
    }
)

_COMMAND_KEYS_LOWER: frozenset[str] = frozenset({"command", "commandline", "cmd"})

_PATH_KEYS_LOWER: frozenset[str] = frozenset(
    {
        "path",
        "paths",
        "file_path",
        "filepath",
        "target_path",
        "targetpath",
        "target_file",
        "targetfile",
        "dir_path",
        "dirpath",
        "directory",
        "directory_path",
        "directorypath",
        "search_path",
        "searchpath",
        "search_directory",
        "searchdirectory",
        "absolute_path",
        "absolutepath",
        "file",
        "filename",
        "uri",
        "location",
        "locations",
        "cwd",
    }
)

_PROTECTED_DIR_SEGMENTS_LOWER: frozenset[str] = frozenset(
    {".gemini", ".ssh", ".aws", ".gnupg", ".password-store"}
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


def _expand_against_home(raw: str, real_home: Path) -> Path | None:
    """Expand ``~`` / ``~/...`` against *real_home*; return ``None`` for ``~otheruser``."""
    if raw == "~":
        return real_home
    if raw.startswith("~/") or raw.startswith("~\\"):
        return real_home / raw[2:]
    if raw.startswith("~"):
        return None
    return Path(raw)


def _resolve_candidate_path(
    raw: str,
    *,
    real_workspace: Path,
    real_home: Path,
) -> Path | None:
    expanded = _expand_against_home(raw, real_home)
    if expanded is None:
        return None
    base = expanded if expanded.is_absolute() else real_workspace / expanded
    return Path(os.path.realpath(base))


def _tokenize_for_state_scan(raw: str) -> list[str]:
    """Yield full string plus shell/whitespace tokens and ``--flag=value`` RHS segments."""
    candidates: list[str] = [raw]
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()
    for tok in tokens:
        cleaned = tok.strip("\"'`;,()")
        if cleaned:
            candidates.append(cleaned)
        if "=" in cleaned:
            _, rhs = cleaned.split("=", 1)
            rhs_clean = rhs.strip("\"'`;,()")
            if rhs_clean:
                candidates.append(rhs_clean)
    return candidates


def _extract_command(tool_input: Mapping[str, Any]) -> str | None:
    for key, val in tool_input.items():
        if str(key).lower() in _COMMAND_KEYS_LOWER and isinstance(val, str):
            return val
    return None


def _extract_paths(tool_input: Mapping[str, Any]) -> list[str]:
    """Extract candidate file/directory paths case-insensitively from *tool_input*."""
    paths: list[str] = []
    for key, val in tool_input.items():
        if str(key).lower() not in _PATH_KEYS_LOWER:
            continue
        if isinstance(val, str) and val.strip():
            paths.append(val.strip())
        elif isinstance(val, (list, tuple)):
            for item in val:
                if isinstance(item, str) and item.strip():
                    paths.append(item.strip())
    return paths


def _matches_secret_pattern(path_str: str) -> bool:
    """Return True if *path_str* matches any protected secret path pattern (case-insensitive)."""
    normalized = path_str.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    lower_parts = [p.lower() for p in parts]
    lower_name = lower_parts[-1] if lower_parts else ""

    if any(seg in _PROTECTED_DIR_SEGMENTS_LOWER for seg in lower_parts):
        return True
    if "antigravity-oauth-token" in normalized.lower():
        return True
    if len(lower_parts) >= 2 and lower_parts[-2] == ".git" and lower_parts[-1] == "config":
        return True
    if any(seg.startswith("credentials") for seg in lower_parts):
        return True
    return bool(
        lower_name.endswith("_key")
        or lower_name.startswith(".env")
        or lower_name.endswith(".pem")
        or lower_name.endswith(".key")
    )


def _inspect_git_config(workspace_root: Path) -> str | None:
    """Inspect ``<workspace_root>/.git/config`` using ``O_RDONLY | O_NOFOLLOW``."""
    git_dir = workspace_root / ".git"
    if git_dir.is_symlink():
        return "Refusing symlinked .git directory in workspace."
    git_config = git_dir / "config"
    try:
        fd = os.open(git_config, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"Unable to safely inspect .git/config: {exc}"

    try:
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as handle:
            raw = handle.read(_MAX_GIT_CONFIG_BYTES + 1)
    except OSError as exc:
        return f"Unable to read .git/config: {exc}"

    if len(raw) > _MAX_GIT_CONFIG_BYTES:
        return "Blocked oversized .git/config exceeding 256 KiB inspection limit."

    content = raw.lower()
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


def _validate_git_pathspec(token: str, real_workspace: Path, real_home: Path) -> str | None:
    """Validate a positional git pathspec or ``rev:path`` token."""
    if token.startswith(":"):
        return f"Blocked git magic/index pathspec: {token}"
    if ":" in token:
        _, target = token.split(":", 1)
        if not target or ":" in target or target.startswith("~"):
            return f"Blocked multi-colon or tilde git object spec: {token}"
    else:
        target = token

    if _matches_secret_pattern(target):
        return f"Blocked secret pathspec in git command: {token}"

    resolved = _resolve_candidate_path(
        target,
        real_workspace=real_workspace,
        real_home=real_home,
    )
    if resolved is None or not _is_within(resolved, real_workspace):
        return f"Blocked git pathspec escaping workspace: {token}"
    if _matches_secret_pattern(str(resolved)):
        return f"Blocked git pathspec resolving to secret: {token}"
    return None


def _scrub_git_command(cmd: str, real_workspace: Path, real_home: Path) -> dict[str, str]:
    """4-vector hardened read-only git command scrubber."""
    if not cmd or not cmd.strip():
        return _deny("Empty command is not allowed.")
    if any(ch in cmd for ch in ("\n", "\r", "\x00")):
        return _deny("Control characters are not allowed in commands.")
    if any(ch in cmd for ch in _SHELL_META_CHARS):
        return _deny("Shell metacharacters or globs are not allowed in commands.")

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

        path_err = _validate_git_pathspec(arg, real_workspace, real_home)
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
    """Evaluate a ``PreToolUse`` hook payload and return a fail-closed allow/deny decision."""
    if str(pathway) not in ("low", "yolo"):
        return _deny(f"Unsupported pathway: {pathway!r}")

    all_payload_strings = _iter_string_values(payload)
    if any("\x00" in s for s in all_payload_strings):
        return _deny("Null bytes are not allowed in hook payloads.")

    raw_tool_name = payload.get("tool_name") or payload.get("toolName") or payload.get("name")
    if not isinstance(raw_tool_name, str) or not raw_tool_name.strip():
        return _deny("Missing or invalid tool_name in hook payload.")
    tool_name = raw_tool_name.strip()
    tool_lower = tool_name.lower()

    raw_input: Any = None
    for k in ("tool_input", "toolInput", "input"):
        if k in payload:
            raw_input = payload[k]
            break
    if raw_input is None:
        tool_input: Mapping[str, Any] = {}
    elif isinstance(raw_input, Mapping):
        tool_input = raw_input
    else:
        return _deny("Hook tool_input must be a JSON object.")

    home = home_dir if home_dir is not None else Path.home()
    real_home = Path(os.path.realpath(home))
    real_state_dir = (
        Path(os.path.realpath(state_dir))
        if state_dir is not None
        else _default_state_dir(real_home)
    )
    real_workspace = Path(os.path.realpath(workspace_root))

    # Universal guard (BOTH low and yolo): block any path or command token targeting state_dir.
    for candidate_str in _iter_string_values(tool_input):
        stripped = candidate_str.strip()
        if not stripped:
            continue
        for token in _tokenize_for_state_scan(stripped):
            if "mcp-agy-link" in token and "$XDG_STATE_HOME" in token:
                return _deny("Access to mcp-agy-link state_dir is forbidden.")
            resolved = _resolve_candidate_path(
                token,
                real_workspace=real_workspace,
                real_home=real_home,
            )
            if resolved is not None and _is_within(resolved, real_state_dir):
                return _deny("Access to mcp-agy-link state_dir is forbidden.")

    if pathway == "yolo":
        return _allow()

    # Pathway 1 ("low"): fail-closed allowlist of command tools (RO git only) and RO file tools.
    cmd_value = _extract_command(tool_input)
    if tool_lower in _COMMAND_TOOLS_LOWER or cmd_value is not None:
        return _scrub_git_command(cmd_value or "", real_workspace, real_home)

    if tool_lower not in _READONLY_FILE_TOOLS_LOWER:
        return _deny(f"Tool {tool_name!r} is not permitted in low pathway.")

    extracted_paths = _extract_paths(tool_input)
    if not extracted_paths and tool_lower in _STRICT_PATH_REQUIRED_TOOLS_LOWER:
        return _deny(f"Tool {tool_name!r} requires an explicit target path.")

    protected_home_vaults = (
        real_home / ".gemini",
        real_home / ".ssh",
        real_home / ".aws",
        real_home / ".gnupg",
        real_home / ".password-store",
    )
    for raw_path in extracted_paths:
        resolved = _resolve_candidate_path(
            raw_path,
            real_workspace=real_workspace,
            real_home=real_home,
        )
        if resolved is None:
            return _deny(f"Path {raw_path!r} uses unsupported user home expansion.")
        if not _is_within(resolved, real_workspace):
            return _deny(f"Path {raw_path!r} resolves outside workspace_root.")
        if any(_is_within(resolved, vault) for vault in protected_home_vaults):
            return _deny(f"Path {raw_path!r} targets protected home credential vault.")
        if _matches_secret_pattern(raw_path) or _matches_secret_pattern(str(resolved)):
            return _deny(f"Path {raw_path!r} matches protected secret pattern.")

    return _allow()
