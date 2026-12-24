"""PreToolUse hook guard enforcing fail-closed pathway tool, vault, and git restrictions."""

from __future__ import annotations

import fnmatch
import glob
import os
import re
import shlex
import stat
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_agy_link.models import Pathway

_SHELL_META_CHARS: frozenset[str] = frozenset(
    {";", "|", "&", "`", "$", ">", "<", "(", ")", "*", "?", "[", "]", "{", "}", "~"}
)
_GLOB_META_CHARS: frozenset[str] = frozenset({"*", "?", "[", "]", "{", "}"})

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
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,31}:")
_STATE_SPLIT_RE = re.compile(r"[\s<>|;&`\"'(),=]+")
_MAX_GIT_CONFIG_BYTES = 262_144

_ALLOWED_GIT_CONFIG_SECTIONS: frozenset[str] = frozenset(
    {
        "core",
        "remote",
        "branch",
        "user",
        "init",
        "fetch",
        "pull",
        "push",
        "merge",
        "rebase",
        "status",
        "color",
        "pack",
        "gc",
        "advice",
        "rerere",
        "submodule",
        "tag",
        "commit",
    }
)
_FORBIDDEN_GIT_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "fsmonitor",
        "fsmonitorhookversion",
        "hookspath",
        "sshcommand",
        "gitproxy",
        "askpass",
        "editor",
        "sequenceeditor",
        "pager",
        "alternaterefscommand",
        "command",
        "textconv",
        "external",
        "clean",
        "smudge",
        "process",
        "driver",
        "helper",
        "showsignature",
        "program",
        "uploadpack",
        "receivepack",
        "worktree",
    }
)

_TOOL_NAME_KEYS_LOWER: frozenset[str] = frozenset({"tool_name", "toolname", "name"})
_TOOL_INPUT_KEYS_LOWER: frozenset[str] = frozenset({"tool_input", "toolinput", "input"})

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

_FILE_CONTENT_TOOLS_LOWER: frozenset[str] = frozenset(
    {
        "read_file",
        "read_many_files",
        "view_file",
        "view_file_outline",
        "view_code_item",
    }
)
_GREP_FILE_TOOLS_LOWER: frozenset[str] = frozenset({"grep", "grep_search"})
_DIR_LIST_TOOLS_LOWER: frozenset[str] = frozenset({"list_dir", "list_directory"})
_READONLY_FILE_TOOLS_LOWER: frozenset[str] = (
    _FILE_CONTENT_TOOLS_LOWER | _GREP_FILE_TOOLS_LOWER | _DIR_LIST_TOOLS_LOWER
)

_COMMAND_KEYS_LOWER: frozenset[str] = frozenset({"command", "commandline", "cmd"})
_COMMAND_WORKDIR_KEYS_LOWER: frozenset[str] = frozenset(
    {
        "cwd",
        "dir_path",
        "dirpath",
        "directory",
        "directory_path",
        "directorypath",
        "workdir",
        "working_directory",
    }
)
_SAFE_NON_PATH_COMMAND_KEYS_LOWER: frozenset[str] = frozenset(
    {
        "description",
        "explanation",
        "safetoautorun",
        "safe_to_auto_run",
        "waitmsbeforeasync",
        "wait_ms_before_async",
        "timeout",
        "timeout_ms",
        "toolsummary",
        "tool_summary",
    }
)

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

_SAFE_NON_PATH_FILE_KEYS_LOWER: frozenset[str] = frozenset(
    {
        "start_line",
        "startline",
        "end_line",
        "endline",
        "offset",
        "limit",
        "byte_offset",
        "byteoffset",
        "meta",
        "explanation",
        "description",
        "item_path",
        "node_path",
    }
)
_SAFE_NON_PATH_GREP_KEYS_LOWER: frozenset[str] = frozenset(
    {
        "query",
        "pattern",
        "case_insensitive",
        "caseinsensitive",
        "is_regex",
        "isregex",
        "match_per_line",
        "matchperline",
        "fixed_strings",
        "context",
        "before",
        "after",
        "max_results",
        "limit",
        "explanation",
        "description",
    }
)
_SAFE_NON_PATH_LIST_KEYS_LOWER: frozenset[str] = frozenset(
    {
        "ignore",
        "recursive",
        "explanation",
        "description",
    }
)

_PROTECTED_DIR_SEGMENTS_LOWER: frozenset[str] = frozenset(
    {".gemini", ".ssh", ".aws", ".gnupg", ".password-store", ".kube", ".docker"}
)
_EXACT_SECRET_FILENAMES_LOWER: frozenset[str] = frozenset(
    {".netrc", ".git-credentials", ".npmrc", ".pypirc"}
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
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home / ".local" / "state"
    return Path(os.path.realpath(base / "mcp-agy-link"))


def _protected_state_dirs(real_home: Path, real_state_dir: Path) -> tuple[Path, ...]:
    """Return both configured ``real_state_dir`` and canonical ``~/.local/state/mcp-agy-link``."""
    canonical_home_state = Path(os.path.realpath(real_home / ".local" / "state" / "mcp-agy-link"))
    env_default_state = _default_state_dir(real_home)
    unique: list[Path] = []
    for candidate in (real_state_dir, canonical_home_state, env_default_state):
        if candidate not in unique:
            unique.append(candidate)
    return tuple(unique)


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


def _normalize_uri_or_path(raw: str) -> str | None:
    """Normalize ``file://`` and ``file:`` URIs to POSIX paths; reject other URI schemes."""
    if raw.lower().startswith("file:"):
        rest = raw[5:]
        if rest.startswith("//"):
            after_slashes = rest[2:]
            netloc, sep, url_path = after_slashes.partition("/")
            if not sep or netloc.lower() not in ("", "localhost"):
                return None
            candidate = "/" + url_path
        else:
            candidate = rest
        candidate = candidate.split("?", 1)[0].split("#", 1)[0]
        unquoted = urllib.parse.unquote(candidate)
        if not unquoted or "\x00" in unquoted:
            return None
        return unquoted
    if _URI_SCHEME_RE.match(raw):
        return None
    return raw


def _expand_env_and_home(
    raw: str,
    *,
    real_home: Path,
    real_state_dir: Path,
) -> Path | None:
    """Expand ``$XDG_STATE_HOME``, ``$HOME``, ``~``, and ``~<user>``; return ``None`` on invalid."""
    normalized = _normalize_uri_or_path(raw)
    if normalized is None:
        return None
    state_parent = str(real_state_dir.parent)
    home_str = str(real_home)
    home_user = real_home.name
    expanded_str = (
        normalized.replace("${XDG_STATE_HOME}", state_parent)
        .replace("$XDG_STATE_HOME", state_parent)
        .replace("${HOME}", home_str)
        .replace("$HOME", home_str)
    )
    if expanded_str in ("~", f"~{home_user}"):
        return real_home
    if expanded_str.startswith("~/") or expanded_str.startswith("~\\"):
        return real_home / expanded_str[2:]
    if expanded_str.startswith(f"~{home_user}/") or expanded_str.startswith(f"~{home_user}\\"):
        return real_home / expanded_str[len(home_user) + 2 :]
    if expanded_str.startswith("~"):
        os_expanded = os.path.expanduser(expanded_str)
        if not os_expanded.startswith("~"):
            return Path(os_expanded)
        return None
    return Path(expanded_str)


def _resolve_candidate_path(
    raw: str,
    *,
    real_workspace: Path,
    real_home: Path,
    real_state_dir: Path,
) -> Path | None:
    expanded = _expand_env_and_home(raw, real_home=real_home, real_state_dir=real_state_dir)
    if expanded is None:
        return None
    base = expanded if expanded.is_absolute() else real_workspace / expanded
    return Path(os.path.realpath(base))


def _tokenize_for_state_scan(raw: str) -> list[str]:
    """Yield full string plus shell, redirection, ``--flag=val``, and ``file:`` tokens."""
    candidates: list[str] = [raw]
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()
    for tok in (*tokens, *_STATE_SPLIT_RE.split(raw)):
        cleaned = tok.strip("\"'`;,()<>")
        if cleaned:
            candidates.append(cleaned)
        if "=" in cleaned:
            _, rhs = cleaned.split("=", 1)
            rhs_clean = rhs.strip("\"'`;,()<>")
            if rhs_clean:
                candidates.append(rhs_clean)
    return candidates


def _extract_single_command(tool_input: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Extract command string while failing closed on multi-key command parameter smuggling."""
    matches = [
        (str(key), val)
        for key, val in tool_input.items()
        if str(key).lower() in _COMMAND_KEYS_LOWER
    ]
    if len(matches) > 1:
        return None, "Ambiguous multiple command keys in tool_input."
    if len(matches) == 1:
        _, val = matches[0]
        if not isinstance(val, str):
            return None, "Command parameter must be a string."
        return val, None
    return None, None


def _extract_paths_strict(tool_input: Mapping[str, Any]) -> tuple[list[str], str | None]:
    """Extract candidate paths case-insensitively, failing closed on malformed path values."""
    paths: list[str] = []
    for key, val in tool_input.items():
        if str(key).lower() not in _PATH_KEYS_LOWER:
            continue
        if isinstance(val, str):
            stripped = val.strip()
            if not stripped:
                return [], f"Path parameter {key!r} must not be empty."
            paths.append(stripped)
        elif isinstance(val, (list, tuple)):
            if not val:
                return [], f"Path list parameter {key!r} must not be empty."
            for item in val:
                if not isinstance(item, str) or not item.strip():
                    return [], f"Path list parameter {key!r} contains invalid entry."
                paths.append(item.strip())
        else:
            return [], f"Path parameter {key!r} must be a string or list of strings."
    return paths, None


def _matches_secret_pattern(path_str: str) -> bool:
    """Return True if *path_str* matches any protected secret path pattern (case-insensitive)."""
    normalized = path_str.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    lower_parts = [p.lower() for p in parts]

    if any(seg in _PROTECTED_DIR_SEGMENTS_LOWER for seg in lower_parts):
        return True
    if any(
        lower_parts[idx] == ".config" and lower_parts[idx + 1] in {"gcloud", "gh"}
        for idx in range(len(lower_parts) - 1)
    ):
        return True
    if "antigravity-oauth-token" in normalized.lower():
        return True
    if ".git" in lower_parts:
        git_idx = lower_parts.index(".git")
        if any(seg == "config" or seg.startswith("config.") for seg in lower_parts[git_idx + 1 :]):
            return True
    if any(seg in _EXACT_SECRET_FILENAMES_LOWER for seg in lower_parts):
        return True
    if any(
        (seg.startswith(".") and seg.endswith("_history"))
        or ("credentials" in seg and seg.endswith(".json"))
        for seg in lower_parts
    ):
        return True
    if any(seg.startswith("credentials") or seg.startswith(".env") for seg in lower_parts):
        return True
    return any(
        seg.endswith("_key") or seg.endswith(".pem") or seg.endswith(".key") for seg in lower_parts
    )


def _skip_backslash_newline(raw: str, idx: int) -> int:
    """Return index past ``\\n`` or ``\\r\\n`` continuation at *idx*, or *idx* if none."""
    if raw[idx : idx + 2] == "\\\n":
        return idx + 2
    if raw[idx : idx + 3] == "\\\r\n":
        return idx + 3
    return idx


def _parse_and_validate_git_config(raw: str) -> str | None:
    """Validate ``.git/config`` via Git ``config.c`` token rules (single-line headers & quotes)."""
    text = raw.lstrip("\ufeff")
    if "\x00" in text:
        return "Blocked null byte in .git/config."

    i = 0
    n = len(text)
    current_section: str | None = None

    while i < n:
        nxt = _skip_backslash_newline(text, i)
        if nxt != i:
            i = nxt
            continue
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n", "\f", "\v"):
            i += 1
            continue
        # Comments in Git config.c run strictly to '\n' (ignoring trailing backslashes).
        if ch in ("#", ";"):
            nl = text.find("\n", i + 1)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "[":
            i += 1
            sec_chars: list[str] = []
            while i < n:
                nxt = _skip_backslash_newline(text, i)
                if nxt != i:
                    i = nxt
                    continue
                if text[i].isalnum() or text[i] in (".", "-"):
                    sec_chars.append(text[i])
                    i += 1
                else:
                    break
            sec_raw = "".join(sec_chars)
            sec_name = sec_raw.split(".", 1)[0].lower()
            if not sec_name:
                return "Blocked malformed section header in .git/config."
            while i < n:
                nxt = _skip_backslash_newline(text, i)
                if nxt != i:
                    i = nxt
                elif text[i] in (" ", "\t"):
                    i += 1
                else:
                    break
            if i < n and text[i] == '"':
                i += 1
                while i < n and text[i] != '"':
                    if text[i] == "\\":
                        nxt = _skip_backslash_newline(text, i)
                        i = nxt if nxt != i else min(i + 2, n)
                    elif text[i] in ("\r", "\n"):
                        return "Blocked unclosed subsection quote in .git/config."
                    else:
                        i += 1
                if i >= n:
                    return "Blocked unclosed subsection quote in .git/config."
                i += 1
                while i < n:
                    nxt = _skip_backslash_newline(text, i)
                    if nxt != i:
                        i = nxt
                    elif text[i] in (" ", "\t"):
                        i += 1
                    else:
                        break
            if i >= n or text[i] != "]":
                return "Blocked malformed section header in .git/config."
            i += 1
            if sec_name not in _ALLOWED_GIT_CONFIG_SECTIONS:
                return f"Blocked disallowed .git/config section: [{sec_name}]"
            current_section = sec_name
            # Do NOT skip the rest of the line: Git config.c permits '[section] key = value'.
            continue

        if current_section is None:
            return "Blocked directive outside section in .git/config."

        key_chars: list[str] = []
        while i < n:
            nxt = _skip_backslash_newline(text, i)
            if nxt != i:
                i = nxt
                continue
            if text[i].isalnum() or text[i] == "-":
                key_chars.append(text[i])
                i += 1
            else:
                break
        if not key_chars or not key_chars[0].isalpha():
            return "Blocked malformed key in .git/config."
        key_name = "".join(key_chars).lower()
        if key_name in _FORBIDDEN_GIT_CONFIG_KEYS:
            return f"Blocked disallowed .git/config key: {key_name!r}"

        while i < n:
            nxt = _skip_backslash_newline(text, i)
            if nxt != i:
                i = nxt
            elif text[i] in (" ", "\t"):
                i += 1
            else:
                break

        if i >= n or text[i] in ("\r", "\n", "#", ";"):
            continue
        if text[i] != "=":
            return "Blocked malformed key-value assignment in .git/config."
        i += 1
        in_quotes = False
        while i < n:
            vch = text[i]
            if vch == "\\":
                nxt = _skip_backslash_newline(text, i)
                i = nxt if nxt != i else min(i + 2, n)
                continue
            if vch == '"':
                in_quotes = not in_quotes
                i += 1
                continue
            if not in_quotes and vch in ("#", ";"):
                break
            if vch == "\n":
                if in_quotes:
                    return "Blocked unclosed quote in .git/config value."
                i += 1
                break
            i += 1
        if in_quotes:
            return "Blocked unclosed quote in .git/config value."

    return None


def _inspect_git_config(workspace_root: Path) -> str | None:
    """Require a standalone ``<workspace_root>/.git/config`` and audit INI sections/keys."""
    git_dir = workspace_root / ".git"
    try:
        git_st = os.lstat(git_dir)
    except FileNotFoundError:
        return "Refusing git command in non-repository workspace (missing .git directory)."
    except OSError as exc:
        return f"Unable to stat .git directory: {exc}"
    if stat.S_ISLNK(git_st.st_mode) or not stat.S_ISDIR(git_st.st_mode):
        return "Refusing symlinked or non-directory .git in workspace."

    git_config = git_dir / "config"
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(git_config, flags)
    except OSError as exc:
        return f"Unable to safely inspect .git/config: {exc}"

    try:
        cfg_st = os.fstat(fd)
        if not stat.S_ISREG(cfg_st.st_mode):
            return "Refusing non-regular .git/config file."
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as handle:
            raw = handle.read(_MAX_GIT_CONFIG_BYTES + 1)
    except OSError as exc:
        return f"Unable to read .git/config: {exc}"

    if len(raw) > _MAX_GIT_CONFIG_BYTES:
        return "Blocked oversized .git/config exceeding 256 KiB inspection limit."

    return _parse_and_validate_git_config(raw)


def _is_allowed_git_flag(arg: str) -> bool:
    if arg in _ALLOWED_GIT_FLAGS:
        return True
    if _GIT_U_FLAG_RE.match(arg):
        return True
    return bool(_GIT_MAX_COUNT_EQ_RE.match(arg))


def _validate_git_pathspec(
    token: str,
    real_workspace: Path,
    real_home: Path,
    real_state_dir: Path,
) -> str | None:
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
        real_state_dir=real_state_dir,
    )
    if resolved is None or not _is_within(resolved, real_workspace):
        return f"Blocked git pathspec escaping workspace: {token}"
    if _matches_secret_pattern(str(resolved)):
        return f"Blocked git pathspec resolving to secret: {token}"
    return None


def _scrub_git_command(
    cmd: str,
    real_workspace: Path,
    real_home: Path,
    real_state_dir: Path,
) -> dict[str, str]:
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

        path_err = _validate_git_pathspec(arg, real_workspace, real_home, real_state_dir)
        if path_err is not None:
            return _deny(path_err)

    return _allow()


def _collect_scan_base_dirs(
    tool_input: Mapping[str, Any],
    *,
    real_workspace: Path,
    real_home: Path,
    real_state_dir: Path,
) -> list[Path]:
    """Collect workspace_root plus any Cwd/dir_path or ``cd <dir>`` bases for state_dir scanning."""
    bases: list[Path] = [real_workspace]
    for key, val in tool_input.items():
        k_low = str(key).lower()
        if (
            (k_low in _COMMAND_WORKDIR_KEYS_LOWER or k_low in _PATH_KEYS_LOWER)
            and isinstance(val, str)
            and val.strip()
        ):
            resolved_dir = _resolve_candidate_path(
                val.strip(),
                real_workspace=real_workspace,
                real_home=real_home,
                real_state_dir=real_state_dir,
            )
            if resolved_dir is not None and resolved_dir not in bases:
                bases.append(resolved_dir)
        elif k_low in _COMMAND_KEYS_LOWER and isinstance(val, str):
            toks = _tokenize_for_state_scan(val)
            for idx, tok in enumerate(toks[:-1]):
                if tok == "cd":
                    cd_dir = _resolve_candidate_path(
                        toks[idx + 1],
                        real_workspace=real_workspace,
                        real_home=real_home,
                        real_state_dir=real_state_dir,
                    )
                    if cd_dir is not None and cd_dir not in bases:
                        bases.append(cd_dir)
    return bases


def _token_targets_state_dir(
    token: str,
    *,
    scan_bases: list[Path],
    real_home: Path,
    protected_dirs: tuple[Path, ...],
) -> bool:
    """Return True if *token* (literal, ~user, env, URI, glob, or Cwd-relative) hits state_dir."""
    low_tok = token.lower()
    has_state_marker = any(m in low_tok for m in ("mcp-agy-link", "state.db", ".hmac_key"))
    if has_state_marker and (
        "xdg_state_home" in low_tok
        or token.startswith("~")
        or any(g in token for g in _GLOB_META_CHARS)
    ):
        return True

    for state_dir in protected_dirs:
        expanded = _expand_env_and_home(token, real_home=real_home, real_state_dir=state_dir)
        if expanded is None:
            if has_state_marker:
                return True
            continue
        state_targets = (
            str(state_dir),
            str(state_dir / "state.db"),
            str(state_dir / ".hmac_key"),
        )
        has_glob = any(g in str(expanded) for g in _GLOB_META_CHARS)
        for base in scan_bases:
            candidate = expanded if expanded.is_absolute() else base / expanded
            cand_str = os.path.normpath(str(candidate))
            if has_glob:
                if any(fnmatch.fnmatchcase(t, cand_str) for t in state_targets):
                    return True
                for matched in glob.glob(cand_str):
                    if _is_within(Path(os.path.realpath(matched)), state_dir):
                        return True
            else:
                resolved = Path(os.path.realpath(candidate))
                if _is_within(resolved, state_dir):
                    return True
    return False


def _validate_low_command_tool_input(
    tool_input: Mapping[str, Any],
    real_workspace: Path,
    real_home: Path,
    real_state_dir: Path,
) -> str | None:
    """Reject env/unknown keys and require any cwd/dir_path on command tools == workspace_root."""
    for key, val in tool_input.items():
        k_low = str(key).lower()
        if k_low in _COMMAND_KEYS_LOWER or k_low in _SAFE_NON_PATH_COMMAND_KEYS_LOWER:
            continue
        if k_low in _COMMAND_WORKDIR_KEYS_LOWER:
            if not isinstance(val, str) or not val.strip():
                return f"Command working-directory key {key!r} must be a non-empty string."
            raw_wd = val.strip()
            norm_wd = _normalize_uri_or_path(raw_wd)
            if norm_wd is None:
                return f"Command working-directory {raw_wd!r} uses unsupported URI scheme."
            if any(ch in raw_wd or ch in norm_wd for ch in _GLOB_META_CHARS) or (
                "$" in raw_wd or "$" in norm_wd
            ):
                return f"Command working-directory {raw_wd!r} contains forbidden metacharacters."
            resolved_wd = _resolve_candidate_path(
                raw_wd,
                real_workspace=real_workspace,
                real_home=real_home,
                real_state_dir=real_state_dir,
            )
            if resolved_wd != real_workspace:
                return f"Command working-directory {raw_wd!r} must equal workspace_root."
            continue
        return f"Parameter {key!r} is not permitted on command tools in low pathway."
    return None


def _validate_low_tool_keys(tool_lower: str, tool_input: Mapping[str, Any]) -> str | None:
    """Reject unrecognized or glob-filter parameter keys on read-only file/grep/list tools."""
    if tool_lower in _FILE_CONTENT_TOOLS_LOWER:
        allowed_non_path = _SAFE_NON_PATH_FILE_KEYS_LOWER
    elif tool_lower in _GREP_FILE_TOOLS_LOWER:
        allowed_non_path = _SAFE_NON_PATH_GREP_KEYS_LOWER
    else:
        allowed_non_path = _SAFE_NON_PATH_LIST_KEYS_LOWER

    for key, val in tool_input.items():
        k_low = str(key).lower()
        if k_low in _PATH_KEYS_LOWER:
            continue
        if k_low not in allowed_non_path:
            return f"Parameter {key!r} is not permitted on {tool_lower!r} in low pathway."
        if tool_lower in _DIR_LIST_TOOLS_LOWER and k_low == "recursive" and bool(val):
            return "Recursive directory listing is not permitted in low pathway."
    return None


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
    if any("\x00" in s or "%00" in s.lower() for s in all_payload_strings):
        return _deny("Null bytes are not allowed in hook payloads.")

    name_matches = [
        (str(k), v) for k, v in payload.items() if str(k).lower() in _TOOL_NAME_KEYS_LOWER
    ]
    if len(name_matches) != 1:
        return _deny("Missing or ambiguous tool_name keys in hook payload.")
    raw_tool_name = name_matches[0][1]
    if not isinstance(raw_tool_name, str) or not raw_tool_name.strip():
        return _deny("Missing or invalid tool_name in hook payload.")
    tool_name = raw_tool_name.strip()
    tool_lower = tool_name.lower()

    input_matches = [
        (str(k), v) for k, v in payload.items() if str(k).lower() in _TOOL_INPUT_KEYS_LOWER
    ]
    if len(input_matches) > 1:
        return _deny("Ambiguous multiple tool_input keys in hook payload.")
    raw_input: Any = input_matches[0][1] if input_matches else None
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
    protected_dirs = _protected_state_dirs(real_home, real_state_dir)
    real_workspace = Path(os.path.realpath(workspace_root))

    # Universal guard (low and yolo): block paths, URIs, env vars, globs, ~user, or Cwd-relative
    # references targeting state_dir ($XDG_STATE_HOME/mcp-agy-link and ~/.local/state/mcp-agy-link).
    scan_bases = _collect_scan_base_dirs(
        tool_input,
        real_workspace=real_workspace,
        real_home=real_home,
        real_state_dir=real_state_dir,
    )
    for candidate_str in _iter_string_values(tool_input):
        stripped = candidate_str.strip()
        if not stripped:
            continue
        for token in _tokenize_for_state_scan(stripped):
            if _token_targets_state_dir(
                token,
                scan_bases=scan_bases,
                real_home=real_home,
                protected_dirs=protected_dirs,
            ):
                return _deny("Access to mcp-agy-link state_dir is forbidden.")

    cmd_value, cmd_err = _extract_single_command(tool_input)
    if cmd_err is not None:
        return _deny(cmd_err)

    if pathway == "yolo":
        return _allow()

    # Pathway 1 ("low"): fail-closed allowlist of command tools (RO git only) and RO file tools.
    if tool_lower in _COMMAND_TOOLS_LOWER:
        cmd_key_err = _validate_low_command_tool_input(
            tool_input,
            real_workspace,
            real_home,
            real_state_dir,
        )
        if cmd_key_err is not None:
            return _deny(cmd_key_err)
        return _scrub_git_command(cmd_value or "", real_workspace, real_home, real_state_dir)

    if cmd_value is not None:
        return _deny(f"Command parameters are not permitted on tool {tool_name!r} in low pathway.")

    if tool_lower not in _READONLY_FILE_TOOLS_LOWER:
        return _deny(f"Tool {tool_name!r} is not permitted in low pathway.")

    key_err = _validate_low_tool_keys(tool_lower, tool_input)
    if key_err is not None:
        return _deny(key_err)

    extracted_paths, path_err = _extract_paths_strict(tool_input)
    if path_err is not None:
        return _deny(path_err)

    if not extracted_paths:
        if tool_lower in _DIR_LIST_TOOLS_LOWER:
            extracted_paths = [str(real_workspace)]
        else:
            return _deny(f"Tool {tool_name!r} requires an explicit target file path.")

    protected_home_vaults = (
        real_home / ".gemini",
        real_home / ".ssh",
        real_home / ".aws",
        real_home / ".gnupg",
        real_home / ".password-store",
        real_home / ".kube",
        real_home / ".docker",
        real_home / ".config" / "gcloud",
        real_home / ".config" / "gh",
    )
    for raw_path in extracted_paths:
        norm_path = _normalize_uri_or_path(raw_path)
        if norm_path is None:
            return _deny(f"Path {raw_path!r} uses unsupported or malformed URI scheme.")
        if any(ch in raw_path or ch in norm_path for ch in _GLOB_META_CHARS):
            return _deny(f"Wildcard globs are not permitted in low pathway paths: {raw_path!r}")
        if "$" in raw_path or "$" in norm_path:
            return _deny(f"Environment variable expansion is not permitted in paths: {raw_path!r}")
        resolved = _resolve_candidate_path(
            raw_path,
            real_workspace=real_workspace,
            real_home=real_home,
            real_state_dir=real_state_dir,
        )
        if resolved is None:
            return _deny(f"Path {raw_path!r} uses unsupported URI scheme or user home expansion.")
        if not _is_within(resolved, real_workspace):
            return _deny(f"Path {raw_path!r} resolves outside workspace_root.")
        if any(_is_within(resolved, vault) for vault in protected_home_vaults):
            return _deny(f"Path {raw_path!r} targets protected home credential vault.")
        if (
            _matches_secret_pattern(raw_path)
            or _matches_secret_pattern(norm_path)
            or _matches_secret_pattern(str(resolved))
        ):
            return _deny(f"Path {raw_path!r} matches protected secret pattern.")
        if tool_lower not in _DIR_LIST_TOOLS_LOWER and resolved.is_dir():
            return _deny(
                f"Directory target {raw_path!r} is not permitted on file/grep tool {tool_name!r}."
            )

    return _allow()
