"""PreToolUse hook guard enforcing fail-closed pathway tool, vault, and git restrictions."""

from __future__ import annotations

import contextlib
import fnmatch
import os
import re
import shlex
import stat
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_agy_link.models import Pathway

_SHELL_META_CHARS: frozenset[str] = frozenset(
    {
        ";",
        "|",
        "&",
        "`",
        "$",
        ">",
        "<",
        "(",
        ")",
        "*",
        "?",
        "[",
        "]",
        "{",
        "}",
        "~",
        "^",
        *(chr(i) for i in range(0x20)),
        chr(0x7F),
    }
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
_GIT_U_FLAG_RE = re.compile(r"^-U(?:[0-9]|1[0-9]|20)$")
_GIT_MAX_COUNT_EQ_RE = re.compile(r"^--max-count=\d+$")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,31}:")
_STATE_SPLIT_RE = re.compile(r"[\s<>|;&`\"'(),=]+")
_BACKSLASH_UNESCAPE_RE = re.compile(r"\\(.)")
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
        "attributesfile",
        "excludesfile",
        "vcs",
        "promisor",
        "partialclonefilter",
        "proxy",
        "submodulesummary",
    }
)

_TOOL_NAME_KEYS_LOWER: frozenset[str] = frozenset({"tool_name", "toolname", "name"})
_TOOL_INPUT_KEYS_LOWER: frozenset[str] = frozenset({"tool_input", "toolinput", "input"})
_ALLOWED_TOP_LEVEL_KEYS_LOWER: frozenset[str] = (
    _TOOL_NAME_KEYS_LOWER
    | _TOOL_INPUT_KEYS_LOWER
    | {
        "hook_event_name",
        "hookeventname",
        "session_id",
        "sessionid",
        "cwd",
        "transcript_path",
        "transcriptpath",
    }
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
        "item_path",
        "node_path",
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
    {
        ".netrc",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".my.cnf",
        ".vault-token",
        ".s3cfg",
        ".boto",
        ".htpasswd",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "token.json",
        "auth.json",
        "state.db",
        "state.db-wal",
        "state.db-shm",
        "state.db-journal",
        ".hmac_key",
    }
)
_SECRET_EXTENSIONS_LOWER: tuple[str, ...] = (
    "_key",
    ".pem",
    ".key",
    ".env",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ppk",
    ".ovpn",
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


def _iter_string_values(
    obj: Any,
    *,
    max_depth: int = 32,
    max_nodes: int = 4096,
) -> list[str]:
    """Iteratively collect string keys and values from *obj* with depth/node bounds."""
    found: list[str] = []
    stack: list[tuple[Any, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("Hook payload exceeds maximum nesting depth.")
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("Hook payload exceeds maximum node count.")
        if isinstance(current, str):
            found.append(current)
        elif isinstance(current, Mapping):
            for key, val in current.items():
                if isinstance(key, str):
                    found.append(key)
                stack.append((val, depth + 1))
        elif isinstance(current, (list, tuple)):
            for item in current:
                stack.append((item, depth + 1))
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
        unquoted = candidate
        for _ in range(3):
            next_val = urllib.parse.unquote(unquoted)
            if next_val == unquoted:
                break
            unquoted = next_val
        if not unquoted or "\x00" in unquoted or "%00" in unquoted.lower():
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
    realpath_cache: dict[str, Path] | None = None,
) -> Path | None:
    expanded = _expand_env_and_home(raw, real_home=real_home, real_state_dir=real_state_dir)
    if expanded is None:
        return None
    base = expanded if expanded.is_absolute() else real_workspace / expanded
    if realpath_cache is None:
        return Path(os.path.realpath(base))
    return _cached_realpath(str(base), realpath_cache)


_FAST_SPLIT_SPECIAL_RE = re.compile(r"""[\\'"`;&|()<>]""")


def _tokenize_for_state_scan(raw: str) -> list[str]:
    """Yield full string plus shell, redirection, ``--flag=val``, unescaped, and URI tokens."""
    candidates: list[str] = [raw]
    tokens = raw.split() if _FAST_SPLIT_SPECIAL_RE.search(raw) is None else _split_shell_tokens(raw)
    for tok in (*tokens, *_STATE_SPLIT_RE.split(raw)):
        cleaned = tok.strip().strip("\"'`;,()<>")
        if not cleaned:
            continue
        variants = [cleaned]
        if "\\" in cleaned:
            unesc = _BACKSLASH_UNESCAPE_RE.sub(r"\1", cleaned).strip("\"'`;,()<>")
            if unesc and unesc != cleaned:
                variants.append(unesc)
        for item in variants:
            candidates.append(item)
            if "=" in item:
                _, rhs = item.split("=", 1)
                rhs_clean = rhs.strip("\"'`;,()<>")
                if rhs_clean:
                    candidates.append(rhs_clean)
    return list(dict.fromkeys(candidates))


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


def _matches_secret_pattern(path_str: str, *, workspace_root: Path | None = None) -> bool:
    """Return True if *path_str* matches any protected secret path pattern (case-insensitive)."""
    target_str = path_str
    if workspace_root is not None:
        try:
            target_str = str(Path(path_str).relative_to(workspace_root))
        except ValueError:
            target_str = path_str
    normalized = target_str.replace("\\", "/")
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
        if any(
            seg == "config" or seg.startswith("config.") or seg == "fetch_head"
            for seg in lower_parts[git_idx + 1 :]
        ):
            return True
    if any(seg in _EXACT_SECRET_FILENAMES_LOWER for seg in lower_parts):
        return True
    if any(
        (seg.startswith(".") and seg.endswith("_history"))
        or ("credentials" in seg and seg.endswith(".json"))
        or (seg.startswith("service-account") and seg.endswith(".json"))
        for seg in lower_parts
    ):
        return True
    if any(seg.startswith("credentials") or seg.startswith(".env") for seg in lower_parts):
        return True
    return any(seg.endswith(_SECRET_EXTENSIONS_LOWER) for seg in lower_parts)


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


def _read_git_config_fd(
    dir_fd: int,
    filename: str,
    label: str,
    *,
    ignore_missing: bool = False,
) -> str | None:
    """Safely open, fstat, byte-cap, and validate a git config file relative to *dir_fd*."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd: int | None = None
    try:
        fd = os.open(filename, flags, dir_fd=dir_fd)
        cfg_st = os.fstat(fd)
        if not stat.S_ISREG(cfg_st.st_mode):
            return f"Refusing non-regular {label} file."
        handle = os.fdopen(fd, "rb")
        fd = None  # Ownership transferred to handle
        with handle:
            raw_bytes = handle.read(_MAX_GIT_CONFIG_BYTES + 1)
    except FileNotFoundError:
        if ignore_missing:
            return None
        return f"Unable to safely inspect {label}: file not found"
    except OSError as exc:
        return f"Unable to safely inspect {label}: {exc}"
    finally:
        if fd is not None:
            os.close(fd)

    if len(raw_bytes) > _MAX_GIT_CONFIG_BYTES:
        return f"Blocked oversized {label} exceeding 256 KiB inspection limit."

    return _parse_and_validate_git_config(raw_bytes.decode("utf-8", errors="replace"))


def _inspect_git_modules(git_fd: int) -> str | None:
    """Inspect any ``.git/modules/<name>/config`` files for disallowed sections/keys."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        modules_fd = os.open("modules", dir_flags, dir_fd=git_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"Unable to safely inspect .git/modules: {exc}"

    stack: list[tuple[int, str, int]] = [(modules_fd, ".git/modules", 0)]
    inspected = 0
    try:
        while stack:
            cur_fd, cur_label, depth = stack.pop()
            try:
                if depth > 4 or inspected >= 64:
                    return "Blocked excessively deep or large .git/modules hierarchy."
                inspected += 1
                err = _read_git_config_fd(
                    cur_fd,
                    "config",
                    f"{cur_label}/config",
                    ignore_missing=True,
                )
                if err is not None:
                    return err
                for entry_name in os.listdir(cur_fd):
                    if entry_name in (".", "..") or entry_name == "config":
                        continue
                    if inspected + len(stack) >= 64:
                        return "Blocked excessively deep or large .git/modules hierarchy."
                    try:
                        entry_st = os.lstat(entry_name, dir_fd=cur_fd)
                    except OSError as exc:
                        return f"Unable to stat .git/modules entry {cur_label}/{entry_name}: {exc}"
                    if stat.S_ISLNK(entry_st.st_mode):
                        return f"Refusing symlinked .git/modules entry {cur_label}/{entry_name}."
                    if not stat.S_ISDIR(entry_st.st_mode):
                        continue
                    try:
                        sub_fd = os.open(entry_name, dir_flags, dir_fd=cur_fd)
                    except OSError as exc:
                        return f"Refusing unsafe .git/modules entry {cur_label}/{entry_name}: {exc}"
                    stack.append((sub_fd, f"{cur_label}/{entry_name}", depth + 1))
            finally:
                os.close(cur_fd)
    except OSError as exc:
        return f"Unable to safely inspect .git/modules: {exc}"
    finally:
        while stack:
            rem_fd, _, _ = stack.pop()
            with contextlib.suppress(OSError):
                os.close(rem_fd)
    return None


def _inspect_git_config(workspace_root: Path) -> str | None:
    """Require a standalone ``<workspace_root>/.git/config`` and audit INI sections/keys."""
    git_dir = workspace_root / ".git"
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        git_fd = os.open(git_dir, dir_flags)
    except FileNotFoundError:
        return "Refusing git command in non-repository workspace (missing .git directory)."
    except OSError as exc:
        return f"Refusing symlinked or non-directory .git in workspace: {exc}"

    try:
        commondir_flags = (
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            cd_fd = os.open("commondir", commondir_flags, dir_fd=git_fd)
        except FileNotFoundError:
            pass
        except OSError as exc:
            return f"Refusing .git/commondir indirection: {exc}"
        else:
            os.close(cd_fd)
            return "Refusing git repository with .git/commondir indirection."

        err = _read_git_config_fd(git_fd, "config", ".git/config")
        if err is not None:
            return err
        return _inspect_git_modules(git_fd)
    finally:
        os.close(git_fd)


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
    *,
    require_regular_file: bool = False,
) -> str | None:
    """Validate a positional git pathspec or ``rev:path`` token."""
    if not token or not token.strip():
        return "Blocked empty git pathspec."
    if token.startswith(":"):
        return f"Blocked git magic/index pathspec: {token}"
    if ":" in token:
        _, target = token.split(":", 1)
        if not target or ":" in target or target.startswith("~"):
            return f"Blocked multi-colon or tilde git object spec: {token}"
    else:
        target = token

    if target in (".", "./", "..", "../") or target.endswith("/.") or target.endswith("/.."):
        return f"Blocked directory/dot git pathspec: {token}"

    if _matches_secret_pattern(target, workspace_root=real_workspace):
        return f"Blocked secret pathspec in git command: {token}"

    resolved = _resolve_candidate_path(
        target,
        real_workspace=real_workspace,
        real_home=real_home,
        real_state_dir=real_state_dir,
    )
    if resolved is None or not _is_within(resolved, real_workspace):
        return f"Blocked git pathspec escaping workspace: {token}"
    if resolved == real_workspace or resolved.is_dir():
        return f"Blocked directory git pathspec: {token}"
    if require_regular_file and not resolved.is_file():
        return f"Blocked non-file git pathspec in content diff/show: {token}"
    if _matches_secret_pattern(str(resolved), workspace_root=real_workspace):
        return f"Blocked git pathspec resolving to secret: {token}"
    return None


_RAW_BLOB_SHA_RE = re.compile(r"^[0-9a-fA-F]{4,64}$")
_SUMMARY_ONLY_GIT_FLAGS: frozenset[str] = frozenset({"--stat", "--name-only", "--name-status"})


def _scrub_git_command(
    cmd: str,
    real_workspace: Path,
    real_home: Path,
    real_state_dir: Path,
) -> dict[str, str]:
    """4-vector hardened read-only git command scrubber."""
    if not cmd or not cmd.strip():
        return _deny("Empty command is not allowed.")
    if any(ch in cmd for ch in _SHELL_META_CHARS):
        return _deny(
            "Control characters, shell metacharacters, or globs are not allowed in commands."
        )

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

    pre_dash_args = argv[2 : argv.index("--", 2)] if "--" in argv[2:] else argv[2:]
    has_summary_flag = any(arg in _SUMMARY_ONLY_GIT_FLAGS for arg in pre_dash_args)
    seen_double_dash = False
    has_post_dash_path = False
    for arg in argv[2:]:
        if not seen_double_dash:
            if arg == "--":
                seen_double_dash = True
                continue
            if arg.startswith("-"):
                if not _is_allowed_git_flag(arg):
                    return _deny(f"Disallowed git flag: {arg}")
                continue
            if argv[1] in ("diff", "show") and _RAW_BLOB_SHA_RE.match(arg):
                return _deny(f"Blocked raw git object hash in {argv[1]}: {arg}")
            if argv[1] in ("diff", "show") and arg.startswith("@:"):
                return _deny(f"Blocked '@:' blob revision shortcut in {argv[1]}: {arg}")
            if argv[1] == "show" and has_summary_flag and ":" in arg:
                return _deny(f"Blocked rev:path blob spec with summary flag in git show: {arg}")
            if (
                argv[1] in ("diff", "show")
                and not has_summary_flag
                and (arg == "@" or arg.startswith(("@{", "@~", "@^", "@:")))
            ):
                return _deny(f"Blocked '@' revision shortcut in {argv[1]}: {arg}")

        if seen_double_dash:
            if arg.startswith("-"):
                return _deny(f"Pathspec after '--' must not start with '-': {arg}")
            has_post_dash_path = True

        path_err = _validate_git_pathspec(
            arg,
            real_workspace,
            real_home,
            real_state_dir,
            require_regular_file=(
                argv[1] in ("diff", "show")
                and ((":" in arg) or (seen_double_dash and not has_summary_flag))
            ),
        )
        if path_err is not None:
            return _deny(path_err)

    if argv[1] in ("diff", "show") and not has_summary_flag and not has_post_dash_path:
        return _deny(
            f"git {argv[1]} requires --stat/--name-only/--name-status "
            "or an explicit pathspec after '--'."
        )

    return _allow()


_MAX_SCAN_BASES = 64
_MAX_CHDIR_RECURSION_DEPTH = 4
_CD_FLAG_CHARS = frozenset({"P", "L", "n", "e", "@"})
_ENV_NOARG_LONG_FLAGS = frozenset(
    {
        "--ignore-environment",
        "--null",
        "--debug",
        "--list-signal-handling",
        "--ignore-signal",
        "--block-signal",
        "--default-signal",
    }
)
_ENV_ARG_FLAGS = frozenset({"-u", "--unset", "-a", "--argv0", "-f", "--file"})
_ENV_EQ_PREFIXES = (
    "--unset=",
    "--argv0=",
    "--file=",
    "--ignore-signal=",
    "--block-signal=",
    "--default-signal=",
)
_GIT_TWO_TOKEN_FLAGS = frozenset(
    {
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--config-env",
        "--super-prefix",
        "--attr-source",
    }
)
_SHELL_TWO_TOKEN_LONG_FLAGS = frozenset({"--rcfile", "--init-file"})
_SHELL_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_MAX_QUOTE_SUBST_DEPTH = 16
_THREE_CHAR_SHELL_OPS = frozenset({"&>>", ">>&", "<<-", "<<<"})
_TWO_CHAR_SHELL_OPS = frozenset({"&&", "||", "|&", "&>", ">&", "<&", "<<", ">>", "<>", ">|"})
_ONE_CHAR_SHELL_OPS = frozenset({";", "|", "&", "(", ")", "`", "<", ">"})
_LIST_SEP_OPS = frozenset({";", "&&", "||", "&", "\n"})
_PIPE_OPS = frozenset({"|", "|&"})
_REDIR_OPS = frozenset({"<", ">", ">>", "<<", "<<-", "<<<", ">&", "<&", "<>", "&>", "&>>", ">|"})
_CMD_BOUNDARY_OPS = _LIST_SEP_OPS | _PIPE_OPS | frozenset({"(", ")", "`"})
_SHELL_OPERATORS = frozenset({";", "&&", "||", "|", "&", "(", ")", "`", "<", ">"})
_SHELL_COMPOUND_PREFIX_KEYWORDS = frozenset(
    {"then", "else", "elif", "do", "if", "while", "until", "!", "{", "}", "time"}
)
_SHELL_VAR_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=.*$", re.DOTALL)
_ANSI_C_ESCAPES: dict[str, str] = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_OCT_CHARS = frozenset("01234567")
_PLAIN_WORD_CHUNK_RE = re.compile(r"""[^\\\s'"$#;&|()`<>]+""")
_HORIZ_WS_RUN_RE = re.compile(r"[ \t\r\f\v]+")
_DQ_PLAIN_CHUNK_RE = re.compile(r'[^\\"`$]+')
_ANSI_C_PLAIN_CHUNK_RE = re.compile(r"[^\\']+")


@dataclass(frozen=True, slots=True)
class _ShellTok:
    """Typed shell token distinguishing unquoted operators from literal/quoted words."""

    text: str
    is_op: bool = False
    substs: tuple[str, ...] = ()


def _scan_ansi_c_quote(command: str, start_idx: int) -> tuple[str, int] | None:
    """Scan ANSI-C ``$'...'`` starting after ``$'``; return ``(decoded, next_idx)`` or ``None``."""
    k = start_idx
    n = len(command)
    sub: list[str] = []
    while k < n:
        m_plain = _ANSI_C_PLAIN_CHUNK_RE.match(command, k)
        if m_plain is not None:
            sub.append(m_plain.group(0))
            k = m_plain.end()
            continue
        ch = command[k]
        if ch == "'":
            return "".join(sub), k + 1
        if k + 1 >= n:
            return None
        esc = command[k + 1]
        if esc in _ANSI_C_ESCAPES:
            sub.append(_ANSI_C_ESCAPES[esc])
            k += 2
        elif esc == "x":
            h_end = k + 2
            while h_end < min(k + 4, n) and command[h_end] in _HEX_CHARS:
                h_end += 1
            if h_end > k + 2:
                sub.append(chr(int(command[k + 2 : h_end], 16)))
                k = h_end
            else:
                sub.append("\\x")
                k += 2
        elif esc in _OCT_CHARS:
            o_end = k + 1
            while o_end < min(k + 4, n) and command[o_end] in _OCT_CHARS:
                o_end += 1
            sub.append(chr(int(command[k + 1 : o_end], 8) & 0xFF))
            k = o_end
        elif esc in ("u", "U"):
            max_len = 4 if esc == "u" else 8
            u_end = k + 2
            while u_end < min(k + 2 + max_len, n) and command[u_end] in _HEX_CHARS:
                u_end += 1
            if u_end > k + 2:
                cp = int(command[k + 2 : u_end], 16)
                valid_cp = cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF)
                sub.append(chr(cp) if valid_cp else "\ufffd")
                k = u_end
            else:
                sub.append("\\" + esc)
                k += 2
        else:
            sub.append("\\" + esc)
            k += 2
    return None


def _parse_heredoc_delim(text: str, pos: int) -> tuple[str, bool, int] | None:
    """Parse ``<<[-]?'?DELIM'?`` starting at ``<<``; return ``(delim, strip_tabs, next_idx)``."""
    n = len(text)
    if pos + 2 >= n or text[pos : pos + 2] != "<<" or text[pos : pos + 3] == "<<<":
        return None
    k = pos + 2
    strip_tabs = False
    if k < n and text[k] == "-":
        strip_tabs = True
        k += 1
    while k < n and text[k] in " \t":
        k += 1
    if k >= n:
        return None
    delim_chars: list[str] = []
    while k < n and text[k] not in " \t\r\n;|&()<>":
        ch = text[k]
        if ch == "'":
            end_q = text.find("'", k + 1)
            if end_q == -1:
                return None
            delim_chars.append(text[k + 1 : end_q])
            k = end_q + 1
        elif ch == '"':
            k += 1
            closed = False
            while k < n:
                dc = text[k]
                if dc == "\\" and k + 1 < n:
                    nxt = text[k + 1]
                    if nxt == "\n":
                        k += 2
                        continue
                    if nxt == "\r" and k + 2 < n and text[k + 2] == "\n":
                        k += 3
                        continue
                    if nxt in ('"', "\\", "$", "`"):
                        delim_chars.append(nxt)
                    else:
                        delim_chars.append("\\")
                        delim_chars.append(nxt)
                    k += 2
                    continue
                if dc == '"':
                    closed = True
                    k += 1
                    break
                delim_chars.append(dc)
                k += 1
            if not closed:
                return None
        elif ch == "\\" and k + 1 < n:
            delim_chars.append(text[k + 1])
            k += 2
        else:
            delim_chars.append(ch)
            k += 1
    delim = "".join(delim_chars)
    if not delim:
        return None
    return delim, strip_tabs, k


def _consume_heredocs(text: str, pos: int, queue: list[tuple[str, bool]]) -> int | None:
    """Advance *pos* past all queued heredoc bodies; return next index or ``None`` on EOF."""
    n = len(text)
    k = pos
    for delim, strip_tabs in queue:
        matched = False
        while k < n:
            nl = text.find("\n", k)
            line_end = n if nl == -1 else nl
            line = text[k:line_end]
            if line.endswith("\r"):
                line = line[:-1]
            cand = line.lstrip("\t") if strip_tabs else line
            k = n if nl == -1 else nl + 1
            if cand == delim:
                matched = True
                break
        if not matched:
            return None
    queue.clear()
    return k


def _scan_quote_or_subst_iterative(
    text: str,
    start_idx: int,
    *,
    initial_kind: str,
) -> tuple[str, list[str], int] | None:
    """Iterative stack-based quote/``$(...)`` scanner with hard depth cap and strict O(N) time."""
    n = len(text)
    stack: list[list[Any]] = []
    if initial_kind == "dq":
        stack.append(["dq", [], [], start_idx])
    else:
        stack.append(["cs", start_idx, 1, [], [], False, True])
    k = start_idx

    while k < n and stack:
        frame = stack[-1]
        kind: str = frame[0]

        if kind == "dq":
            sub: list[str] = frame[1]
            substs: list[str] = frame[2]
            m_plain = _DQ_PLAIN_CHUNK_RE.match(text, k)
            if m_plain is not None:
                sub.append(m_plain.group(0))
                k = m_plain.end()
                continue
            ch = text[k]
            if ch == "\\":
                if k + 1 >= n:
                    return None
                nxt = text[k + 1]
                if nxt == "\n":
                    k += 2
                    continue
                if nxt == "\r" and k + 2 < n and text[k + 2] == "\n":
                    k += 3
                    continue
                if nxt in ('"', "\\", "$", "`"):
                    sub.append(nxt)
                else:
                    sub.append("\\")
                    sub.append(nxt)
                k += 2
                continue
            if ch == '"':
                closed_text = "".join(sub)
                closed_substs = substs
                next_k = k + 1
                stack.pop()
                if not stack:
                    return closed_text, closed_substs, next_k
                k = next_k
                continue
            if ch == "`":
                bt_buf: list[str] = []
                m = k + 1
                bt_closed = False
                while m < n:
                    if text[m] == "\\" and m + 1 < n:
                        if text[m + 1] in ("\\", "`", "$", '"'):
                            bt_buf.append(text[m + 1])
                        else:
                            bt_buf.append("\\")
                            bt_buf.append(text[m + 1])
                        m += 2
                        continue
                    if text[m] == "`":
                        bt_closed = True
                        m += 1
                        break
                    bt_buf.append(text[m])
                    m += 1
                if bt_closed:
                    bt_str = "".join(bt_buf)
                    substs.append(bt_str)
                    sub.append(f"`{bt_str}`")
                    k = m
                    continue
                return None
            if ch == "$" and k + 1 < n and text[k + 1] == "(":
                if len(stack) >= _MAX_QUOTE_SUBST_DEPTH:
                    raise ValueError(
                        "Exceeded maximum quote/substitution nesting depth in hook payload."
                    )
                stack.append(["cs", k + 2, 1, [], [], False, True])
                k += 2
                continue
            sub.append(ch)
            k += 1
            continue

        # kind == "cs": scanning $(...) starting at frame[1]
        cs_start: int = frame[1]
        paren_depth: int = frame[2]
        heredocs: list[tuple[str, bool]] = frame[3]
        case_stack: list[str] = frame[4]
        at_word_start: bool = frame[6]

        ch = text[k]
        if ch == "\\":
            if k + 1 >= n:
                return None
            k += 2
            frame[6] = False
            continue
        if ch == "\n":
            k += 1
            if heredocs:
                after_hd = _consume_heredocs(text, k, heredocs)
                if after_hd is None:
                    return None
                k = after_hd
            frame[6] = True
            continue
        if ch in " \t\r\f\v":
            k += 1
            frame[6] = True
            continue
        if ch == "#" and at_word_start:
            nl = text.find("\n", k + 1)
            k = n if nl == -1 else nl
            continue
        if ch == "$" and k + 1 < n and text[k + 1] == "'":
            ansi_res = _scan_ansi_c_quote(text, k + 2)
            if ansi_res is None:
                return None
            _, k = ansi_res
            frame[6] = False
            continue
        if ch == "'":
            end_sq = text.find("'", k + 1)
            if end_sq == -1:
                return None
            k = end_sq + 1
            frame[6] = False
            continue
        if ch == '"' or (ch == "$" and k + 1 < n and text[k + 1] == '"'):
            if len(stack) >= _MAX_QUOTE_SUBST_DEPTH:
                raise ValueError(
                    "Exceeded maximum quote/substitution nesting depth in hook payload."
                )
            q_off = 2 if ch == "$" else 1
            stack.append(["dq", [], [], k + q_off])
            k += q_off
            frame[6] = False
            continue
        if ch == "$" and k + 1 < n and text[k + 1] == "(":
            if len(stack) >= _MAX_QUOTE_SUBST_DEPTH:
                raise ValueError(
                    "Exceeded maximum quote/substitution nesting depth in hook payload."
                )
            stack.append(["cs", k + 2, 1, [], [], False, True])
            k += 2
            frame[6] = False
            continue
        if ch == "<" and k + 1 < n and text[k + 1] == "<":
            hd = _parse_heredoc_delim(text, k)
            if hd is not None:
                delim, strip_tabs, k = hd
                heredocs.append((delim, strip_tabs))
                frame[6] = False
                continue
        if ch == ";" and k + 1 < n and text[k + 1] in (";", "&"):
            if case_stack:
                case_stack[-1] = "pattern"
            k += 3 if text[k : k + 3] == ";;&" else 2
            frame[6] = True
            continue
        if ch == "(":
            if case_stack and case_stack[-1] == "pattern":
                frame[5] = True
                k += 1
                frame[6] = True
                continue
            frame[2] = paren_depth + 1
            k += 1
            frame[6] = True
            continue
        if ch == ")":
            if case_stack and case_stack[-1] == "pattern":
                case_stack[-1] = "body"
                frame[5] = False
                k += 1
                frame[6] = True
                continue
            paren_depth -= 1
            frame[2] = paren_depth
            if paren_depth == 0:
                inner_cs = text[cs_start:k]
                next_k = k + 1
                stack.pop()
                if not stack:
                    return inner_cs, [], next_k
                parent = stack[-1]
                if parent[0] == "dq":
                    parent[2].append(inner_cs)
                    parent[1].append(f"$({inner_cs})")
                else:
                    parent[6] = False
                k = next_k
                continue
            k += 1
            frame[6] = True
            continue
        if ch in ";&|<>`":
            k += 1
            frame[6] = True
            continue
        if at_word_start and (ch.isalpha() or ch == "_"):
            w_end = k + 1
            while w_end < n and (text[w_end].isalnum() or text[w_end] == "_"):
                w_end += 1
            word = text[k:w_end]
            if word == "case":
                case_stack.append("header")
            elif word == "in" and case_stack and case_stack[-1] == "header":
                case_stack[-1] = "pattern"
            elif word == "esac" and case_stack:
                case_stack.pop()
            k = w_end
            frame[6] = False
            continue
        k += 1
        frame[6] = False

    collected_substs: list[str] = []
    for frm in stack:
        if frm[0] == "dq":
            collected_substs.extend(frm[2])
    if collected_substs:
        return text[start_idx:], collected_substs, n
    return None


def _find_matching_cmd_subst_end(text: str, start_idx: int) -> int | None:
    """Return index of closing ``)`` for ``$(`` starting at *start_idx*, or ``None``."""
    res = _scan_quote_or_subst_iterative(text, start_idx, initial_kind="cs")
    if res is None:
        return None
    _, _, next_idx = res
    return next_idx - 1


def _scan_double_quote(command: str, start_idx: int) -> tuple[str, list[str], int] | None:
    """Scan ``"..."`` starting after ``"``; return ``(unescaped, substs, next_idx)`` or ``None``."""
    return _scan_quote_or_subst_iterative(command, start_idx, initial_kind="dq")


def _tokenize_shell(command: str) -> list[_ShellTok]:
    """Single-pass quote-aware shell tokenizer emitting typed ``_ShellTok`` items."""
    tokens: list[_ShellTok] = []
    buf: list[str] = []
    substs: list[str] = []
    in_word = False
    i = 0
    n = len(command)

    def _flush_word() -> None:
        nonlocal in_word
        if in_word:
            tokens.append(_ShellTok("".join(buf), is_op=False, substs=tuple(substs)))
            buf.clear()
            substs.clear()
            in_word = False

    while i < n:
        m_plain = _PLAIN_WORD_CHUNK_RE.match(command, i)
        if m_plain is not None:
            buf.append(m_plain.group(0))
            in_word = True
            i = m_plain.end()
            continue

        m_ws = _HORIZ_WS_RUN_RE.match(command, i)
        if m_ws is not None:
            _flush_word()
            i = m_ws.end()
            continue

        ch = command[i]
        if ch == "\\":
            if i + 1 < n:
                if command[i + 1] == "\n":
                    i += 2
                    continue
                if command[i + 1 : i + 3] == "\r\n":
                    i += 3
                    continue
                buf.append(command[i + 1])
                in_word = True
                i += 2
            else:
                buf.append("\\")
                in_word = True
                i += 1
            continue

        if ch == "'":
            end_sq = command.find("'", i + 1)
            if end_sq != -1:
                buf.append(command[i + 1 : end_sq])
                in_word = True
                i = end_sq + 1
            else:
                buf.append("'")
                in_word = True
                i += 1
            continue

        if ch == "$" and i + 1 < n and command[i + 1] == "'":
            ansi_res = _scan_ansi_c_quote(command, i + 2)
            if ansi_res is not None:
                decoded, i = ansi_res
                buf.append(decoded)
                in_word = True
            else:
                buf.append("$'")
                in_word = True
                i += 2
            continue

        if ch == '"' or (ch == "$" and i + 1 < n and command[i + 1] == '"'):
            q_offset = 2 if ch == "$" else 1
            dq_res = _scan_double_quote(command, i + q_offset)
            if dq_res is not None:
                unescaped, dq_substs, i = dq_res
                buf.append(unescaped)
                substs.extend(dq_substs)
                in_word = True
            else:
                if command.count("$(", i + q_offset) > 1:
                    buf.append(command[i:])
                    in_word = True
                    i = n
                else:
                    buf.append(command[i : i + q_offset])
                    in_word = True
                    i += q_offset
            continue

        if ch == "#" and not in_word:
            nl = command.find("\n", i + 1)
            i = n if nl == -1 else nl
            continue

        if ch == "\n":
            _flush_word()
            tokens.append(_ShellTok("\n", is_op=True))
            i += 1
            continue

        op3 = command[i : i + 3]
        if len(op3) == 3 and op3 in _THREE_CHAR_SHELL_OPS:
            _flush_word()
            tokens.append(_ShellTok(op3, is_op=True))
            i += 3
            continue

        op2 = command[i : i + 2]
        if len(op2) == 2 and op2 in _TWO_CHAR_SHELL_OPS:
            _flush_word()
            tokens.append(_ShellTok(op2, is_op=True))
            i += 2
            continue

        if ch in _ONE_CHAR_SHELL_OPS:
            _flush_word()
            tokens.append(_ShellTok(ch, is_op=True))
            i += 1
            continue

        buf.append(ch)
        in_word = True
        i += 1

    _flush_word()
    return tokens


def _tokenize_env_split_string(s: str) -> list[_ShellTok]:
    """Tokenize a GNU coreutils ``env -S`` split-string with zero shell operators."""
    tokens: list[_ShellTok] = []
    buf: list[str] = []
    in_word = False
    i = 0
    n = len(s)

    def _flush() -> None:
        nonlocal in_word
        if in_word:
            tokens.append(_ShellTok("".join(buf), is_op=False))
            buf.clear()
            in_word = False

    while i < n:
        ch = s[i]
        if ch in " \t\r\n\f\v":
            _flush()
            i += 1
            continue
        if ch == "#" and not in_word:
            nl = s.find("\n", i + 1)
            i = n if nl == -1 else nl
            continue
        if ch == "'":
            end_sq = s.find("'", i + 1)
            if end_sq == -1:
                buf.append(s[i + 1 :])
                in_word = True
                break
            buf.append(s[i + 1 : end_sq])
            in_word = True
            i = end_sq + 1
            continue
        if ch == '"':
            i += 1
            in_word = True
            while i < n:
                dc = s[i]
                if dc == '"':
                    i += 1
                    break
                if dc == "\\" and i + 1 < n:
                    nxt = s[i + 1]
                    if nxt == "_":
                        buf.append(" ")
                    elif nxt in ('"', "\\", "$"):
                        buf.append(nxt)
                    elif nxt in ("n", "t", "r", "f", "v", "b"):
                        buf.append(_ANSI_C_ESCAPES[nxt])
                    else:
                        buf.append(nxt)
                    i += 2
                    continue
                buf.append(dc)
                i += 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "_":
                _flush()
                i += 2
                continue
            if nxt == "c":
                break
            if nxt in ("n", "t", "r", "f", "v", "b"):
                buf.append(_ANSI_C_ESCAPES[nxt])
            else:
                buf.append(nxt)
            in_word = True
            i += 2
            continue
        buf.append(ch)
        in_word = True
        i += 1
    _flush()
    return tokens


def _parse_dir_stack_index(tok: str) -> tuple[bool, int] | None:
    """Parse bash ``+N``/``-N`` dir-stack index; return ``(is_plus, N)`` or ``None``."""
    if len(tok) >= 2 and tok[0] in ("+", "-") and tok[1:].isdigit():
        return (tok[0] == "+"), int(tok[1:])
    return None


def _split_shell_tokens(command: str) -> list[str]:
    """Compatibility wrapper returning token texts from ``_tokenize_shell``."""
    return [tok.text for tok in _tokenize_shell(command) if tok.text != "\n"]


def _is_cd_flag_cluster(tok: str) -> bool:
    return (
        tok.startswith("-")
        and len(tok) >= 2
        and tok != "--"
        and all(ch in _CD_FLAG_CHARS for ch in tok[1:])
    )


def _step_shell_command(
    toks: list[_ShellTok],
    idx: int,
    *,
    at_cmd_start: bool,
    current_cwd: Path,
    old_cwd: Path,
    dir_stack: list[Path],
    real_home: Path,
    real_state_dir: Path,
    append_base: Callable[[Path], None],
    realpath_cache: dict[str, Path],
    depth: int,
    bare_cd_home: Path | None,
    resolve_realpath: bool,
) -> tuple[int, Path, Path, Path | None]:
    """Evaluate a single command/token at *idx* and return ``(next_idx, cwd, old_cwd, env_cwd)``."""
    n = len(toks)
    tok = toks[idx]

    def _resolve_dir(raw: str, base_cwd: Path) -> Path | None:
        if resolve_realpath:
            return _resolve_candidate_path(
                raw,
                real_workspace=base_cwd,
                real_home=real_home,
                real_state_dir=real_state_dir,
                realpath_cache=realpath_cache,
            )
        expanded = _expand_env_and_home(raw, real_home=real_home, real_state_dir=real_state_dir)
        if expanded is None:
            return None
        cand_path = expanded if expanded.is_absolute() else base_cwd / expanded
        return Path(os.path.normpath(cand_path))

    def _eval_substs(t: _ShellTok, base_cwd: Path) -> None:
        for sub_cmd in t.substs:
            _eval_shell_tokens(
                _tokenize_shell(sub_cmd),
                start_cwd=base_cwd,
                real_home=real_home,
                real_state_dir=real_state_dir,
                append_base=append_base,
                realpath_cache=realpath_cache,
                depth=depth + 1,
                bare_cd_home=bare_cd_home,
                resolve_realpath=resolve_realpath,
            )

    _eval_substs(tok, current_cwd)
    raw_tok = tok.text
    cmd_base = raw_tok if raw_tok.startswith("-") else raw_tok.rsplit("/", 1)[-1]

    if at_cmd_start and cmd_base == "cd":
        j = idx + 1
        while j < n and not toks[j].is_op and _is_cd_flag_cluster(toks[j].text):
            _eval_substs(toks[j], current_cwd)
            j += 1
        if j < n and not toks[j].is_op and toks[j].text == "--":
            j += 1
        if j < n and not toks[j].is_op:
            _eval_substs(toks[j], current_cwd)
            cand = toks[j].text
            if cand == "-":
                current_cwd, old_cwd = old_cwd, current_cwd
                append_base(current_cwd)
            elif cand:
                cd_dir = _resolve_dir(cand, current_cwd)
                if cd_dir is not None:
                    append_base(cd_dir)
                    old_cwd = current_cwd
                    current_cwd = cd_dir
            j += 1
        elif bare_cd_home is not None:
            old_cwd = current_cwd
            current_cwd = bare_cd_home
            append_base(bare_cd_home)
        return j, current_cwd, old_cwd, None

    if at_cmd_start and cmd_base == "pushd":
        j = idx + 1
        no_cd = False
        while j < n and not toks[j].is_op and _is_cd_flag_cluster(toks[j].text):
            _eval_substs(toks[j], current_cwd)
            if "n" in toks[j].text[1:]:
                no_cd = True
            j += 1
        if j < n and not toks[j].is_op and toks[j].text == "--":
            j += 1
        if j < n and not toks[j].is_op:
            _eval_substs(toks[j], current_cwd)
            cand = toks[j].text
            stack_idx = _parse_dir_stack_index(cand) if cand else None
            if stack_idx is not None:
                is_plus, raw_n = stack_idx
                full_stack = [current_cwd, *reversed(dir_stack)]
                if 0 <= raw_n < len(full_stack):
                    pos = raw_n if is_plus else (len(full_stack) - 1 - raw_n)
                    rotated = full_stack[pos:] + full_stack[:pos]
                    if not no_cd:
                        old_cwd = current_cwd
                        current_cwd = rotated[0]
                        dir_stack[:] = reversed(rotated[1:])
                    elif pos > 0:
                        tail = full_stack[1:]
                        rotated_tail = tail[pos - 1 :] + tail[: pos - 1]
                        dir_stack[:] = reversed(rotated_tail)
                    append_base(rotated[0])
            elif cand:
                pd_dir = _resolve_dir(cand, current_cwd)
                if pd_dir is not None:
                    append_base(pd_dir)
                    if no_cd:
                        dir_stack.append(pd_dir)
                    else:
                        dir_stack.append(current_cwd)
                        old_cwd = current_cwd
                        current_cwd = pd_dir
            j += 1
        elif dir_stack:
            top = dir_stack.pop()
            dir_stack.append(current_cwd)
            if not no_cd:
                old_cwd = current_cwd
                current_cwd = top
            append_base(current_cwd)
        return j, current_cwd, old_cwd, None

    if at_cmd_start and cmd_base == "popd":
        j = idx + 1
        no_cd = False
        while j < n and not toks[j].is_op and _is_cd_flag_cluster(toks[j].text):
            _eval_substs(toks[j], current_cwd)
            if "n" in toks[j].text[1:]:
                no_cd = True
            j += 1
        if j < n and not toks[j].is_op and toks[j].text == "--":
            j += 1
        stack_idx = None
        if j < n and not toks[j].is_op:
            _eval_substs(toks[j], current_cwd)
            stack_idx = _parse_dir_stack_index(toks[j].text)
            if stack_idx is not None:
                j += 1
        if stack_idx is not None:
            is_plus, raw_n = stack_idx
            full_stack = [current_cwd, *reversed(dir_stack)]
            if 0 <= raw_n < len(full_stack) and len(full_stack) > 1:
                pos = raw_n if is_plus else (len(full_stack) - 1 - raw_n)
                if pos == 0:
                    if not no_cd:
                        old_cwd = current_cwd
                        current_cwd = full_stack[1]
                    full_stack.pop(0)
                else:
                    full_stack.pop(pos)
                dir_stack[:] = reversed(full_stack[1:])
                append_base(current_cwd)
        elif dir_stack:
            popped = dir_stack.pop()
            if not no_cd:
                old_cwd = current_cwd
                current_cwd = popped
            append_base(popped)
        return j, current_cwd, old_cwd, None

    if cmd_base == "git":
        git_cwd = current_cwd
        j = idx + 1
        while j < n and not toks[j].is_op and toks[j].text.startswith("-") and toks[j].text != "--":
            _eval_substs(toks[j], git_cwd)
            cur = toks[j].text
            if cur == "-C" and j + 1 < n and not toks[j + 1].is_op:
                _eval_substs(toks[j + 1], git_cwd)
                cand = toks[j + 1].text
                if cand:
                    g_dir = _resolve_dir(cand, git_cwd)
                    if g_dir is not None:
                        append_base(g_dir)
                        git_cwd = g_dir
                j += 2
            elif cur.startswith("-C") and len(cur) > 2:
                cand = cur[2:]
                if cand:
                    g_dir = _resolve_dir(cand, git_cwd)
                    if g_dir is not None:
                        append_base(g_dir)
                        git_cwd = g_dir
                j += 1
            elif cur in _GIT_TWO_TOKEN_FLAGS and j + 1 < n and not toks[j + 1].is_op:
                _eval_substs(toks[j + 1], git_cwd)
                j += 2
            else:
                j += 1
        return max(j, idx + 1), current_cwd, old_cwd, None

    if cmd_base == "env":
        env_cwd = current_cwd
        j = idx + 1

        def _eval_env_split_string(s_script: str) -> None:
            nonlocal env_cwd
            sub_toks = _tokenize_env_split_string(s_script)
            starts_as_env_opt = bool(sub_toks) and (
                sub_toks[0].text.startswith("-") or ("=" in sub_toks[0].text)
            )
            if not starts_as_env_opt:
                sub_toks = _tokenize_shell(s_script)
            eval_toks = (
                [_ShellTok("env", False), *sub_toks]
                if (starts_as_env_opt or not sub_toks)
                else sub_toks
            )
            sub_env_cwd = _eval_shell_tokens(
                eval_toks,
                start_cwd=env_cwd,
                real_home=real_home,
                real_state_dir=real_state_dir,
                append_base=append_base,
                realpath_cache=realpath_cache,
                depth=depth + 1,
                bare_cd_home=bare_cd_home,
                resolve_realpath=resolve_realpath,
            )
            if starts_as_env_opt and sub_env_cwd is not None:
                env_cwd = sub_env_cwd

        while j < n and not toks[j].is_op:
            _eval_substs(toks[j], env_cwd)
            cur = toks[j].text
            if cur == "--":
                j += 1
                break
            if cur == "-" or cur in _ENV_NOARG_LONG_FLAGS or cur.startswith(_ENV_EQ_PREFIXES):
                j += 1
                continue
            if ("=" in cur) and not cur.startswith("-"):
                j += 1
                continue
            if cur == "--chdir":
                if j + 1 < n and not toks[j + 1].is_op:
                    _eval_substs(toks[j + 1], env_cwd)
                    cand = toks[j + 1].text
                    if cand:
                        e_dir = _resolve_dir(cand, env_cwd)
                        if e_dir is not None:
                            append_base(e_dir)
                            env_cwd = e_dir
                    j += 2
                else:
                    j += 1
                continue
            if cur.startswith("--chdir="):
                cand = cur.split("=", 1)[1]
                if cand:
                    e_dir = _resolve_dir(cand, env_cwd)
                    if e_dir is not None:
                        append_base(e_dir)
                        env_cwd = e_dir
                j += 1
                continue
            if cur in _ENV_ARG_FLAGS:
                if j + 1 < n and not toks[j + 1].is_op:
                    _eval_substs(toks[j + 1], env_cwd)
                    j += 2
                else:
                    j += 1
                continue
            if cur == "--split-string":
                if j + 1 < n and not toks[j + 1].is_op:
                    _eval_substs(toks[j + 1], env_cwd)
                    _eval_env_split_string(toks[j + 1].text)
                    j += 2
                else:
                    j += 1
                continue
            if cur.startswith("--split-string="):
                _eval_env_split_string(cur.split("=", 1)[1])
                j += 1
                continue
            if cur.startswith("-") and not cur.startswith("--") and len(cur) >= 2:
                k = 1
                handled_cluster = True
                while k < len(cur):
                    ch = cur[k]
                    if ch in ("i", "0", "v"):
                        k += 1
                        continue
                    if ch == "C":
                        if k + 1 < len(cur):
                            cand = cur[k + 1 :]
                            j += 1
                        elif j + 1 < n and not toks[j + 1].is_op:
                            _eval_substs(toks[j + 1], env_cwd)
                            cand = toks[j + 1].text
                            j += 2
                        else:
                            cand = ""
                            j += 1
                        if cand:
                            e_dir = _resolve_dir(cand, env_cwd)
                            if e_dir is not None:
                                append_base(e_dir)
                                env_cwd = e_dir
                        break
                    if ch in ("u", "a", "f"):
                        if k + 1 < len(cur):
                            j += 1
                        elif j + 1 < n and not toks[j + 1].is_op:
                            _eval_substs(toks[j + 1], env_cwd)
                            j += 2
                        else:
                            j += 1
                        break
                    if ch == "S":
                        if k + 1 < len(cur):
                            s_script: str | None = cur[k + 1 :]
                            j += 1
                        elif j + 1 < n and not toks[j + 1].is_op:
                            _eval_substs(toks[j + 1], env_cwd)
                            s_script = toks[j + 1].text
                            j += 2
                        else:
                            s_script = None
                            j += 1
                        if s_script is not None:
                            _eval_env_split_string(s_script)
                        break
                    handled_cluster = False
                    break
                if handled_cluster:
                    if k == len(cur):
                        j += 1
                    continue
            break

        cmd_end = j
        while cmd_end < n and not (toks[cmd_end].is_op and toks[cmd_end].text in _CMD_BOUNDARY_OPS):
            cmd_end += 1
        if cmd_end > j:
            _eval_shell_tokens(
                toks[j:cmd_end],
                start_cwd=env_cwd,
                real_home=real_home,
                real_state_dir=real_state_dir,
                append_base=append_base,
                realpath_cache=realpath_cache,
                depth=depth + 1,
                bare_cd_home=bare_cd_home,
                resolve_realpath=resolve_realpath,
            )
            return max(cmd_end, idx + 1), current_cwd, old_cwd, None
        return max(j, idx + 1), current_cwd, old_cwd, env_cwd

    if cmd_base in _SHELL_INTERPRETERS:
        j = idx + 1
        saw_c = False
        inline_c_script: str | None = None
        ambiguous_opt_skip = 0
        while j < n and not toks[j].is_op:
            _eval_substs(toks[j], current_cwd)
            cur = toks[j].text
            if cur == "--":
                j += 1
                break
            if cur in ("-", "+"):
                j += 1
                continue
            if not cur.startswith(("-", "+")):
                break
            if cur.startswith("--"):
                if cur in _SHELL_TWO_TOKEN_LONG_FLAGS:
                    if j + 1 < n and not toks[j + 1].is_op:
                        _eval_substs(toks[j + 1], current_cwd)
                        j += 2
                    else:
                        j += 1
                    continue
                j += 1
                continue
            is_minus = cur.startswith("-")
            k = 1
            consumed_tokens = 1
            while k < len(cur):
                ch = cur[k]
                if ch in ("o", "O"):
                    if k + 1 < len(cur):
                        if is_minus and "c" in cur[k + 1 :]:
                            saw_c = True
                        ambiguous_opt_skip += 1 + cur[k + 1 :].count("o") + cur[k + 1 :].count("O")
                        break
                    next_idx = j + consumed_tokens
                    if next_idx < n and not toks[next_idx].is_op:
                        _eval_substs(toks[next_idx], current_cwd)
                        consumed_tokens += 1
                    k += 1
                    continue
                if is_minus and ch == "c":
                    saw_c = True
                    if k + 1 < len(cur) and any(
                        sc in cur[k + 1 :] for sc in (" ", "\t", ";", "&", "|", "/")
                    ):
                        inline_c_script = cur[k + 1 :]
                        break
                    k += 1
                    continue
                k += 1
            j += min(consumed_tokens, n - j)

        if saw_c:
            if inline_c_script is not None:
                _eval_shell_tokens(
                    _tokenize_shell(inline_c_script),
                    start_cwd=current_cwd,
                    real_home=real_home,
                    real_state_dir=real_state_dir,
                    append_base=append_base,
                    realpath_cache=realpath_cache,
                    depth=depth + 1,
                    bare_cd_home=bare_cd_home,
                    resolve_realpath=resolve_realpath,
                )
            elif j < n and not toks[j].is_op:
                _eval_substs(toks[j], current_cwd)
                script = toks[j].text
                j += 1
                _eval_shell_tokens(
                    _tokenize_shell(script),
                    start_cwd=current_cwd,
                    real_home=real_home,
                    real_state_dir=real_state_dir,
                    append_base=append_base,
                    realpath_cache=realpath_cache,
                    depth=depth + 1,
                    bare_cd_home=bare_cd_home,
                    resolve_realpath=resolve_realpath,
                )
                # Also conservatively evaluate after ambiguous glued -o/-O option args
                # (e.g. `dash -oce errexit "cmd"` / `ksh -coo pipefail errexit "cmd"`).
                for off in range(ambiguous_opt_skip):
                    alt_idx = j + off
                    if alt_idx < n and not toks[alt_idx].is_op:
                        _eval_substs(toks[alt_idx], current_cwd)
                        _eval_shell_tokens(
                            _tokenize_shell(toks[alt_idx].text),
                            start_cwd=current_cwd,
                            real_home=real_home,
                            real_state_dir=real_state_dir,
                            append_base=append_base,
                            realpath_cache=realpath_cache,
                            depth=depth + 1,
                            bare_cd_home=bare_cd_home,
                            resolve_realpath=resolve_realpath,
                        )
        return max(j, idx + 1), current_cwd, old_cwd, None

    if raw_tok.startswith("-C") and len(raw_tok) > 2:
        cand = raw_tok[2:]
        if cand:
            c_dir = _resolve_dir(cand, current_cwd)
            if c_dir is not None:
                append_base(c_dir)
    elif raw_tok.startswith("--chdir="):
        cand = raw_tok.split("=", 1)[1]
        if cand:
            c_dir = _resolve_dir(cand, current_cwd)
            if c_dir is not None:
                append_base(c_dir)
    return idx + 1, current_cwd, old_cwd, None


def _eval_shell_tokens(
    toks: list[_ShellTok],
    *,
    start_cwd: Path,
    real_home: Path,
    real_state_dir: Path,
    append_base: Callable[[Path], None],
    realpath_cache: dict[str, Path],
    depth: int = 0,
    bare_cd_home: Path | None = None,
    resolve_realpath: bool = True,
    initial_old_cwd: Path | None = None,
    initial_dir_stack: Sequence[Path] = (),
) -> Path | None:
    """Recursively evaluate shell directory transitions with fail-closed depth enforcement."""
    if depth > _MAX_CHDIR_RECURSION_DEPTH:
        raise ValueError("Exceeded maximum command nesting depth in hook payload.")

    effective_bare_home = real_home if (bare_cd_home is None and resolve_realpath) else bare_cd_home
    current_cwd = start_cwd
    old_cwd = initial_old_cwd if initial_old_cwd is not None else start_cwd
    dir_stack: list[Path] = list(initial_dir_stack)
    subshell_stack: list[tuple[str, Path, Path, list[Path], Path, Path, list[Path], bool]] = []
    stage_start_cwd = current_cwd
    stage_start_old_cwd = old_cwd
    stage_start_dir_stack: list[Path] = list(dir_stack)
    in_pipeline = False
    after_pipe_op = False
    at_cmd_start = True
    last_env_only_cwd: Path | None = None

    idx = 0
    n = len(toks)
    while idx < n:
        tok = toks[idx]
        if tok.is_op:
            op = tok.text
            if op == "\n" and after_pipe_op:
                idx += 1
                continue
            after_pipe_op = False
            if op == "(":
                subshell_stack.append(
                    (
                        "paren",
                        current_cwd,
                        old_cwd,
                        list(dir_stack),
                        stage_start_cwd,
                        stage_start_old_cwd,
                        list(stage_start_dir_stack),
                        in_pipeline,
                    )
                )
                stage_start_cwd = current_cwd
                stage_start_old_cwd = old_cwd
                stage_start_dir_stack = list(dir_stack)
                in_pipeline = False
                at_cmd_start = True
                idx += 1
                continue
            if op == ")":
                if in_pipeline:
                    current_cwd = stage_start_cwd
                    old_cwd = stage_start_old_cwd
                    dir_stack = list(stage_start_dir_stack)
                    in_pipeline = False
                stage_start_cwd = current_cwd
                stage_start_old_cwd = old_cwd
                stage_start_dir_stack = list(dir_stack)
                if subshell_stack:
                    (
                        _,
                        current_cwd,
                        old_cwd,
                        dir_stack,
                        stage_start_cwd,
                        stage_start_old_cwd,
                        stage_start_dir_stack,
                        in_pipeline,
                    ) = subshell_stack.pop()
                at_cmd_start = False
                idx += 1
                continue
            if op == "`":
                if any(frame[0] == "backtick" for frame in subshell_stack):
                    while subshell_stack:
                        (
                            kind,
                            current_cwd,
                            old_cwd,
                            dir_stack,
                            stage_start_cwd,
                            stage_start_old_cwd,
                            stage_start_dir_stack,
                            in_pipeline,
                        ) = subshell_stack.pop()
                        if kind == "backtick":
                            break
                    at_cmd_start = False
                else:
                    subshell_stack.append(
                        (
                            "backtick",
                            current_cwd,
                            old_cwd,
                            list(dir_stack),
                            stage_start_cwd,
                            stage_start_old_cwd,
                            list(stage_start_dir_stack),
                            in_pipeline,
                        )
                    )
                    stage_start_cwd = current_cwd
                    stage_start_old_cwd = old_cwd
                    stage_start_dir_stack = list(dir_stack)
                    in_pipeline = False
                    at_cmd_start = True
                idx += 1
                continue
            if op in _PIPE_OPS:
                in_pipeline = True
                after_pipe_op = True
                current_cwd = stage_start_cwd
                old_cwd = stage_start_old_cwd
                dir_stack = list(stage_start_dir_stack)
                at_cmd_start = True
                idx += 1
                continue
            if op in _LIST_SEP_OPS:
                if in_pipeline:
                    final_stage_cwd = current_cwd
                    final_stage_old_cwd = old_cwd
                    final_stage_dir_stack = list(dir_stack)
                    current_cwd = stage_start_cwd
                    old_cwd = stage_start_old_cwd
                    dir_stack = list(stage_start_dir_stack)
                    in_pipeline = False
                    if (
                        final_stage_cwd != stage_start_cwd
                        or final_stage_old_cwd != stage_start_old_cwd
                        or final_stage_dir_stack != stage_start_dir_stack
                    ) and idx + 1 < n:
                        _eval_shell_tokens(
                            toks[idx + 1 :],
                            start_cwd=final_stage_cwd,
                            real_home=real_home,
                            real_state_dir=real_state_dir,
                            append_base=append_base,
                            realpath_cache=realpath_cache,
                            depth=depth + 1,
                            bare_cd_home=effective_bare_home,
                            resolve_realpath=resolve_realpath,
                            initial_old_cwd=final_stage_old_cwd,
                            initial_dir_stack=final_stage_dir_stack,
                        )
                stage_start_cwd = current_cwd
                stage_start_old_cwd = old_cwd
                stage_start_dir_stack = list(dir_stack)
                at_cmd_start = True
                idx += 1
                continue
            if op in _REDIR_OPS:
                if idx + 1 < n and not toks[idx + 1].is_op:
                    for sub_cmd in toks[idx + 1].substs:
                        _eval_shell_tokens(
                            _tokenize_shell(sub_cmd),
                            start_cwd=current_cwd,
                            real_home=real_home,
                            real_state_dir=real_state_dir,
                            append_base=append_base,
                            realpath_cache=realpath_cache,
                            depth=depth + 1,
                            bare_cd_home=effective_bare_home,
                            resolve_realpath=resolve_realpath,
                        )
                    idx += 2
                else:
                    idx += 1
                continue

        after_pipe_op = False
        if at_cmd_start and tok.text in _SHELL_COMPOUND_PREFIX_KEYWORDS:
            idx += 1
            continue

        if at_cmd_start and _SHELL_VAR_ASSIGN_RE.match(tok.text):
            for sub_cmd in tok.substs:
                _eval_shell_tokens(
                    _tokenize_shell(sub_cmd),
                    start_cwd=current_cwd,
                    real_home=real_home,
                    real_state_dir=real_state_dir,
                    append_base=append_base,
                    realpath_cache=realpath_cache,
                    depth=depth + 1,
                    bare_cd_home=effective_bare_home,
                    resolve_realpath=resolve_realpath,
                )
            var_name, _, var_val = tok.text.partition("=")
            if var_name.rstrip("+") == "CDPATH" and var_val:
                for cd_entry in var_val.split(":"):
                    if cd_entry:
                        resolved_cdp = (
                            _resolve_candidate_path(
                                cd_entry,
                                real_workspace=current_cwd,
                                real_home=real_home,
                                real_state_dir=real_state_dir,
                                realpath_cache=realpath_cache,
                            )
                            if resolve_realpath
                            else Path(os.path.normpath(current_cwd / cd_entry))
                        )
                        if resolved_cdp is not None:
                            append_base(resolved_cdp)
            idx += 1
            continue

        cmd_word = tok.text if tok.text.startswith("-") else tok.text.rsplit("/", 1)[-1]
        if at_cmd_start and cmd_word in ("command", "builtin"):
            j = idx + 1
            query_only = False
            if cmd_word == "command":
                while (
                    j < n
                    and not toks[j].is_op
                    and toks[j].text.startswith("-")
                    and toks[j].text != "--"
                ):
                    if any(c in ("v", "V") for c in toks[j].text[1:]):
                        query_only = True
                    j += 1
            if j < n and not toks[j].is_op and toks[j].text == "--":
                j += 1
            if query_only:
                at_cmd_start = False
            idx = j
            continue

        idx, current_cwd, old_cwd, last_env_only_cwd = _step_shell_command(
            toks,
            idx,
            at_cmd_start=at_cmd_start,
            current_cwd=current_cwd,
            old_cwd=old_cwd,
            dir_stack=dir_stack,
            real_home=real_home,
            real_state_dir=real_state_dir,
            append_base=append_base,
            realpath_cache=realpath_cache,
            depth=depth,
            bare_cd_home=effective_bare_home,
            resolve_realpath=resolve_realpath,
        )
        at_cmd_start = False

    if in_pipeline:
        current_cwd = stage_start_cwd
        old_cwd = stage_start_old_cwd
        dir_stack = list(stage_start_dir_stack)
        in_pipeline = False

    return last_env_only_cwd


def _legacy_str_to_shell_tok(raw: str) -> _ShellTok:
    if raw in _SHELL_OPERATORS:
        return _ShellTok(raw, is_op=True)
    if raw in ('-C""', "-C''", '--chdir=""', "--chdir=''"):
        return _ShellTok("--chdir=", is_op=False)
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ('"', "'"):
        return _ShellTok(raw[1:-1], is_op=False)
    return _ShellTok(raw, is_op=False)


def _extract_nested_chdir_targets(script: str, *, _depth: int) -> list[str]:
    """Compatibility helper evaluating *script* via ``_eval_shell_tokens``."""
    if not script or _depth >= _MAX_CHDIR_RECURSION_DEPTH:
        return []
    collected: list[str] = []
    _eval_shell_tokens(
        _tokenize_shell(script),
        start_cwd=Path("/"),
        real_home=Path("/"),
        real_state_dir=Path("/.state"),
        append_base=lambda p: collected.append(str(p)),
        realpath_cache={},
        depth=_depth + 1,
        bare_cd_home=None,
        resolve_realpath=False,
    )
    return collected


def _extract_env_split_targets(script: str, *, _depth: int) -> list[str]:
    """Compatibility helper evaluating ``env -S`` *script* via ``_eval_shell_tokens``."""
    if not script or _depth >= _MAX_CHDIR_RECURSION_DEPTH:
        return []
    return _extract_nested_chdir_targets(f"env {script}", _depth=_depth)


def _chdir_targets(
    toks: list[str], idx: int, *, _depth: int = 0
) -> tuple[list[tuple[str, bool]], int]:
    """Compatibility single-step wrapper around ``_step_shell_command``."""
    if _depth >= _MAX_CHDIR_RECURSION_DEPTH:
        return [], len(toks)
    typed_toks = [_legacy_str_to_shell_tok(t) for t in toks]
    collected: list[str] = []
    sentinel = Path("/")
    next_idx, new_cwd, _, _ = _step_shell_command(
        typed_toks,
        idx,
        at_cmd_start=True,
        current_cwd=sentinel,
        old_cwd=sentinel,
        dir_stack=[],
        real_home=sentinel,
        real_state_dir=Path("/.state"),
        append_base=lambda p: collected.append(str(p)),
        realpath_cache={},
        depth=_depth,
        bare_cd_home=None,
        resolve_realpath=False,
    )
    mutates_parent = _depth == 0 and new_cwd != sentinel
    return [(item, mutates_parent) for item in collected], next_idx


def _collect_scan_base_dirs(
    tool_input: Mapping[str, Any],
    *,
    real_workspace: Path,
    real_home: Path,
    real_state_dir: Path,
    payload: Mapping[str, Any] | None = None,
) -> list[Path]:
    """Collect workspace_root plus cwd/dir_path or ``cd``/``env -C``/``git -C`` scan bases.

    Raises ``ValueError`` (fail closed) when more than ``_MAX_SCAN_BASES`` bases are produced
    or when nested command evaluation exceeds ``_MAX_CHDIR_RECURSION_DEPTH``.
    """
    bases: list[Path] = [real_workspace]
    initial_cwd = real_workspace
    realpath_cache: dict[str, Path] = {}

    def _append_base(resolved_dir: Path) -> None:
        if resolved_dir not in bases:
            if len(bases) >= _MAX_SCAN_BASES:
                raise ValueError("Exceeded maximum working-directory scan budget in hook payload.")
            bases.append(resolved_dir)

    def _add_workdir(raw_val: object, *, update_initial: bool = False) -> None:
        nonlocal initial_cwd
        if not isinstance(raw_val, str) or not raw_val.strip():
            return
        resolved_dir = _resolve_candidate_path(
            raw_val.strip(),
            real_workspace=initial_cwd,
            real_home=real_home,
            real_state_dir=real_state_dir,
            realpath_cache=realpath_cache,
        )
        if resolved_dir is not None:
            _append_base(resolved_dir)
            if update_initial:
                initial_cwd = resolved_dir

    if payload is not None:
        for key, val in payload.items():
            if str(key).lower() in _COMMAND_WORKDIR_KEYS_LOWER:
                _add_workdir(val, update_initial=True)

    for key, val in tool_input.items():
        if str(key).lower() in _COMMAND_WORKDIR_KEYS_LOWER:
            _add_workdir(val, update_initial=True)

    for key, val in tool_input.items():
        k_low = str(key).lower()
        if k_low in _PATH_KEYS_LOWER and k_low not in _COMMAND_WORKDIR_KEYS_LOWER:
            _add_workdir(val, update_initial=False)

    for key, val in tool_input.items():
        k_low = str(key).lower()
        if k_low in _COMMAND_KEYS_LOWER and isinstance(val, str):
            _eval_shell_tokens(
                _tokenize_shell(val),
                start_cwd=initial_cwd,
                real_home=real_home,
                real_state_dir=real_state_dir,
                append_base=_append_base,
                realpath_cache=realpath_cache,
                depth=0,
            )
    return bases


def _static_glob_prefix(pattern: str) -> str:
    """Return the longest path prefix before the first glob metacharacter."""
    for idx, ch in enumerate(pattern):
        if ch in _GLOB_META_CHARS:
            slash_idx = pattern.rfind("/", 0, idx)
            return pattern[: slash_idx + 1] if slash_idx != -1 else ""
    return pattern


def _cached_realpath(
    path_str: str,
    cache: dict[str, Path] | None,
    *,
    max_entries: int = 4096,
) -> Path:
    if cache is not None:
        cached = cache.get(path_str)
        if cached is not None:
            return cached
        if len(cache) >= max_entries:
            raise ValueError("Exceeded maximum realpath evaluation budget in hook payload.")
    resolved = Path(os.path.realpath(path_str))
    if cache is not None:
        cache[path_str] = resolved
    return resolved


def _token_targets_state_dir(
    token: str,
    *,
    scan_bases: list[Path],
    real_home: Path,
    protected_dirs: tuple[Path, ...],
    realpath_cache: dict[str, Path] | None = None,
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
            str(state_dir / "state.db-wal"),
            str(state_dir / "state.db-shm"),
            str(state_dir / "state.db-journal"),
            str(state_dir / ".hmac_key"),
        )
        has_glob = any(g in str(expanded) for g in _GLOB_META_CHARS)
        for base in scan_bases:
            candidate = expanded if expanded.is_absolute() else base / expanded
            cand_str = os.path.normpath(str(candidate))
            if has_glob:
                if any(fnmatch.fnmatchcase(t, cand_str) for t in state_targets):
                    return True
                prefix = _static_glob_prefix(cand_str)
                if prefix:
                    real_prefix = _cached_realpath(prefix, realpath_cache)
                    if _is_within(real_prefix, state_dir):
                        return True
                    tail = cand_str[len(prefix) :].lstrip("/")
                    if tail:
                        real_cand = os.path.normpath(str(real_prefix / tail))
                        if any(fnmatch.fnmatchcase(t, real_cand) for t in state_targets):
                            return True
            else:
                resolved = _cached_realpath(cand_str, realpath_cache)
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


def _contains_encoded_null(value: str) -> bool:
    if "\x00" in value:
        return True
    if "%" not in value:
        return False
    cur = value
    for _ in range(3):
        unquoted = urllib.parse.unquote(cur)
        if "\x00" in unquoted:
            return True
        if unquoted == cur:
            break
        cur = unquoted
    return False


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

    try:
        all_payload_strings = _iter_string_values(payload)
    except ValueError as exc:
        return _deny(str(exc))
    if any(_contains_encoded_null(s) for s in all_payload_strings):
        return _deny("Null bytes are not allowed in hook payloads.")

    home = home_dir if home_dir is not None else Path.home()
    real_home = Path(os.path.realpath(home))
    real_state_dir = (
        Path(os.path.realpath(state_dir))
        if state_dir is not None
        else _default_state_dir(real_home)
    )
    protected_dirs = _protected_state_dirs(real_home, real_state_dir)
    real_workspace = Path(os.path.realpath(workspace_root))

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

    # Universal guard (low and yolo): scan ALL string values & keys across the entire payload
    # (not just tool_input) for state_dir references.
    try:
        scan_bases = _collect_scan_base_dirs(
            tool_input,
            real_workspace=real_workspace,
            real_home=real_home,
            real_state_dir=real_state_dir,
            payload=payload,
        )
    except ValueError as exc:
        return _deny(str(exc))
    realpath_cache: dict[str, Path] = {}
    seen_tokens: set[str] = set()
    try:
        for candidate_str in all_payload_strings:
            stripped = candidate_str.strip()
            if not stripped:
                continue
            for token in _tokenize_for_state_scan(stripped):
                if token in seen_tokens:
                    continue
                seen_tokens.add(token)
                if _token_targets_state_dir(
                    token,
                    scan_bases=scan_bases,
                    real_home=real_home,
                    protected_dirs=protected_dirs,
                    realpath_cache=realpath_cache,
                ):
                    return _deny("Access to mcp-agy-link state_dir is forbidden.")
    except ValueError as exc:
        return _deny(str(exc))

    for top_key in payload:
        if str(top_key).lower() not in _ALLOWED_TOP_LEVEL_KEYS_LOWER:
            return _deny(f"Unknown top-level key {top_key!r} in hook payload.")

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

    protected_home_vaults = tuple(
        Path(os.path.realpath(vault))
        for vault in (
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
            _matches_secret_pattern(raw_path, workspace_root=real_workspace)
            or _matches_secret_pattern(norm_path, workspace_root=real_workspace)
            or _matches_secret_pattern(str(resolved), workspace_root=real_workspace)
        ):
            return _deny(f"Path {raw_path!r} matches protected secret pattern.")
        if tool_lower not in _DIR_LIST_TOOLS_LOWER and resolved.is_dir():
            return _deny(
                f"Directory target {raw_path!r} is not permitted on file/grep tool {tool_name!r}."
            )

    return _allow()
