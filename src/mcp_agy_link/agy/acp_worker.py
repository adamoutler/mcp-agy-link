"""Single-turn JSON-RPC ACP worker for Antigravity with zero-SIGKILL graceful teardown."""

from __future__ import annotations

import asyncio
import contextlib
import json
import math
import os
import re
import shlex
import shutil
import stat
import sys
import unicodedata
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from mcp_agy_link.agy._landlock_trampoline import (
    build_low_trampoline_argv,
    build_yolo_trampoline_argv,
    serialize_spec,
)
from mcp_agy_link.agy.conv_service import (
    ConversationServiceSecurityError,
    sync_new_conversation_to_daemon,
    sync_resumed_conversation_to_daemon,
)
from mcp_agy_link.agy.locks import (
    _UUID_RE,
    ConversationBusyError,
    PresenceLock,
    _has_symlink_ancestor,
)
from mcp_agy_link.agy.overlay import (
    OverlayContext,
    _sanitize_path_env,
    build_sanitized_child_env,
    fake_agy_test_hooks_enabled,
    stage_overlay,
)
from mcp_agy_link.agy.proc_safety import (
    quarantine_turn_resources,
    safe_terminate_async,
    set_process_non_dumpable,
    unquarantine_turn_resources,
)
from mcp_agy_link.agy.sandbox import (
    _YAMA_PTRACE_SCOPE_PATH as _SANDBOX_YAMA_PTRACE_SCOPE_PATH,
)
from mcp_agy_link.agy.sandbox import (
    SandboxSpec,
    _ensure_secure_dir_nofollow,
    _paths_overlap,
    _protected_vault_sets,
    build_bwrap_argv,
    build_default_sandbox_spec,
    build_seatbelt_profile,
    build_yolo_bwrap_argv,
    build_yolo_seatbelt_profile,
    prepare_sandbox_write_targets,
    probe_bwrap,
    probe_landlock,
    read_linux_yama_ptrace_scope,
    state_dir_candidates,
)
from mcp_agy_link.config import _FORBIDDEN_SUBTREE_OS_ROOTS
from mcp_agy_link.logging_utils import get_logger
from mcp_agy_link.models import JobStatus, Pathway, provisional_slug
from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use
from mcp_agy_link.security.redactor import (
    _ANSI_ESCAPE_RE,
    StreamingRedactor,
    has_ansi_escape,
    redact_unclosed_secrets,
)
from mcp_agy_link.security.spotlight import (
    _SPOOFED_NONCE_COMMENT_RE,
    _SPOOFED_TAG_RE,
    _neutralize_tag,
    _strip_invisibles,
)

_MAX_DENIED_PERMS = 3
_MAX_DENIED_PERMS_YOLO = 20
_MAX_FOREIGN_PERM_FRAMES = 50
_MAX_IGNORED_FRAMES = 500
_DEFAULT_PROMPT_TIMEOUT_SECONDS = 300.0
_MAX_RPC_LINE_BYTES = 4 * 1024 * 1024
_MAX_RESPONSE_BYTES = 12 * 1024 * 1024
_MAX_STDERR_TAIL_BYTES = 16 * 1024
_MAX_ERROR_CHARS = 512
_MAX_TITLE_CHARS = 200
_MAX_TITLE_UPDATES = 20
_MAX_CONSECUTIVE_BAD_LINES = 200
_MAX_SPEC_PIPE_BYTES = 32_768
_RPC_TIMEOUT_SECONDS = 30.0
_SLASH_CMD_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_LINE_BREAK_RE = re.compile(r"([\r\n\v\f\x1c\x1d\x1e\u0085\u2028\u2029]+)")
_UNICODE_SLASHES: frozenset[str] = frozenset({"\uff0f", "\u2044", "\u2215"})
_FORBIDDEN_LOG_OS_SUBTREES: tuple[str, ...] = _FORBIDDEN_SUBTREE_OS_ROOTS
_YAMA_PTRACE_SCOPE_PATH = Path("/proc/sys/kernel/yama/ptrace_scope")
_SHARED_TMP_EXACT_ROOTS: tuple[str, ...] = (
    "/tmp",  # noqa: S108
    "/var/tmp",  # noqa: S108
    "/private/tmp",
    "/private/var/tmp",
)
_ALLOWED_ACP_PERMISSION_PARAM_KEYS: frozenset[str] = frozenset({"sessionId", "toolCall", "options"})
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_CANCELLED_SENTINEL = object()
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_ACTIVE_TEARDOWN_TASKS: set[asyncio.Task[bool]] = set()
logger = get_logger(__name__)


def _validate_nonneg_finite(value: float, name: str) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    return float(value)


@dataclass(frozen=True, slots=True)
class AcpTurnRequest:
    """Parameters for executing a single Antigravity ACP turn."""

    job_id: str
    workspace_root: Path
    message: str
    pathway: Pathway
    conversation_uuid: str | None
    existing_title: str | None
    log_file: Path
    agy_bin: tuple[str, ...] = ("agy",)
    presence_dir: Path | None = None
    app_data_dir: Path | None = None
    home_dir: Path | None = None
    state_dir: Path | None = None
    cache_dir: Path | None = None
    new_title_prefix: str = ""
    project_id: str | None = None
    enable_browser: bool = False
    slash_command: str | None = None
    eof_wait_seconds: float = 2.0
    term_wait_seconds: float = 3.0
    prefer_bwrap: bool = False
    forbidden_ports: frozenset[int] = frozenset()
    prompt_timeout_seconds: float | None = _DEFAULT_PROMPT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        _validate_nonneg_finite(self.eof_wait_seconds, "eof_wait_seconds")
        _validate_nonneg_finite(self.term_wait_seconds, "term_wait_seconds")
        if self.prompt_timeout_seconds is not None and (
            isinstance(self.prompt_timeout_seconds, bool)
            or not math.isfinite(self.prompt_timeout_seconds)
            or self.prompt_timeout_seconds <= 0
        ):
            raise ValueError(
                "prompt_timeout_seconds must be a finite positive number or None, "
                f"got {self.prompt_timeout_seconds!r}"
            )


@dataclass(frozen=True, slots=True)
class AcpTurnResult:
    """Outcome of a single ACP turn execution."""

    job_id: str
    conversation_uuid: str | None
    title: str
    status: JobStatus
    response_text: str
    error_message: str | None = None
    denied_permissions: int = 0
    quarantined_proc: asyncio.subprocess.Process | None = None
    quarantined_lock: PresenceLock | None = None
    quarantined_overlay: OverlayContext | None = None


def _safe_error_text(text: str, *, max_len: int = _MAX_ERROR_CHARS) -> str:
    """Redact secrets, strip invisibles/ANSI/control chars, neutralize tags, and bound length."""
    redacted = redact_unclosed_secrets(text)
    no_ansi = _ANSI_ESCAPE_RE.sub(" ", redacted) if has_ansi_escape(redacted) else redacted
    cleaned = _CTRL_RE.sub(" ", _strip_invisibles(no_ansi)).strip()
    neutralized = _SPOOFED_TAG_RE.sub(_neutralize_tag, cleaned)
    return _SPOOFED_NONCE_COMMENT_RE.sub("&lt;!-- nonce=", neutralized)[:max_len]


def _safe_rpc_error_summary(resp: dict[str, Any], label: str) -> str:
    """Extract a redacted, bounded error summary from a JSON-RPC response."""
    err_obj = resp.get("error")
    if isinstance(err_obj, dict):
        raw_code = err_obj.get("code")
        code_str = (
            str(raw_code) if type(raw_code) is int else _safe_error_text(str(raw_code), max_len=32)
        )
        msg = _safe_error_text(str(err_obj.get("message") or ""))
        return (
            f"{label} failed (code={code_str}): {msg}"
            if msg
            else f"{label} failed (code={code_str})"
        )
    return f"{label} failed: {_safe_error_text(str(err_obj or 'invalid response'))}"


def _escape_single_line_slash(line: str) -> str:
    idx = 0
    length = len(line)
    while idx < length and (line[idx].isspace() or unicodedata.category(line[idx]) in ("Cf", "Cc")):
        idx += 1
    if idx < length and (line[idx] == "/" or line[idx] in _UNICODE_SLASHES):
        return f"{line[:idx]}\\/{line[idx + 1 :]}"
    return line


def escape_leading_slash_for_low(message: str) -> str:
    """Escape leading ``/`` (after whitespace/Cc/Cf, at start or any line) in Pathway 1."""
    parts = _LINE_BREAK_RE.split(message)
    out: list[str] = []
    for i, part in enumerate(parts):
        if i % 2 == 0:
            out.append(_escape_single_line_slash(part))
        else:
            out.append(part)
    return "".join(out)


def prepare_prompt_text(
    message: str,
    *,
    pathway: Pathway,
    enable_browser: bool = False,
    slash_command: str | None = None,
) -> str:
    """Format the prompt text according to pathway slash-command policy."""
    if pathway == "low":
        return escape_leading_slash_for_low(message)
    if slash_command is not None and slash_command != "":
        if "\n" in slash_command or "\r" in slash_command or _CTRL_RE.search(slash_command):
            raise ValueError("slash_command must be a single line without control characters")
        clean_cmd = slash_command.strip().lstrip("/")
        if not _SLASH_CMD_RE.fullmatch(clean_cmd):
            raise ValueError(f"Invalid slash_command: {slash_command!r}")
        if enable_browser and clean_cmd != "browser":
            raise ValueError("Cannot combine slash_command with enable_browser=True")
        return f"/{clean_cmd} {message}".strip()
    stripped = message.lstrip()
    if enable_browser and not (
        stripped == "/browser" or stripped.startswith(("/browser ", "/browser\t", "/browser\n"))
    ):
        return f"/browser {message}"
    return message


def _sanitize_title_text(raw_title: str) -> str:
    redacted = redact_unclosed_secrets(raw_title)
    no_ansi = _ANSI_ESCAPE_RE.sub(" ", redacted) if has_ansi_escape(redacted) else redacted
    cleaned = _CTRL_RE.sub(" ", _strip_invisibles(no_ansi)).strip()
    neutralized = _SPOOFED_TAG_RE.sub(_neutralize_tag, cleaned)
    return _SPOOFED_NONCE_COMMENT_RE.sub("&lt;!-- nonce=", neutralized)[:_MAX_TITLE_CHARS]


def _format_new_title(raw_title: str, prefix: str) -> str:
    clean_prefix = _sanitize_title_text(prefix)
    clean_title = _sanitize_title_text(raw_title)
    if not clean_prefix or clean_title.startswith(clean_prefix):
        return clean_title
    return _sanitize_title_text(f"{clean_prefix} {clean_title}")


def _pick_option_id(params: dict[str, Any], desired: str) -> str | None:
    desired_norm = desired.strip().lower()
    if not desired_norm:
        return None
    options = params.get("options")
    if isinstance(options, list):
        for opt in options:
            if not isinstance(opt, dict):
                continue
            raw_kind = opt.get("kind")
            if not isinstance(raw_kind, str):
                continue
            kind_norm = raw_kind.strip().lower()
            if not kind_norm or kind_norm != desired_norm:
                continue
            opt_id = opt.get("optionId")
            if not isinstance(opt_id, str):
                continue
            opt_stripped = opt_id.strip()
            if (
                not opt_stripped
                or _CTRL_RE.search(opt_stripped)
                or opt_stripped.lower() != desired_norm
            ):
                continue
            return opt_stripped
    return None


_ALLOWED_ACP_TOOL_CALL_KEYS: frozenset[str] = frozenset(
    {
        "tool_name",
        "name",
        "kind",
        "title",
        "rawInput",
        "tool_input",
        "toolCallId",
        "status",
        "locations",
        "content",
    }
)


def _extract_validated_locations(raw_locations: object) -> list[str] | None:
    if not isinstance(raw_locations, list):
        return None
    extracted: list[str] = []
    for item in raw_locations:
        if isinstance(item, str):
            if not item.strip():
                return None
            extracted.append(item)
        elif isinstance(item, dict):
            if any(not isinstance(k, str) or k not in ("path", "line") for k in item):
                return None
            loc_path = item.get("path")
            if not isinstance(loc_path, str) or not loc_path.strip():
                return None
            if "line" in item and item["line"] is not None and type(item["line"]) is not int:
                return None
            extracted.append(loc_path)
        else:
            return None
    return extracted


def _evaluate_acp_permission(
    params: Any,
    *,
    workspace_root: Path,
    pathway: Pathway,
    state_dir: Path | None,
    home_dir: Path | None = None,
) -> bool:
    """Map an ACP ``session/request_permission`` RPC onto ``evaluate_pre_tool_use``."""
    if not isinstance(params, dict):
        return False
    if any(not isinstance(k, str) or k not in _ALLOWED_ACP_PERMISSION_PARAM_KEYS for k in params):
        return False
    tool_call = params.get("toolCall")
    if not isinstance(tool_call, dict):
        return False
    if any(not isinstance(k, str) or k not in _ALLOWED_ACP_TOOL_CALL_KEYS for k in tool_call):
        return False

    name_values: list[str] = []
    for key in ("tool_name", "name", "kind", "title"):
        if key in tool_call:
            val = tool_call[key]
            if not isinstance(val, str) or not val.strip():
                return False
            name_values.append(val.strip())
    if not name_values:
        return False
    canonical_lower = name_values[0].lower()
    if any(v.lower() != canonical_lower for v in name_values[1:]):
        return False
    raw_name = name_values[0]

    for str_meta_key in ("toolCallId", "status"):
        if str_meta_key in tool_call and not isinstance(tool_call[str_meta_key], str):
            return False

    if "rawInput" in tool_call and "tool_input" in tool_call:
        return False
    if "rawInput" in tool_call:
        raw_input = tool_call["rawInput"]
        if not isinstance(raw_input, dict) or any(not isinstance(k, str) for k in raw_input):
            return False
    elif "tool_input" in tool_call:
        raw_input = tool_call["tool_input"]
        if not isinstance(raw_input, dict) or any(not isinstance(k, str) for k in raw_input):
            return False
    else:
        raw_input = {}

    loc_paths: list[str] = []
    if "locations" in tool_call:
        parsed_locs = _extract_validated_locations(tool_call["locations"])
        if parsed_locs is None:
            return False
        loc_paths = parsed_locs

    if "content" in tool_call:
        raw_content = tool_call["content"]
        if not isinstance(raw_content, list):
            return False
        if pathway == "low" and raw_content:
            return False

    # Scan ALL sibling keys across params & tool_call (options, sessionId, locations, content,
    # toolCallId, status, title/kind) against tool_input's working-directory scan bases.
    sibling_envelope: dict[str, Any] = dict(raw_input)
    sibling_envelope["__acp_sibling_envelope__"] = {
        "params": {k: v for k, v in params.items() if k != "toolCall"},
        "tool_call": {k: v for k, v in tool_call.items() if k not in ("rawInput", "tool_input")},
    }
    sibling_scan = evaluate_pre_tool_use(
        {"tool_name": raw_name, "tool_input": sibling_envelope},
        workspace_root=workspace_root,
        pathway="yolo",
        state_dir=state_dir,
        home_dir=home_dir,
    )
    if sibling_scan.get("decision") != "allow":
        return False

    effective_input: dict[str, Any] = dict(raw_input)
    if loc_paths and pathway == "low":
        if "locations" in effective_input:
            return False
        effective_input["locations"] = loc_paths

    decision = evaluate_pre_tool_use(
        {"tool_name": raw_name, "tool_input": effective_input},
        workspace_root=workspace_root,
        pathway=pathway,
        state_dir=state_dir,
        home_dir=home_dir,
    )
    return decision.get("decision") == "allow"


def _extract_chunk_text(update: dict[str, Any]) -> str:
    content = update.get("content")
    if isinstance(content, dict) and content.get("type") == "text":
        text = content.get("text")
        return str(text) if isinstance(text, str) else ""
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if (
                isinstance(item, dict)
                and item.get("type") == "text"
                and isinstance(item.get("text"), str)
            ):
                parts.append(item["text"])
        return "".join(parts)
    if isinstance(update.get("text"), str):
        return str(update["text"])
    return ""


async def _send_json(proc: asyncio.subprocess.Process, payload: dict[str, Any]) -> None:
    if proc.stdin is None or proc.stdin.is_closing():
        return
    data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    proc.stdin.write(data)
    with contextlib.suppress(OSError, ConnectionError):
        await asyncio.wait_for(proc.stdin.drain(), timeout=2.0)


async def _send_cancel_notification(
    proc: asyncio.subprocess.Process,
    session_id: str | None,
) -> None:
    if not session_id:
        return
    with contextlib.suppress(OSError, ConnectionError, TimeoutError):
        await _send_json(
            proc,
            {
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": {"sessionId": session_id},
            },
        )


def _resolve_agy_cmd(agy_bin: tuple[str, ...]) -> list[str]:
    if not agy_bin or not all(
        isinstance(tok, str) and tok.strip() and not _CTRL_RE.search(tok) for tok in agy_bin
    ):
        raise ValueError("agy_bin must be a non-empty tuple of valid non-empty strings")
    if len(agy_bin) == 1 and any(ch.isspace() for ch in agy_bin[0]):
        try:
            tokens = shlex.split(agy_bin[0])
        except ValueError as exc:
            raise ValueError(f"Malformed quoted agy_bin command: {exc}") from exc
    else:
        tokens = list(agy_bin)
    if (
        not tokens
        or any(not t.strip() or _CTRL_RE.search(t) for t in tokens)
        or tokens[0].startswith("-")
    ):
        raise ValueError("agy_bin resolved to an empty or invalid command")
    return tokens


def _has_dotdot_or_nul(path: Path) -> bool:
    raw = str(path)
    return not raw or "\x00" in raw or ".." in path.parts


def _anchor_path(path: Path) -> Path:
    if _has_dotdot_or_nul(path):
        raise PermissionError(f"Refusing '..' traversal or NUL in path: {path}")
    anchored = path if path.is_absolute() else Path(os.getcwd()) / path
    if _has_dotdot_or_nul(anchored):
        raise PermissionError(f"Refusing '..' traversal in anchored path: {anchored}")
    return anchored


def _has_symlink_ancestor_anchored(path: Path) -> bool:
    if _has_dotdot_or_nul(path):
        return True
    return _has_symlink_ancestor(_anchor_path(path))


def _resolve_noncreating(path: Path) -> Path:
    """Resolve *path* without creating missing directories; fail closed on ``..`` or NUL."""
    abs_path = _anchor_path(path)
    missing: list[str] = []
    cur = abs_path
    while not cur.exists():
        parent = cur.parent
        if parent == cur:
            break
        if cur.name in ("", ".", ".."):
            raise PermissionError(f"Refusing traversal segment in path: {path}")
        missing.append(cur.name)
        cur = parent
    base = Path(os.path.realpath(cur))
    for part in reversed(missing):
        base = base / part
    return base


def _validate_existing_dir_stat(path: Path, euid: int, *, label: str) -> None:
    """Verify a pre-existing directory is non-symlink, owned by *euid*, and has zero 0o022 bits."""
    try:
        pre_st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISDIR(pre_st.st_mode):
        raise PermissionError(f"ACP {label} is not a directory: {path}")
    if pre_st.st_uid != euid:
        raise PermissionError(f"ACP {label} owned by uid={pre_st.st_uid}, expected {euid}")
    if (pre_st.st_mode & 0o022) != 0:
        raise PermissionError(f"ACP {label} is group- or world-writable: {path}")


def _validate_resolved_log_dir_bounds(
    real_dir: Path,
    *,
    raw_dir: Path,
    log_name: str,
    strict_ws_overlap: bool,
    home_dir: Path | None,
    state_dir: Path | None,
    workspace_root: Path | None,
    label: str,
) -> None:
    """Enforce identical OS-subtree, temp-root, workspace, home, state_dir, and vault checks."""
    if real_dir == Path("/"):
        raise PermissionError(f"ACP {label} cannot be root '/': {raw_dir}")
    for os_sub in _FORBIDDEN_SUBTREE_OS_ROOTS:
        p_os = Path(os_sub)
        os_cands = [p_os]
        if p_os.exists():
            os_cands.append(Path(os.path.realpath(p_os)))
        for real_os in os_cands:
            if real_dir == real_os or real_os in real_dir.parents:
                raise PermissionError(
                    f"ACP {label} inside protected OS subtree ({real_os}): {raw_dir}"
                )
    for tmp_root in _SHARED_TMP_EXACT_ROOTS:
        p_tmp = Path(tmp_root)
        tmp_cands = [p_tmp]
        if p_tmp.exists():
            tmp_cands.append(Path(os.path.realpath(p_tmp)))
        if real_dir in tmp_cands:
            raise PermissionError(f"ACP {label} cannot be top-level shared temp dir: {raw_dir}")
    if workspace_root is not None:
        real_ws = Path(os.path.realpath(workspace_root))
        real_log = real_dir / log_name
        overlaps_ws = (
            _paths_overlap(real_dir, real_ws)
            if strict_ws_overlap
            else (
                real_log == real_ws
                or real_ws in real_log.parents
                or real_dir == real_ws
                or real_ws in real_dir.parents
            )
        )
        if overlaps_ws:
            raise PermissionError(f"ACP {label} overlaps workspace_root: {raw_dir}")

    home = home_dir if home_dir is not None else Path.home()
    real_home = Path(os.path.realpath(home))
    if real_dir == real_home:
        raise PermissionError(f"ACP {label} cannot be home_dir: {raw_dir}")
    if real_dir in real_home.parents:
        raise PermissionError(f"ACP {label} cannot enclose home_dir: {raw_dir}")
    for st_cand in state_dir_candidates(home, state_dir):
        if _paths_overlap(real_dir, st_cand):
            raise PermissionError(f"ACP {label} overlaps state_dir: {raw_dir}")
    read_vaults, write_vaults = _protected_vault_sets(home)
    for vault in (*read_vaults, *write_vaults):
        real_vault = Path(os.path.realpath(vault))
        if _paths_overlap(real_dir, vault) or _paths_overlap(real_dir, real_vault):
            raise PermissionError(f"ACP {label} overlaps protected vault: {raw_dir}")


def _validate_and_prepare_log_file(
    log_file: Path,
    cache_dir: Path | None,
    *,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    workspace_root: Path | None = None,
    pathway: Pathway = "low",
) -> Path:
    """Validate non-symlink ancestors, containment BEFORE mkdir, and 0o600 creation.

    Returns the anchored absolute ``log_file`` path so ``agy acp --log-file`` never diverges
    when the child chdirs into ``workspace_root``.
    """
    raw_log = str(log_file)
    if (
        _has_dotdot_or_nul(log_file)
        or raw_log.lstrip().startswith("-")
        or log_file.name in ("", ".", "..")
        or log_file.name.startswith("-")
    ):
        raise PermissionError(f"Refusing unsafe ACP log_file path: {log_file}")

    abs_log_file = _anchor_path(log_file)
    log_parent = abs_log_file.parent
    if _has_symlink_ancestor_anchored(log_parent):
        raise PermissionError(f"Refusing symlinked ACP log directory: {log_parent}")

    euid = os.geteuid()
    _validate_existing_dir_stat(log_parent, euid, label="log_file parent")
    real_parent = _resolve_noncreating(log_parent)

    if cache_dir is not None:
        if _has_dotdot_or_nul(cache_dir):
            raise PermissionError(f"Refusing '..' traversal or NUL in ACP cache_dir: {cache_dir}")
        abs_cache = _anchor_path(cache_dir)
        if _has_symlink_ancestor_anchored(abs_cache):
            raise PermissionError(f"Refusing symlinked ACP cache_dir: {abs_cache}")
        _validate_existing_dir_stat(abs_cache, euid, label="cache_dir")
        real_cache = _resolve_noncreating(abs_cache)
        if real_parent != real_cache:
            try:
                real_parent.relative_to(real_cache)
            except ValueError as exc:
                raise PermissionError(
                    f"ACP log_file parent {real_parent} must reside inside cache_dir {real_cache}"
                ) from exc
        _validate_resolved_log_dir_bounds(
            real_cache,
            raw_dir=abs_cache,
            log_name=abs_log_file.name,
            strict_ws_overlap=True,
            home_dir=home_dir,
            state_dir=state_dir,
            workspace_root=workspace_root,
            label="cache_dir",
        )
        _validate_resolved_log_dir_bounds(
            real_parent,
            raw_dir=log_parent,
            log_name=abs_log_file.name,
            strict_ws_overlap=True,
            home_dir=home_dir,
            state_dir=state_dir,
            workspace_root=workspace_root,
            label="log_file parent",
        )
        if not _ensure_secure_dir_nofollow(abs_cache):
            raise PermissionError(f"Cannot securely prepare ACP cache_dir: {abs_cache}")
        if not _ensure_secure_dir_nofollow(log_parent):
            raise PermissionError(f"Cannot securely prepare ACP log directory: {log_parent}")
    else:
        _validate_resolved_log_dir_bounds(
            real_parent,
            raw_dir=log_parent,
            log_name=abs_log_file.name,
            strict_ws_overlap=(pathway == "low"),
            home_dir=home_dir,
            state_dir=state_dir,
            workspace_root=workspace_root,
            label="log_file parent",
        )
        if not _ensure_secure_dir_nofollow(log_parent):
            raise PermissionError(f"Cannot securely prepare ACP log directory: {log_parent}")

    if abs_log_file.is_symlink():
        raise PermissionError(f"Refusing symlinked ACP log file: {abs_log_file}")
    parent_fd = os.open(log_parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        parent_st = os.fstat(parent_fd)
        if not stat.S_ISDIR(parent_st.st_mode):
            raise PermissionError(f"ACP log_file parent is not a directory: {log_parent}")
        if parent_st.st_uid != euid:
            raise PermissionError(
                f"ACP log_file parent owned by uid={parent_st.st_uid}, expected {euid}"
            )
        if (parent_st.st_mode & 0o022) != 0:
            raise PermissionError(f"ACP log_file parent is group- or world-writable: {log_parent}")
        try:
            pre_st = os.lstat(abs_log_file.name, dir_fd=parent_fd)
        except FileNotFoundError:
            pre_st = None
        if pre_st is not None and (
            stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode)
        ):
            raise PermissionError(f"ACP log_file is not a regular file: {abs_log_file}")
        flags = os.O_CREAT | os.O_WRONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        fd = os.open(abs_log_file.name, flags, 0o600, dir_fd=parent_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"ACP log_file is not a regular file: {abs_log_file}")
            if st.st_uid != euid:
                raise PermissionError(f"ACP log_file owned by uid={st.st_uid}, expected {euid}")
            if st.st_nlink != 1:
                raise PermissionError(
                    f"Refusing hardlinked ACP log_file (nlink={st.st_nlink}): {abs_log_file}"
                )
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)
    return abs_log_file


def _inject_bwrap_chdir(bwrap_argv: list[str], target_cwd: Path) -> list[str]:
    """Insert ``--chdir <real_workspace>`` immediately prior to ``--`` in *bwrap_argv*."""
    if "--" not in bwrap_argv:
        return bwrap_argv
    sep = bwrap_argv.index("--")
    real_cwd = str(Path(os.path.realpath(target_cwd)))
    return [*bwrap_argv[:sep], "--chdir", real_cwd, *bwrap_argv[sep:]]


def _bwrap_safe_spec(spec: SandboxSpec) -> SandboxSpec:
    """Strip ``/dev/null`` and ``/dev/urandom`` bind targets already provided by ``--dev /dev``."""
    dev_pseudos = (Path("/dev/null"), Path("/dev/urandom"))
    return replace(
        spec,
        write_paths=tuple(p for p in spec.write_paths if p not in dev_pseudos),
    )


def _read_linux_yama_ptrace_scope() -> int | None:
    """Read Linux ``/proc/sys/kernel/yama/ptrace_scope``, returning None when absent."""
    override_path = (
        _YAMA_PTRACE_SCOPE_PATH
        if _YAMA_PTRACE_SCOPE_PATH != _SANDBOX_YAMA_PTRACE_SCOPE_PATH
        else None
    )
    return read_linux_yama_ptrace_scope(scope_path=override_path, platform=sys.platform)


def _ensure_non_dumpable_for_landlock(*, check_yama_ptrace: bool) -> None:
    """Unconditionally enforce ``PR_SET_DUMPABLE=0`` (and Yama ptrace_scope in 1..3 for yolo)."""
    if not set_process_non_dumpable():
        raise RuntimeError(
            "Refusing Linux Landlock fallback because prctl(PR_SET_DUMPABLE, 0) failed; "
            "bwrap (--unshare-pid) is required."
        )
    if check_yama_ptrace and sys.platform == "linux":
        yama_scope = _read_linux_yama_ptrace_scope()
        if yama_scope not in (1, 2, 3):
            raise RuntimeError(
                f"Refusing Pathway 2 Linux Landlock fallback when kernel.yama.ptrace_scope == "
                f"{yama_scope!r} (must be in (1, 2, 3)); bwrap (--unshare-pid) is required."
            )


def _resolve_trampoline_target_cmd(
    inner_cmd: list[str],
    *,
    workspace_root: Path,
    child_env: Mapping[str, str] | None,
) -> list[str]:
    """Resolve ``inner_cmd[0]`` to a validated absolute path for ``_landlock_trampoline``."""
    if not inner_cmd:
        raise RuntimeError("inner_cmd cannot be empty for Landlock trampoline.")
    exe = inner_cmd[0]
    if os.path.isabs(exe):
        return inner_cmd
    search_path = (
        child_env.get("PATH")
        if child_env is not None and "PATH" in child_env
        else _sanitize_path_env(os.environ.get("PATH"), workspace_root=workspace_root)
    )
    resolved = shutil.which(exe, path=search_path)
    if resolved is None or not os.path.isabs(resolved):
        raise RuntimeError(
            f"Cannot resolve target executable {exe!r} to an absolute path on sanitized PATH."
        )
    return [resolved, *inner_cmd[1:]]


def _build_isolated_low_hook_command(request: AcpTurnRequest) -> str | None:
    """Build an explicitly isolated ``hook_command`` for Pathway 1 ``stage_overlay()``."""
    if request.pathway != "low":
        return None
    real_workspace = Path(os.path.realpath(request.workspace_root))
    eff_home = request.home_dir if request.home_dir is not None else Path.home()
    real_home = Path(os.path.realpath(eff_home))
    real_state = Path(os.path.realpath(_resolve_effective_state_dir(request)))
    prefix = f"{shlex.quote(sys.executable)} -I -P -E -s -m mcp_agy_link"
    return (
        f"{prefix} hook-guard "
        f"--workspace {shlex.quote(str(real_workspace))} --pathway low "
        f"--state-dir {shlex.quote(str(real_state))} "
        f"--home-dir {shlex.quote(str(real_home))}"
    )


def _build_low_spawn_spec(
    request: AcpTurnRequest,
    overlay_ctx: OverlayContext,
    inner_cmd: list[str],
    *,
    child_env: Mapping[str, str] | None = None,
) -> tuple[list[str], SandboxSpec, bool]:
    """Return ``(spawn_argv, sandbox_spec, use_landlock_trampoline)`` for Pathway 1."""
    log_parent = _anchor_path(request.log_file.parent)
    if _has_symlink_ancestor_anchored(log_parent):
        raise PermissionError(f"Refusing symlinked ACP log directory: {log_parent}")
    extra_reads: list[Path] = []
    cmd_tokens = _resolve_agy_cmd(request.agy_bin)
    exe_path = Path(cmd_tokens[0])
    if exe_path.is_file() and not _has_symlink_ancestor_anchored(exe_path):
        extra_reads.append(exe_path)
    if len(cmd_tokens) >= 2 and exe_path.name.startswith("python"):
        for arg_tok in cmd_tokens[1:]:
            if arg_tok.startswith("-"):
                continue
            if arg_tok.endswith(".py"):
                script_path = Path(arg_tok)
                if script_path.is_file() and not _has_symlink_ancestor_anchored(script_path):
                    extra_reads.append(script_path)
            break

    eff_home = request.home_dir if request.home_dir is not None else Path.home()
    all_state_dirs = state_dir_candidates(eff_home, request.state_dir)
    read_vaults, _ = _protected_vault_sets(eff_home)
    pkg_src = Path(__file__).resolve().parents[1]
    src_parent = pkg_src.parent
    for src_cand in (pkg_src, src_parent if src_parent.name == "src" else None):
        if src_cand is not None and src_cand.is_dir() and not _has_symlink_ancestor(src_cand):
            real_src = Path(os.path.realpath(src_cand))
            if not any(_paths_overlap(real_src, st) for st in all_state_dirs) and not any(
                _paths_overlap(real_src, v) for v in read_vaults
            ):
                extra_reads.append(src_cand)

    spec = build_default_sandbox_spec(
        workspace_root=request.workspace_root,
        home_dir=request.home_dir,
        state_dir=request.state_dir,
        cache_dir=request.cache_dir,
        overlay_dir=overlay_ctx.overlay_dir,
        extra_read_paths=tuple(extra_reads),
        extra_write_paths=(log_parent,),
        extra_state_dirs=all_state_dirs,
    )
    if sys.platform == "darwin":
        profile = build_seatbelt_profile(spec)
        return ["sandbox-exec", "-p", profile, *inner_cmd], spec, False

    landlock_abi = probe_landlock()
    # When allow_network=False, require bubblewrap (--unshare-net) so TCP, UDP, raw sockets,
    # AF_NETLINK, and abstract AF_UNIX are isolated in a network namespace; fail closed when
    # bwrap is unavailable regardless of Landlock ABI (Landlock ABI >= 4 restricts TCP only).
    if not spec.allow_network:
        bwrap_ok, _ = probe_bwrap()
        if bwrap_ok:
            prepare_sandbox_write_targets(spec)
            argv = build_bwrap_argv(_bwrap_safe_spec(spec), inner_cmd, child_env=child_env)
            return _inject_bwrap_chdir(argv, spec.workspace_root), spec, False
        raise RuntimeError(
            "No network-isolating read-only sandbox available: allow_network=False requires "
            f"bwrap (--unshare-net), which is unavailable (Landlock ABI={landlock_abi})."
        )

    if request.prefer_bwrap:
        bwrap_ok, _ = probe_bwrap()
        if bwrap_ok:
            prepare_sandbox_write_targets(spec)
            argv = build_bwrap_argv(_bwrap_safe_spec(spec), inner_cmd, child_env=child_env)
            return _inject_bwrap_chdir(argv, spec.workspace_root), spec, False

    if landlock_abi >= 1:
        _ensure_non_dumpable_for_landlock(check_yama_ptrace=False)
        resolved_cmd = _resolve_trampoline_target_cmd(
            inner_cmd, workspace_root=spec.workspace_root, child_env=child_env
        )
        prepare_sandbox_write_targets(spec)
        return resolved_cmd, spec, True

    bwrap_ok, _ = probe_bwrap()
    if bwrap_ok:
        prepare_sandbox_write_targets(spec)
        argv = build_bwrap_argv(_bwrap_safe_spec(spec), inner_cmd, child_env=child_env)
        return _inject_bwrap_chdir(argv, spec.workspace_root), spec, False
    raise RuntimeError("No supported read-only sandbox (Landlock/bwrap/Seatbelt) available.")


def _wrap_landlock_trampoline_low(
    spec: SandboxSpec,
    inner_cmd: list[str],
    *,
    spec_fd: int | None = None,
    chdir: Path | None = None,
) -> list[str]:
    return build_low_trampoline_argv(spec, inner_cmd, spec_fd=spec_fd, chdir=chdir)


def _resolve_effective_state_dir(request: AcpTurnRequest) -> Path:
    if request.state_dir is not None:
        return request.state_dir
    raw_xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    if raw_xdg and os.path.isabs(raw_xdg):
        return Path(raw_xdg) / "mcp-agy-link"
    home = request.home_dir if request.home_dir is not None else Path.home()
    return home / ".local" / "state" / "mcp-agy-link"


def _build_yolo_spawn_spec(
    request: AcpTurnRequest,
    inner_cmd: list[str],
    *,
    child_env: Mapping[str, str] | None = None,
) -> tuple[list[str], Callable[[], None] | None]:
    """Return ``(spawn_argv, preexec_fn)`` enforcing OS-level ``state_dir`` exclusion.

    Prefers ``bwrap`` (``--unshare-pid --unshare-ipc --new-session --proc /proc --tmpfs`` over
    every ``state_dir`` candidate) on Linux so parent ``/proc/<ppid>/{environ,fd}`` are invisible
    to the Pathway 2 child, falling back to the isolated Landlock trampoline when userns is
    unavailable.
    """
    home = request.home_dir if request.home_dir is not None else Path.home()
    effective_state_dir = _resolve_effective_state_dir(request)
    all_state_dirs = state_dir_candidates(home, effective_state_dir)
    if sys.platform == "darwin":
        profile = build_yolo_seatbelt_profile(
            effective_state_dir,
            extra_state_dirs=all_state_dirs,
            home_dir=home,
        )
        return ["sandbox-exec", "-p", profile, *inner_cmd], None

    bwrap_ok, _ = probe_bwrap()
    if bwrap_ok:
        argv = build_yolo_bwrap_argv(
            effective_state_dir,
            inner_cmd,
            extra_state_dirs=all_state_dirs,
            child_env=child_env,
            home_dir=home,
        )
        return _inject_bwrap_chdir(argv, request.workspace_root), None

    landlock_abi = probe_landlock()
    if landlock_abi >= 1:
        _ensure_non_dumpable_for_landlock(check_yama_ptrace=True)
        resolved_cmd = _resolve_trampoline_target_cmd(
            inner_cmd, workspace_root=request.workspace_root, child_env=child_env
        )
        trampoline_cmd = build_yolo_trampoline_argv(
            list(all_state_dirs),
            resolved_cmd,
            chdir=request.workspace_root,
        )
        return trampoline_cmd, None
    raise RuntimeError(
        "No supported OS-level state_dir isolation (Landlock/bwrap/Seatbelt) available for yolo."
    )


def _default_presence_dir(app_data_dir: Path | None, home_dir: Path | None = None) -> Path:
    if app_data_dir is not None:
        return app_data_dir / "presence"
    base_home = home_dir if home_dir is not None else Path.home()
    return base_home / ".gemini" / "antigravity-cli" / "presence"


async def _drain_stderr_bounded(stream: asyncio.StreamReader | None) -> str:
    """Continuously drain stderr into a bounded tail buffer to prevent pipe deadlocks."""
    if stream is None:
        return ""
    tail = bytearray()
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            break
        tail.extend(chunk)
        if len(tail) > _MAX_STDERR_TAIL_BYTES:
            del tail[: len(tail) - _MAX_STDERR_TAIL_BYTES]
    return tail.decode("utf-8", errors="replace")


async def _shielded_terminate(
    proc: asyncio.subprocess.Process,
    *,
    eof_wait_seconds: float,
    term_wait_seconds: float,
) -> bool:
    task = asyncio.create_task(
        safe_terminate_async(
            proc,
            eof_wait_seconds=eof_wait_seconds,
            term_wait_seconds=term_wait_seconds,
        )
    )
    _ACTIVE_TEARDOWN_TASKS.add(task)
    task.add_done_callback(_ACTIVE_TEARDOWN_TASKS.discard)
    return await asyncio.shield(task)


async def _await_stderr_cleanup(stderr_task: asyncio.Task[str] | None) -> None:
    if stderr_task is None:
        return
    if not stderr_task.done():
        stderr_task.cancel()
    try:
        await stderr_task
    except asyncio.CancelledError:
        cur = asyncio.current_task()
        if cur is not None and cur.cancelling() > 0:
            raise
    except Exception as exc:
        logger.debug("acp.stderr_cleanup_ignored err=%s", type(exc).__name__)


def _create_spec_pipe_fd(spec: SandboxSpec) -> int:
    """Write ``serialize_spec(spec)`` into an anonymous pipe and return the read FD."""
    payload = serialize_spec(spec).encode("utf-8")
    if len(payload) > _MAX_SPEC_PIPE_BYTES:
        raise RuntimeError(
            f"SandboxSpec payload ({len(payload)} bytes) exceeds safe synchronous pipe "
            f"capacity ({_MAX_SPEC_PIPE_BYTES} bytes)."
        )
    r_fd, w_fd = os.pipe()
    try:
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            written += os.write(w_fd, view[written:])
    except BaseException:
        os.close(r_fd)
        raise
    finally:
        os.close(w_fd)
    return r_fd


async def run_acp_turn(
    request: AcpTurnRequest,
    *,
    cancel_event: asyncio.Event | None = None,
    on_session_bound: Callable[[str, str], Awaitable[None]] | None = None,
    on_title_update: Callable[[str], Awaitable[None]] | None = None,
    on_chunk: Callable[[str], Awaitable[None]] | None = None,
) -> AcpTurnResult:
    """Execute one ephemeral ``agy acp`` turn with zero-SIGKILL graceful teardown."""
    if request.pathway not in ("low", "yolo"):
        raise ValueError(f"Unsupported pathway: {request.pathway!r}")

    raw_conv_uuid = request.conversation_uuid
    is_new_chat = not raw_conv_uuid
    valid_input_uuid = (
        raw_conv_uuid.lower()
        if isinstance(raw_conv_uuid, str) and _UUID_RE.fullmatch(raw_conv_uuid)
        else None
    )
    safe_existing_title = (
        _sanitize_title_text(request.existing_title) if request.existing_title else ""
    )

    if cancel_event is not None and cancel_event.is_set():
        return AcpTurnResult(
            job_id=request.job_id,
            conversation_uuid=valid_input_uuid,
            title=safe_existing_title or "Cancelled Turn",
            status=JobStatus.CANCELLED,
            response_text="",
            error_message="Cancelled before spawn",
        )

    safe_job_id = _safe_error_text(str(request.job_id), max_len=128) or "unknown-job"
    prompt_text = prepare_prompt_text(
        request.message,
        pathway=request.pathway,
        enable_browser=request.enable_browser,
        slash_command=request.slash_command,
    )
    anchored_log_file = _validate_and_prepare_log_file(
        request.log_file,
        request.cache_dir,
        home_dir=request.home_dir,
        state_dir=request.state_dir,
        workspace_root=request.workspace_root,
        pathway=request.pathway,
    )
    presence_dir = request.presence_dir or _default_presence_dir(
        request.app_data_dir, request.home_dir
    )
    default_slug_title = _format_new_title(
        provisional_slug(request.message), request.new_title_prefix
    )
    title = default_slug_title if is_new_chat else (safe_existing_title or "Existing Conversation")
    active_uuid: str | None = valid_input_uuid
    lock: PresenceLock | None = None
    overlay_ctx: OverlayContext | None = None
    proc: asyncio.subprocess.Process | None = None
    stderr_task: asyncio.Task[str] | None = None
    proc_exited = False
    chunks: list[str] = []
    chunks_bytes = 0
    chunks_truncated = False
    denied_perms = 0
    foreign_perm_frames = 0
    title_updates = 0
    prompt_in_flight = False
    quarantine_needed = False

    logger.info(
        "acp.turn.start job_id=%s pathway=%s is_new=%s workspace=%s project_id=%s",
        safe_job_id,
        request.pathway,
        is_new_chat,
        _safe_error_text(str(request.workspace_root), max_len=256),
        _safe_error_text(request.project_id or "default-cli-project", max_len=128),
    )

    def _build_redacted_response() -> str:
        redacted_body = redact_unclosed_secrets("".join(chunks))
        if chunks_truncated:
            return f"{redacted_body}\n[TRUNCATED]"
        return redacted_body

    async def _abort_with_result(
        status: JobStatus,
        error_message: str | None = None,
    ) -> AcpTurnResult:
        nonlocal quarantine_needed, title, proc_exited
        safe_err = _safe_error_text(error_message) if error_message else None
        if proc is not None and not proc_exited:
            # Pre-quarantine BEFORE any await so CancelledError or double-cancel during
            # _send_cancel_notification or _shielded_terminate can never release PresenceLock
            # via __del__ while a SIGTERM-resistant worker remains alive.
            quarantine_needed = True
            quarantine_turn_resources(proc, lock=lock, overlay=overlay_ctx)
            exited = False
            try:
                if prompt_in_flight:
                    await _send_cancel_notification(proc, active_uuid)
            finally:
                exited = await _shielded_terminate(
                    proc,
                    eof_wait_seconds=request.eof_wait_seconds,
                    term_wait_seconds=request.term_wait_seconds,
                )
                proc_exited = exited
                if exited:
                    quarantine_needed = False
                    unquarantine_turn_resources(proc)
            if not exited:
                logger.error("acp.turn.quarantined job_id=%s uuid=%s", safe_job_id, active_uuid)
                await _await_stderr_cleanup(stderr_task)
                return AcpTurnResult(
                    job_id=request.job_id,
                    conversation_uuid=active_uuid,
                    title=title,
                    status=JobStatus.FAILED,
                    response_text=_build_redacted_response(),
                    error_message=safe_err or "ACP worker did not exit after SIGTERM; quarantined",
                    denied_permissions=denied_perms,
                    quarantined_proc=proc,
                    quarantined_lock=lock,
                    quarantined_overlay=overlay_ctx,
                )
        await _await_stderr_cleanup(stderr_task)

        euid = os.geteuid()
        eff_app_data_dir = request.app_data_dir or (
            (request.home_dir / ".gemini" / "antigravity-cli")
            if request.home_dir is not None
            else None
        )
        if is_new_chat and active_uuid is not None and status is JobStatus.COMPLETED:
            try:
                _synced, db_title = await sync_new_conversation_to_daemon(
                    active_uuid,
                    project_id=request.project_id,
                    fallback_title=title,
                    title_formatter=lambda raw: _format_new_title(raw, request.new_title_prefix),
                    app_data_dir=eff_app_data_dir,
                    expected_uid=euid,
                    forbidden_ports=request.forbidden_ports,
                )
                if db_title and title == default_slug_title:
                    title = _format_new_title(db_title, request.new_title_prefix)
                    if on_title_update is not None:
                        await on_title_update(title)
            except ConversationServiceSecurityError as exc:
                safe_sec_err = _safe_error_text(str(exc))
                logger.warning(
                    "acp.turn.daemon_sync_security_error job_id=%s uuid=%s err=%s",
                    safe_job_id,
                    active_uuid,
                    safe_sec_err,
                )
                status = JobStatus.FAILED
                safe_err = safe_sec_err
            except Exception as exc:
                logger.warning(
                    "acp.turn.daemon_sync_failed job_id=%s uuid=%s err=%s: %s",
                    safe_job_id,
                    active_uuid,
                    type(exc).__name__,
                    _safe_error_text(str(exc)),
                )
        elif not is_new_chat and active_uuid is not None and status is JobStatus.COMPLETED:
            try:
                await sync_resumed_conversation_to_daemon(
                    active_uuid,
                    app_data_dir=eff_app_data_dir,
                    expected_uid=euid,
                    forbidden_ports=request.forbidden_ports,
                )
            except ConversationServiceSecurityError as exc:
                safe_sec_err = _safe_error_text(str(exc))
                logger.warning(
                    "acp.turn.resume_sync_security_error job_id=%s uuid=%s err=%s",
                    safe_job_id,
                    active_uuid,
                    safe_sec_err,
                )
                status = JobStatus.FAILED
                safe_err = safe_sec_err
            except Exception as exc:
                logger.warning(
                    "acp.turn.resume_sync_failed job_id=%s uuid=%s err=%s: %s",
                    safe_job_id,
                    active_uuid,
                    type(exc).__name__,
                    _safe_error_text(str(exc)),
                )
        logger.info(
            "acp.turn.done job_id=%s status=%s uuid=%s denied_perms=%d",
            safe_job_id,
            status.value,
            active_uuid,
            denied_perms,
        )
        return AcpTurnResult(
            job_id=request.job_id,
            conversation_uuid=active_uuid,
            title=title,
            status=status,
            response_text=_build_redacted_response(),
            error_message=safe_err,
            denied_permissions=denied_perms,
        )

    try:
        if not is_new_chat:
            if active_uuid is None:
                raise ValueError("Invalid conversation_uuid format for resume turn")
            lock = PresenceLock.acquire(presence_dir, active_uuid)

        eff_overlay_app_dir = request.app_data_dir or (
            (request.home_dir / ".gemini" / "antigravity-cli")
            if request.home_dir is not None
            else None
        )
        overlay_ctx = stage_overlay(
            request.pathway,
            request.workspace_root,
            app_data_dir=eff_overlay_app_dir,
            hook_command=_build_isolated_low_hook_command(request),
            state_dir=request.state_dir,
            home_dir=request.home_dir,
        )
        agy_cmd = _resolve_agy_cmd(request.agy_bin)
        inner_cmd = [
            *agy_cmd,
            "acp",
            "--process-per-session",
            "--log-file",
            str(anchored_log_file),
            *overlay_ctx.agy_flags,
        ]
        priv_tmp = overlay_ctx.overlay_dir / "tmp" if overlay_ctx.overlay_dir is not None else None
        child_env = build_sanitized_child_env(
            pathway=request.pathway,
            workspace_root=request.workspace_root,
            private_tmp_dir=priv_tmp,
            allow_fake_agy=fake_agy_test_hooks_enabled(),
        )

        preexec_fn: Callable[[], None] | None = None
        spawn_argv = inner_cmd
        spec_pipe_rfd: int | None = None
        try:
            if request.pathway == "low":
                spawn_argv, spec, use_landlock = _build_low_spawn_spec(
                    request,
                    overlay_ctx,
                    inner_cmd,
                    child_env=child_env,
                )
                if use_landlock:
                    spec_pipe_rfd = _create_spec_pipe_fd(spec)
                    spawn_argv = _wrap_landlock_trampoline_low(
                        spec,
                        spawn_argv,
                        spec_fd=spec_pipe_rfd,
                        chdir=request.workspace_root,
                    )
            else:
                spawn_argv, preexec_fn = _build_yolo_spawn_spec(
                    request,
                    inner_cmd,
                    child_env=child_env,
                )

            # Spawn Linux trampolines and bwrap from neutral '/' so workspace_root is never
            # on sys.path[0] or cwd prior to Landlock/bwrap sandbox attachment.
            spawn_cwd = (
                str(request.workspace_root)
                if sys.platform == "darwin" and spawn_argv and spawn_argv[0] == "sandbox-exec"
                else "/"
            )
            pass_fds: tuple[int, ...] = (spec_pipe_rfd,) if spec_pipe_rfd is not None else ()
            proc = await asyncio.create_subprocess_exec(
                *spawn_argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=spawn_cwd,
                env=child_env,
                preexec_fn=preexec_fn,
                pass_fds=pass_fds,
                limit=_MAX_RPC_LINE_BYTES,
            )
        finally:
            if spec_pipe_rfd is not None:
                with contextlib.suppress(OSError):
                    os.close(spec_pipe_rfd)

        stderr_task = asyncio.create_task(_drain_stderr_bounded(proc.stderr))

        next_id = 1

        async def _next_msg() -> dict[str, Any] | object | None:
            if proc is None or proc.stdout is None:
                return None
            if cancel_event is not None:
                read_task = asyncio.create_task(proc.stdout.readline())
                cancel_task = asyncio.create_task(cancel_event.wait())
                try:
                    done, _pending = await asyncio.wait(
                        {read_task, cancel_task},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if cancel_task in done:
                        return _CANCELLED_SENTINEL
                    raw = read_task.result()
                finally:
                    for task in (read_task, cancel_task):
                        if not task.done():
                            task.cancel()
                            with contextlib.suppress(asyncio.CancelledError, Exception):
                                await task
            else:
                raw = await proc.stdout.readline()
            if not raw:
                return None
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                return {}
            try:
                obj = json.loads(text)
            except (json.JSONDecodeError, RecursionError):
                return {}
            return obj if isinstance(obj, dict) else {}

        stream_redactor = StreamingRedactor()

        def _filter_stream_segment(seg: str) -> str:
            return redact_unclosed_secrets(seg) if seg else ""

        async def _flush_stream() -> None:
            tail = _filter_stream_segment(stream_redactor.flush())
            if tail and on_chunk is not None:
                await on_chunk(tail)

        async def _handle_notification_or_request(msg: dict[str, Any]) -> tuple[str | None, bool]:
            nonlocal title, denied_perms, foreign_perm_frames
            nonlocal chunks_bytes, chunks_truncated, title_updates
            method = msg.get("method")
            raw_params = msg.get("params")
            params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
            if method == "session/update":
                event_sid = params.get("sessionId")
                if (
                    active_uuid is None
                    or not isinstance(event_sid, str)
                    or event_sid.lower() != active_uuid
                ):
                    return None, False
                raw_update = params.get("update")
                update: dict[str, Any] = raw_update if isinstance(raw_update, dict) else {}
                kind = update.get("sessionUpdate")
                if kind == "agent_message_chunk":
                    if not prompt_in_flight:
                        return None, False
                    chunk_text = _extract_chunk_text(update)
                    if chunk_text and not chunks_truncated:
                        encoded = chunk_text.encode("utf-8", errors="replace")
                        encoded_len = len(encoded)
                        if chunks_bytes + encoded_len <= _MAX_RESPONSE_BYTES:
                            chunks.append(chunk_text)
                            chunks_bytes += encoded_len
                            if on_chunk is not None:
                                safe_chunk = _filter_stream_segment(
                                    stream_redactor.feed(chunk_text)
                                )
                                if safe_chunk:
                                    await on_chunk(safe_chunk)
                        else:
                            chunks_truncated = True
                            await _flush_stream()
                            if on_chunk is not None:
                                await on_chunk("\n[TRUNCATED]")
                    return None, True
                if kind == "session_info_update" and is_new_chat:
                    if title_updates >= _MAX_TITLE_UPDATES:
                        return None, False
                    new_title = update.get("title")
                    if isinstance(new_title, str) and new_title.strip():
                        title_updates += 1
                        title = _format_new_title(new_title, request.new_title_prefix)
                        if on_title_update is not None:
                            await on_title_update(title)
                    return None, True
                return None, False
            if method == "session/request_permission" and "id" in msg:
                req_sid = params.get("sessionId")
                sid_matches = (
                    active_uuid is not None
                    and isinstance(req_sid, str)
                    and req_sid.lower() == active_uuid
                )
                if not prompt_in_flight or not sid_matches:
                    foreign_perm_frames += 1
                    await _send_json(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"outcome": {"outcome": "cancelled"}},
                        },
                    )
                    if foreign_perm_frames >= _MAX_FOREIGN_PERM_FRAMES:
                        return (
                            f"Aborted turn after {foreign_perm_frames} foreign/pre-prompt "
                            "session/request_permission frames.",
                            False,
                        )
                    return None, False
                allowed = _evaluate_acp_permission(
                    params,
                    workspace_root=request.workspace_root,
                    pathway=request.pathway,
                    state_dir=request.state_dir,
                    home_dir=request.home_dir,
                )
                if allowed:
                    opt_id = _pick_option_id(params, "allow_once")
                    if opt_id is not None:
                        outcome: dict[str, Any] = {"outcome": "selected", "optionId": opt_id}
                    else:
                        denied_perms += 1
                        outcome = {"outcome": "cancelled"}
                else:
                    denied_perms += 1
                    rej_id = _pick_option_id(params, "reject_once")
                    if rej_id is not None:
                        outcome = {"outcome": "selected", "optionId": rej_id}
                    else:
                        outcome = {"outcome": "cancelled"}
                await _send_json(
                    proc,
                    {"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": outcome}},
                )
                max_denials = (
                    _MAX_DENIED_PERMS if request.pathway == "low" else _MAX_DENIED_PERMS_YOLO
                )
                if denied_perms >= max_denials:
                    return (
                        f"Aborted {request.pathway}-permission turn after {denied_perms} denied "
                        "session/request_permission attempts.",
                        True,
                    )
                return None, True
            return None, False

        async def _call_rpc(
            method: str,
            params: dict[str, Any],
            *,
            rpc_timeout: float | None = None,
        ) -> dict[str, Any]:
            nonlocal next_id
            if proc is None:
                raise RuntimeError("ACP process not started")
            req_id = next_id
            next_id += 1
            await _send_json(
                proc,
                {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            )
            bad_lines = 0
            ignored_frames = 0
            loop = asyncio.get_running_loop()
            deadline = loop.time() + rpc_timeout if rpc_timeout is not None else None
            while True:
                if deadline is not None:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise TimeoutError(f"ACP RPC {method} timed out after {rpc_timeout}s")
                    msg = await asyncio.wait_for(_next_msg(), timeout=remaining)
                else:
                    msg = await _next_msg()
                if msg is None:
                    stderr_detail = ""
                    if stderr_task is not None:
                        with contextlib.suppress(Exception):
                            raw_err = await asyncio.wait_for(
                                asyncio.shield(stderr_task), timeout=0.25
                            )
                            clean_err = _safe_error_text(raw_err.strip())
                            if clean_err:
                                stderr_detail = f" (stderr: {clean_err[:256]})"
                    raise RuntimeError(f"ACP child closed stdout during {method}{stderr_detail}")
                if msg is _CANCELLED_SENTINEL:
                    raise asyncio.CancelledError("Turn cancelled")
                if not isinstance(msg, dict) or not msg:
                    bad_lines += 1
                    ignored_frames += 1
                    if (
                        bad_lines > _MAX_CONSECUTIVE_BAD_LINES
                        or ignored_frames > _MAX_IGNORED_FRAMES
                    ):
                        raise RuntimeError(
                            "ACP child exceeded malformed/blank or ignored frame limits "
                            f"during {method}"
                        )
                    continue
                bad_lines = 0
                if (
                    "id" in msg
                    and "method" not in msg
                    and type(msg.get("id")) is int
                    and msg.get("id") == req_id
                ):
                    return msg
                abort_reason, recognized = await _handle_notification_or_request(msg)
                if abort_reason is not None:
                    raise PermissionError(abort_reason)
                if not recognized:
                    ignored_frames += 1
                    if ignored_frames > _MAX_IGNORED_FRAMES:
                        raise RuntimeError(
                            f"ACP child exceeded {_MAX_IGNORED_FRAMES} ignored frames "
                            f"during {method}"
                        )

        # 1. initialize
        init_resp = await _call_rpc(
            "initialize",
            {"protocolVersion": 1, "clientCapabilities": {}},
            rpc_timeout=_RPC_TIMEOUT_SECONDS,
        )
        if "error" in init_resp:
            return await _abort_with_result(
                JobStatus.FAILED, _safe_rpc_error_summary(init_resp, "initialize")
            )

        # 2. session/new (with immediate post-return PresenceLock) or session/load
        if is_new_chat:
            new_resp = await _call_rpc(
                "session/new",
                {"cwd": str(request.workspace_root), "mcpServers": []},
                rpc_timeout=_RPC_TIMEOUT_SECONDS,
            )
            if "error" in new_resp:
                return await _abort_with_result(
                    JobStatus.FAILED, _safe_rpc_error_summary(new_resp, "session/new")
                )
            result_obj = new_resp.get("result")
            sid = result_obj.get("sessionId") if isinstance(result_obj, dict) else None
            if not isinstance(sid, str) or not _UUID_RE.fullmatch(sid):
                return await _abort_with_result(
                    JobStatus.FAILED,
                    "session/new returned missing or invalid sessionId",
                )
            canonical_sid = sid.lower()
            lock = PresenceLock.acquire(presence_dir, canonical_sid)
            active_uuid = canonical_sid
            if on_session_bound is not None:
                await on_session_bound(active_uuid, title)
        else:
            if active_uuid is None:
                return await _abort_with_result(JobStatus.FAILED, "Missing conversation_uuid")
            load_resp = await _call_rpc(
                "session/load",
                {
                    "sessionId": active_uuid,
                    "cwd": str(request.workspace_root),
                    "mcpServers": [],
                },
                rpc_timeout=_RPC_TIMEOUT_SECONDS,
            )
            if "error" in load_resp:
                return await _abort_with_result(
                    JobStatus.FAILED, _safe_rpc_error_summary(load_resp, "session/load")
                )
            if on_session_bound is not None:
                await on_session_bound(active_uuid, title)

        # 3. Enforce plan mode in Pathway 1
        if request.pathway == "low":
            mode_resp = await _call_rpc(
                "session/set_mode",
                {"sessionId": active_uuid, "modeId": "plan"},
                rpc_timeout=_RPC_TIMEOUT_SECONDS,
            )
            if "error" in mode_resp:
                return await _abort_with_result(
                    JobStatus.FAILED, _safe_rpc_error_summary(mode_resp, "session/set_mode(plan)")
                )
            mode_result = mode_resp.get("result")
            if not isinstance(mode_result, dict):
                return await _abort_with_result(
                    JobStatus.FAILED,
                    "session/set_mode(plan) returned non-object result",
                )
            mode_fields: list[object] = []
            for key in ("modeId", "currentModeId", "mode"):
                if key in mode_result:
                    mode_fields.append(mode_result[key])
            nested_modes = mode_result.get("modes")
            if isinstance(nested_modes, dict) and "currentModeId" in nested_modes:
                mode_fields.append(nested_modes["currentModeId"])
            if not mode_fields or any(val != "plan" for val in mode_fields):
                return await _abort_with_result(
                    JobStatus.FAILED,
                    f"session/set_mode(plan) did not enter plan mode (fields={mode_fields!r})",
                )

        # 4. session/prompt
        chunks.clear()
        chunks_bytes = 0
        chunks_truncated = False
        prompt_in_flight = True
        prompt_resp = await _call_rpc(
            "session/prompt",
            {
                "sessionId": active_uuid,
                "prompt": [{"type": "text", "text": prompt_text}],
            },
            rpc_timeout=request.prompt_timeout_seconds,
        )
        prompt_in_flight = False
        await _flush_stream()
        if "error" in prompt_resp:
            return await _abort_with_result(
                JobStatus.FAILED, _safe_rpc_error_summary(prompt_resp, "session/prompt")
            )
        return await _abort_with_result(JobStatus.COMPLETED)

    except asyncio.CancelledError:
        return await _abort_with_result(JobStatus.CANCELLED, "Cancelled by caller")
    except ConversationBusyError:
        if proc is not None and not proc_exited:
            quarantine_needed = True
            quarantine_turn_resources(proc, lock=lock, overlay=overlay_ctx)
            exited = await _shielded_terminate(
                proc,
                eof_wait_seconds=request.eof_wait_seconds,
                term_wait_seconds=request.term_wait_seconds,
            )
            proc_exited = exited
            if exited:
                quarantine_needed = False
                unquarantine_turn_resources(proc)
        await _await_stderr_cleanup(stderr_task)
        raise
    except PermissionError as exc:
        return await _abort_with_result(JobStatus.FAILED, _safe_error_text(str(exc)))
    except Exception as exc:
        return await _abort_with_result(
            JobStatus.FAILED, _safe_error_text(f"{type(exc).__name__}: {exc}")
        )
    except BaseException:
        if proc is not None and not proc_exited:
            quarantine_needed = True
            quarantine_turn_resources(proc, lock=lock, overlay=overlay_ctx)
            exited = await _shielded_terminate(
                proc,
                eof_wait_seconds=0.0,
                term_wait_seconds=request.term_wait_seconds,
            )
            proc_exited = exited
            if exited:
                quarantine_needed = False
                unquarantine_turn_resources(proc)
        await _await_stderr_cleanup(stderr_task)
        raise
    finally:
        if not quarantine_needed and (proc is None or proc_exited):
            try:
                if lock is not None:
                    lock.release()
            finally:
                if overlay_ctx is not None:
                    overlay_ctx.cleanup()
