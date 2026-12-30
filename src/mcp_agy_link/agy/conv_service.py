"""Hardened loopback client and post-ACP SQLite/LoadTrajectory sync for Antigravity daemon."""

from __future__ import annotations

import asyncio
import contextlib
import json
import math
import os
import re
import sqlite3
import stat
import threading
import time
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from mcp_agy_link.agy.locks import _has_symlink_ancestor, _verify_trusted_ancestor_chain
from mcp_agy_link.logging_utils import get_logger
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

logger = get_logger(__name__)

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
DEFAULT_CLI_PROJECT_ID = "default-cli-project"
OUTSIDE_OF_PROJECT_ID = "outside-of-project"
_RESERVED_NAMED_PROJECT_IDS_LOWER: frozenset[str] = frozenset(
    {DEFAULT_CLI_PROJECT_ID, OUTSIDE_OF_PROJECT_ID, ".", ".."}
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_CLI_SERVER_BYTES = 16_384
_MAX_DAEMON_RESP_BYTES = 256 * 1024
_MAX_PROTO_BYTES = 4 * 1024 * 1024
_MAX_PROTO_FIELDS = 10_000
_MAX_TITLE_CHARS = 200
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _sanitize_conv_text(raw: str, *, max_len: int = _MAX_TITLE_CHARS) -> str:
    redacted = redact_unclosed_secrets(raw)
    no_ansi = _ANSI_ESCAPE_RE.sub(" ", redacted) if has_ansi_escape(redacted) else redacted
    no_invis = _strip_invisibles(no_ansi)
    cleaned = _CTRL_RE.sub(" ", no_invis).strip()
    neutralized = _SPOOFED_TAG_RE.sub(_neutralize_tag, cleaned)
    return _SPOOFED_NONCE_COMMENT_RE.sub("&lt;!-- nonce=", neutralized)[:max_len]


def _safe_log_field(
    value: str | None,
    *,
    default: str = "default-cli-project",
    max_len: int = 128,
) -> str:
    raw = value if value is not None and value != "" else default
    cleaned = _sanitize_conv_text(raw, max_len=max_len)
    return cleaned if cleaned else default


def _pid_owns_socket_inodes(expected_pid: int, matched_inodes: set[str]) -> bool:
    """Verify *expected_pid* is alive, != self, and owns ALL listening socket inodes."""
    if expected_pid == os.getpid():
        raise ConversationServiceSecurityError(
            f"Refusing self-SSRF loopback listener owned by current process (pid={expected_pid})."
        )
    fd_dir = Path(f"/proc/{expected_pid}/fd")
    try:
        entries = list(os.scandir(fd_dir))
    except FileNotFoundError:
        return False
    except PermissionError as exc:
        raise ConversationServiceSecurityError(
            f"Cannot inspect /proc/{expected_pid}/fd for loopback listener binding."
        ) from exc
    except OSError:
        return False

    if not matched_inodes or any(not ino or ino == "0" for ino in matched_inodes):
        raise ConversationServiceSecurityError(
            f"Loopback listener socket inode missing for pid={expected_pid} verification."
        )
    targets = {f"socket:[{ino}]" for ino in matched_inodes}
    owned: set[str] = set()
    for entry in entries:
        try:
            link_target = os.readlink(entry.path)
        except OSError:
            continue
        if link_target.startswith("socket:["):
            owned.add(link_target)
    if targets.issubset(owned):
        return True
    raise ConversationServiceSecurityError(
        f"Loopback listener socket is not owned by expected daemon pid={expected_pid}."
    )


def _verify_loopback_listener_uid(
    port: int,
    expected_uid: int,
    *,
    expected_pid: int | None = None,
    require_pid: bool = False,
) -> bool:
    """Verify IPv4 loopback listener UID (and required/optional PID) on Linux; fail closed.

    Matches strictly IPv4 loopback sockets (``127.0.0.1`` or IPv4-mapped ``::ffff:127.0.0.1``)
    because ``CliServerEndpoint`` connects exclusively to ``http://127.0.0.1:<port>``.
    """
    if require_pid and (type(expected_pid) is not int or expected_pid <= 1):
        return False
    proc_tcp = Path("/proc/net/tcp")
    proc_tcp6 = Path("/proc/net/tcp6")
    if not proc_tcp.exists():
        return False

    port_hex = f"{port:04X}"
    v4_strict = {f"0100007F:{port_hex}"}
    v4_wildcard = {f"00000000:{port_hex}"}
    v6_strict = {f"0000000000000000FFFF00000100007F:{port_hex}"}
    v6_wildcard = {f"00000000000000000000000000000000:{port_hex}"}

    found_listener = False
    matched_inodes: set[str] = set()

    try:
        tcp_text = proc_tcp.read_text(encoding="ascii", errors="replace")
    except OSError:
        return False

    tables: list[tuple[Path, str, set[str], set[str]]] = [
        (proc_tcp, tcp_text, v4_strict, v4_wildcard)
    ]
    if proc_tcp6.exists():
        try:
            tcp6_text = proc_tcp6.read_text(encoding="ascii", errors="replace")
        except FileNotFoundError:
            tcp6_text = ""
        except OSError:
            return False
        if tcp6_text:
            tables.append((proc_tcp6, tcp6_text, v6_strict, v6_wildcard))

    for proc_file, text, strict_targets, wildcard_targets in tables:
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 8:
                continue
            local_addr, state, uid_str = parts[1].upper(), parts[3].upper(), parts[7]
            if state != "0A":
                continue
            is_strict = local_addr in strict_targets
            is_wild = local_addr in wildcard_targets
            if not (is_strict or is_wild):
                continue
            try:
                sock_uid = int(uid_str)
            except ValueError as exc:
                raise ConversationServiceSecurityError(
                    f"Unparseable UID for loopback port {port} in {proc_file}."
                ) from exc
            if sock_uid != expected_uid:
                raise ConversationServiceSecurityError(
                    f"Loopback port {port} owned by uid={sock_uid}, expected {expected_uid}."
                )
            inode_tok = parts[9] if (len(parts) >= 10 and parts[9].isdigit()) else "0"
            matched_inodes.add(inode_tok)
            if is_strict:
                found_listener = True

    if not found_listener:
        return False
    if expected_pid is not None:
        return _pid_owns_socket_inodes(expected_pid, matched_inodes)
    return True


async def _post_json_bounded_async(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str],
    payload: bytes,
) -> int:
    async with client.stream("POST", url, headers=headers, content=payload) as resp:
        total = 0
        async for chunk in resp.aiter_bytes():
            total += len(chunk)
            if total > _MAX_DAEMON_RESP_BYTES:
                raise httpx.ReadError("Daemon response exceeded maximum size")
        return resp.status_code


def _post_json_bounded_sync(
    client: httpx.Client,
    url: str,
    *,
    headers: dict[str, str],
    payload: bytes,
    total_timeout_seconds: float = 5.0,
) -> int:
    if (
        isinstance(total_timeout_seconds, bool)
        or not math.isfinite(total_timeout_seconds)
        or total_timeout_seconds <= 0
    ):
        raise ValueError(
            f"total_timeout_seconds must be a finite positive number, got {total_timeout_seconds!r}"
        )
    deadline = time.monotonic() + total_timeout_seconds
    read_step = max(0.01, min(0.5, total_timeout_seconds))
    req_timeout = httpx.Timeout(
        connect=min(1.0, total_timeout_seconds),
        read=read_step,
        write=min(1.5, total_timeout_seconds),
        pool=min(1.0, total_timeout_seconds),
    )
    result_box: list[int] = []
    err_box: list[BaseException] = []
    done_event = threading.Event()
    cancel_flag = threading.Event()

    def _run_request() -> None:
        try:
            with client.stream(
                "POST", url, headers=headers, content=payload, timeout=req_timeout
            ) as resp:
                if cancel_flag.is_set() or time.monotonic() > deadline:
                    raise httpx.ReadTimeout(
                        "Daemon response headers exceeded total wall-clock deadline"
                    )
                total = 0
                for chunk in resp.iter_bytes():
                    if cancel_flag.is_set() or time.monotonic() > deadline:
                        raise httpx.ReadTimeout(
                            "Daemon response exceeded total wall-clock deadline"
                        )
                    total += len(chunk)
                    if total > _MAX_DAEMON_RESP_BYTES:
                        raise httpx.ReadError("Daemon response exceeded maximum size")
                result_box.append(resp.status_code)
        except BaseException as exc:
            err_box.append(exc)
        finally:
            done_event.set()

    worker = threading.Thread(target=_run_request, name="conv-service-bounded-post", daemon=True)
    worker.start()
    if not done_event.wait(timeout=total_timeout_seconds):
        cancel_flag.set()
        with contextlib.suppress(Exception):
            client.close()
        worker.join(timeout=0.05)
        raise httpx.ReadTimeout("Daemon response exceeded total wall-clock deadline")
    if err_box:
        raise err_box[0]
    return result_box[0]


class ConversationServiceSecurityError(PermissionError):
    """Raised when cli-server.json exists on disk but fails UID, symlink, or mode checks."""


@dataclass(frozen=True, slots=True)
class CliServerEndpoint:
    """Validated local Connect HTTP+JSON endpoint for Antigravity daemon RPCs."""

    port: int
    csrf_token: str
    pid: int | None = None

    @property
    def root_url(self) -> str:
        """Return strictly loopback root URL ignoring any host string in cli-server.json."""
        return f"http://127.0.0.1:{self.port}"

    @property
    def base_url(self) -> str:
        """Return strictly loopback ConversationService URL."""
        return f"{self.root_url}/product.v1.ConversationService"

    @property
    def ls_base_url(self) -> str:
        """Return strictly loopback LanguageServerService URL."""
        return f"{self.root_url}/exa.language_server_pb.LanguageServerService"


def _is_printable_header_token(token: str) -> bool:
    return 16 <= len(token) <= 512 and all(0x21 <= ord(ch) <= 0x7E for ch in token)


def load_cli_server_endpoint(
    app_data_dir: Path | None = None,
    *,
    expected_uid: int | None = None,
    forbidden_ports: frozenset[int] = frozenset(),
) -> CliServerEndpoint | None:
    """Atomically read and validate ``<app_data_dir>/daemon/cli-server.json``.

    Returns ``None`` when the daemon metadata file or directory does not exist (daemon
    not running). Raises :class:`ConversationServiceSecurityError` if the directory or
    file exists with a symlink, mismatched owner UID, group/world permissions, or
    header-unsafe fields.
    """
    base = app_data_dir if app_data_dir is not None else Path.home() / ".gemini" / "antigravity-cli"
    daemon_dir = base / "daemon"
    uid = os.geteuid() if expected_uid is None else expected_uid
    if _has_symlink_ancestor(daemon_dir):
        raise ConversationServiceSecurityError(
            "Refusing symlinked Antigravity daemon ancestor path."
        )
    try:
        _verify_trusted_ancestor_chain(base, expected_uid=uid, require_strict_leaf=True)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConversationServiceSecurityError(
            f"Refusing unsafe Antigravity app_data_dir ancestor chain: {exc}"
        ) from exc

    try:
        base_fd = os.open(base, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConversationServiceSecurityError(
            f"Refusing unsafe Antigravity app_data_dir (errno={exc.errno})."
        ) from exc

    try:
        base_st = os.fstat(base_fd)
        if not stat.S_ISDIR(base_st.st_mode):
            raise ConversationServiceSecurityError("Antigravity app_data_dir is not a directory.")
        if base_st.st_uid != uid:
            raise ConversationServiceSecurityError(
                f"Antigravity app_data_dir owned by uid={base_st.st_uid}, expected {uid}."
            )
        if (base_st.st_mode & 0o022) != 0:
            raise ConversationServiceSecurityError(
                "Antigravity app_data_dir is group- or world-writable."
            )
        try:
            dir_fd = os.open(
                "daemon",
                os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                dir_fd=base_fd,
            )
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ConversationServiceSecurityError(
                f"Refusing unsafe Antigravity daemon path (errno={exc.errno})."
            ) from exc
    finally:
        os.close(base_fd)

    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode):
            raise ConversationServiceSecurityError(
                "Refusing non-directory Antigravity daemon path."
            )
        if dir_st.st_uid != uid:
            raise ConversationServiceSecurityError(
                f"Antigravity daemon directory owned by uid={dir_st.st_uid}, expected {uid}."
            )
        if (dir_st.st_mode & 0o022) != 0:
            raise ConversationServiceSecurityError(
                "Antigravity daemon directory is group- or world-writable."
            )

        flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
        try:
            fd = os.open("cli-server.json", flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ConversationServiceSecurityError(
                f"Refusing unsafe cli-server.json open (errno={exc.errno})."
            ) from exc
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConversationServiceSecurityError("cli-server.json is not a regular file.")
        if st.st_uid != uid:
            raise ConversationServiceSecurityError(
                f"cli-server.json owned by uid={st.st_uid}, expected {uid}."
            )
        if st.st_nlink != 1:
            raise ConversationServiceSecurityError("cli-server.json must not be hardlinked.")
        if (st.st_mode & 0o077) != 0:
            raise ConversationServiceSecurityError(
                "cli-server.json must not grant group or world permissions."
            )
        if st.st_size <= 0 or st.st_size > _MAX_CLI_SERVER_BYTES:
            raise ConversationServiceSecurityError("cli-server.json size is out of bounds.")
        raw_bytes = os.read(fd, _MAX_CLI_SERVER_BYTES + 1)
    finally:
        os.close(fd)

    if len(raw_bytes) > _MAX_CLI_SERVER_BYTES:
        raise ConversationServiceSecurityError("cli-server.json exceeded maximum size.")

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ConversationServiceSecurityError("cli-server.json contains malformed JSON.") from exc

    if not isinstance(parsed, dict):
        raise ConversationServiceSecurityError("cli-server.json root must be a JSON object.")

    port = parsed.get("port")
    csrf_token = parsed.get("csrfToken")
    daemon_pid: int | None = None
    if "pid" in parsed:
        raw_pid = parsed["pid"]
        if type(raw_pid) is not int or raw_pid <= 1:
            raise ConversationServiceSecurityError("cli-server.json pid is invalid.")
        daemon_pid = raw_pid
    if type(port) is not int or not (1024 <= port <= 65535) or port in forbidden_ports:
        raise ConversationServiceSecurityError("cli-server.json port is out of valid range.")
    if not isinstance(csrf_token, str) or not _is_printable_header_token(csrf_token):
        raise ConversationServiceSecurityError("cli-server.json csrfToken is missing or invalid.")

    return CliServerEndpoint(port=port, csrf_token=csrf_token, pid=daemon_pid)


def is_valid_named_project_id(project_id: str | None) -> bool:
    """Return True when *project_id* is a safe non-default Antigravity project identifier."""
    if not project_id or project_id.strip().lower() in _RESERVED_NAMED_PROJECT_IDS_LOWER:
        return False
    return bool(_SAFE_PROJECT_ID_RE.fullmatch(project_id))


def is_stampable_project_id(project_id: str | None) -> bool:
    """Return True when *project_id* may be stamped onto SQLite/protobuf metadata."""
    if not project_id:
        return False
    if project_id.strip().lower() == OUTSIDE_OF_PROJECT_ID:
        return project_id == OUTSIDE_OF_PROJECT_ID
    return is_valid_named_project_id(project_id)


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    length = len(buf)
    while pos < length:
        byte = buf[pos]
        pos += 1
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("Protobuf varint overflow.")
    raise ValueError("Truncated protobuf varint.")


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def _iter_proto_fields(buf: bytes) -> list[tuple[int, int, bytes]]:
    if len(buf) > _MAX_PROTO_BYTES:
        raise ValueError(f"Protobuf blob exceeds maximum size ({len(buf)} > {_MAX_PROTO_BYTES}).")
    fields: list[tuple[int, int, bytes]] = []
    pos = 0
    length = len(buf)
    while pos < length:
        if len(fields) >= _MAX_PROTO_FIELDS:
            raise ValueError(f"Protobuf field count exceeds limit ({_MAX_PROTO_FIELDS}).")
        tag, pos = _read_varint(buf, pos)
        field_no = tag >> 3
        wire_type = tag & 0x07
        if field_no <= 0:
            raise ValueError("Invalid protobuf field number 0.")
        if wire_type == 0:
            v, pos = _read_varint(buf, pos)
            fields.append((field_no, wire_type, _encode_varint(v)))
        elif wire_type == 1:
            if pos + 8 > length:
                raise ValueError("Truncated protobuf fixed64.")
            fields.append((field_no, wire_type, buf[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:
            size, pos = _read_varint(buf, pos)
            if pos + size > length:
                raise ValueError("Truncated protobuf length-delimited field.")
            fields.append((field_no, wire_type, buf[pos : pos + size]))
            pos += size
        elif wire_type == 5:
            if pos + 4 > length:
                raise ValueError("Truncated protobuf fixed32.")
            fields.append((field_no, wire_type, buf[pos : pos + 4]))
            pos += 4
        else:
            raise ValueError(f"Unsupported protobuf wire_type={wire_type}.")
    return fields


def _encode_proto_fields(fields: list[tuple[int, int, bytes]]) -> bytes:
    out = bytearray()
    for field_no, wire_type, payload in fields:
        out.extend(_encode_varint((field_no << 3) | wire_type))
        if wire_type == 2:
            out.extend(_encode_varint(len(payload)))
        out.extend(payload)
    return bytes(out)


def rewrite_trajectory_metadata_project_id(
    meta_blob: bytes,
    project_id: str,
    *,
    clear_workspaces: bool = False,
) -> bytes:
    """Replace field 18 (``project_id``) in a serialized ``TrajectoryMetadata`` protobuf.

    When *clear_workspaces* is True (native ``outside-of-project`` chats), also removes
    field 1 (``workspaces``) and field 7 (``workspace_uris``) across all wire types.
    """
    if not is_stampable_project_id(project_id):
        raise ValueError(f"Invalid project_id for protobuf rewrite: {project_id!r}")
    if not meta_blob:
        return meta_blob
    fields = _iter_proto_fields(meta_blob)
    proj_bytes = project_id.encode("utf-8")
    drop_fields = {18} | ({1, 7} if clear_workspaces else set())
    filtered = [(fno, wt, payload) for fno, wt, payload in fields if fno not in drop_fields]
    filtered.append((18, 2, proj_bytes))
    encoded = _encode_proto_fields(filtered)
    _iter_proto_fields(encoded)
    return encoded


def rewrite_raw_summary_project_id(
    raw_summary: bytes,
    project_id: str,
    *,
    clear_workspaces: bool = False,
) -> bytes:
    """Replace nested ``TrajectoryMetadata.project_id`` (field 17 -> 18) in ``raw_summary``.

    When *clear_workspaces* is True (native ``outside-of-project`` chats), also removes
    top-level field 9 (``workspaces``) alongside nested fields 1 and 7 inside field 17.
    """
    if not is_stampable_project_id(project_id):
        raise ValueError(f"Invalid project_id for protobuf rewrite: {project_id!r}")
    if not raw_summary:
        return raw_summary
    fields = _iter_proto_fields(raw_summary)
    updated: list[tuple[int, int, bytes]] = []
    for fno, wt, payload in fields:
        if clear_workspaces and fno == 9:
            continue
        if fno == 17:
            if wt != 2:
                continue
            updated.append(
                (
                    17,
                    2,
                    rewrite_trajectory_metadata_project_id(
                        payload,
                        project_id,
                        clear_workspaces=clear_workspaces,
                    ),
                )
            )
        else:
            updated.append((fno, wt, payload))
    encoded = _encode_proto_fields(updated)
    _iter_proto_fields(encoded)
    return encoded


def _validate_sqlite_sidecar_stat(
    sc_st: os.stat_result,
    sc_label: Path,
    uid: int,
) -> tuple[int, int]:
    if stat.S_ISLNK(sc_st.st_mode) or not stat.S_ISREG(sc_st.st_mode):
        raise ConversationServiceSecurityError(
            f"Refusing symlinked or non-regular SQLite sidecar: {sc_label}"
        )
    if sc_st.st_uid != uid:
        raise ConversationServiceSecurityError(
            f"SQLite sidecar {sc_label} owned by uid={sc_st.st_uid}, expected {uid}."
        )
    if (sc_st.st_mode & 0o022) != 0:
        raise ConversationServiceSecurityError(
            f"SQLite sidecar {sc_label} is group- or world-writable."
        )
    if sc_st.st_nlink != 1:
        raise ConversationServiceSecurityError(f"Refusing hardlinked SQLite sidecar: {sc_label}")
    return (sc_st.st_dev, sc_st.st_ino)


def _open_regular_sqlite_rw(
    db_path: Path,
    *,
    expected_uid: int | None = None,
) -> sqlite3.Connection | None:
    uid = os.geteuid() if expected_uid is None else expected_uid
    if _has_symlink_ancestor(db_path.parent) or ".." in db_path.parts or "\x00" in str(db_path):
        raise ConversationServiceSecurityError(
            f"Refusing symlinked ancestor for SQLite DB: {db_path}"
        )
    abs_db = db_path if db_path.is_absolute() else Path(os.getcwd()) / db_path
    try:
        _verify_trusted_ancestor_chain(abs_db.parent, expected_uid=uid, require_strict_leaf=True)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConversationServiceSecurityError(
            f"Cannot stat SQLite ancestor chain for {db_path}: {exc}"
        ) from exc

    try:
        parent_fd = os.open(
            abs_db.parent,
            os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConversationServiceSecurityError(
            f"Cannot open SQLite parent {abs_db.parent} (errno={exc.errno})."
        ) from exc

    db_fd: int | None = None
    try:
        parent_st = os.fstat(parent_fd)
        if (
            not stat.S_ISDIR(parent_st.st_mode)
            or parent_st.st_uid != uid
            or (parent_st.st_mode & 0o022) != 0
        ):
            raise ConversationServiceSecurityError(
                f"SQLite parent failed descriptor validation: {abs_db.parent}"
            )
        try:
            pre_lst = os.lstat(abs_db)
            fd_lst = os.lstat(abs_db.name, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ConversationServiceSecurityError(
                f"Cannot stat SQLite DB {db_path} (errno={exc.errno})."
            ) from exc
        if (
            stat.S_ISLNK(pre_lst.st_mode)
            or stat.S_ISLNK(fd_lst.st_mode)
            or not stat.S_ISREG(pre_lst.st_mode)
            or (pre_lst.st_dev, pre_lst.st_ino) != (fd_lst.st_dev, fd_lst.st_ino)
        ):
            raise ConversationServiceSecurityError(f"Refusing non-regular SQLite DB: {db_path}")

        try:
            db_fd = os.open(
                abs_db.name,
                os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                dir_fd=parent_fd,
            )
        except OSError as exc:
            raise ConversationServiceSecurityError(
                f"Refusing unsafe SQLite DB open {db_path} (errno={exc.errno})."
            ) from exc

        st = os.fstat(db_fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (
            pre_lst.st_dev,
            pre_lst.st_ino,
        ):
            raise ConversationServiceSecurityError(f"Refusing non-regular SQLite DB: {db_path}")
        if st.st_uid != uid:
            raise ConversationServiceSecurityError(
                f"SQLite DB {db_path} owned by uid={st.st_uid}, expected {uid}."
            )
        if (st.st_mode & 0o022) != 0:
            raise ConversationServiceSecurityError(
                f"SQLite DB {db_path} is group- or world-writable."
            )
        if st.st_nlink != 1:
            raise ConversationServiceSecurityError(f"Refusing hardlinked SQLite DB: {db_path}")

        pre_sidecars: dict[str, tuple[int, int]] = {}
        for sidecar in ("-wal", "-shm", "-journal"):
            sc_name = f"{abs_db.name}{sidecar}"
            sc_path = Path(f"{abs_db}{sidecar}")
            try:
                sc_st = os.lstat(sc_name, dir_fd=parent_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise ConversationServiceSecurityError(
                    f"Cannot stat SQLite sidecar {sc_path} (errno={exc.errno})."
                ) from exc
            pre_sidecars[sc_name] = _validate_sqlite_sidecar_stat(sc_st, sc_path, uid)

        uri = f"file:{urllib.parse.quote(str(abs_db))}?mode=rw"
        conn = sqlite3.connect(uri, uri=True, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA trusted_schema = OFF;")
            with contextlib.suppress(sqlite3.DatabaseError):
                conn.execute("PRAGMA schema_version;").fetchone()
            try:
                post_parent = os.lstat(abs_db.parent)
                post_st = os.lstat(abs_db)
                post_fd_st = os.lstat(abs_db.name, dir_fd=parent_fd)
            except OSError as exc:
                raise ConversationServiceSecurityError(
                    f"SQLite DB disappeared or failed post-open stat: {db_path}"
                ) from exc
            if (
                (post_parent.st_dev, post_parent.st_ino) != (parent_st.st_dev, parent_st.st_ino)
                or (post_st.st_dev, post_st.st_ino) != (st.st_dev, st.st_ino)
                or (post_fd_st.st_dev, post_fd_st.st_ino) != (st.st_dev, st.st_ino)
            ):
                raise ConversationServiceSecurityError(
                    f"SQLite DB inode/dev changed during open: {db_path}"
                )
            if (
                not stat.S_ISREG(post_st.st_mode)
                or post_st.st_uid != uid
                or (post_st.st_mode & 0o022) != 0
                or post_st.st_nlink != 1
            ):
                raise ConversationServiceSecurityError(
                    f"SQLite DB attributes changed during open: {db_path}"
                )
            for sidecar in ("-wal", "-shm", "-journal"):
                sc_name = f"{abs_db.name}{sidecar}"
                sc_path = Path(f"{abs_db}{sidecar}")
                try:
                    post_sc = os.lstat(sc_name, dir_fd=parent_fd)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise ConversationServiceSecurityError(
                        f"Cannot stat SQLite sidecar post-open {sc_path} (errno={exc.errno})."
                    ) from exc
                post_id = _validate_sqlite_sidecar_stat(post_sc, sc_path, uid)
                if sc_name in pre_sidecars and post_id != pre_sidecars[sc_name]:
                    raise ConversationServiceSecurityError(
                        f"SQLite sidecar swapped during open: {sc_path}"
                    )
        except Exception:
            conn.close()
            raise
        return conn
    finally:
        if db_fd is not None:
            os.close(db_fd)
        os.close(parent_fd)


def _resolve_conv_db_path(base: Path, raw_uuid: str, lower_uuid: str) -> Path:
    lower_path = base / "conversations" / f"{lower_uuid}.db"
    if raw_uuid != lower_uuid:
        try:
            os.lstat(lower_path)
        except FileNotFoundError:
            raw_path = base / "conversations" / f"{raw_uuid}.db"
            with contextlib.suppress(FileNotFoundError):
                os.lstat(raw_path)
                return raw_path
    return lower_path


def stamp_project_id_and_read_title(
    conversation_uuid: str,
    *,
    project_id: str | None,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
) -> str | None:
    """Stamp *project_id* onto post-ACP SQLite stores and return sanitized DB title if any.

    Must be called AFTER the ephemeral ``agy acp`` worker exits and BEFORE ``PresenceLock``
    is released or ``LoadTrajectory`` is called on ``agy remote-control serve``, ensuring
    zero 0-step cache shadowing and atomic ``BEGIN IMMEDIATE`` locking.
    """
    if not _UUID_RE.fullmatch(conversation_uuid):
        return None
    base = app_data_dir if app_data_dir is not None else Path.home() / ".gemini" / "antigravity-cli"
    conv_id = conversation_uuid.lower()
    should_stamp = is_stampable_project_id(project_id)
    clear_ws = project_id == OUTSIDE_OF_PROJECT_ID

    conv_db = _resolve_conv_db_path(base, conversation_uuid, conv_id)
    conv_conn = _open_regular_sqlite_rw(conv_db, expected_uid=expected_uid)
    if conv_conn is not None:
        try:
            if should_stamp and project_id is not None:
                conv_conn.execute("BEGIN IMMEDIATE;")
                row = conv_conn.execute(
                    "SELECT data FROM trajectory_metadata_blob WHERE id = 'main';"
                ).fetchone()
                if row is not None and isinstance(row[0], bytes):
                    patched_meta = rewrite_trajectory_metadata_project_id(
                        row[0],
                        project_id,
                        clear_workspaces=clear_ws,
                    )
                    conv_conn.execute(
                        "UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main';",
                        (patched_meta,),
                    )
                conv_conn.execute("COMMIT;")
            with contextlib.suppress(sqlite3.Error):
                conv_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except (sqlite3.Error, ValueError) as exc:
            with contextlib.suppress(sqlite3.Error):
                conv_conn.execute("ROLLBACK;")
            logger.warning(
                "conv_service.stamp_conv_db_failed uuid=%s project_id=%s err=%s",
                conv_id,
                _safe_log_field(project_id, default="none"),
                _safe_log_field(str(exc), default="error", max_len=256),
            )
        finally:
            conv_conn.close()

    db_title: str | None = None
    sum_db = base / "conversation_summaries.db"
    sum_conn = _open_regular_sqlite_rw(sum_db, expected_uid=expected_uid)
    if sum_conn is not None:
        try:
            if should_stamp and project_id is not None:
                sum_conn.execute("BEGIN IMMEDIATE;")
                cols = {
                    str(r[1])
                    for r in sum_conn.execute("PRAGMA table_info(conversation_summaries);")
                }
                has_raw = "raw_summary" in cols
                has_ws_uris = "workspace_uris" in cols
                sel_sql = (
                    "SELECT title, raw_summary FROM conversation_summaries "
                    "WHERE LOWER(conversation_id) = ?;"
                    if has_raw
                    else "SELECT title FROM conversation_summaries "
                    "WHERE LOWER(conversation_id) = ?;"
                )
                srow = sum_conn.execute(sel_sql, (conv_id,)).fetchone()
                updated_rows = 0
                if srow is not None:
                    if isinstance(srow[0], str) and srow[0].strip():
                        sanitized = _sanitize_conv_text(srow[0].strip())
                        db_title = sanitized or None
                    if has_raw and len(srow) > 1 and isinstance(srow[1], bytes):
                        patched_raw = rewrite_raw_summary_project_id(
                            srow[1],
                            project_id,
                            clear_workspaces=clear_ws,
                        )
                        if clear_ws and has_ws_uris:
                            cur = sum_conn.execute(
                                "UPDATE conversation_summaries "
                                "SET project_id = ?, workspace_uris = ?, raw_summary = ? "
                                "WHERE LOWER(conversation_id) = ?;",
                                (project_id, "", patched_raw, conv_id),
                            )
                        else:
                            cur = sum_conn.execute(
                                "UPDATE conversation_summaries "
                                "SET project_id = ?, raw_summary = ? "
                                "WHERE LOWER(conversation_id) = ?;",
                                (project_id, patched_raw, conv_id),
                            )
                    elif clear_ws and has_ws_uris:
                        cur = sum_conn.execute(
                            "UPDATE conversation_summaries "
                            "SET project_id = ?, workspace_uris = ? "
                            "WHERE LOWER(conversation_id) = ?;",
                            (project_id, "", conv_id),
                        )
                    else:
                        cur = sum_conn.execute(
                            "UPDATE conversation_summaries SET project_id = ? "
                            "WHERE LOWER(conversation_id) = ?;",
                            (project_id, conv_id),
                        )
                    updated_rows = cur.rowcount if cur.rowcount is not None else 0
                sum_conn.execute("COMMIT;")
                if updated_rows > 0:
                    logger.info(
                        "conv_service.project_stamped uuid=%s project_id=%s has_title=%s",
                        conv_id,
                        _safe_log_field(project_id, default="none"),
                        db_title is not None,
                    )
            else:
                srow = sum_conn.execute(
                    "SELECT title FROM conversation_summaries WHERE LOWER(conversation_id) = ?;",
                    (conv_id,),
                ).fetchone()
                if srow is not None and isinstance(srow[0], str) and srow[0].strip():
                    sanitized = _sanitize_conv_text(srow[0].strip())
                    db_title = sanitized or None
        except (sqlite3.Error, ValueError) as exc:
            with contextlib.suppress(sqlite3.Error):
                sum_conn.execute("ROLLBACK;")
            logger.warning(
                "conv_service.stamp_summary_db_failed uuid=%s project_id=%s err=%s",
                conv_id,
                _safe_log_field(project_id, default="none"),
                _safe_log_field(str(exc), default="error", max_len=256),
            )
        finally:
            sum_conn.close()

    return db_title


async def sync_new_conversation_to_daemon(
    conversation_uuid: str,
    *,
    project_id: str | None = None,
    fallback_title: str | None = None,
    title_formatter: object = None,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
    forbidden_ports: frozenset[int] = frozenset(),
) -> tuple[bool, str | None]:
    """Stamp *project_id* on disk and load the completed multi-step chat into live daemon.

    Calls ``LanguageServerService/LoadTrajectory`` followed by ``ConversationService/
    UpdateConversation`` so ``agy remote-control serve`` loads all disk steps (``stepCount > 0``)
    and broadcasts the new chat immediately to ``https://antigravity.google.com``.
    Returns ``(synced_to_daemon, adopted_db_title)``.
    """
    if not _UUID_RE.fullmatch(conversation_uuid):
        return False, None

    conv_id = conversation_uuid.lower()
    db_title = stamp_project_id_and_read_title(
        conversation_uuid,
        project_id=project_id,
        app_data_dir=app_data_dir,
        expected_uid=expected_uid,
    )
    raw_effective = db_title or (_sanitize_conv_text(fallback_title) if fallback_title else None)
    effective_title = raw_effective
    if callable(title_formatter) and effective_title:
        effective_title = _sanitize_conv_text(str(title_formatter(effective_title)))
    elif effective_title:
        effective_title = _sanitize_conv_text(effective_title)

    endpoint = load_cli_server_endpoint(
        app_data_dir,
        expected_uid=expected_uid,
        forbidden_ports=forbidden_ports,
    )
    if endpoint is None:
        logger.info("conv_service.daemon_offline uuid=%s (skipped LoadTrajectory)", conv_id)
        return False, db_title
    if endpoint.pid is None:
        logger.warning(
            "conv_service.daemon_pid_missing uuid=%s port=%d (refusing unverified CSRF RPC)",
            conv_id,
            endpoint.port,
        )
        return False, db_title

    uid = os.geteuid() if expected_uid is None else expected_uid
    if not _verify_loopback_listener_uid(
        endpoint.port, uid, expected_pid=endpoint.pid, require_pid=True
    ):
        logger.info("conv_service.daemon_listener_offline uuid=%s port=%d", conv_id, endpoint.port)
        return False, db_title

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
        "x-codeium-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.0, read=2.5, write=1.5, pool=1.0)
    try:
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            load_status = await asyncio.wait_for(
                _post_json_bounded_async(
                    client,
                    f"{endpoint.ls_base_url}/LoadTrajectory",
                    headers=headers,
                    payload=json.dumps({"cascadeId": conv_id}).encode("utf-8"),
                ),
                timeout=5.0,
            )
            loaded_ok = load_status == 200
            updated_ok = False
            if loaded_ok and effective_title:
                upd_status = await asyncio.wait_for(
                    _post_json_bounded_async(
                        client,
                        f"{endpoint.base_url}/UpdateConversation",
                        headers=headers,
                        payload=json.dumps(
                            {
                                "conversationId": conv_id,
                                "annotations": {"title": effective_title},
                            }
                        ).encode("utf-8"),
                    ),
                    timeout=5.0,
                )
                updated_ok = upd_status == 200
            logger.info(
                "conv_service.daemon_synced uuid=%s project_id=%s load_status=%d update_ok=%s",
                conv_id,
                _safe_log_field(project_id),
                load_status,
                updated_ok,
            )
            return loaded_ok, db_title
    except (httpx.HTTPError, TimeoutError) as exc:
        logger.warning(
            "conv_service.daemon_sync_http_error uuid=%s err=%s", conv_id, type(exc).__name__
        )
        return False, db_title


async def sync_resumed_conversation_to_daemon(
    conversation_uuid: str,
    *,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
    forbidden_ports: frozenset[int] = frozenset(),
) -> bool:
    """WAL-checkpoint a resumed chat, reconcile summary step_count/recency, and call LoadTrajectory.

    Never overwrites manual ``title``, ``project_id``, or ``raw_summary`` annotations.
    Calling ``LoadTrajectory`` (without ``UpdateConversation``) cold-loads uncached chats
    into ``agy remote-control serve`` and is a harmless no-op when already cached.
    """
    if not _UUID_RE.fullmatch(conversation_uuid):
        return False

    base = app_data_dir if app_data_dir is not None else Path.home() / ".gemini" / "antigravity-cli"
    conv_id = conversation_uuid.lower()
    disk_steps: int | None = None

    conv_db = _resolve_conv_db_path(base, conversation_uuid, conv_id)
    conv_conn = _open_regular_sqlite_rw(conv_db, expected_uid=expected_uid)
    if conv_conn is not None:
        try:
            with contextlib.suppress(sqlite3.Error):
                conv_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            with contextlib.suppress(sqlite3.Error):
                row = conv_conn.execute("SELECT COUNT(*) FROM steps;").fetchone()
                if row is not None and isinstance(row[0], int):
                    disk_steps = row[0]
        finally:
            conv_conn.close()

    sum_db = base / "conversation_summaries.db"
    if disk_steps is not None:
        sum_conn = _open_regular_sqlite_rw(sum_db, expected_uid=expected_uid)
        if sum_conn is not None:
            try:
                sum_conn.execute("BEGIN IMMEDIATE;")
                cols = {
                    str(r[1])
                    for r in sum_conn.execute("PRAGMA table_info(conversation_summaries);")
                }
                if "step_count" in cols and "last_modified_time" in cols:
                    srow = sum_conn.execute(
                        "SELECT step_count FROM conversation_summaries "
                        "WHERE LOWER(conversation_id) = ?;",
                        (conv_id,),
                    ).fetchone()
                    existing_steps = (
                        int(srow[0]) if (srow is not None and isinstance(srow[0], int)) else -1
                    )
                    if srow is not None and disk_steps > existing_steps:
                        now_ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
                        sum_conn.execute(
                            "UPDATE conversation_summaries SET step_count = ?, "
                            "last_modified_time = ? WHERE LOWER(conversation_id) = ?;",
                            (disk_steps, now_ts, conv_id),
                        )
                        logger.info(
                            "conv_service.resumed_summary_reconciled uuid=%s "
                            "old_steps=%d new_steps=%d",
                            conv_id,
                            existing_steps,
                            disk_steps,
                        )
                sum_conn.execute("COMMIT;")
            except sqlite3.Error as exc:
                with contextlib.suppress(sqlite3.Error):
                    sum_conn.execute("ROLLBACK;")
                logger.warning(
                    "conv_service.resumed_summary_failed uuid=%s err=%s",
                    conv_id,
                    _safe_log_field(str(exc), default="error", max_len=256),
                )
            finally:
                sum_conn.close()

    endpoint = load_cli_server_endpoint(
        app_data_dir,
        expected_uid=expected_uid,
        forbidden_ports=forbidden_ports,
    )
    if endpoint is None:
        logger.info("conv_service.resumed_daemon_offline uuid=%s", conv_id)
        return False
    if endpoint.pid is None:
        logger.warning(
            "conv_service.resumed_daemon_pid_missing uuid=%s port=%d (refusing CSRF RPC)",
            conv_id,
            endpoint.port,
        )
        return False

    uid = os.geteuid() if expected_uid is None else expected_uid
    if not _verify_loopback_listener_uid(
        endpoint.port, uid, expected_pid=endpoint.pid, require_pid=True
    ):
        logger.info(
            "conv_service.resumed_daemon_listener_offline uuid=%s port=%d",
            conv_id,
            endpoint.port,
        )
        return False

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
        "x-codeium-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.0, read=2.5, write=1.5, pool=1.0)
    try:
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            load_status = await asyncio.wait_for(
                _post_json_bounded_async(
                    client,
                    f"{endpoint.ls_base_url}/LoadTrajectory",
                    headers=headers,
                    payload=json.dumps({"cascadeId": conv_id}).encode("utf-8"),
                ),
                timeout=5.0,
            )
        logger.info(
            "conv_service.resumed_daemon_synced uuid=%s disk_steps=%s load_status=%d",
            conv_id,
            disk_steps,
            load_status,
        )
        return load_status == 200
    except (httpx.HTTPError, TimeoutError) as exc:
        logger.warning(
            "conv_service.resumed_daemon_http_error uuid=%s err=%s",
            conv_id,
            type(exc).__name__,
        )
        return False


async def delete_conversation_best_effort(
    conversation_uuid: str,
    *,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
    forbidden_ports: frozenset[int] = frozenset(),
) -> bool:
    """Best-effort async ``DeleteConversation`` cleanup."""
    if not _UUID_RE.fullmatch(conversation_uuid):
        return False
    conv_id = conversation_uuid.lower()
    endpoint = load_cli_server_endpoint(
        app_data_dir,
        expected_uid=expected_uid,
        forbidden_ports=forbidden_ports,
    )
    if endpoint is None or endpoint.pid is None:
        return False

    uid = os.geteuid() if expected_uid is None else expected_uid
    if not _verify_loopback_listener_uid(
        endpoint.port, uid, expected_pid=endpoint.pid, require_pid=True
    ):
        return False

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
        "x-codeium-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.0, read=2.5, write=1.5, pool=1.0)
    try:
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            status_code = await asyncio.wait_for(
                _post_json_bounded_async(
                    client,
                    f"{endpoint.base_url}/DeleteConversation",
                    headers=headers,
                    payload=json.dumps({"conversationId": conv_id}).encode("utf-8"),
                ),
                timeout=5.0,
            )
        return status_code == 200
    except (httpx.HTTPError, TimeoutError):
        return False


def delete_conversation_sync_best_effort(
    conversation_uuid: str,
    *,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
    forbidden_ports: frozenset[int] = frozenset(),
) -> bool:
    """Best-effort synchronous ``DeleteConversation`` cleanup for ``doctor`` probe turns."""
    if not _UUID_RE.fullmatch(conversation_uuid):
        return False
    conv_id = conversation_uuid.lower()
    endpoint = load_cli_server_endpoint(
        app_data_dir,
        expected_uid=expected_uid,
        forbidden_ports=forbidden_ports,
    )
    if endpoint is None or endpoint.pid is None:
        return False

    uid = os.geteuid() if expected_uid is None else expected_uid
    if not _verify_loopback_listener_uid(
        endpoint.port, uid, expected_pid=endpoint.pid, require_pid=True
    ):
        return False

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
        "x-codeium-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.0, read=2.0, write=1.5, pool=1.0)
    try:
        with httpx.Client(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            status_code = _post_json_bounded_sync(
                client,
                f"{endpoint.base_url}/DeleteConversation",
                headers=headers,
                payload=json.dumps({"conversationId": conv_id}).encode("utf-8"),
            )
        return status_code == 200
    except httpx.HTTPError:
        return False
