"""Hardened loopback client and post-ACP SQLite/LoadTrajectory sync for Antigravity daemon."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import stat
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from mcp_agy_link.logging_utils import get_logger

logger = get_logger(__name__)

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
OUTSIDE_OF_PROJECT_ID = "outside-of-project"
_MAX_CLI_SERVER_BYTES = 16_384
_MAX_PROTO_BYTES = 4 * 1024 * 1024
_MAX_PROTO_FIELDS = 10_000
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class ConversationServiceSecurityError(PermissionError):
    """Raised when cli-server.json exists on disk but fails UID, symlink, or mode checks."""


@dataclass(frozen=True, slots=True)
class CliServerEndpoint:
    """Validated local Connect HTTP+JSON endpoint for Antigravity daemon RPCs."""

    port: int
    csrf_token: str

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
    try:
        dir_st = os.lstat(daemon_dir)
    except FileNotFoundError:
        return None

    uid = os.geteuid() if expected_uid is None else expected_uid
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise ConversationServiceSecurityError(
            "Refusing symlinked or non-directory Antigravity daemon path."
        )
    if dir_st.st_uid != uid:
        raise ConversationServiceSecurityError(
            f"Antigravity daemon directory owned by uid={dir_st.st_uid}, expected {uid}."
        )
    if (dir_st.st_mode & 0o022) != 0:
        raise ConversationServiceSecurityError(
            "Antigravity daemon directory is group- or world-writable."
        )

    meta_path = daemon_dir / "cli-server.json"
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    try:
        fd = os.open(meta_path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConversationServiceSecurityError(
            f"Refusing unsafe cli-server.json open (errno={exc.errno})."
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConversationServiceSecurityError("cli-server.json is not a regular file.")
        if st.st_uid != uid:
            raise ConversationServiceSecurityError(
                f"cli-server.json owned by uid={st.st_uid}, expected {uid}."
            )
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
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConversationServiceSecurityError("cli-server.json contains malformed JSON.") from exc

    if not isinstance(parsed, dict):
        raise ConversationServiceSecurityError("cli-server.json root must be a JSON object.")

    port = parsed.get("port")
    csrf_token = parsed.get("csrfToken")
    if (
        not isinstance(port, int)
        or isinstance(port, bool)
        or not (1024 <= port <= 65535)
        or port in forbidden_ports
    ):
        raise ConversationServiceSecurityError("cli-server.json port is out of valid range.")
    if not isinstance(csrf_token, str) or not _is_printable_header_token(csrf_token):
        raise ConversationServiceSecurityError("cli-server.json csrfToken is missing or invalid.")

    return CliServerEndpoint(port=port, csrf_token=csrf_token)


def is_valid_named_project_id(project_id: str | None) -> bool:
    """Return True when *project_id* is a safe non-default Antigravity project identifier."""
    if not project_id or project_id in {"default-cli-project", OUTSIDE_OF_PROJECT_ID, ".", ".."}:
        return False
    return bool(_SAFE_PROJECT_ID_RE.fullmatch(project_id))


def is_stampable_project_id(project_id: str | None) -> bool:
    """Return True when *project_id* may be stamped onto SQLite/protobuf metadata."""
    if project_id == OUTSIDE_OF_PROJECT_ID:
        return True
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
    field 1 (``workspaces``) and field 7 (``workspace_uris``) — verified against live
    Antigravity ``outside-of-project`` trajectory blobs.
    """
    if not _SAFE_PROJECT_ID_RE.fullmatch(project_id) or project_id in {".", ".."}:
        raise ValueError(f"Invalid project_id for protobuf rewrite: {project_id!r}")
    if not meta_blob:
        return meta_blob
    fields = _iter_proto_fields(meta_blob)
    proj_bytes = project_id.encode("utf-8")
    drop_fields = {18} | ({1, 7} if clear_workspaces else set())
    filtered = [
        (fno, wt, payload) for fno, wt, payload in fields if not (fno in drop_fields and wt == 2)
    ]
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
    if not _SAFE_PROJECT_ID_RE.fullmatch(project_id) or project_id in {".", ".."}:
        raise ValueError(f"Invalid project_id for protobuf rewrite: {project_id!r}")
    if not raw_summary:
        return raw_summary
    fields = _iter_proto_fields(raw_summary)
    updated: list[tuple[int, int, bytes]] = []
    for fno, wt, payload in fields:
        if clear_workspaces and fno == 9 and wt == 2:
            continue
        if fno == 17 and wt == 2:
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


def _open_regular_sqlite_rw(
    db_path: Path,
    *,
    expected_uid: int | None = None,
) -> sqlite3.Connection | None:
    uid = os.geteuid() if expected_uid is None else expected_uid
    for ancestor in (db_path.parent, db_path.parent.parent):
        try:
            anc_st = os.lstat(ancestor)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(anc_st.st_mode) or not stat.S_ISDIR(anc_st.st_mode):
            raise ConversationServiceSecurityError(
                f"Refusing symlinked or non-directory SQLite parent: {ancestor}"
            )
        if anc_st.st_uid != uid:
            raise ConversationServiceSecurityError(
                f"SQLite parent {ancestor} owned by uid={anc_st.st_uid}, expected {uid}."
            )
        if (anc_st.st_mode & 0o022) != 0:
            raise ConversationServiceSecurityError(
                f"SQLite parent {ancestor} is group- or world-writable."
            )
    try:
        st = os.lstat(db_path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ConversationServiceSecurityError(f"Refusing non-regular SQLite DB: {db_path}")
    if st.st_uid != uid:
        raise ConversationServiceSecurityError(
            f"SQLite DB {db_path} owned by uid={st.st_uid}, expected {uid}."
        )
    for sidecar in ("-wal", "-shm", "-journal"):
        sidecar_path = Path(f"{db_path}{sidecar}")
        try:
            sc_st = os.lstat(sidecar_path)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(sc_st.st_mode) or not stat.S_ISREG(sc_st.st_mode):
            raise ConversationServiceSecurityError(
                f"Refusing symlinked or non-regular SQLite sidecar: {sidecar_path}"
            )
        if sc_st.st_uid != uid:
            raise ConversationServiceSecurityError(
                f"SQLite sidecar {sidecar_path} owned by uid={sc_st.st_uid}, expected {uid}."
            )
    uri = f"file:{urllib.parse.quote(str(db_path))}?mode=rw"
    conn = sqlite3.connect(uri, uri=True, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA trusted_schema = OFF;")
    except Exception:
        conn.close()
        raise
    return conn


def stamp_project_id_and_read_title(
    conversation_uuid: str,
    *,
    project_id: str | None,
    app_data_dir: Path | None = None,
) -> str | None:
    """Stamp *project_id* onto post-ACP SQLite stores and return DB-generated title if any.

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

    conv_db = base / "conversations" / f"{conv_id}.db"
    conv_conn = _open_regular_sqlite_rw(conv_db)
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
                project_id,
                exc,
            )
        finally:
            conv_conn.close()

    db_title: str | None = None
    sum_db = base / "conversation_summaries.db"
    sum_conn = _open_regular_sqlite_rw(sum_db)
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
                    "WHERE conversation_id = ?;"
                    if has_raw
                    else "SELECT title FROM conversation_summaries WHERE conversation_id = ?;"
                )
                srow = sum_conn.execute(sel_sql, (conv_id,)).fetchone()
                if srow is not None:
                    if isinstance(srow[0], str) and srow[0].strip():
                        db_title = srow[0].strip()
                    if has_raw and len(srow) > 1 and isinstance(srow[1], bytes):
                        patched_raw = rewrite_raw_summary_project_id(
                            srow[1],
                            project_id,
                            clear_workspaces=clear_ws,
                        )
                        if clear_ws and has_ws_uris:
                            sum_conn.execute(
                                "UPDATE conversation_summaries "
                                "SET project_id = ?, workspace_uris = ?, raw_summary = ? "
                                "WHERE conversation_id = ?;",
                                (project_id, "", patched_raw, conv_id),
                            )
                        else:
                            sum_conn.execute(
                                "UPDATE conversation_summaries "
                                "SET project_id = ?, raw_summary = ? "
                                "WHERE conversation_id = ?;",
                                (project_id, patched_raw, conv_id),
                            )
                    elif clear_ws and has_ws_uris:
                        sum_conn.execute(
                            "UPDATE conversation_summaries "
                            "SET project_id = ?, workspace_uris = ? "
                            "WHERE conversation_id = ?;",
                            (project_id, "", conv_id),
                        )
                    else:
                        sum_conn.execute(
                            "UPDATE conversation_summaries SET project_id = ? "
                            "WHERE conversation_id = ?;",
                            (project_id, conv_id),
                        )
                sum_conn.execute("COMMIT;")
                logger.info(
                    "conv_service.project_stamped uuid=%s project_id=%s db_title=%r",
                    conv_id,
                    project_id,
                    db_title,
                )
            else:
                srow = sum_conn.execute(
                    "SELECT title FROM conversation_summaries WHERE conversation_id = ?;",
                    (conv_id,),
                ).fetchone()
                if srow is not None and isinstance(srow[0], str) and srow[0].strip():
                    db_title = srow[0].strip()
        except (sqlite3.Error, ValueError) as exc:
            with contextlib.suppress(sqlite3.Error):
                sum_conn.execute("ROLLBACK;")
            logger.warning(
                "conv_service.stamp_summary_db_failed uuid=%s project_id=%s err=%s",
                conv_id,
                project_id,
                exc,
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
        conv_id,
        project_id=project_id,
        app_data_dir=app_data_dir,
    )
    effective_title = db_title or (fallback_title.strip() if fallback_title else None)
    if callable(title_formatter) and effective_title:
        effective_title = str(title_formatter(effective_title))

    endpoint = load_cli_server_endpoint(app_data_dir, expected_uid=expected_uid)
    if endpoint is None:
        logger.info("conv_service.daemon_offline uuid=%s (skipped LoadTrajectory)", conv_id)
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
            load_resp = await client.post(
                f"{endpoint.ls_base_url}/LoadTrajectory",
                headers=headers,
                content=json.dumps({"cascadeId": conv_id}).encode("utf-8"),
            )
            loaded_ok = load_resp.status_code == 200
            updated_ok = False
            if loaded_ok and effective_title:
                upd_resp = await client.post(
                    f"{endpoint.base_url}/UpdateConversation",
                    headers=headers,
                    content=json.dumps(
                        {
                            "conversationId": conv_id,
                            "annotations": {"title": effective_title},
                        }
                    ).encode("utf-8"),
                )
                updated_ok = upd_resp.status_code == 200
            logger.info(
                "conv_service.daemon_synced uuid=%s project_id=%s load_status=%d update_ok=%s",
                conv_id,
                project_id or "default-cli-project",
                load_resp.status_code,
                updated_ok,
            )
            return loaded_ok, db_title
    except httpx.HTTPError as exc:
        logger.warning(
            "conv_service.daemon_sync_http_error uuid=%s err=%s", conv_id, type(exc).__name__
        )
        return False, db_title


async def sync_resumed_conversation_to_daemon(
    conversation_uuid: str,
    *,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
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

    conv_db = base / "conversations" / f"{conv_id}.db"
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
                        "SELECT step_count FROM conversation_summaries WHERE conversation_id = ?;",
                        (conv_id,),
                    ).fetchone()
                    existing_steps = (
                        int(srow[0]) if (srow is not None and isinstance(srow[0], int)) else -1
                    )
                    if srow is not None and disk_steps > existing_steps:
                        now_ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S.%f+00:00")
                        sum_conn.execute(
                            "UPDATE conversation_summaries SET step_count = ?, "
                            "last_modified_time = ? WHERE conversation_id = ?;",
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
                    exc,
                )
            finally:
                sum_conn.close()

    endpoint = load_cli_server_endpoint(app_data_dir, expected_uid=expected_uid)
    if endpoint is None:
        logger.info("conv_service.resumed_daemon_offline uuid=%s", conv_id)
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
            load_resp = await client.post(
                f"{endpoint.ls_base_url}/LoadTrajectory",
                headers=headers,
                content=json.dumps({"cascadeId": conv_id}).encode("utf-8"),
            )
        logger.info(
            "conv_service.resumed_daemon_synced uuid=%s disk_steps=%s load_status=%d",
            conv_id,
            disk_steps,
            load_resp.status_code,
        )
        return load_resp.status_code == 200
    except httpx.HTTPError as exc:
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
) -> bool:
    """Best-effort async ``DeleteConversation`` cleanup."""
    if not _UUID_RE.fullmatch(conversation_uuid):
        return False
    try:
        endpoint = load_cli_server_endpoint(app_data_dir, expected_uid=expected_uid)
    except ConversationServiceSecurityError:
        return False
    if endpoint is None:
        return False

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.0, read=2.5, write=1.5, pool=1.0)
    try:
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            resp = await client.post(
                f"{endpoint.base_url}/DeleteConversation",
                headers=headers,
                content=json.dumps({"conversationId": conversation_uuid}).encode("utf-8"),
            )
        return resp.status_code == 200
    except httpx.HTTPError:
        return False


def delete_conversation_sync_best_effort(
    conversation_uuid: str,
    *,
    app_data_dir: Path | None = None,
    expected_uid: int | None = None,
) -> bool:
    """Best-effort synchronous ``DeleteConversation`` cleanup for ``doctor`` probe turns."""
    if not _UUID_RE.fullmatch(conversation_uuid):
        return False
    try:
        endpoint = load_cli_server_endpoint(app_data_dir, expected_uid=expected_uid)
    except ConversationServiceSecurityError:
        return False
    if endpoint is None:
        return False

    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": endpoint.csrf_token,
    }
    timeout = httpx.Timeout(connect=1.0, read=2.0, write=1.5, pool=1.0)
    try:
        with httpx.Client(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            resp = client.post(
                f"{endpoint.base_url}/DeleteConversation",
                headers=headers,
                content=json.dumps({"conversationId": conversation_uuid}).encode("utf-8"),
            )
        return resp.status_code == 200
    except httpx.HTTPError:
        return False
