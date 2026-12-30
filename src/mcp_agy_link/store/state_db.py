"""Hardened SQLite state store for mcp-agy-link."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
import stat
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from mcp_agy_link.models import ConversationRef, JobRecord, JobStatus, Pathway, RunnerTelemetry

logger = logging.getLogger(__name__)

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _require_posix_flags() -> tuple[int, int, int]:
    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    o_directory = getattr(os, "O_DIRECTORY", None)
    o_nonblock = getattr(os, "O_NONBLOCK", None)
    if o_nofollow is None or o_directory is None or o_nonblock is None:
        raise RuntimeError(
            "POSIX O_NOFOLLOW, O_DIRECTORY, and O_NONBLOCK are required for StateDB."
        )
    return int(o_nofollow), int(o_directory), int(o_nonblock)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    conversation_uuid TEXT,
    title TEXT NOT NULL,
    pathway TEXT NOT NULL CHECK (pathway IN ('low', 'yolo')),
    status TEXT NOT NULL CHECK (
        status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED')
    ),
    project TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    error_message TEXT,
    caller_client_id TEXT,
    caller_token_family TEXT
);

CREATE TABLE IF NOT EXISTS queued_turns (
    turn_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    conversation_uuid TEXT,
    message TEXT NOT NULL,
    pathway TEXT NOT NULL CHECK (pathway IN ('low', 'yolo')),
    project TEXT,
    enable_browser INTEGER NOT NULL DEFAULT 0,
    slash_command TEXT,
    workspace_root TEXT,
    pinned_project_id TEXT,
    pinned_st_dev INTEGER,
    pinned_st_ino INTEGER,
    expires_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS yolo_approval_nonces (
    nonce TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    scopes TEXT NOT NULL,
    client_secret_digest TEXT,
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'client_secret_post',
    client_id_issued_at INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_digest TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    scopes TEXT NOT NULL,
    token_type TEXT NOT NULL DEFAULT 'access',
    resource_aud TEXT,
    grant_id TEXT,
    parent_token_digest TEXT,
    generation INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    rotated_at TEXT,
    grace_used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantined_children (
    conversation_uuid TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    proc_start_time TEXT NOT NULL,
    overlay_path TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_digest TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    scopes TEXT NOT NULL,
    resource_aud TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pairing_sessions (
    session_id TEXT PRIMARY KEY,
    code_digest TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);
"""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _parse_utc_iso(raw: str, *, label: str = "timestamp") -> datetime:
    """Parse an ISO-8601 timestamp requiring explicit timezone and normalize to UTC."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Invalid {label}: empty")
    dt = datetime.fromisoformat(raw.strip())
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"Naive {label} is not allowed: {raw!r}")
    return dt.astimezone(UTC)


def hash_token(token: str, *, key: bytes, purpose: str | None = None) -> str:
    """Return an HMAC-SHA256 hex digest for a token or pairing code."""
    if len(key) < 32:
        raise ValueError("HMAC key must be at least 32 bytes")
    msg = f"{purpose}\x00{token}" if purpose is not None else token
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


class StateDB:
    """Hardened SQLite store enforcing 0o600 permissions, RLock serialization, and no symlinks."""

    def __init__(self, db_path: Path, *, hmac_key: bytes | None = None) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        db_dev, db_ino = self._ensure_secure_file(db_path)
        self._secure_wal_sidecars(db_path)
        if hmac_key is not None:
            if len(hmac_key) < 32:
                raise ValueError("hmac_key must be at least 32 bytes")
            self._hmac_key = hmac_key
        else:
            self._hmac_key = self._load_or_create_hmac_key(db_path.parent / ".hmac_key")

        self._conn = sqlite3.connect(str(db_path), timeout=3.0, check_same_thread=False)
        try:
            post_st = os.lstat(db_path)
            if (post_st.st_dev, post_st.st_ino) != (db_dev, db_ino):
                raise PermissionError(f"Database file inode changed during open: {db_path}")
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA trusted_schema = OFF;")
            self._conn.execute("PRAGMA journal_mode = WAL;")
            self._secure_wal_sidecars(db_path)
            self._conn.execute("PRAGMA busy_timeout = 3000;")
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute("PRAGMA secure_delete = ON;")
            self._conn.executescript(_SCHEMA_SQL)
            self._migrate_queued_turns_columns()
            self._migrate_oauth_columns()
            self._commit_locked()
        except Exception:
            with contextlib.suppress(Exception):
                self._secure_wal_sidecars(db_path)
            self._conn.close()
            raise

    @property
    def hmac_key(self) -> bytes:
        """Return the active 32-byte HMAC key."""
        return self._hmac_key

    @staticmethod
    def _ensure_secure_parent(parent: Path) -> int:
        o_nofollow, o_directory, _ = _require_posix_flags()
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_RDONLY | o_directory | o_nofollow | _O_CLOEXEC
        try:
            dir_fd = os.open(parent, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise PermissionError(
                    f"Refusing to use symlinked or non-directory parent: {parent}"
                ) from exc
            raise
        try:
            parent_st = os.fstat(dir_fd)
            if not stat.S_ISDIR(parent_st.st_mode):
                raise PermissionError(
                    f"Refusing to use symlinked or non-directory parent: {parent}"
                )
            if parent_st.st_uid != os.geteuid():
                raise PermissionError(
                    f"Parent directory owned by uid={parent_st.st_uid}, expected {os.geteuid()}"
                )
            os.fchmod(dir_fd, 0o700)
        except Exception:
            os.close(dir_fd)
            raise
        return dir_fd

    @classmethod
    def _open_secure_regular_fd(cls, file_path: Path) -> int:
        o_nofollow, _, o_nonblock = _require_posix_flags()
        parent_fd = cls._ensure_secure_parent(file_path.parent)
        try:
            flags = os.O_CREAT | os.O_RDWR | o_nofollow | _O_CLOEXEC | o_nonblock
            try:
                fd = os.open(file_path.name, flags, 0o600, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PermissionError(f"Refusing to open symlinked file: {file_path}") from exc
                raise
            try:
                fstat = os.fstat(fd)
                if not stat.S_ISREG(fstat.st_mode):
                    raise PermissionError(f"Refusing to open non-regular file: {file_path}")
                if fstat.st_uid != os.geteuid():
                    raise PermissionError(
                        f"File owned by uid={fstat.st_uid}, expected {os.geteuid()}: {file_path}"
                    )
                if fstat.st_nlink != 1:
                    raise PermissionError(
                        f"Refusing hardlinked file (nlink={fstat.st_nlink}): {file_path}"
                    )
                os.fchmod(fd, 0o600)
            except Exception:
                os.close(fd)
                raise
            return fd
        finally:
            os.close(parent_fd)

    @classmethod
    def _ensure_secure_file(cls, file_path: Path) -> tuple[int, int]:
        fd = cls._open_secure_regular_fd(file_path)
        try:
            st = os.fstat(fd)
            return st.st_dev, st.st_ino
        finally:
            os.close(fd)

    @classmethod
    def _load_or_create_hmac_key(cls, key_path: Path) -> bytes:
        o_nofollow, _, o_nonblock = _require_posix_flags()
        lock_path = key_path.with_name(f"{key_path.name}.lock")
        lock_fd = cls._open_secure_regular_fd(lock_path)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                parent_fd = cls._ensure_secure_parent(key_path.parent)
                try:
                    read_flags = os.O_RDONLY | o_nofollow | _O_CLOEXEC | o_nonblock
                    try:
                        fd = os.open(key_path.name, read_flags, dir_fd=parent_fd)
                    except FileNotFoundError:
                        fd = -1
                    except OSError as exc:
                        if exc.errno == errno.ELOOP:
                            raise PermissionError(
                                f"Refusing symlinked .hmac_key: {key_path}"
                            ) from exc
                        raise

                    if fd >= 0:
                        try:
                            st = os.fstat(fd)
                            if not stat.S_ISREG(st.st_mode):
                                raise PermissionError(f"Refusing non-regular .hmac_key: {key_path}")
                            if st.st_uid != os.geteuid():
                                raise PermissionError(
                                    f".hmac_key owned by uid={st.st_uid}, expected {os.geteuid()}"
                                )
                            if st.st_nlink != 1:
                                raise PermissionError(
                                    f"Refusing hardlinked .hmac_key (nlink={st.st_nlink})"
                                )
                            os.fchmod(fd, 0o600)
                            existing = os.read(fd, 64)
                        finally:
                            os.close(fd)
                        if len(existing) != 32:
                            raise ValueError(
                                f"Invalid .hmac_key length ({len(existing)} bytes); "
                                "expected exactly 32 bytes."
                            )
                        return existing

                    new_key = secrets.token_bytes(32)
                    tmp_name = f".hmac_key.tmp.{os.getpid()}.{threading.get_ident()}"
                    tmp_flags = (
                        os.O_CREAT | os.O_EXCL | os.O_RDWR | o_nofollow | _O_CLOEXEC | o_nonblock
                    )
                    tmp_fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=parent_fd)
                    try:
                        os.fchmod(tmp_fd, 0o600)
                        view = memoryview(new_key)
                        written = 0
                        while written < len(new_key):
                            n = os.write(tmp_fd, view[written:])
                            if n <= 0:
                                raise OSError(errno.EIO, "Short write on .hmac_key")
                            written += n
                        os.fsync(tmp_fd)
                    except Exception:
                        os.close(tmp_fd)
                        with contextlib.suppress(OSError):
                            os.unlink(tmp_name, dir_fd=parent_fd)
                        raise
                    os.close(tmp_fd)
                    os.replace(tmp_name, key_path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                    os.fsync(parent_fd)
                    return new_key
                finally:
                    os.close(parent_fd)
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    @classmethod
    def _secure_wal_sidecars(cls, db_path: Path) -> None:
        o_nofollow, _, o_nonblock = _require_posix_flags()
        parent_fd = cls._ensure_secure_parent(db_path.parent)
        try:
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar_name = f"{db_path.name}{suffix}"
                sidecar = Path(f"{db_path}{suffix}")
                try:
                    fd = os.open(
                        sidecar_name,
                        os.O_RDWR | o_nofollow | _O_CLOEXEC | o_nonblock,
                        dir_fd=parent_fd,
                    )
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise PermissionError(f"Refusing symlinked WAL sidecar: {sidecar}") from exc
                    raise
                try:
                    fstat = os.fstat(fd)
                    if not stat.S_ISREG(fstat.st_mode):
                        raise PermissionError(f"Refusing non-regular WAL sidecar: {sidecar}")
                    if fstat.st_uid != os.geteuid():
                        raise PermissionError(
                            f"WAL sidecar owned by uid={fstat.st_uid}, expected {os.geteuid()}"
                        )
                    if fstat.st_nlink != 1:
                        raise PermissionError(
                            f"Refusing hardlinked WAL sidecar (nlink={fstat.st_nlink}): {sidecar}"
                        )
                    os.fchmod(fd, 0o600)
                finally:
                    os.close(fd)
        finally:
            os.close(parent_fd)

    def _migrate_queued_turns_columns(self) -> None:
        cols = {
            str(row["name"])
            for row in self._conn.execute("PRAGMA table_info(queued_turns)").fetchall()
        }
        if "enable_browser" not in cols:
            self._conn.execute(
                "ALTER TABLE queued_turns ADD COLUMN enable_browser INTEGER NOT NULL DEFAULT 0"
            )
        if "slash_command" not in cols:
            self._conn.execute("ALTER TABLE queued_turns ADD COLUMN slash_command TEXT")
        if "workspace_root" not in cols:
            self._conn.execute("ALTER TABLE queued_turns ADD COLUMN workspace_root TEXT")
        if "pinned_project_id" not in cols:
            self._conn.execute("ALTER TABLE queued_turns ADD COLUMN pinned_project_id TEXT")
        if "pinned_st_dev" not in cols:
            self._conn.execute("ALTER TABLE queued_turns ADD COLUMN pinned_st_dev INTEGER")
        if "pinned_st_ino" not in cols:
            self._conn.execute("ALTER TABLE queued_turns ADD COLUMN pinned_st_ino INTEGER")
        if "expires_at" not in cols:
            self._conn.execute("ALTER TABLE queued_turns ADD COLUMN expires_at TEXT")
        job_cols = {
            str(row["name"]) for row in self._conn.execute("PRAGMA table_info(jobs)").fetchall()
        }
        if "caller_client_id" not in job_cols:
            self._conn.execute("ALTER TABLE jobs ADD COLUMN caller_client_id TEXT")
        if "caller_token_family" not in job_cols:
            self._conn.execute("ALTER TABLE jobs ADD COLUMN caller_token_family TEXT")

    def _migrate_oauth_columns(self) -> None:
        client_cols = {
            str(r["name"])
            for r in self._conn.execute("PRAGMA table_info(oauth_clients)").fetchall()
        }
        if "client_secret_digest" not in client_cols:
            self._conn.execute("ALTER TABLE oauth_clients ADD COLUMN client_secret_digest TEXT")
        if "token_endpoint_auth_method" not in client_cols:
            self._conn.execute(
                "ALTER TABLE oauth_clients ADD COLUMN token_endpoint_auth_method "
                "TEXT NOT NULL DEFAULT 'client_secret_post'"
            )
        if "client_id_issued_at" not in client_cols:
            self._conn.execute(
                "ALTER TABLE oauth_clients ADD COLUMN client_id_issued_at "
                "INTEGER NOT NULL DEFAULT 0"
            )

        tok_cols = {
            str(r["name"]) for r in self._conn.execute("PRAGMA table_info(oauth_tokens)").fetchall()
        }
        if "token_type" not in tok_cols:
            self._conn.execute(
                "ALTER TABLE oauth_tokens ADD COLUMN token_type TEXT NOT NULL DEFAULT 'access'"
            )
        if "resource_aud" not in tok_cols:
            self._conn.execute("ALTER TABLE oauth_tokens ADD COLUMN resource_aud TEXT")
        if "grant_id" not in tok_cols:
            self._conn.execute("ALTER TABLE oauth_tokens ADD COLUMN grant_id TEXT")
        if "rotated_at" not in tok_cols:
            self._conn.execute("ALTER TABLE oauth_tokens ADD COLUMN rotated_at TEXT")
        if "grace_used" not in tok_cols:
            self._conn.execute(
                "ALTER TABLE oauth_tokens ADD COLUMN grace_used INTEGER NOT NULL DEFAULT 0"
            )
        if "parent_token_digest" not in tok_cols:
            self._conn.execute("ALTER TABLE oauth_tokens ADD COLUMN parent_token_digest TEXT")
        if "generation" not in tok_cols:
            self._conn.execute(
                "ALTER TABLE oauth_tokens ADD COLUMN generation INTEGER NOT NULL DEFAULT 0"
            )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_oauth_tokens_grant_id ON oauth_tokens(grant_id)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client_id ON oauth_tokens(client_id)"
        )

        pair_cols = {
            str(r["name"])
            for r in self._conn.execute("PRAGMA table_info(pairing_sessions)").fetchall()
        }
        if "failed_attempts" not in pair_cols:
            self._conn.execute(
                "ALTER TABLE pairing_sessions ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0"
            )
        if "status" not in pair_cols:
            self._conn.execute(
                "ALTER TABLE pairing_sessions ADD COLUMN status TEXT NOT NULL DEFAULT 'active'"
            )

    def _commit_locked(self) -> None:
        try:
            self._secure_wal_sidecars(self.db_path)
            self._conn.commit()
        except Exception:
            if self._conn.in_transaction:
                with contextlib.suppress(sqlite3.Error):
                    self._conn.rollback()
            raise
        try:
            self._secure_wal_sidecars(self.db_path)
        except Exception as exc:
            logger.warning(
                "state_db.post_commit_sidecar_error path=%s err=%s: %s",
                self.db_path,
                type(exc).__name__,
                exc,
            )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> StateDB:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # --- Jobs CRUD ---

    def create_job(self, job: JobRecord) -> JobRecord:
        """Insert a new job record."""
        now = _utc_now_iso()
        created_at = job.created_at or now
        updated_at = job.updated_at or now
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO jobs (
                    job_id, conversation_uuid, title, pathway, status,
                    project, created_at, updated_at, error_message,
                    caller_client_id, caller_token_family
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job.job_id,
                    job.conversation_uuid,
                    job.title,
                    job.pathway,
                    job.status.value,
                    job.project,
                    created_at,
                    updated_at,
                    job.error_message,
                    job.caller_client_id,
                    job.caller_token_family,
                ),
            )
            self._commit_locked()
        return JobRecord(
            job_id=job.job_id,
            conversation_uuid=job.conversation_uuid,
            title=job.title,
            pathway=job.pathway,
            status=job.status,
            project=job.project,
            created_at=created_at,
            updated_at=updated_at,
            error_message=job.error_message,
            caller_client_id=job.caller_client_id,
            caller_token_family=job.caller_token_family,
        )

    def get_job(self, job_id: str) -> JobRecord | None:
        """Fetch a job record by ID."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if row is None:
            return None
        return JobRecord(
            job_id=str(row["job_id"]),
            conversation_uuid=row["conversation_uuid"],
            title=str(row["title"]),
            pathway=cast(Pathway, row["pathway"]),
            status=JobStatus(row["status"]),
            project=row["project"],
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            error_message=row["error_message"],
            caller_client_id=row["caller_client_id"],
            caller_token_family=row["caller_token_family"],
        )

    def update_job_status(
        self,
        job_id: str,
        status: JobStatus,
        *,
        conversation_uuid: str | None = None,
        error_message: str | None = None,
    ) -> bool:
        """Update a job's status and optional conversation UUID or error message."""
        now = _utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE jobs
                   SET status = ?,
                       conversation_uuid = COALESCE(?, conversation_uuid),
                       error_message = COALESCE(?, error_message),
                       updated_at = ?
                 WHERE job_id = ?
                """,
                (status.value, conversation_uuid, error_message, now, job_id),
            )
            self._commit_locked()
            return cur.rowcount > 0

    def delete_job(self, job_id: str) -> bool:
        """Delete a job record by ID."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM jobs WHERE job_id = ?", (job_id,))
            self._commit_locked()
            return cur.rowcount > 0

    # --- Queued Turns CRUD ---

    def enqueue_turn(
        self,
        *,
        turn_id: str,
        job_id: str,
        message: str,
        pathway: Pathway,
        conversation_uuid: str | None = None,
        project: str | None = None,
        enable_browser: bool = False,
        slash_command: str | None = None,
        workspace_root: str | None = None,
        pinned_project_id: str | None = None,
        pinned_st_dev: int | None = None,
        pinned_st_ino: int | None = None,
        expires_at: str | None = None,
    ) -> None:
        """Enqueue a turn associated with an existing job."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO queued_turns (
                    turn_id, job_id, conversation_uuid, message, pathway,
                    project, enable_browser, slash_command, workspace_root,
                    pinned_project_id, pinned_st_dev, pinned_st_ino,
                    expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    turn_id,
                    job_id,
                    conversation_uuid,
                    message,
                    pathway,
                    project,
                    1 if enable_browser else 0,
                    slash_command,
                    workspace_root,
                    pinned_project_id,
                    pinned_st_dev,
                    pinned_st_ino,
                    expires_at,
                    _utc_now_iso(),
                ),
            )
            self._commit_locked()

    def create_and_enqueue_turn(
        self,
        *,
        job: JobRecord,
        turn_id: str,
        message: str,
        enable_browser: bool = False,
        slash_command: str | None = None,
        workspace_root: str | None = None,
        pinned_project_id: str | None = None,
        pinned_st_dev: int | None = None,
        pinned_st_ino: int | None = None,
        expires_at: str | None = None,
    ) -> JobRecord:
        """Atomically insert a QUEUED job and its queued_turns row in one transaction."""
        now = _utc_now_iso()
        created_at = job.created_at or now
        updated_at = job.updated_at or now
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO jobs (
                        job_id, conversation_uuid, title, pathway, status,
                        project, created_at, updated_at, error_message,
                        caller_client_id, caller_token_family
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        job.job_id,
                        job.conversation_uuid,
                        job.title,
                        job.pathway,
                        job.status.value,
                        job.project,
                        created_at,
                        updated_at,
                        job.error_message,
                        job.caller_client_id,
                        job.caller_token_family,
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO queued_turns (
                        turn_id, job_id, conversation_uuid, message, pathway,
                        project, enable_browser, slash_command, workspace_root,
                        pinned_project_id, pinned_st_dev, pinned_st_ino,
                        expires_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        turn_id,
                        job.job_id,
                        job.conversation_uuid,
                        message,
                        job.pathway,
                        job.project,
                        1 if enable_browser else 0,
                        slash_command,
                        workspace_root,
                        pinned_project_id,
                        pinned_st_dev,
                        pinned_st_ino,
                        expires_at,
                        now,
                    ),
                )
                self._commit_locked()
            except Exception:
                self._conn.rollback()
                raise
        return JobRecord(
            job_id=job.job_id,
            conversation_uuid=job.conversation_uuid,
            title=job.title,
            pathway=job.pathway,
            status=job.status,
            project=job.project,
            created_at=created_at,
            updated_at=updated_at,
            error_message=job.error_message,
            caller_client_id=job.caller_client_id,
            caller_token_family=job.caller_token_family,
        )

    def claim_queued_turn(self, turn_id: str, job_id: str) -> bool:
        """Atomically dequeue *turn_id* and transition *job_id* from QUEUED to RUNNING."""
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur_del = self._conn.execute(
                    "DELETE FROM queued_turns WHERE turn_id = ? AND job_id = ?",
                    (turn_id, job_id),
                )
                if cur_del.rowcount != 1:
                    self._conn.rollback()
                    return False
                cur_upd = self._conn.execute(
                    """
                    UPDATE jobs
                       SET status = ?,
                           updated_at = ?
                     WHERE job_id = ? AND status = ?
                    """,
                    (JobStatus.RUNNING.value, now, job_id, JobStatus.QUEUED.value),
                )
                if cur_upd.rowcount != 1:
                    # Stale queued row whose job is no longer QUEUED: clean up queue row.
                    self._commit_locked()
                    return False
                self._commit_locked()
                return True
            except Exception:
                self._conn.rollback()
                raise

    def cancel_queued_job(self, job_id: str) -> bool:
        """Atomically dequeue and transition a QUEUED job to CANCELLED."""
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM queued_turns WHERE job_id = ?", (job_id,))
                cur = self._conn.execute(
                    """
                    UPDATE jobs
                       SET status = ?,
                           updated_at = ?
                     WHERE job_id = ? AND status = ?
                    """,
                    (JobStatus.CANCELLED.value, now, job_id, JobStatus.QUEUED.value),
                )
                if cur.rowcount != 1:
                    self._conn.rollback()
                    return False
                self._commit_locked()
                return True
            except Exception:
                self._conn.rollback()
                raise

    def dequeue_turn(self, turn_id: str) -> bool:
        """Remove a queued turn by ID."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM queued_turns WHERE turn_id = ?", (turn_id,))
            self._commit_locked()
            return cur.rowcount > 0

    def list_queued_turns(self) -> list[dict[str, str | None]]:
        """Return all queued turns ordered FIFO by creation time."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM queued_turns ORDER BY created_at ASC"
            ).fetchall()
        return [
            {str(k): (str(v) if v is not None else None) for k, v in dict(r).items()} for r in rows
        ]

    def update_job_title(self, job_id: str, title: str) -> bool:
        """Update a job's title and timestamp."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE jobs SET title = ?, updated_at = ? WHERE job_id = ?",
                (title, _utc_now_iso(), job_id),
            )
            self._commit_locked()
            return cur.rowcount > 0

    def find_active_or_queued_job_for_conversation(
        self, conversation_uuid: str
    ) -> JobRecord | None:
        """Return the newest RUNNING or QUEUED job matching *conversation_uuid*."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM jobs
                 WHERE conversation_uuid = ?
                   AND status IN (?, ?)
                 ORDER BY updated_at DESC
                 LIMIT 1
                """,
                (conversation_uuid, JobStatus.RUNNING.value, JobStatus.QUEUED.value),
            ).fetchone()
        if row is None:
            return None
        return JobRecord(
            job_id=str(row["job_id"]),
            conversation_uuid=row["conversation_uuid"],
            title=str(row["title"]),
            pathway=cast(Pathway, row["pathway"]),
            status=JobStatus(row["status"]),
            project=row["project"],
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            error_message=row["error_message"],
            caller_client_id=row["caller_client_id"],
            caller_token_family=row["caller_token_family"],
        )

    def consume_yolo_approval_nonce(
        self,
        nonce: str,
        *,
        expires_at: int,
        now_ts: int | None = None,
    ) -> bool:
        """Atomically persist *nonce* until *expires_at* and return False on replay."""
        if not nonce or type(expires_at) is not int:
            return False
        cur_ts = int(time.time()) if now_ts is None else int(now_ts)
        if expires_at < cur_ts:
            return False
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM yolo_approval_nonces WHERE expires_at < ?",
                    (cur_ts,),
                )
                self._conn.execute(
                    """
                    INSERT INTO yolo_approval_nonces (nonce, expires_at, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (nonce, expires_at, _utc_now_iso()),
                )
                self._commit_locked()
                return True
            except sqlite3.IntegrityError:
                self._conn.rollback()
                return False
            except Exception:
                self._conn.rollback()
                raise

    def is_oauth_grant_authorized_for_yolo(
        self,
        client_id: str | None,
        token_family: str | None,
        *,
        now_iso: str | None = None,
    ) -> bool:
        """Return False if an OAuth-backed job's grant was revoked, expired, or lost agy:yolo."""
        if not client_id and not token_family:
            return True
        if client_id in ("stdio-local", "local-ipc") and (token_family in (None, "stdio:local")):
            return True
        now_dt = _parse_utc_iso(now_iso, label="now_iso") if now_iso else datetime.now(UTC)
        with self._lock:
            if token_family and token_family.startswith("grant:"):
                grant_id = token_family[len("grant:") :]
                if not grant_id or not client_id:
                    return False
                rows = self._conn.execute(
                    """
                    SELECT scopes, expires_at, rotated_at
                      FROM oauth_tokens
                     WHERE client_id = ? AND grant_id = ?
                    """,
                    (client_id, grant_id),
                ).fetchall()
            elif token_family and token_family.startswith("digest:"):
                digest = token_family[len("digest:") :]
                if not digest or not client_id:
                    return False
                rows = self._conn.execute(
                    """
                    SELECT scopes, expires_at, rotated_at
                      FROM oauth_tokens
                     WHERE client_id = ? AND token_digest = ?
                    """,
                    (client_id, digest),
                ).fetchall()
            else:
                if not client_id:
                    return False
                has_client = self._conn.execute(
                    "SELECT 1 FROM oauth_clients WHERE client_id = ?",
                    (client_id,),
                ).fetchone()
                if has_client is None and not (token_family and token_family.startswith("tok:")):
                    return True
                rows = self._conn.execute(
                    """
                    SELECT scopes, expires_at, rotated_at
                      FROM oauth_tokens
                     WHERE client_id = ?
                    """,
                    (client_id,),
                ).fetchall()
        for row in rows:
            if row["rotated_at"] is not None:
                continue
            try:
                exp_dt = _parse_utc_iso(str(row["expires_at"]), label="expires_at")
            except (ValueError, TypeError):
                continue
            if exp_dt <= now_dt:
                continue
            scopes_set = set(str(row["scopes"] or "").split())
            if "agy:read" in scopes_set and "agy:yolo" in scopes_set:
                return True
        return False

    # --- OAuth Clients & Tokens CRUD ---

    def upsert_oauth_client(
        self,
        *,
        client_id: str,
        client_name: str,
        redirect_uris: str,
        scopes: str,
        client_secret_digest: str | None = None,
        token_endpoint_auth_method: str = "client_secret_post",  # noqa: S107
        client_id_issued_at: int = 0,
    ) -> None:
        """Insert or update an OAuth 2.1 client registration."""
        norm_method = token_endpoint_auth_method.strip().lower()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT redirect_uris, scopes, token_endpoint_auth_method, "
                    "client_secret_digest FROM oauth_clients WHERE client_id = ?",
                    (client_id,),
                ).fetchone()
                if existing is not None:
                    old_method = str(existing["token_endpoint_auth_method"]).strip().lower()
                    if old_method != "none" and norm_method == "none":  # noqa: S105
                        raise ValueError(
                            f"Cannot downgrade confidential OAuth client {client_id!r} to 'none'."
                        )
                    old_secret = existing["client_secret_digest"]
                    secret_rotated = (
                        client_secret_digest is not None
                        and str(old_secret or "") != client_secret_digest
                    )
                    if (
                        str(existing["redirect_uris"]) != redirect_uris
                        or str(existing["scopes"]) != scopes
                        or old_method != norm_method
                        or secret_rotated
                    ):
                        self._conn.execute(
                            "DELETE FROM oauth_tokens WHERE client_id = ?", (client_id,)
                        )
                        self._conn.execute(
                            "DELETE FROM oauth_auth_codes WHERE client_id = ?", (client_id,)
                        )
                self._conn.execute(
                    """
                    INSERT INTO oauth_clients (
                        client_id, client_name, redirect_uris, scopes,
                        client_secret_digest, token_endpoint_auth_method,
                        client_id_issued_at, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(client_id) DO UPDATE SET
                        client_name = excluded.client_name,
                        redirect_uris = excluded.redirect_uris,
                        scopes = excluded.scopes,
                        client_secret_digest = COALESCE(
                            excluded.client_secret_digest, oauth_clients.client_secret_digest
                        ),
                        token_endpoint_auth_method = excluded.token_endpoint_auth_method
                    """,
                    (
                        client_id,
                        client_name,
                        redirect_uris,
                        scopes,
                        client_secret_digest,
                        norm_method,
                        client_id_issued_at,
                        _utc_now_iso(),
                    ),
                )
                self._commit_locked()
            except Exception:
                self._conn.rollback()
                raise

    def get_oauth_client(self, client_id: str) -> dict[str, str | None] | None:
        """Fetch an OAuth client record by client_id."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
        if row is None:
            return None
        return {str(k): (str(v) if v is not None else None) for k, v in dict(row).items()}

    def list_oauth_clients(self) -> list[dict[str, object]]:
        """List registered OAuth 2.1 clients and active token counts (zero secrets/digests)."""
        now_iso = _utc_now_iso()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.client_id,
                       c.client_name,
                       c.scopes,
                       c.token_endpoint_auth_method,
                       c.created_at,
                       (
                           SELECT COUNT(*) FROM oauth_tokens t
                            WHERE t.client_id = c.client_id
                              AND t.token_type = 'access'
                              AND t.expires_at > ?
                       ) AS active_access_tokens,
                       (
                           SELECT COUNT(*) FROM oauth_tokens t
                            WHERE t.client_id = c.client_id
                              AND t.token_type = 'refresh'
                              AND t.expires_at > ?
                       ) AS active_refresh_tokens
                  FROM oauth_clients c
                 ORDER BY c.created_at DESC
                """,
                (now_iso, now_iso),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_oauth_clients(self) -> int:
        """Return total number of registered OAuth clients."""
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM oauth_clients").fetchone()
        return int(row["cnt"]) if row is not None else 0

    def prune_unlinked_oauth_clients(self, *, max_keep: int = 256) -> int:
        """Delete oldest unlinked OAuth clients (no active tokens/codes) above *max_keep*."""
        now_iso = _utc_now_iso()
        with self._lock:
            total_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM oauth_clients").fetchone()
            total = int(total_row["cnt"]) if total_row is not None else 0
            if total <= max_keep:
                return 0
            excess = total - max_keep
            cur = self._conn.execute(
                """
                DELETE FROM oauth_clients
                 WHERE client_id IN (
                    SELECT c.client_id
                      FROM oauth_clients c
                     WHERE NOT EXISTS (
                         SELECT 1 FROM oauth_tokens t
                          WHERE t.client_id = c.client_id AND t.expires_at > ?
                     )
                       AND NOT EXISTS (
                         SELECT 1 FROM oauth_auth_codes a
                          WHERE a.client_id = c.client_id
                            AND a.consumed = 0
                            AND a.expires_at > ?
                     )
                     ORDER BY c.created_at ASC
                     LIMIT ?
                 )
                """,
                (now_iso, now_iso, excess),
            )
            self._commit_locked()
            return int(cur.rowcount)

    def store_oauth_auth_code(
        self,
        *,
        code_digest: str,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        scopes: str,
        resource_aud: str,
        expires_at: str,
    ) -> None:
        """Store an HMAC-SHA256 authorization code digest."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO oauth_auth_codes (
                    code_digest, client_id, redirect_uri, code_challenge,
                    scopes, resource_aud, expires_at, consumed, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    code_digest,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    scopes,
                    resource_aud,
                    expires_at,
                    _utc_now_iso(),
                ),
            )
            self._commit_locked()

    def consume_oauth_auth_code(
        self,
        code_digest: str,
        *,
        now_iso: str | None = None,
    ) -> dict[str, str | None] | None:
        """Atomically consume an unexpired, unconsumed auth code digest; None otherwise."""
        now_dt = datetime.fromisoformat(now_iso) if now_iso else datetime.now(UTC)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM oauth_auth_codes WHERE code_digest = ?",
                (code_digest,),
            ).fetchone()
            if row is None or int(row["consumed"]) != 0:
                return None
            exp_dt = datetime.fromisoformat(str(row["expires_at"]))
            if exp_dt <= now_dt:
                return None
            cur = self._conn.execute(
                "UPDATE oauth_auth_codes SET consumed = 1 WHERE code_digest = ? AND consumed = 0",
                (code_digest,),
            )
            self._commit_locked()
            if cur.rowcount != 1:
                return None
        return {str(k): (str(v) if v is not None else None) for k, v in dict(row).items()}

    def store_oauth_token_digest(
        self,
        *,
        token_digest: str,
        client_id: str,
        scopes: str,
        expires_at: str,
        token_type: str = "access",  # noqa: S107
        resource_aud: str | None = None,
        grant_id: str | None = None,
        parent_token_digest: str | None = None,
        generation: int = 0,
    ) -> None:
        """Store an HMAC-SHA256 OAuth token digest (never plaintext)."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO oauth_tokens (
                    token_digest, client_id, scopes, token_type,
                    resource_aud, grant_id, parent_token_digest, generation,
                    expires_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token_digest,
                    client_id,
                    scopes,
                    token_type,
                    resource_aud,
                    grant_id,
                    parent_token_digest,
                    generation,
                    expires_at,
                    _utc_now_iso(),
                ),
            )
            self._commit_locked()

    def update_oauth_token_expiry(self, token_digest: str, expires_at: str) -> bool:
        """Extend sliding TTL on an existing unrotated, unexpired refresh token digest."""
        norm_expires = _parse_utc_iso(expires_at, label="expires_at").isoformat()
        now_dt = datetime.now(UTC)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """
                    SELECT expires_at, rotated_at
                      FROM oauth_tokens
                     WHERE token_digest = ?
                       AND token_type = 'refresh'
                    """,
                    (token_digest,),
                ).fetchone()
                if row is None or row["rotated_at"] is not None:
                    self._conn.rollback()
                    return False
                try:
                    cur_exp = _parse_utc_iso(str(row["expires_at"]), label="expires_at")
                except (ValueError, TypeError):
                    self._conn.rollback()
                    return False
                if cur_exp <= now_dt:
                    self._conn.rollback()
                    return False
                cur = self._conn.execute(
                    """
                    UPDATE oauth_tokens
                       SET expires_at = ?
                     WHERE token_digest = ?
                       AND token_type = 'refresh'
                       AND rotated_at IS NULL
                    """,
                    (norm_expires, token_digest),
                )
                self._commit_locked()
                return cur.rowcount > 0
            except Exception:
                self._conn.rollback()
                raise

    def store_oauth_token_pair(
        self,
        *,
        access_digest: str,
        access_expires_at: str,
        refresh_digest: str,
        refresh_expires_at: str,
        client_id: str,
        scopes: str,
        resource_aud: str | None = None,
        grant_id: str | None = None,
        parent_token_digest: str | None = None,
        generation: int = 0,
    ) -> None:
        """Atomically store an access + refresh token pair in a single transaction."""
        now_iso = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO oauth_tokens (
                        token_digest, client_id, scopes, token_type,
                        resource_aud, grant_id, parent_token_digest, generation,
                        expires_at, created_at
                    )
                    VALUES (?, ?, ?, 'access', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        access_digest,
                        client_id,
                        scopes,
                        resource_aud,
                        grant_id,
                        parent_token_digest,
                        generation,
                        access_expires_at,
                        now_iso,
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO oauth_tokens (
                        token_digest, client_id, scopes, token_type,
                        resource_aud, grant_id, parent_token_digest, generation,
                        expires_at, created_at
                    )
                    VALUES (?, ?, ?, 'refresh', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        refresh_digest,
                        client_id,
                        scopes,
                        resource_aud,
                        grant_id,
                        parent_token_digest,
                        generation,
                        refresh_expires_at,
                        now_iso,
                    ),
                )
                self._commit_locked()
            except Exception:
                self._conn.rollback()
                raise

    def rotate_refresh_token_atomic(
        self,
        old_token_digest: str,
        *,
        client_id: str,
        new_access_digest: str,
        new_access_expires_at: str,
        new_refresh_digest: str,
        new_refresh_expires_at: str,
        scopes: str,
        resource_aud: str | None,
        now_iso: str,
        grace_expires_at: str,
    ) -> str:
        """Atomically rotate a refresh token in a single BEGIN IMMEDIATE transaction.

        Returns ``'ok'`` on success, ``'reused'`` when post-grace or descendant reuse is
        detected (after revoking the entire ``grant_id`` family), or ``'invalid'``.
        """
        now_dt = _parse_utc_iso(now_iso, label="now_iso")
        now_utc_iso = now_dt.isoformat()
        grace_dt = _parse_utc_iso(grace_expires_at, label="grace_expires_at")
        norm_access_exp = _parse_utc_iso(
            new_access_expires_at, label="new_access_expires_at"
        ).isoformat()
        norm_refresh_exp = _parse_utc_iso(
            new_refresh_expires_at, label="new_refresh_expires_at"
        ).isoformat()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM oauth_tokens WHERE token_digest = ? AND token_type = 'refresh'",
                    (old_token_digest,),
                ).fetchone()
                if row is None or str(row["client_id"]) != client_id:
                    self._conn.rollback()
                    return "invalid"

                grant_id = row["grant_id"]
                if not grant_id or not str(grant_id).strip():
                    self._conn.rollback()
                    return "invalid"
                grant_str = str(grant_id)

                row_scopes = set(str(row["scopes"] or "").split())
                req_scopes = set(scopes.split())
                if not req_scopes.issubset(row_scopes):
                    self._conn.rollback()
                    raise ValueError("Requested scopes exceed original refresh token grant.")
                if resource_aud != row["resource_aud"]:
                    self._conn.rollback()
                    raise ValueError("Requested resource_aud does not match original grant.")

                try:
                    exp_dt = _parse_utc_iso(str(row["expires_at"]), label="expires_at")
                except (ValueError, TypeError):
                    self._conn.rollback()
                    return "invalid"

                cur_gen = int(row["generation"] or 0)
                is_rotated = row["rotated_at"] is not None
                grace_used = int(row["grace_used"] or 0)

                if is_rotated:
                    # Check ONLY strict descendants (generation > cur_gen) in the same client/grant.
                    other = self._conn.execute(
                        """
                        SELECT 1 FROM oauth_tokens
                         WHERE grant_id = ?
                           AND client_id = ?
                           AND token_type = 'refresh'
                           AND generation > ?
                           AND (rotated_at IS NOT NULL OR grace_used != 0)
                         LIMIT 1
                        """,
                        (grant_str, client_id, cur_gen),
                    ).fetchone()
                    child_rotated = other is not None

                    if exp_dt <= now_dt or grace_used != 0 or child_rotated:
                        self._conn.execute(
                            "DELETE FROM oauth_tokens WHERE grant_id = ? AND client_id = ?",
                            (grant_str, client_id),
                        )
                        self._commit_locked()
                        return "reused"

                    # Single benign retry within grace window: consume grace, expire descendant
                    # refresh tokens, and revoke superseded descendant access tokens.
                    self._conn.execute(
                        """
                        UPDATE oauth_tokens
                           SET grace_used = 1,
                               expires_at = ?
                         WHERE token_digest = ?
                           AND client_id = ?
                        """,
                        (now_utc_iso, old_token_digest, client_id),
                    )
                    self._conn.execute(
                        """
                        UPDATE oauth_tokens
                           SET rotated_at = COALESCE(rotated_at, ?),
                               expires_at = ?,
                               grace_used = 1
                         WHERE grant_id = ?
                           AND client_id = ?
                           AND token_type = 'refresh'
                           AND generation > ?
                        """,
                        (now_utc_iso, now_utc_iso, grant_str, client_id, cur_gen),
                    )
                    self._conn.execute(
                        """
                        DELETE FROM oauth_tokens
                         WHERE grant_id = ?
                           AND client_id = ?
                           AND token_type = 'access'
                           AND generation > ?
                        """,
                        (grant_str, client_id, cur_gen),
                    )
                else:
                    if exp_dt <= now_dt:
                        self._conn.rollback()
                        return "invalid"
                    clamped_grace_iso = max(now_dt, min(grace_dt, exp_dt)).isoformat()
                    cur = self._conn.execute(
                        """
                        UPDATE oauth_tokens
                           SET rotated_at = ?,
                               expires_at = ?,
                               grace_used = 0
                         WHERE token_digest = ?
                           AND client_id = ?
                           AND rotated_at IS NULL
                        """,
                        (now_utc_iso, clamped_grace_iso, old_token_digest, client_id),
                    )
                    if cur.rowcount != 1:
                        self._conn.rollback()
                        return "invalid"

                next_gen = cur_gen + 1
                self._conn.execute(
                    """
                    INSERT INTO oauth_tokens (
                        token_digest, client_id, scopes, token_type,
                        resource_aud, grant_id, parent_token_digest, generation,
                        expires_at, created_at
                    )
                    VALUES (?, ?, ?, 'access', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_access_digest,
                        client_id,
                        scopes,
                        resource_aud,
                        grant_str,
                        old_token_digest,
                        next_gen,
                        norm_access_exp,
                        now_utc_iso,
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO oauth_tokens (
                        token_digest, client_id, scopes, token_type,
                        resource_aud, grant_id, parent_token_digest, generation,
                        expires_at, created_at
                    )
                    VALUES (?, ?, ?, 'refresh', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_refresh_digest,
                        client_id,
                        scopes,
                        resource_aud,
                        grant_str,
                        old_token_digest,
                        next_gen,
                        norm_refresh_exp,
                        now_utc_iso,
                    ),
                )
                self._commit_locked()
                return "ok"
            except Exception:
                self._conn.rollback()
                raise

    def revoke_oauth_token_family(
        self,
        grant_id: str | None,
        fallback_digest: str,
        *,
        client_id: str | None = None,
    ) -> int:
        """Revoke all tokens in *grant_id* scoped to *client_id* (or *fallback_digest*)."""
        with self._lock:
            if grant_id:
                resolved_cid = client_id
                if resolved_cid is None:
                    row = self._conn.execute(
                        "SELECT client_id FROM oauth_tokens WHERE token_digest = ?",
                        (fallback_digest,),
                    ).fetchone()
                    if row is None:
                        return 0
                    resolved_cid = str(row["client_id"])
                cur = self._conn.execute(
                    "DELETE FROM oauth_tokens WHERE grant_id = ? AND client_id = ?",
                    (grant_id, resolved_cid),
                )
            elif client_id is not None:
                cur = self._conn.execute(
                    "DELETE FROM oauth_tokens WHERE token_digest = ? AND client_id = ?",
                    (fallback_digest, client_id),
                )
            else:
                cur = self._conn.execute(
                    "DELETE FROM oauth_tokens WHERE token_digest = ?",
                    (fallback_digest,),
                )
            self._commit_locked()
            return int(cur.rowcount)

    def mark_refresh_token_rotated(
        self,
        token_digest: str,
        *,
        rotated_at: str,
        grace_expires_at: str,
    ) -> bool:
        """Mark an unexpired, unrotated refresh token rotated with bounded grace expiry."""
        rot_dt = _parse_utc_iso(rotated_at, label="rotated_at")
        grace_dt = _parse_utc_iso(grace_expires_at, label="grace_expires_at")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """
                    SELECT expires_at, rotated_at
                      FROM oauth_tokens
                     WHERE token_digest = ?
                       AND token_type = 'refresh'
                    """,
                    (token_digest,),
                ).fetchone()
                if row is None or row["rotated_at"] is not None:
                    self._conn.rollback()
                    return False
                try:
                    exp_dt = _parse_utc_iso(str(row["expires_at"]), label="expires_at")
                except (ValueError, TypeError):
                    self._conn.rollback()
                    return False
                if exp_dt <= rot_dt:
                    self._conn.rollback()
                    return False
                clamped_exp = min(exp_dt, grace_dt).isoformat()
                cur = self._conn.execute(
                    """
                    UPDATE oauth_tokens
                       SET rotated_at = ?,
                           expires_at = ?
                     WHERE token_digest = ?
                       AND token_type = 'refresh'
                       AND rotated_at IS NULL
                    """,
                    (rot_dt.isoformat(), clamped_exp, token_digest),
                )
                self._commit_locked()
                return cur.rowcount > 0
            except Exception:
                self._conn.rollback()
                raise

    def get_oauth_token_by_digest(self, token_digest: str) -> dict[str, str | None] | None:
        """Look up an OAuth token record by its HMAC-SHA256 digest."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM oauth_tokens WHERE token_digest = ?",
                (token_digest,),
            ).fetchone()
        if row is None:
            return None
        return {str(k): (str(v) if v is not None else None) for k, v in dict(row).items()}

    def revoke_oauth_token_digest(
        self,
        token_digest: str,
        *,
        expected_client_id: str | None = None,
    ) -> bool:
        """Revoke an OAuth token digest (and sibling tokens sharing its grant_id)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT client_id, grant_id FROM oauth_tokens WHERE token_digest = ?",
                (token_digest,),
            ).fetchone()
            if row is None:
                return False
            if expected_client_id is not None and str(row["client_id"]) != expected_client_id:
                return False
            grant_id = row["grant_id"]
            if grant_id:
                if expected_client_id is not None:
                    cur = self._conn.execute(
                        "DELETE FROM oauth_tokens WHERE grant_id = ? AND client_id = ?",
                        (str(grant_id), expected_client_id),
                    )
                else:
                    cur = self._conn.execute(
                        "DELETE FROM oauth_tokens WHERE grant_id = ?",
                        (str(grant_id),),
                    )
            else:
                if expected_client_id is not None:
                    cur = self._conn.execute(
                        "DELETE FROM oauth_tokens WHERE token_digest = ? AND client_id = ?",
                        (token_digest, expected_client_id),
                    )
                else:
                    cur = self._conn.execute(
                        "DELETE FROM oauth_tokens WHERE token_digest = ?",
                        (token_digest,),
                    )
            self._commit_locked()
            return cur.rowcount > 0

    def revoke_all_oauth_clients(self) -> int:
        """Revoke all OAuth tokens, auth codes, and client registrations."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM oauth_tokens")
                self._conn.execute("DELETE FROM oauth_auth_codes")
                cur = self._conn.execute("DELETE FROM oauth_clients")
                self._commit_locked()
                return int(cur.rowcount)
            except Exception:
                self._conn.rollback()
                raise

    def revoke_oauth_client(self, client_id: str) -> int:
        """Revoke all tokens, auth codes, and registration for a single *client_id*."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM oauth_tokens WHERE client_id = ?", (client_id,))
                self._conn.execute("DELETE FROM oauth_auth_codes WHERE client_id = ?", (client_id,))
                cur = self._conn.execute(
                    "DELETE FROM oauth_clients WHERE client_id = ?", (client_id,)
                )
                self._commit_locked()
                return int(cur.rowcount)
            except Exception:
                self._conn.rollback()
                raise

    def has_active_pairing_session(self, *, now_iso: str | None = None) -> bool:
        """Return True iff at least one unconsumed, unexpired pairing session exists."""
        now_dt = datetime.fromisoformat(now_iso) if now_iso else datetime.now(UTC)
        with self._lock:
            rows = self._conn.execute(
                "SELECT expires_at FROM pairing_sessions WHERE consumed = 0"
            ).fetchall()
        for row in rows:
            try:
                if datetime.fromisoformat(str(row["expires_at"])) > now_dt:
                    return True
            except ValueError:
                continue
        return False

    def verify_and_consume_any_pairing_code(
        self,
        code: str,
        *,
        now_iso: str | None = None,
        max_failed_attempts: int = 10,
    ) -> bool:
        """Constant-time verify *code* against active pairing sessions and consume it.

        Locks out active sessions after *max_failed_attempts* failed guesses.
        """
        clean_code = code.strip().upper()
        compact = clean_code.replace("-", "").replace(" ", "")
        if len(compact) == 8 and compact.isalnum():
            clean_code = f"{compact[:4]}-{compact[4:]}"
        digest = hash_token(clean_code or "EMPTY", key=self._hmac_key)
        now_dt = datetime.fromisoformat(now_iso) if now_iso else datetime.now(UTC)
        matched_session_id: str | None = None
        active_session_ids: list[str] = []
        with self._lock:
            rows = self._conn.execute(
                "SELECT session_id, code_digest, expires_at, failed_attempts "
                "FROM pairing_sessions WHERE consumed = 0"
            ).fetchall()
            locked_out_count = 0
            for row in rows:
                try:
                    exp_dt = datetime.fromisoformat(str(row["expires_at"]))
                except ValueError:
                    continue
                if exp_dt <= now_dt:
                    continue
                sid = str(row["session_id"])
                active_session_ids.append(sid)
                is_match = hmac.compare_digest(str(row["code_digest"]), digest) and bool(clean_code)
                if is_match and matched_session_id is None:
                    matched_session_id = sid
                if int(row["failed_attempts"]) + 1 >= max_failed_attempts:
                    locked_out_count += 1
            if matched_session_id is None:
                if active_session_ids:
                    placeholders = ",".join("?" for _ in active_session_ids)
                    self._conn.execute(
                        f"UPDATE pairing_sessions "  # noqa: S608
                        f"   SET failed_attempts = failed_attempts + 1, "
                        f"       consumed = CASE "
                        f"           WHEN failed_attempts + 1 >= ? THEN 1 ELSE consumed "
                        f"       END, "
                        f"       status = CASE "
                        f"           WHEN failed_attempts + 1 >= ? THEN 'locked_out' ELSE status "
                        f"       END "
                        f" WHERE session_id IN ({placeholders}) AND consumed = 0",
                        (max_failed_attempts, max_failed_attempts, *active_session_ids),
                    )
                    self._commit_locked()
                    logger.warning(
                        "pairing.attempt_failed active_sessions=%d", len(active_session_ids)
                    )
                    if locked_out_count > 0:
                        logger.warning(
                            "pairing.session_locked_out locked_sessions=%d max_attempts=%d",
                            locked_out_count,
                            max_failed_attempts,
                        )
                return False
            cur = self._conn.execute(
                "UPDATE pairing_sessions SET consumed = 1, status = 'approved' "
                "WHERE session_id = ? AND consumed = 0",
                (matched_session_id,),
            )
            self._commit_locked()
            return cur.rowcount == 1

    # --- Pairing Sessions CRUD ---

    def invalidate_active_pairing_sessions(self) -> int:
        """Mark all unconsumed pairing sessions invalidated so at most 1 code is active."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE pairing_sessions SET consumed = 1, status = 'invalidated' "
                "WHERE consumed = 0"
            )
            self._commit_locked()
            return int(cur.rowcount)

    def get_pairing_session_status(self, session_id: str) -> str | None:
        """Return explicit pairing session status ('active', 'approved', 'locked_out', etc.)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT consumed, status FROM pairing_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        status = str(row["status"] or "active")
        if status == "active" and int(row["consumed"]) != 0:
            return "approved"
        return status

    def is_pairing_session_consumed(self, session_id: str) -> bool:
        """Return True if *session_id* exists and has been consumed."""
        with self._lock:
            row = self._conn.execute(
                "SELECT consumed FROM pairing_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        return bool(row is not None and int(row["consumed"]) != 0)

    def invalidate_pairing_session(self, session_id: str) -> bool:
        """Close/invalidate a specific pairing session on wizard timeout or SIGINT."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE pairing_sessions SET consumed = 1, status = 'invalidated' "
                "WHERE session_id = ? AND consumed = 0",
                (session_id,),
            )
            self._commit_locked()
            return cur.rowcount > 0

    def create_pairing_session(
        self,
        *,
        session_id: str,
        code_digest: str,
        expires_at: str,
    ) -> None:
        """Create a new pairing session storing only the code digest."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO pairing_sessions (
                    session_id, code_digest, expires_at, consumed, status, created_at
                )
                VALUES (?, ?, ?, 0, 'active', ?)
                """,
                (session_id, code_digest, expires_at, _utc_now_iso()),
            )
            self._commit_locked()

    def get_pairing_session(self, session_id: str) -> dict[str, object] | None:
        """Fetch a pairing session record by session_id."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM pairing_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        return dict(row)

    def consume_pairing_session(
        self,
        session_id: str,
        *,
        code_digest: str,
        now_iso: str | None = None,
    ) -> bool:
        """Consume a pairing session if unconsumed, unexpired, and code_digest matches."""
        now = now_iso or _utc_now_iso()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT code_digest, expires_at, consumed
                  FROM pairing_sessions
                 WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()
            if row is None:
                return False
            if int(row["consumed"]) != 0:
                return False
            if str(row["expires_at"]) <= now:
                return False
            if not hmac.compare_digest(str(row["code_digest"]), code_digest):
                return False
            cur = self._conn.execute(
                """
                UPDATE pairing_sessions
                   SET consumed = 1, status = 'approved'
                 WHERE session_id = ? AND consumed = 0
                """,
                (session_id,),
            )
            self._commit_locked()
            return cur.rowcount > 0

    def fail_orphaned_running_jobs(
        self,
        *,
        reason: str = "Interrupted by runnerd restart.",
    ) -> int:
        """Transition stale RUNNING jobs left over from a prior daemon lifetime to FAILED."""
        now = _utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE jobs
                   SET status = ?,
                       error_message = COALESCE(error_message, ?),
                       updated_at = ?
                 WHERE status = ?
                """,
                (JobStatus.FAILED.value, reason, now, JobStatus.RUNNING.value),
            )
            self._commit_locked()
            return int(cur.rowcount)

    # --- Telemetry ---

    def get_runner_telemetry(self) -> RunnerTelemetry:
        """Return active turns, queued count, and active job IDs."""
        with self._lock:
            running_rows = self._conn.execute(
                """
                SELECT job_id, conversation_uuid, title
                  FROM jobs
                 WHERE status = ?
                 ORDER BY created_at ASC
                """,
                (JobStatus.RUNNING.value,),
            ).fetchall()
            queued_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM jobs WHERE status = ?",
                (JobStatus.QUEUED.value,),
            ).fetchone()

        active_turns: list[ConversationRef] = []
        active_job_ids: list[str] = []
        for row in running_rows:
            active_job_ids.append(str(row["job_id"]))
            if row["conversation_uuid"]:
                active_turns.append(
                    ConversationRef(
                        uuid=str(row["conversation_uuid"]),
                        title=str(row["title"]),
                    )
                )

        queued_count = int(queued_row["cnt"]) if queued_row is not None else 0
        return RunnerTelemetry(
            active_turns=tuple(active_turns),
            queued_count=queued_count,
            active_job_ids=tuple(active_job_ids),
        )

    def cancel_running_job_if_active(self, job_id: str, *, error_message: str) -> bool:
        """Transition *job_id* to CANCELLED only if currently RUNNING."""
        now = _utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE jobs
                   SET status = ?,
                       error_message = ?,
                       updated_at = ?
                 WHERE job_id = ?
                   AND status = ?
                """,
                (
                    JobStatus.CANCELLED.value,
                    error_message,
                    now,
                    job_id,
                    JobStatus.RUNNING.value,
                ),
            )
            self._commit_locked()
            return cur.rowcount > 0

    def record_quarantined_child(
        self,
        *,
        conversation_uuid: str,
        pid: int,
        proc_start_time: str,
        overlay_path: str | None = None,
    ) -> None:
        """Persist an unresponsive quarantined child marker to prevent split-brain reopen."""
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO quarantined_children (
                    conversation_uuid, pid, proc_start_time, overlay_path, created_at
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(conversation_uuid) DO UPDATE SET
                    pid = excluded.pid,
                    proc_start_time = excluded.proc_start_time,
                    overlay_path = excluded.overlay_path,
                    created_at = excluded.created_at
                """,
                (conversation_uuid, int(pid), proc_start_time, overlay_path, now),
            )
            self._commit_locked()

    def get_quarantined_child(self, conversation_uuid: str) -> dict[str, str | int | None] | None:
        """Return quarantine record for *conversation_uuid* if present."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM quarantined_children WHERE conversation_uuid = ?",
                (conversation_uuid,),
            ).fetchone()
        if row is None:
            return None
        return {
            "conversation_uuid": str(row["conversation_uuid"]),
            "pid": int(row["pid"]),
            "proc_start_time": str(row["proc_start_time"]),
            "overlay_path": str(row["overlay_path"]) if row["overlay_path"] is not None else None,
            "created_at": str(row["created_at"]),
        }

    def list_quarantined_children(self) -> list[dict[str, str | int | None]]:
        """List all persisted quarantine records."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM quarantined_children").fetchall()
        return [
            {
                "conversation_uuid": str(r["conversation_uuid"]),
                "pid": int(r["pid"]),
                "proc_start_time": str(r["proc_start_time"]),
                "overlay_path": str(r["overlay_path"]) if r["overlay_path"] is not None else None,
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def clear_quarantined_child(self, conversation_uuid: str) -> bool:
        """Remove a quarantine record once the child process has exited."""
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM quarantined_children WHERE conversation_uuid = ?",
                (conversation_uuid,),
            )
            self._commit_locked()
            return cur.rowcount > 0
