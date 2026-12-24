"""Hardened SQLite state store for mcp-agy-link."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from mcp_agy_link.models import ConversationRef, JobRecord, JobStatus, Pathway, RunnerTelemetry

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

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
    error_message TEXT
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
    expires_at TEXT NOT NULL,
    rotated_at TEXT,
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
    created_at TEXT NOT NULL
);
"""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def hash_token(token: str, *, key: bytes) -> str:
    """Return an HMAC-SHA256 hex digest for a token or pairing code."""
    if not key:
        raise ValueError("HMAC key must be non-empty")
    return hmac.new(key, token.encode("utf-8"), hashlib.sha256).hexdigest()


class StateDB:
    """Hardened SQLite store enforcing 0o600 permissions, RLock serialization, and no symlinks."""

    def __init__(self, db_path: Path, *, hmac_key: bytes | None = None) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._ensure_secure_file(db_path)
        self._secure_wal_sidecars(db_path)
        if hmac_key is not None:
            if not hmac_key:
                raise ValueError("hmac_key must be non-empty")
            self._hmac_key = hmac_key
        else:
            self._hmac_key = self._load_or_create_hmac_key(db_path.parent / ".hmac_key")

        self._conn = sqlite3.connect(str(db_path), timeout=3.0, check_same_thread=False)
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.execute("PRAGMA busy_timeout = 3000;")
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute("PRAGMA secure_delete = ON;")
            self._conn.executescript(_SCHEMA_SQL)
            self._migrate_queued_turns_columns()
            self._migrate_oauth_columns()
            self._commit_locked()
        except Exception:
            self._conn.close()
            raise

    @property
    def hmac_key(self) -> bytes:
        """Return the active 32-byte HMAC key."""
        return self._hmac_key

    @staticmethod
    def _ensure_secure_parent(parent: Path) -> None:
        try:
            parent_st = os.lstat(parent)
        except FileNotFoundError:
            parent.mkdir(parents=True, exist_ok=True)
            parent_st = os.lstat(parent)

        if stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode):
            raise PermissionError(f"Refusing to use symlinked or non-directory parent: {parent}")
        os.chmod(parent, 0o700)

    @classmethod
    def _open_secure_regular_fd(cls, file_path: Path) -> int:
        cls._ensure_secure_parent(file_path.parent)
        try:
            st = os.lstat(file_path)
        except FileNotFoundError:
            st = None

        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Refusing to open symlinked file: {file_path}")
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Refusing to open non-regular file: {file_path}")

        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | _O_CLOEXEC
        fd = os.open(file_path, flags, 0o600)
        try:
            fstat = os.fstat(fd)
            if not stat.S_ISREG(fstat.st_mode):
                raise PermissionError(f"Refusing to open non-regular file: {file_path}")
            os.fchmod(fd, 0o600)
        except Exception:
            os.close(fd)
            raise
        return fd

    @classmethod
    def _ensure_secure_file(cls, file_path: Path) -> None:
        fd = cls._open_secure_regular_fd(file_path)
        os.close(fd)

    @classmethod
    def _load_or_create_hmac_key(cls, key_path: Path) -> bytes:
        fd = cls._open_secure_regular_fd(key_path)
        try:
            existing = os.read(fd, 64)
            if len(existing) >= 32:
                return existing[:32]
            new_key = secrets.token_bytes(32)
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, new_key)
            os.fsync(fd)
            return new_key
        finally:
            os.close(fd)

    @staticmethod
    def _secure_wal_sidecars(db_path: Path) -> None:
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{db_path}{suffix}")
            try:
                st = os.lstat(sidecar)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Refusing symlinked WAL sidecar: {sidecar}")
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Refusing non-regular WAL sidecar: {sidecar}")
            fd = os.open(sidecar, os.O_RDWR | os.O_NOFOLLOW | _O_CLOEXEC)
            try:
                fstat = os.fstat(fd)
                if not stat.S_ISREG(fstat.st_mode):
                    raise PermissionError(f"Refusing non-regular WAL sidecar: {sidecar}")
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)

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

    def _commit_locked(self) -> None:
        self._secure_wal_sidecars(self.db_path)
        self._conn.commit()
        self._secure_wal_sidecars(self.db_path)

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
                    project, created_at, updated_at, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
    ) -> None:
        """Enqueue a turn associated with an existing job."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO queued_turns (
                    turn_id, job_id, conversation_uuid, message, pathway,
                    project, enable_browser, slash_command, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    _utc_now_iso(),
                ),
            )
            self._commit_locked()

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
        )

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
        with self._lock:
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
                    token_endpoint_auth_method,
                    client_id_issued_at,
                    _utc_now_iso(),
                ),
            )
            self._commit_locked()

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
    ) -> None:
        """Store an HMAC-SHA256 OAuth token digest (never plaintext)."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO oauth_tokens (
                    token_digest, client_id, scopes, token_type,
                    resource_aud, grant_id, expires_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token_digest,
                    client_id,
                    scopes,
                    token_type,
                    resource_aud,
                    grant_id,
                    expires_at,
                    _utc_now_iso(),
                ),
            )
            self._commit_locked()

    def update_oauth_token_expiry(self, token_digest: str, expires_at: str) -> bool:
        """Extend sliding TTL on an existing refresh token digest."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE oauth_tokens SET expires_at = ? WHERE token_digest = ?",
                (expires_at, token_digest),
            )
            self._commit_locked()
            return cur.rowcount > 0

    def mark_refresh_token_rotated(
        self,
        token_digest: str,
        *,
        rotated_at: str,
        grace_expires_at: str,
    ) -> bool:
        """Mark a refresh token rotated with a bounded grace expiry (idempotent)."""
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE oauth_tokens
                   SET rotated_at = COALESCE(rotated_at, ?),
                       expires_at = CASE WHEN rotated_at IS NULL THEN ? ELSE expires_at END
                 WHERE token_digest = ?
                """,
                (rotated_at, grace_expires_at, token_digest),
            )
            self._commit_locked()
            return cur.rowcount > 0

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
                cur = self._conn.execute(
                    "DELETE FROM oauth_tokens WHERE grant_id = ?",
                    (str(grant_id),),
                )
            else:
                cur = self._conn.execute(
                    "DELETE FROM oauth_tokens WHERE token_digest = ?",
                    (token_digest,),
                )
            self._commit_locked()
            return cur.rowcount > 0

    def revoke_oauth_client(self, client_id_or_all: str) -> int:
        """Revoke all tokens and remove client registration(s) for CLI `auth revoke`."""
        with self._lock:
            if client_id_or_all == "--all" or client_id_or_all.lower() == "all":
                self._conn.execute("DELETE FROM oauth_tokens")
                self._conn.execute("DELETE FROM oauth_auth_codes")
                cur = self._conn.execute("DELETE FROM oauth_clients")
                self._commit_locked()
                return int(cur.rowcount)
            self._conn.execute("DELETE FROM oauth_tokens WHERE client_id = ?", (client_id_or_all,))
            self._conn.execute(
                "DELETE FROM oauth_auth_codes WHERE client_id = ?", (client_id_or_all,)
            )
            cur = self._conn.execute(
                "DELETE FROM oauth_clients WHERE client_id = ?", (client_id_or_all,)
            )
            self._commit_locked()
            return int(cur.rowcount)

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
    ) -> bool:
        """Constant-time verify *code* against active pairing sessions and consume it."""
        clean_code = code.strip().upper()
        compact = clean_code.replace("-", "").replace(" ", "")
        if len(compact) == 8 and compact.isalnum():
            clean_code = f"{compact[:4]}-{compact[4:]}"
        digest = hash_token(clean_code or "EMPTY", key=self._hmac_key)
        now_dt = datetime.fromisoformat(now_iso) if now_iso else datetime.now(UTC)
        matched_session_id: str | None = None
        with self._lock:
            rows = self._conn.execute(
                "SELECT session_id, code_digest, expires_at "
                "FROM pairing_sessions WHERE consumed = 0"
            ).fetchall()
            for row in rows:
                try:
                    exp_dt = datetime.fromisoformat(str(row["expires_at"]))
                except ValueError:
                    continue
                if exp_dt <= now_dt:
                    continue
                is_match = hmac.compare_digest(str(row["code_digest"]), digest) and bool(clean_code)
                if is_match and matched_session_id is None:
                    matched_session_id = str(row["session_id"])
            if matched_session_id is None:
                return False
            cur = self._conn.execute(
                "UPDATE pairing_sessions SET consumed = 1 WHERE session_id = ? AND consumed = 0",
                (matched_session_id,),
            )
            self._commit_locked()
            return cur.rowcount == 1

    # --- Pairing Sessions CRUD ---

    def invalidate_active_pairing_sessions(self) -> int:
        """Mark all unconsumed pairing sessions consumed so at most 1 code is active."""
        with self._lock:
            cur = self._conn.execute("UPDATE pairing_sessions SET consumed = 1 WHERE consumed = 0")
            self._commit_locked()
            return int(cur.rowcount)

    def is_pairing_session_consumed(self, session_id: str) -> bool:
        """Return True if *session_id* exists and has been consumed."""
        with self._lock:
            row = self._conn.execute(
                "SELECT consumed FROM pairing_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        return bool(row is not None and int(row["consumed"]) != 0)

    def invalidate_pairing_session(self, session_id: str) -> bool:
        """Close/consume a specific pairing session on wizard timeout or SIGINT."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE pairing_sessions SET consumed = 1 WHERE session_id = ? AND consumed = 0",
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
                    session_id, code_digest, expires_at, consumed, created_at
                )
                VALUES (?, ?, ?, 0, ?)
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
                   SET consumed = 1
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
