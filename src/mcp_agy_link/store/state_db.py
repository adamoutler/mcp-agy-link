"""Hardened SQLite state store for mcp-agy-link."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from mcp_agy_link.models import ConversationRef, JobRecord, JobStatus, Pathway, RunnerTelemetry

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
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    scopes TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_digest TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    scopes TEXT NOT NULL,
    expires_at TEXT NOT NULL,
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


def hash_token(token: str, *, key: bytes = b"mcp-agy-link-state-db") -> str:
    """Return an HMAC-SHA256 hex digest for a token or pairing code."""
    return hmac.new(key, token.encode("utf-8"), hashlib.sha256).hexdigest()


class StateDB:
    """Hardened SQLite state store enforcing 0o600 permissions and no-symlink opens."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._ensure_secure_file(db_path)
        self._conn = sqlite3.connect(str(db_path), timeout=3.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute("PRAGMA busy_timeout = 3000;")
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()

    @staticmethod
    def _ensure_secure_file(db_path: Path) -> None:
        parent = db_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        os.chmod(parent, 0o700)

        try:
            st = os.lstat(db_path)
        except FileNotFoundError:
            st = None

        if st is not None and stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"Refusing to open symlinked state_db_path: {db_path}")

        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
        fd = os.open(db_path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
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
        self._conn.commit()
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
        cur = self._conn.execute(
            """
            UPDATE jobs
               SET status = ?,
                   conversation_uuid = COALESCE(?, conversation_uuid),
                   error_message = ?,
                   updated_at = ?
             WHERE job_id = ?
            """,
            (status.value, conversation_uuid, error_message, now, job_id),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def delete_job(self, job_id: str) -> bool:
        """Delete a job record by ID."""
        cur = self._conn.execute("DELETE FROM jobs WHERE job_id = ?", (job_id,))
        self._conn.commit()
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
    ) -> None:
        """Enqueue a turn associated with an existing job."""
        self._conn.execute(
            """
            INSERT INTO queued_turns (
                turn_id, job_id, conversation_uuid, message, pathway, project, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (turn_id, job_id, conversation_uuid, message, pathway, project, _utc_now_iso()),
        )
        self._conn.commit()

    def dequeue_turn(self, turn_id: str) -> bool:
        """Remove a queued turn by ID."""
        cur = self._conn.execute("DELETE FROM queued_turns WHERE turn_id = ?", (turn_id,))
        self._conn.commit()
        return cur.rowcount > 0

    # --- OAuth Clients & Tokens CRUD ---

    def upsert_oauth_client(
        self,
        *,
        client_id: str,
        client_name: str,
        redirect_uris: str,
        scopes: str,
    ) -> None:
        """Insert or update an OAuth 2.1 client registration."""
        self._conn.execute(
            """
            INSERT INTO oauth_clients (client_id, client_name, redirect_uris, scopes, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(client_id) DO UPDATE SET
                client_name = excluded.client_name,
                redirect_uris = excluded.redirect_uris,
                scopes = excluded.scopes
            """,
            (client_id, client_name, redirect_uris, scopes, _utc_now_iso()),
        )
        self._conn.commit()

    def get_oauth_client(self, client_id: str) -> dict[str, str] | None:
        """Fetch an OAuth client record by client_id."""
        row = self._conn.execute(
            "SELECT * FROM oauth_clients WHERE client_id = ?",
            (client_id,),
        ).fetchone()
        if row is None:
            return None
        return {str(k): str(v) for k, v in dict(row).items()}

    def store_oauth_token_digest(
        self,
        *,
        token_digest: str,
        client_id: str,
        scopes: str,
        expires_at: str,
    ) -> None:
        """Store an HMAC-SHA256 OAuth token digest (never plaintext)."""
        self._conn.execute(
            """
            INSERT INTO oauth_tokens (token_digest, client_id, scopes, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (token_digest, client_id, scopes, expires_at, _utc_now_iso()),
        )
        self._conn.commit()

    def get_oauth_token_by_digest(self, token_digest: str) -> dict[str, str] | None:
        """Look up an OAuth token record by its HMAC-SHA256 digest."""
        row = self._conn.execute(
            "SELECT * FROM oauth_tokens WHERE token_digest = ?",
            (token_digest,),
        ).fetchone()
        if row is None:
            return None
        return {str(k): str(v) for k, v in dict(row).items()}

    def revoke_oauth_token_digest(self, token_digest: str) -> bool:
        """Revoke an OAuth token by its digest."""
        cur = self._conn.execute(
            "DELETE FROM oauth_tokens WHERE token_digest = ?",
            (token_digest,),
        )
        self._conn.commit()
        return cur.rowcount > 0

    # --- Pairing Sessions CRUD ---

    def create_pairing_session(
        self,
        *,
        session_id: str,
        code_digest: str,
        expires_at: str,
    ) -> None:
        """Create a new pairing session storing only the code digest."""
        self._conn.execute(
            """
            INSERT INTO pairing_sessions (session_id, code_digest, expires_at, consumed, created_at)
            VALUES (?, ?, ?, 0, ?)
            """,
            (session_id, code_digest, expires_at, _utc_now_iso()),
        )
        self._conn.commit()

    def consume_pairing_session(self, session_id: str) -> bool:
        """Mark a pairing session as consumed if it exists and is unconsumed."""
        cur = self._conn.execute(
            """
            UPDATE pairing_sessions
               SET consumed = 1
             WHERE session_id = ? AND consumed = 0
            """,
            (session_id,),
        )
        self._conn.commit()
        return cur.rowcount > 0

    # --- Telemetry ---

    def get_runner_telemetry(self) -> RunnerTelemetry:
        """Return active turns, queued count, and active job IDs."""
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
            active_turns=active_turns,
            queued_count=queued_count,
            active_job_ids=active_job_ids,
        )
