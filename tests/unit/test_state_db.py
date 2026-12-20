"""Unit and security tests for StateDB."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from mcp_agy_link.models import JobRecord, JobStatus
from mcp_agy_link.store.state_db import StateDB, hash_token


def test_state_db_permissions_and_reopen(tmp_path: Path) -> None:
    db_path = tmp_path / "secure_state" / "state.db"
    with StateDB(db_path) as db:
        parent_mode = stat.S_IMODE(os.stat(db_path.parent).st_mode)
        file_mode = stat.S_IMODE(os.stat(db_path).st_mode)
        assert parent_mode == 0o700
        assert file_mode == 0o600

        job = JobRecord(
            job_id="job-1",
            conversation_uuid=None,
            title="Initial Title",
            pathway="low",
            status=JobStatus.QUEUED,
            project="proj-a",
        )
        db.create_job(job)

    # Relax permissions externally, then verify StateDB re-enforces 0o600 on reopen
    os.chmod(db_path, 0o644)
    with StateDB(db_path) as db2:
        assert stat.S_IMODE(os.stat(db_path).st_mode) == 0o600
        loaded = db2.get_job("job-1")
        assert loaded is not None
        assert loaded.title == "Initial Title"
        assert loaded.status is JobStatus.QUEUED


def test_state_db_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "real.db"
    target.write_text("", encoding="utf-8")
    link_path = tmp_path / "state.db"
    link_path.symlink_to(target)

    with pytest.raises(PermissionError, match="symlinked"):
        StateDB(link_path)


def test_state_db_crud_and_sql_injection_safety(tmp_path: Path) -> None:
    db_path = tmp_path / "state.db"
    with StateDB(db_path) as db:
        malicious_id = "job-1'; DROP TABLE jobs; --"
        db.create_job(
            JobRecord(
                job_id=malicious_id,
                conversation_uuid="conv-1",
                title="Safe Title",
                pathway="yolo",
                status=JobStatus.RUNNING,
            )
        )
        assert db.get_job(malicious_id) is not None
        assert db.get_job("nonexistent") is None

        db.enqueue_turn(
            turn_id="turn-1",
            job_id=malicious_id,
            message="hello",
            pathway="yolo",
            conversation_uuid="conv-1",
        )
        assert db.dequeue_turn("turn-1") is True
        assert db.dequeue_turn("turn-1") is False

        telemetry = db.get_runner_telemetry()
        assert telemetry.active_job_ids == [malicious_id]
        assert telemetry.queued_count == 0
        assert len(telemetry.active_turns) == 1
        assert telemetry.active_turns[0].uuid == "conv-1"

        assert db.update_job_status(malicious_id, JobStatus.COMPLETED) is True
        assert db.delete_job(malicious_id) is True
        assert db.get_job(malicious_id) is None


def test_state_db_oauth_and_pairing(tmp_path: Path) -> None:
    db_path = tmp_path / "state.db"
    with StateDB(db_path) as db:
        db.upsert_oauth_client(
            client_id="client-1",
            client_name="Test Client",
            redirect_uris="http://127.0.0.1:8080/cb",
            scopes="mcp:read mcp:write",
        )
        client = db.get_oauth_client("client-1")
        assert client is not None
        assert client["client_name"] == "Test Client"
        assert db.get_oauth_client("missing") is None

        digest = hash_token("super-secret-token")
        db.store_oauth_token_digest(
            token_digest=digest,
            client_id="client-1",
            scopes="mcp:read",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        tok = db.get_oauth_token_by_digest(digest)
        assert tok is not None
        assert tok["client_id"] == "client-1"
        assert db.revoke_oauth_token_digest(digest) is True
        assert db.get_oauth_token_by_digest(digest) is None

        code_digest = hash_token("123456")
        db.create_pairing_session(
            session_id="pair-1",
            code_digest=code_digest,
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert db.consume_pairing_session("pair-1") is True
        assert db.consume_pairing_session("pair-1") is False
