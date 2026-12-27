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

    # Relax permissions externally (owner-exec), then verify StateDB re-enforces 0o600 on reopen
    os.chmod(db_path, 0o700)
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
        assert telemetry.active_job_ids == (malicious_id,)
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

        digest = hash_token("super-secret-token", key=db.hmac_key)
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

        code_digest = hash_token("123456", key=db.hmac_key)
        db.create_pairing_session(
            session_id="pair-1",
            code_digest=code_digest,
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert db.get_pairing_session("pair-1") is not None
        wrong_digest = hash_token("wrong", key=db.hmac_key)
        assert db.consume_pairing_session("pair-1", code_digest=wrong_digest) is False
        assert db.consume_pairing_session("pair-1", code_digest=code_digest) is True
        assert db.consume_pairing_session("pair-1", code_digest=code_digest) is False

        expired_digest = hash_token("654321", key=db.hmac_key)
        db.create_pairing_session(
            session_id="pair-expired",
            code_digest=expired_digest,
            expires_at="2000-01-01T00:00:00+00:00",
        )
        assert db.consume_pairing_session("pair-expired", code_digest=expired_digest) is False


def test_state_db_security_pragmas_telemetry_and_sqli(tmp_path: Path) -> None:
    import os
    import stat

    from mcp_agy_link.models import JobRecord, JobStatus

    db_path = tmp_path / "secure" / "state.db"
    with StateDB(db_path) as db:
        assert db._conn.execute("PRAGMA journal_mode;").fetchone()[0].lower() == "wal"
        assert db._conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert db._conn.execute("PRAGMA secure_delete;").fetchone()[0] == 1

        db.create_job(
            JobRecord(
                job_id="j-run-1",
                conversation_uuid=None,
                title="Running No UUID",
                pathway="low",
                status=JobStatus.RUNNING,
            )
        )
        db.create_job(
            JobRecord(
                job_id="j-q-1",
                conversation_uuid=None,
                title="Queued Job",
                pathway="low",
                status=JobStatus.QUEUED,
            )
        )
        assert db.update_job_status("j-run-1", JobStatus.RUNNING, error_message="warn-1") is True
        assert db.update_job_status("j-run-1", JobStatus.RUNNING, conversation_uuid="u-1") is True
        j = db.get_job("j-run-1")
        assert j is not None and j.error_message == "warn-1"

        assert db.get_job("' OR '1'='1") is None
        assert db.get_oauth_client("' OR '1'='1") is None
        assert db.get_pairing_session("' OR '1'='1") is None

        raw_token = "plaintext-secret-token-xyz"
        raw_code = "plaintext-pair-code-xyz"
        db.upsert_oauth_client(
            client_id="c1",
            client_name="Client",
            redirect_uris="http://127.0.0.1/cb",
            scopes="agy:read",
        )
        db.store_oauth_token_digest(
            token_digest=hash_token(raw_token, key=db.hmac_key),
            client_id="c1",
            scopes="agy:read",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        db.create_pairing_session(
            session_id="p1",
            code_digest=hash_token(raw_code, key=db.hmac_key),
            expires_at="2099-01-01T00:00:00+00:00",
        )

    with StateDB(db_path) as db2:
        tel = db2.get_runner_telemetry()
        assert tel.queued_count == 1
        assert "j-run-1" in tel.active_job_ids
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{db_path}{suffix}")
            if p.exists():
                assert stat.S_IMODE(os.lstat(p).st_mode) == 0o600

    raw_bytes = db_path.read_bytes()
    assert b"plaintext-secret-token-xyz" not in raw_bytes
    assert b"plaintext-pair-code-xyz" not in raw_bytes


def test_state_db_rejects_fifo_and_symlink_parent(tmp_path: Path) -> None:
    import os

    fifo_path = tmp_path / "fifo.db"
    os.mkfifo(fifo_path)
    with pytest.raises(PermissionError):
        StateDB(fifo_path)

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(PermissionError):
        StateDB(sym_dir / "state.db")


def test_state_db_explicit_hmac_key_validation(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        hash_token("tok", key=b"")
    with pytest.raises(ValueError):
        StateDB(tmp_path / "bad.db", hmac_key=b"")
    db = StateDB(tmp_path / "explicit.db", hmac_key=b"0" * 32)
    assert db.hmac_key == b"0" * 32
    db.close()


def test_state_db_multithreaded_rlock_and_post_reopen_wal_hardening(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    db_path = tmp_path / "mt" / "state.db"
    with StateDB(db_path) as db:

        def _worker(idx: int) -> bool:
            jid = f"mt-job-{idx}"
            db.create_job(
                JobRecord(
                    job_id=jid,
                    conversation_uuid=f"conv-{idx}",
                    title=f"Thread {idx}",
                    pathway="low",
                    status=JobStatus.RUNNING,
                )
            )
            db.enqueue_turn(turn_id=f"turn-{idx}", job_id=jid, message="hi", pathway="low")
            rec = db.get_job(jid)
            assert rec is not None and rec.job_id == jid
            db.upsert_oauth_client(
                client_id=f"cli-{idx}",
                client_name="Test",
                redirect_uris="[]",
                scopes="agy:read",
            )
            tok_dig = hash_token(f"tok-{idx}", key=db.hmac_key)
            db.store_oauth_token_digest(
                token_digest=tok_dig,
                client_id=f"cli-{idx}",
                scopes="agy:read",
                expires_at="2099-01-01T00:00:00+00:00",
            )
            _ = db.get_runner_telemetry()
            assert any(r["turn_id"] == f"turn-{idx}" for r in db.list_queued_turns())
            assert db.update_job_title(jid, f"Updated {idx}") is True
            found_active = db.find_active_or_queued_job_for_conversation(f"conv-{idx}")
            assert found_active is not None and found_active.job_id == jid
            assert db.find_active_or_queued_job_for_conversation("no-such-conv") is None
            assert db.dequeue_turn(f"turn-{idx}") is True
            assert db.revoke_oauth_token_digest(tok_dig) is True
            assert db.update_job_status(jid, JobStatus.COMPLETED) is True
            return db.delete_job(jid)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_worker, range(24)))
        assert all(results)

    # Reopen after clean close (which unlinked -wal/-shm) under umask 0o022, perform write,
    # and assert lazily recreated -wal/-shm sidecars are hardened to 0o600.
    old_umask = os.umask(0o022)
    try:
        db_reopen = StateDB(db_path)
        try:
            db_reopen.create_job(
                JobRecord(
                    job_id="post-reopen-job",
                    conversation_uuid="conv-reopen",
                    title="Reopen Write",
                    pathway="low",
                    status=JobStatus.QUEUED,
                )
            )
            wal_path = Path(f"{db_path}-wal")
            assert wal_path.exists()
            assert stat.S_IMODE(os.lstat(wal_path).st_mode) == 0o600
        finally:
            db_reopen.close()
    finally:
        os.umask(old_umask)

    # Pre-planted symlinked and FIFO -wal sidecars fail closed with PermissionError
    wal_sym = Path(f"{db_path}-wal")
    wal_sym.unlink(missing_ok=True)
    target = tmp_path / "outside_wal.txt"
    target.write_text("x", encoding="utf-8")
    wal_sym.symlink_to(target)
    with pytest.raises(PermissionError, match="symlinked WAL sidecar"):
        StateDB(db_path)

    wal_sym.unlink()
    os.mkfifo(wal_sym)
    with pytest.raises(PermissionError, match="non-regular WAL sidecar"):
        StateDB(db_path)
