"""Unit tests for UID/inode split-brain guard and BSD flock PresenceLock."""

from __future__ import annotations

import fcntl
import os
from pathlib import Path

import pytest

from mcp_agy_link.agy.locks import (
    ConversationBusyError,
    PresenceLock,
    UidSplitBrainError,
    verify_uid_and_db_inode,
)


def test_verify_uid_and_db_inode_passes(tmp_path: Path) -> None:
    db = tmp_path / "conversation_summaries.db"
    db.write_text("db", encoding="utf-8")
    st = db.stat()
    verify_uid_and_db_inode(
        db,
        euid=st.st_uid,
        daemon_owner_uid=st.st_uid,
        expected_ino=st.st_ino,
    )


def test_verify_uid_and_db_inode_failures(tmp_path: Path) -> None:
    db = tmp_path / "conversation_summaries.db"
    with pytest.raises(UidSplitBrainError, match="Cannot stat"):
        verify_uid_and_db_inode(db)

    db.write_text("db", encoding="utf-8")
    st = db.stat()

    with pytest.raises(UidSplitBrainError, match="Refusing to run as root"):
        verify_uid_and_db_inode(db, euid=0, daemon_owner_uid=1000)

    with pytest.raises(UidSplitBrainError, match="expected euid"):
        verify_uid_and_db_inode(db, euid=st.st_uid + 1)

    with pytest.raises(UidSplitBrainError, match="expected daemon_owner_uid"):
        verify_uid_and_db_inode(db, euid=st.st_uid, daemon_owner_uid=st.st_uid + 1)

    with pytest.raises(UidSplitBrainError, match="expected_ino"):
        verify_uid_and_db_inode(db, euid=st.st_uid, expected_ino=st.st_ino + 1)


def test_presence_lock_acquire_contention_and_release(tmp_path: Path) -> None:
    presence_dir = tmp_path / "presence"
    uuid = "123e4567-e89b-12d3-a456-426614174000"

    with PresenceLock.acquire(presence_dir, uuid) as lock:
        assert (lock.path.stat().st_mode & 0o777) == 0o600
        assert (fcntl.fcntl(lock.fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC) != 0

        with pytest.raises(ConversationBusyError, match="already locked"):
            PresenceLock.acquire(presence_dir, uuid)

    with pytest.raises(ValueError, match="released"):
        _ = lock.fd

    # Re-acquiring after release succeeds
    lock2 = PresenceLock.acquire(presence_dir, uuid)
    lock2.release()
    assert not os.path.exists("/proc/self/fd/999999")


@pytest.mark.parametrize("bad_uuid", ["", "../escape", "a/b", ".hidden", "bad space"])
def test_presence_lock_rejects_unsafe_uuid(tmp_path: Path, bad_uuid: str) -> None:
    with pytest.raises(ValueError, match="Unsafe session_uuid"):
        PresenceLock.acquire(tmp_path, bad_uuid)
