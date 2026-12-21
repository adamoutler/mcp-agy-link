"""Unit tests for UID/inode split-brain guard and BSD flock PresenceLock."""

from __future__ import annotations

import errno
import fcntl
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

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

    with pytest.raises(UidSplitBrainError, match="Refusing to run as root"):
        verify_uid_and_db_inode(db, euid=0)

    fifo_db = tmp_path / "fifo.db"
    os.mkfifo(fifo_db)
    with pytest.raises(UidSplitBrainError, match="regular file"):
        verify_uid_and_db_inode(fifo_db)

    with pytest.raises(UidSplitBrainError, match="expected euid"):
        verify_uid_and_db_inode(db, euid=st.st_uid + 1)

    with pytest.raises(UidSplitBrainError, match="expected daemon_owner_uid"):
        verify_uid_and_db_inode(db, euid=st.st_uid, daemon_owner_uid=st.st_uid + 1)

    with pytest.raises(UidSplitBrainError, match="expected_ino"):
        verify_uid_and_db_inode(db, euid=st.st_uid, expected_ino=st.st_ino + 1)

    symlink_db = tmp_path / "symlink.db"
    symlink_db.symlink_to(db)
    with pytest.raises(UidSplitBrainError, match="symlink"):
        verify_uid_and_db_inode(symlink_db)


def test_presence_lock_acquire_contention_and_release(tmp_path: Path) -> None:
    presence_dir = tmp_path / "presence"
    uuid = "123e4567-e89b-12d3-a456-426614174000"

    with PresenceLock.acquire(presence_dir, uuid) as lock:
        assert (presence_dir.stat().st_mode & 0o777) == 0o700
        assert (lock.path.stat().st_mode & 0o777) == 0o600
        assert (fcntl.fcntl(lock.fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC) != 0

        # Same-process second FD flock contention raises ConversationBusyError
        with pytest.raises(ConversationBusyError, match="already locked"):
            PresenceLock.acquire(presence_dir, uuid)

        # Second-process flock contention must raise ConversationBusyError
        src_dir = str(Path(__file__).resolve().parents[2] / "src")
        child_contention = (
            "import sys; "
            "from pathlib import Path; "
            "from mcp_agy_link.agy.locks import ConversationBusyError, PresenceLock; "
            "PresenceLock.acquire(Path(sys.argv[1]), sys.argv[2])"
        )
        proc_busy = subprocess.run(
            [sys.executable, "-c", child_contention, str(presence_dir), uuid],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": src_dir},
            check=False,
        )
        assert proc_busy.returncode != 0
        assert "ConversationBusyError" in proc_busy.stderr

        # Spawned subprocess must NOT inherit the PresenceLock FD (FD_CLOEXEC)
        child_fd_check = (
            "import os, sys; "
            "fd = int(sys.argv[1]); "
            "print('INHERITED' if os.path.exists(f'/proc/self/fd/{fd}') else 'CLOSED')"
        )
        proc_fd = subprocess.run(
            [sys.executable, "-c", child_fd_check, str(lock.fd)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc_fd.stdout.strip() == "CLOSED"

    with pytest.raises(ValueError, match="released"):
        _ = lock.fd

    # Re-acquiring after release succeeds, and duplicate release() is a safe no-op
    lock2 = PresenceLock.acquire(presence_dir, uuid)
    lock2.release()
    lock2.release()

    # Non-EAGAIN flock error re-raises cleanly and closes FD; missing FD_CLOEXEC sets F_SETFD
    uuid_err = "123e4567-e89b-12d3-a456-426614174099"
    with (
        patch("mcp_agy_link.agy.locks.fcntl.fcntl", return_value=0),
        patch("mcp_agy_link.agy.locks.fcntl.flock", side_effect=OSError(errno.ENOLCK, "no locks")),
        pytest.raises(OSError, match="no locks"),
    ):
        PresenceLock.acquire(presence_dir, uuid_err)


def test_presence_lock_rejects_symlink(tmp_path: Path) -> None:
    presence_dir = tmp_path / "presence"
    presence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = tmp_path / "real_target.txt"
    target.write_text("x", encoding="utf-8")
    uuid = "123e4567-e89b-12d3-a456-426614174001"
    (presence_dir / f"{uuid}.lock").symlink_to(target)

    with pytest.raises(OSError) as exc_info:
        PresenceLock.acquire(presence_dir, uuid)
    assert exc_info.value.errno == errno.ELOOP

    # Symlinked presence_dir and pre-planted FIFO .lock must also fail closed
    sym_dir = tmp_path / "sym_presence"
    sym_dir.symlink_to(presence_dir)
    with pytest.raises(OSError) as sym_dir_exc:
        PresenceLock.acquire(sym_dir, "123e4567-e89b-12d3-a456-426614174002")
    assert sym_dir_exc.value.errno == errno.ELOOP

    fifo_uuid = "123e4567-e89b-12d3-a456-426614174003"
    os.mkfifo(presence_dir / f"{fifo_uuid}.lock")
    with pytest.raises(OSError) as fifo_exc:
        PresenceLock.acquire(presence_dir, fifo_uuid)
    assert fifo_exc.value.errno == errno.EINVAL


@pytest.mark.parametrize("bad_uuid", ["", "../escape", "a/b", ".hidden", "bad space"])
def test_presence_lock_rejects_unsafe_uuid(tmp_path: Path, bad_uuid: str) -> None:
    with pytest.raises(ValueError, match="Unsafe session_uuid"):
        PresenceLock.acquire(tmp_path, bad_uuid)
