"""UID/inode split-brain guards and non-blocking BSD flock presence locks."""

from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
from pathlib import Path
from types import TracebackType

_SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class UidSplitBrainError(RuntimeError):
    """Raised when EUID, daemon owner UID, or DB inode indicates split-brain."""


class ConversationBusyError(RuntimeError):
    """Raised when an exclusive presence lock for a conversation is already held."""


def verify_uid_and_db_inode(
    cli_db_path: Path,
    *,
    euid: int | None = None,
    daemon_owner_uid: int | None = None,
    expected_ino: int | None = None,
    allow_root: bool = False,
) -> None:
    """Fail closed on root execution, root/non-root split-brain, DB UID mismatch, or inode drift."""
    active_euid = os.geteuid() if euid is None else euid
    if active_euid == 0 and not allow_root:
        raise UidSplitBrainError(f"Refusing to run as root (euid=0) against CLI DB {cli_db_path}")

    try:
        st = os.lstat(cli_db_path)
    except OSError as exc:
        raise UidSplitBrainError(f"Cannot stat CLI DB {cli_db_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise UidSplitBrainError(f"CLI DB {cli_db_path} must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise UidSplitBrainError(f"CLI DB {cli_db_path} must be a regular file")

    if st.st_uid != active_euid:
        raise UidSplitBrainError(
            f"CLI DB {cli_db_path} owned by uid={st.st_uid}, expected euid={active_euid}"
        )
    if daemon_owner_uid is not None and st.st_uid != daemon_owner_uid:
        raise UidSplitBrainError(
            f"CLI DB {cli_db_path} owned by uid={st.st_uid}, "
            f"expected daemon_owner_uid={daemon_owner_uid}"
        )
    if expected_ino is not None and st.st_ino != expected_ino:
        raise UidSplitBrainError(
            f"CLI DB {cli_db_path} inode={st.st_ino} does not match expected_ino={expected_ino}"
        )


class PresenceLock:
    """Non-blocking exclusive BSD flock on <presence_dir>/<session_uuid>.lock."""

    def __init__(self, path: Path, fd: int) -> None:
        self.path = path
        self._fd: int | None = fd

    @property
    def fd(self) -> int:
        """Return the underlying open file descriptor."""
        if self._fd is None:
            raise ValueError("PresenceLock has been released")
        return self._fd

    @classmethod
    def acquire(cls, presence_dir: Path, session_uuid: str) -> PresenceLock:
        """Acquire an exclusive non-blocking presence lock for session_uuid."""
        if not _SAFE_SESSION_RE.fullmatch(session_uuid):
            raise ValueError(f"Unsafe session_uuid for presence lock: {session_uuid!r}")
        if presence_dir.is_symlink():
            raise OSError(errno.ELOOP, f"Refusing symlinked presence_dir: {presence_dir}")

        presence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dir_st = os.lstat(presence_dir)
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            raise OSError(errno.ELOOP, f"Invalid presence_dir: {presence_dir}")
        os.chmod(presence_dir, 0o700)

        lock_path = presence_dir / f"{session_uuid}.lock"
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(lock_path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, f"Presence lock is not a regular file: {lock_path}")
            os.fchmod(fd, 0o600)
            cloexec = fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
            if not cloexec:
                fcntl.fcntl(fd, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                raise ConversationBusyError(
                    f"Conversation {session_uuid} is already locked: {lock_path}"
                ) from exc
            raise
        return cls(lock_path, fd)

    def release(self) -> None:
        """Release the flock and close the file descriptor."""
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None

    def __enter__(self) -> PresenceLock:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.release()
