"""UID/inode split-brain guards and non-blocking BSD flock presence locks."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import re
import stat
from pathlib import Path
from types import TracebackType

from mcp_agy_link.agy.sandbox import _ensure_secure_dir_nofollow

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _has_symlink_ancestor(path: Path) -> bool:
    """Return True if *path* contains ``..``/NUL or any existing ancestor up to ``/`` is a symlink.

    Rejects ``..`` segments before walking top-down from ``/`` so interior patterns like
    ``/safe/missing/../sym_dir/sub`` fail closed instead of bypassing ``ENOENT`` ancestor checks.
    """
    raw_str = str(path)
    if "\x00" in raw_str or ".." in path.parts:
        return True
    anchored = path if path.is_absolute() else Path(os.getcwd()) / path
    if ".." in anchored.parts or not anchored.parts or anchored.parts[0] != "/":
        return True

    cur = Path("/")
    parts = anchored.parts[1:]
    last_idx = len(parts) - 1
    for idx, seg in enumerate(parts):
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
        if idx < last_idx and not stat.S_ISDIR(st.st_mode):
            return True
    return False


def _verify_trusted_ancestor_chain(
    dir_path: Path,
    *,
    expected_uid: int | None = None,
    require_strict_leaf: bool = True,
) -> None:
    """Verify every existing ancestor from ``/`` to *dir_path* is non-symlink, owned, and sealed.

    Raises ``FileNotFoundError`` when *dir_path* (or an intermediate child below verified roots)
    does not exist yet, and ``OSError`` when any ancestor or leaf is a symlink, owned by an
    unexpected UID, or group/world-writable without sticky-bit protection.
    """
    if _has_symlink_ancestor(dir_path):
        raise OSError(errno.ELOOP, f"Refusing symlinked or '..' path: {dir_path}")
    uid = os.geteuid() if expected_uid is None else expected_uid
    egid = os.getegid()
    anchored = dir_path if dir_path.is_absolute() else Path(os.getcwd()) / dir_path

    cur = Path("/")
    parts = anchored.parts[1:]
    last_idx = len(parts) - 1

    for idx, seg in enumerate(parts):
        cur = cur / seg
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise OSError(errno.ELOOP, f"Refusing symlinked or non-directory ancestor: {cur}")
        is_leaf = idx == last_idx
        if is_leaf and require_strict_leaf:
            if st.st_uid != uid:
                raise OSError(
                    errno.EACCES,
                    f"Directory {cur} owned by uid={st.st_uid}, expected {uid}",
                )
            if (st.st_mode & 0o022) != 0:
                raise OSError(
                    errno.EACCES,
                    f"Directory {cur} is group- or world-writable",
                )
        else:
            if st.st_uid not in (0, uid):
                raise OSError(
                    errno.EACCES,
                    f"Ancestor {cur} owned by uid={st.st_uid}, expected 0 or {uid}",
                )
            sticky = bool(st.st_mode & stat.S_ISVTX)
            if (st.st_mode & 0o002) != 0 and not sticky:
                raise OSError(errno.EACCES, f"Ancestor {cur} is world-writable without sticky bit")
            own_group = st.st_uid == uid and st.st_gid == egid
            if (st.st_mode & 0o020) != 0 and not sticky and not own_group:
                raise OSError(errno.EACCES, f"Ancestor {cur} is group-writable by foreign group")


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
    expected_dev: int | None = None,
    allow_root: bool = False,
) -> None:
    """Fail closed on root execution, root/non-root split-brain, DB UID mismatch, or inode drift."""
    active_euid = os.geteuid() if euid is None else euid
    if active_euid == 0 and not allow_root:
        raise UidSplitBrainError(f"Refusing to run as root (euid=0) against CLI DB {cli_db_path}")

    if _has_symlink_ancestor(cli_db_path.parent):
        raise UidSplitBrainError(f"CLI DB {cli_db_path} has symlinked or '..' ancestor")

    try:
        st = os.lstat(cli_db_path)
    except OSError as exc:
        raise UidSplitBrainError(f"Cannot stat CLI DB {cli_db_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise UidSplitBrainError(f"CLI DB {cli_db_path} must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise UidSplitBrainError(f"CLI DB {cli_db_path} must be a regular file")
    if (st.st_mode & 0o022) != 0:
        raise UidSplitBrainError(f"CLI DB {cli_db_path} must not be group/world-writable")
    if st.st_nlink != 1:
        raise UidSplitBrainError(f"CLI DB {cli_db_path} must not be hardlinked")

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
    if expected_dev is not None and st.st_dev != expected_dev:
        raise UidSplitBrainError(
            f"CLI DB {cli_db_path} dev={st.st_dev} does not match expected_dev={expected_dev}"
        )
    for sidecar in ("-wal", "-shm", "-journal"):
        sc_path = Path(f"{cli_db_path}{sidecar}")
        try:
            sc_st = os.lstat(sc_path)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(sc_st.st_mode) or not stat.S_ISREG(sc_st.st_mode):
            raise UidSplitBrainError(f"CLI DB sidecar {sc_path} must be a regular non-symlink")
        if sc_st.st_uid != active_euid:
            raise UidSplitBrainError(
                f"CLI DB sidecar {sc_path} owned by uid={sc_st.st_uid}, expected euid={active_euid}"
            )
        if (sc_st.st_mode & 0o022) != 0:
            raise UidSplitBrainError(f"CLI DB sidecar {sc_path} must not be group/world-writable")
        if sc_st.st_nlink != 1:
            raise UidSplitBrainError(f"CLI DB sidecar {sc_path} must not be hardlinked")


class PresenceLock:
    """Non-blocking exclusive BSD flock on <presence_dir>/<session_uuid>.lock."""

    def __init__(self, path: Path, fd: int) -> None:
        self.path = path
        self._fd: int | None = fd
        self._quarantined: bool = False

    def mark_quarantined(self) -> None:
        """Mark this lock as bound to a quarantined child so GC will not release its flock."""
        self._quarantined = True

    @property
    def fd(self) -> int:
        """Return the underlying open file descriptor."""
        if self._fd is None:
            raise ValueError("PresenceLock has been released")
        return self._fd

    @classmethod
    def acquire(cls, presence_dir: Path, session_uuid: str) -> PresenceLock:
        """Acquire an exclusive non-blocking presence lock for canonical lowercase UUID."""
        if not isinstance(session_uuid, str) or not _UUID_RE.fullmatch(session_uuid):
            raise ValueError(f"Unsafe session_uuid for presence lock: {session_uuid!r}")
        canonical_uuid = session_uuid.lower()
        if _has_symlink_ancestor(presence_dir):
            raise OSError(errno.ELOOP, f"Refusing symlinked presence_dir: {presence_dir}")

        abs_presence = (
            presence_dir if presence_dir.is_absolute() else Path(os.getcwd()) / presence_dir
        )
        euid = os.geteuid()
        try:
            pre_st = os.lstat(abs_presence)
        except FileNotFoundError:
            pre_st = None
        if pre_st is not None:
            if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISDIR(pre_st.st_mode):
                raise OSError(errno.ELOOP, f"Invalid presence_dir: {presence_dir}")
            if pre_st.st_uid != euid:
                raise OSError(
                    errno.EACCES,
                    f"presence_dir owned by uid={pre_st.st_uid}, expected {euid}",
                )
            if (pre_st.st_mode & 0o022) != 0:
                raise OSError(
                    errno.EACCES,
                    f"presence_dir is group- or world-writable: {presence_dir}",
                )

        if not _ensure_secure_dir_nofollow(abs_presence):
            raise OSError(
                errno.EACCES,
                f"Cannot securely prepare presence_dir without symlinks: {presence_dir}",
            )
        dir_fd = os.open(
            abs_presence,
            os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
        )
        try:
            dir_st = os.fstat(dir_fd)
            if not stat.S_ISDIR(dir_st.st_mode):
                raise OSError(errno.ELOOP, f"Invalid presence_dir: {presence_dir}")
            if dir_st.st_uid != euid:
                raise OSError(
                    errno.EACCES,
                    f"presence_dir owned by uid={dir_st.st_uid}, expected {euid}",
                )
            if (dir_st.st_mode & 0o022) != 0:
                raise OSError(
                    errno.EACCES,
                    f"presence_dir is group- or world-writable: {presence_dir}",
                )
            os.fchmod(dir_fd, 0o700)

            lock_name = f"{canonical_uuid}.lock"
            lock_path = abs_presence / lock_name
            flags = os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
            fd = os.open(lock_name, flags, 0o600, dir_fd=dir_fd)
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode):
                    raise OSError(errno.EINVAL, f"Presence lock is not a regular file: {lock_path}")
                if fst.st_uid != euid:
                    raise OSError(
                        errno.EACCES,
                        f"Presence lock owned by uid={fst.st_uid}, expected {euid}",
                    )
                if fst.st_nlink != 1:
                    raise OSError(
                        errno.ELOOP,
                        f"Refusing hardlinked presence lock (nlink={fst.st_nlink}): {lock_path}",
                    )
                os.fchmod(fd, 0o600)
                cloexec = fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
                if not cloexec:
                    fcntl.fcntl(fd, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                lst = os.lstat(lock_name, dir_fd=dir_fd)
                if (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
                    raise OSError(
                        errno.ESTALE,
                        f"Presence lock path swapped during acquire: {lock_path}",
                    )
            except OSError as exc:
                os.close(fd)
                if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                    raise ConversationBusyError(
                        f"Conversation {canonical_uuid} is already locked: {lock_path}"
                    ) from exc
                raise
            except BaseException:
                os.close(fd)
                raise
        finally:
            os.close(dir_fd)
        return cls(lock_path, fd)

    def release(self) -> None:
        """Release the flock and close the file descriptor."""
        self._quarantined = False
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                with contextlib.suppress(OSError):
                    os.close(self._fd)
                self._fd = None

    def __del__(self) -> None:
        if getattr(self, "_quarantined", False):
            return
        fd = getattr(self, "_fd", None)
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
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
