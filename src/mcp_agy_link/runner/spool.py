"""0600 O_NOFOLLOW NDJSON job spool reader and writer."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import stat
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any

from mcp_agy_link.logging_utils import get_logger

_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_MAX_SPOOL_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_SPOOL_BYTES = 128 * 1024 * 1024
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
logger = get_logger(__name__)


def _require_posix_flags() -> tuple[int, int, int]:
    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    o_directory = getattr(os, "O_DIRECTORY", None)
    o_nonblock = getattr(os, "O_NONBLOCK", None)
    if o_nofollow is None or o_directory is None or o_nonblock is None:
        raise RuntimeError(
            "POSIX O_NOFOLLOW, O_DIRECTORY, and O_NONBLOCK are required for spool safety."
        )
    return int(o_nofollow), int(o_directory), int(o_nonblock)


def validate_job_id(job_id: str) -> str:
    """Validate *job_id* strictly against path traversal characters."""
    if not _SAFE_JOB_ID_RE.fullmatch(job_id):
        raise ValueError(f"Unsafe job_id: {job_id!r}")
    return job_id


def _open_dir_nofollow(
    path: Path,
    *,
    dir_fd: int | None = None,
    name: str | None = None,
    create: bool = False,
    label: str = "path",
) -> int:
    o_nofollow, o_directory, _ = _require_posix_flags()
    if create:
        if dir_fd is not None and name is not None:
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, mode=0o700, dir_fd=dir_fd)
        else:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)

    target: str | Path = name if (dir_fd is not None and name is not None) else path
    flags = os.O_RDONLY | o_directory | o_nofollow | _O_CLOEXEC
    try:
        fd = os.open(target, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PermissionError(f"Refusing symlinked or non-directory {label}: {path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Refusing non-directory {label}: {path}")
        if st.st_uid != os.geteuid():
            raise PermissionError(
                f"{label} owned by uid={st.st_uid}, expected {os.geteuid()}: {path}"
            )
        os.fchmod(fd, 0o700)
    except Exception:
        os.close(fd)
        raise
    return fd


def ensure_spool_dir(state_dir: Path) -> Path:
    """Ensure ``<state_dir>/jobs`` exists as a non-symlink ``0o700`` directory owned by EUID."""
    state_fd = _open_dir_nofollow(state_dir, create=True, label="state_dir")
    try:
        jobs_dir = state_dir / "jobs"
        jobs_fd = _open_dir_nofollow(
            jobs_dir, dir_fd=state_fd, name="jobs", create=True, label="spool dir"
        )
        os.close(jobs_fd)
        return jobs_dir
    finally:
        os.close(state_fd)


def spool_path(state_dir: Path, job_id: str) -> Path:
    """Return the validated spool file path for *job_id*."""
    validate_job_id(job_id)
    return ensure_spool_dir(state_dir) / f"{job_id}.ndjson"


def _acquire_quota_lock(jobs_fd: int, jobs_dir: Path) -> int:
    o_nofollow, _, o_nonblock = _require_posix_flags()
    lock_fd = os.open(
        ".quota.lock",
        os.O_CREAT | os.O_RDWR | o_nofollow | _O_CLOEXEC | o_nonblock,
        0o600,
        dir_fd=jobs_fd,
    )
    try:
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Refusing non-regular quota lock: {jobs_dir / '.quota.lock'}")
        if st.st_uid != os.geteuid():
            raise PermissionError(f"Quota lock owned by uid={st.st_uid}, expected {os.geteuid()}")
        if st.st_nlink != 1:
            raise PermissionError(f"Refusing hardlinked quota lock: {jobs_dir / '.quota.lock'}")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        return lock_fd
    except Exception:
        os.close(lock_fd)
        raise


def _release_quota_lock(lock_fd: int) -> None:
    try:
        with contextlib.suppress(OSError):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


def _enforce_total_spool_quota(
    jobs_fd: int,
    jobs_dir: Path,
    *,
    exclude_name: str,
    incoming_bytes: int,
    max_total_bytes: int,
    active_job_ids: AbstractSet[str] | None = None,
) -> None:
    entries: list[tuple[float, int, str]] = []
    total = 0
    for name in os.listdir(jobs_fd):
        if not name.endswith(".ndjson") or name.startswith(".tmp-"):
            continue
        try:
            st = os.lstat(name, dir_fd=jobs_fd)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        total += st.st_size
        job_stem = name[:-7]
        if name != exclude_name and (active_job_ids is None or job_stem not in active_job_ids):
            entries.append((st.st_mtime, st.st_size, name))

    if total + incoming_bytes <= max_total_bytes:
        return

    o_nofollow, _, o_nonblock = _require_posix_flags()
    entries.sort(key=lambda item: item[0])
    for _mtime, size, name in entries:
        if total + incoming_bytes <= max_total_bytes:
            break
        try:
            probe_fd = os.open(
                name, os.O_RDONLY | o_nofollow | _O_CLOEXEC | o_nonblock, dir_fd=jobs_fd
            )
        except OSError:
            continue
        try:
            try:
                fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                continue
            try:
                os.unlink(name, dir_fd=jobs_fd)
                total -= size
            except OSError:
                continue
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(probe_fd, fcntl.LOCK_UN)
        finally:
            os.close(probe_fd)

    if total + incoming_bytes > max_total_bytes:
        raise ValueError(f"Total spool directory {jobs_dir} exceeds {max_total_bytes} byte cap.")


def append_spool_event(
    state_dir: Path,
    job_id: str,
    event: Mapping[str, Any],
    *,
    max_bytes: int = _MAX_SPOOL_BYTES,
    max_total_bytes: int = _MAX_TOTAL_SPOOL_BYTES,
    active_job_ids: AbstractSet[str] | None = None,
) -> Path:
    """Append a JSON line to ``jobs/<job_id>.ndjson`` with ``O_NOFOLLOW`` and ``0o600`` mode."""
    validate_job_id(job_id)
    o_nofollow, _, o_nonblock = _require_posix_flags()
    line = (json.dumps(dict(event), ensure_ascii=True) + "\n").encode("utf-8")
    filename = f"{job_id}.ndjson"
    jobs_dir = state_dir / "jobs"

    state_fd = _open_dir_nofollow(state_dir, create=True)
    try:
        jobs_fd = _open_dir_nofollow(jobs_dir, dir_fd=state_fd, name="jobs", create=True)
        try:
            quota_fd = _acquire_quota_lock(jobs_fd, jobs_dir)
            try:
                flags = (
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND | o_nofollow | _O_CLOEXEC | o_nonblock
                )
                fd = os.open(filename, flags, 0o600, dir_fd=jobs_fd)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    try:
                        st = os.fstat(fd)
                        if not stat.S_ISREG(st.st_mode):
                            raise OSError(
                                errno.EINVAL,
                                f"Spool path is not a regular file: {jobs_dir / filename}",
                            )
                        if st.st_uid != os.geteuid():
                            raise PermissionError(
                                f"Spool file owned by uid={st.st_uid}, expected {os.geteuid()}"
                            )
                        if st.st_nlink != 1:
                            raise PermissionError(
                                f"Refusing hardlinked spool file (nlink={st.st_nlink}): "
                                f"{jobs_dir / filename}"
                            )
                        os.fchmod(fd, 0o600)
                        if st.st_size + len(line) > max_bytes:
                            raise ValueError(f"Job spool exceeds {max_bytes} byte cap: {job_id}")
                        _enforce_total_spool_quota(
                            jobs_fd,
                            jobs_dir,
                            exclude_name=filename,
                            incoming_bytes=len(line),
                            max_total_bytes=max_total_bytes,
                            active_job_ids=active_job_ids,
                        )
                        view = memoryview(line)
                        written = 0
                        while written < len(line):
                            n = os.write(fd, view[written:])
                            if n <= 0:
                                raise OSError(errno.EIO, "Short write on spool file")
                            written += n
                    finally:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
            finally:
                _release_quota_lock(quota_fd)
        finally:
            os.close(jobs_fd)
    finally:
        os.close(state_fd)
    return jobs_dir / filename


def rewrite_job_spool(
    state_dir: Path,
    job_id: str,
    *,
    safe_response: str,
    completed_event: Mapping[str, Any],
    max_bytes: int = _MAX_SPOOL_BYTES,
    max_total_bytes: int = _MAX_TOTAL_SPOOL_BYTES,
    active_job_ids: AbstractSet[str] | None = None,
) -> Path:
    """Atomically rewrite ``jobs/<job_id>.ndjson`` from final redacted response + metadata."""
    validate_job_id(job_id)
    o_nofollow, _, o_nonblock = _require_posix_flags()
    existing = read_spool_events(state_dir, job_id, max_bytes=max_bytes)
    meta_events = [ev for ev in existing if ev.get("type") not in ("chunk", "completed")]
    comp_line = (json.dumps(dict(completed_event), ensure_ascii=True) + "\n").encode("utf-8")
    meta_lines = [
        (json.dumps(dict(ev), ensure_ascii=True) + "\n").encode("utf-8") for ev in meta_events
    ]
    overhead = sum(len(x) for x in meta_lines) + len(comp_line)
    payload_parts = list(meta_lines)
    if safe_response:
        budget = max(0, max_bytes - overhead - 64)
        text_val = safe_response
        chunk_line = (
            json.dumps({"type": "chunk", "text": text_val}, ensure_ascii=True) + "\n"
        ).encode("utf-8")
        if len(chunk_line) > budget and budget > 0:
            text_val = text_val[: max(0, budget // 2)]
            chunk_line = (
                json.dumps({"type": "chunk", "text": text_val}, ensure_ascii=True) + "\n"
            ).encode("utf-8")
        if len(chunk_line) + overhead <= max_bytes:
            payload_parts.append(chunk_line)
    payload_parts.append(comp_line)
    full_bytes = b"".join(payload_parts)
    if len(full_bytes) > max_bytes:
        raise ValueError(f"Rewritten job spool exceeds {max_bytes} byte cap: {job_id}")

    filename = f"{job_id}.ndjson"
    tmp_name = f".tmp-{job_id}-{os.getpid()}.ndjson"
    jobs_dir = state_dir / "jobs"

    state_fd = _open_dir_nofollow(state_dir, create=True)
    try:
        jobs_fd = _open_dir_nofollow(jobs_dir, dir_fd=state_fd, name="jobs", create=True)
        try:
            quota_fd = _acquire_quota_lock(jobs_fd, jobs_dir)
            try:
                _enforce_total_spool_quota(
                    jobs_fd,
                    jobs_dir,
                    exclude_name=filename,
                    incoming_bytes=len(full_bytes),
                    max_total_bytes=max_total_bytes,
                    active_job_ids=active_job_ids,
                )
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp_name, dir_fd=jobs_fd)
                tmp_flags = (
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | _O_CLOEXEC | o_nonblock
                )
                tmp_fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=jobs_fd)
                try:
                    os.fchmod(tmp_fd, 0o600)
                    view = memoryview(full_bytes)
                    written = 0
                    while written < len(full_bytes):
                        n = os.write(tmp_fd, view[written:])
                        if n <= 0:
                            raise OSError(errno.EIO, "Short write on temp spool file")
                        written += n
                    os.fsync(tmp_fd)
                except Exception:
                    os.close(tmp_fd)
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_name, dir_fd=jobs_fd)
                    raise
                os.close(tmp_fd)
                os.replace(tmp_name, filename, src_dir_fd=jobs_fd, dst_dir_fd=jobs_fd)
            finally:
                _release_quota_lock(quota_fd)
        finally:
            os.close(jobs_fd)
    finally:
        os.close(state_fd)
    return jobs_dir / filename


def read_spool_events(
    state_dir: Path,
    job_id: str,
    *,
    max_bytes: int = _MAX_SPOOL_BYTES,
) -> list[dict[str, Any]]:
    """Read all valid JSON objects from ``jobs/<job_id>.ndjson`` safely."""
    validate_job_id(job_id)
    o_nofollow, _, o_nonblock = _require_posix_flags()
    filename = f"{job_id}.ndjson"
    jobs_dir = state_dir / "jobs"

    try:
        state_fd = _open_dir_nofollow(state_dir, create=False)
    except FileNotFoundError:
        return []
    try:
        try:
            jobs_fd = _open_dir_nofollow(jobs_dir, dir_fd=state_fd, name="jobs", create=False)
        except FileNotFoundError:
            return []
        try:
            flags = os.O_RDONLY | o_nofollow | _O_CLOEXEC | o_nonblock
            try:
                fd = os.open(filename, flags, dir_fd=jobs_fd)
            except FileNotFoundError:
                return []
            fd_owned = True
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"Spool file is not regular: {jobs_dir / filename}")
                if st.st_uid != os.geteuid():
                    raise PermissionError(
                        f"Spool file owned by uid={st.st_uid}, expected {os.geteuid()}"
                    )
                if st.st_nlink != 1:
                    raise PermissionError(
                        f"Refusing hardlinked spool file (nlink={st.st_nlink}): "
                        f"{jobs_dir / filename}"
                    )
                fd_owned = False
                with os.fdopen(fd, "rb") as handle:
                    raw = handle.read(max_bytes + 1)
            finally:
                if fd_owned:
                    os.close(fd)
        finally:
            os.close(jobs_fd)
    finally:
        os.close(state_fd)

    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
    events: list[dict[str, Any]] = []
    for raw_line in raw.split(b"\n"):
        text = raw_line.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            logger.warning("spool.corrupt_line job_id=%s err=%s", job_id, exc)
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events
