"""0600 O_NOFOLLOW NDJSON job spool reader and writer."""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_MAX_SPOOL_BYTES = 16 * 1024 * 1024
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def validate_job_id(job_id: str) -> str:
    """Validate *job_id* strictly against path traversal characters."""
    if not _SAFE_JOB_ID_RE.fullmatch(job_id):
        raise ValueError(f"Unsafe job_id: {job_id!r}")
    return job_id


def ensure_spool_dir(state_dir: Path) -> Path:
    """Ensure ``<state_dir>/jobs`` exists as a non-symlink ``0o700`` directory owned by EUID."""
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    st_state = os.lstat(state_dir)
    if stat.S_ISLNK(st_state.st_mode) or not stat.S_ISDIR(st_state.st_mode):
        raise PermissionError(f"Refusing symlinked or non-directory state_dir: {state_dir}")
    if st_state.st_uid != os.geteuid():
        raise PermissionError(f"state_dir owned by uid={st_state.st_uid}, expected {os.geteuid()}")
    os.chmod(state_dir, 0o700)

    jobs_dir = state_dir / "jobs"
    try:
        st_jobs = os.lstat(jobs_dir)
    except FileNotFoundError:
        jobs_dir.mkdir(mode=0o700, exist_ok=True)
        st_jobs = os.lstat(jobs_dir)
    if stat.S_ISLNK(st_jobs.st_mode) or not stat.S_ISDIR(st_jobs.st_mode):
        raise PermissionError(f"Refusing symlinked or non-directory spool dir: {jobs_dir}")
    if st_jobs.st_uid != os.geteuid():
        raise PermissionError(f"spool dir owned by uid={st_jobs.st_uid}, expected {os.geteuid()}")
    os.chmod(jobs_dir, 0o700)
    return jobs_dir


def spool_path(state_dir: Path, job_id: str) -> Path:
    """Return the validated spool file path for *job_id*."""
    validate_job_id(job_id)
    return ensure_spool_dir(state_dir) / f"{job_id}.ndjson"


def append_spool_event(
    state_dir: Path,
    job_id: str,
    event: Mapping[str, Any],
    *,
    max_bytes: int = _MAX_SPOOL_BYTES,
) -> Path:
    """Append a JSON line to ``jobs/<job_id>.ndjson`` with ``O_NOFOLLOW`` and ``0o600`` mode."""
    target = spool_path(state_dir, job_id)
    line = (json.dumps(dict(event), ensure_ascii=False) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    fd = os.open(target, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Spool path is not a regular file: {target}")
        os.fchmod(fd, 0o600)
        if st.st_size + len(line) > max_bytes:
            raise ValueError(f"Job spool exceeds {max_bytes} byte cap: {job_id}")
        os.write(fd, line)
    finally:
        os.close(fd)
    return target


def read_spool_events(
    state_dir: Path,
    job_id: str,
    *,
    max_bytes: int = _MAX_SPOOL_BYTES,
) -> list[dict[str, Any]]:
    """Read all valid JSON objects from ``jobs/<job_id>.ndjson`` safely."""
    validate_job_id(job_id)
    target = state_dir / "jobs" / f"{job_id}.ndjson"
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    try:
        fd = os.open(target, flags)
    except FileNotFoundError:
        return []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Spool file is not regular: {target}")
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError:
        raise
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
    events: list[dict[str, Any]] = []
    for line in raw.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events
