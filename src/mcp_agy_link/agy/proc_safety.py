"""Zero-SIGKILL, zero-killpg direct-child subprocess termination helpers."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import math
import os
import subprocess
import sys
from typing import Any

_QUARANTINED_PROCS: set[asyncio.subprocess.Process] = set()
_QUARANTINED_RESOURCES: dict[asyncio.subprocess.Process, tuple[Any, Any]] = {}
_PR_SET_DUMPABLE = 4


def _validate_nonneg_finite(value: float, name: str) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    return float(value)


def set_process_non_dumpable() -> bool:
    """Set ``prctl(PR_SET_DUMPABLE, 0)`` on Linux to shield ``/proc/<pid>/{environ,fd}``."""
    if sys.platform != "linux":
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        prctl_fn = libc.prctl
        prctl_fn.restype = ctypes.c_int
        return int(prctl_fn(_PR_SET_DUMPABLE, 0, 0, 0, 0)) == 0
    except (OSError, AttributeError):
        return False


def quarantine_turn_resources(
    proc: asyncio.subprocess.Process,
    *,
    lock: Any = None,
    overlay: Any = None,
) -> None:
    """Retain quarantined proc, PresenceLock, and OverlayContext until child exits."""
    if lock is not None:
        mark = getattr(lock, "mark_quarantined", None)
        if callable(mark):
            mark()
    _QUARANTINED_PROCS.add(proc)
    _QUARANTINED_RESOURCES[proc] = (lock, overlay)


def unquarantine_turn_resources(proc: asyncio.subprocess.Process) -> None:
    """Drop *proc* from quarantine once clean child exit is confirmed."""
    _QUARANTINED_PROCS.discard(proc)
    _QUARANTINED_RESOURCES.pop(proc, None)


def reap_quarantined_processes() -> int:
    """Drop references to quarantined processes that have exited; return remaining count."""
    exited = [p for p in _QUARANTINED_PROCS if p.returncode is not None]
    for p in exited:
        _QUARANTINED_PROCS.discard(p)
        lock, overlay = _QUARANTINED_RESOURCES.pop(p, (None, None))
        if lock is not None:
            with contextlib.suppress(Exception):
                lock.release()
        if overlay is not None:
            with contextlib.suppress(Exception):
                overlay.cleanup()
    return len(_QUARANTINED_PROCS)


class UnsafeProcessHandleError(RuntimeError):
    """Raised when a process handle fails strict real-instance or PID > 1 validation."""


def validate_live_child_pid(pid: object) -> int:
    """Require an exact Python ``int`` (never ``bool`` or ``MagicMock``) > 1 and != self/parent."""
    if type(pid) is not int or pid <= 1:
        raise UnsafeProcessHandleError(
            f"Refusing to signal unsafe PID {pid!r} (type={type(pid).__name__})"
        )
    if pid in (os.getpid(), os.getppid()):
        raise UnsafeProcessHandleError(f"Refusing to signal self/parent PID {pid}")
    return pid


def safe_terminate_sync(
    proc: subprocess.Popen[str] | subprocess.Popen[bytes],
    *,
    eof_wait_seconds: float = 1.0,
    term_wait_seconds: float = 3.0,
) -> bool:
    """Close stdin (EOF) then send direct-child SIGTERM via proc.terminate() if still alive.

    Never calls os.killpg, os.kill, or proc.kill() (SIGKILL).
    Returns True if the child exited within the bounded window, False otherwise.
    """
    if not isinstance(proc, subprocess.Popen):
        raise UnsafeProcessHandleError(
            f"Expected real subprocess.Popen instance, got {type(proc).__name__}"
        )
    validate_live_child_pid(proc.pid)

    sigterm_sent = False
    try:
        eof_wait = _validate_nonneg_finite(eof_wait_seconds, "eof_wait_seconds")
        term_wait = _validate_nonneg_finite(term_wait_seconds, "term_wait_seconds")
        if proc.stdin is not None and not proc.stdin.closed:
            with contextlib.suppress(OSError, ValueError):
                proc.stdin.close()
        if proc.poll() is None and eof_wait > 0:
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=eof_wait)
        if proc.poll() is None:
            validate_live_child_pid(proc.pid)
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
                sigterm_sent = True
            if term_wait > 0:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=term_wait)
        return proc.poll() is not None
    except BaseException:
        if proc.poll() is None and not sigterm_sent:
            with contextlib.suppress(UnsafeProcessHandleError, ProcessLookupError, OSError):
                validate_live_child_pid(proc.pid)
                proc.terminate()
        raise
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                with contextlib.suppress(OSError, ValueError):
                    stream.close()


def _sever_async_pipe_transports(proc: asyncio.subprocess.Process) -> None:
    """Close stdio pipe sub-transports and feed EOF without calling BaseSubprocessTransport.close().

    CPython's ``BaseSubprocessTransport.close()`` internally calls ``self.kill()`` (SIGKILL),
    so only individual pipe sub-transports and StreamReader EOFs are triggered here.
    """
    if proc.stdin is not None and not proc.stdin.is_closing():
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            proc.stdin.close()
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        get_pipe = getattr(transport, "get_pipe_transport", None)
        if callable(get_pipe):
            for fd in (0, 1, 2):
                pipe = get_pipe(fd)
                if pipe is not None:
                    with contextlib.suppress(OSError, ValueError, RuntimeError):
                        pipe.close()
    for reader in (proc.stdout, proc.stderr):
        if reader is not None and not reader.at_eof():
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                reader.feed_eof()


async def safe_terminate_async(
    proc: asyncio.subprocess.Process,
    *,
    eof_wait_seconds: float = 2.0,
    term_wait_seconds: float = 3.0,
    stdin_close_timeout: float = 0.5,
) -> bool:
    """Async counterpart for asyncio.subprocess.Process (stdin EOF -> SIGTERM only)."""
    if not isinstance(proc, asyncio.subprocess.Process):
        raise UnsafeProcessHandleError(
            f"Expected real asyncio.subprocess.Process instance, got {type(proc).__name__}"
        )
    validate_live_child_pid(proc.pid)
    reap_quarantined_processes()

    sigterm_sent = False
    try:
        eof_wait = _validate_nonneg_finite(eof_wait_seconds, "eof_wait_seconds")
        term_wait = _validate_nonneg_finite(term_wait_seconds, "term_wait_seconds")
        close_wait = _validate_nonneg_finite(stdin_close_timeout, "stdin_close_timeout")
        if proc.stdin is not None and not proc.stdin.is_closing():
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                proc.stdin.close()
            if close_wait > 0:
                with contextlib.suppress(TimeoutError, OSError, ConnectionError, RuntimeError):
                    await asyncio.wait_for(proc.stdin.wait_closed(), timeout=close_wait)
        if proc.returncode is None and eof_wait > 0:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), timeout=eof_wait)
        if proc.returncode is None:
            validate_live_child_pid(proc.pid)
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
                sigterm_sent = True
            if term_wait > 0:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(proc.wait(), timeout=term_wait)
        exited = proc.returncode is not None
        if not exited:
            _QUARANTINED_PROCS.add(proc)
        return exited
    except BaseException:
        if proc.returncode is None and not sigterm_sent:
            with contextlib.suppress(UnsafeProcessHandleError, ProcessLookupError, OSError):
                validate_live_child_pid(proc.pid)
                proc.terminate()
        if proc.returncode is None:
            _QUARANTINED_PROCS.add(proc)
        raise
    finally:
        _sever_async_pipe_transports(proc)
