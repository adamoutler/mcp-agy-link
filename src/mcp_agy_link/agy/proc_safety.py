"""Zero-SIGKILL, zero-killpg direct-child subprocess termination helpers."""

from __future__ import annotations

import asyncio
import contextlib
import os
import subprocess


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

    try:
        if proc.stdin is not None and not proc.stdin.closed:
            with contextlib.suppress(OSError, ValueError):
                proc.stdin.close()
        if proc.poll() is None and eof_wait_seconds > 0:
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=eof_wait_seconds)
        if proc.poll() is None:
            validate_live_child_pid(proc.pid)
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
            if term_wait_seconds > 0:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=term_wait_seconds)
        return proc.poll() is not None
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                with contextlib.suppress(OSError, ValueError):
                    stream.close()


async def safe_terminate_async(
    proc: asyncio.subprocess.Process,
    *,
    eof_wait_seconds: float = 2.0,
    term_wait_seconds: float = 3.0,
) -> bool:
    """Async counterpart for asyncio.subprocess.Process (stdin EOF -> SIGTERM only)."""
    if not isinstance(proc, asyncio.subprocess.Process):
        raise UnsafeProcessHandleError(
            f"Expected real asyncio.subprocess.Process instance, got {type(proc).__name__}"
        )
    validate_live_child_pid(proc.pid)

    try:
        if proc.stdin is not None and not proc.stdin.is_closing():
            proc.stdin.close()
            with contextlib.suppress(OSError, ConnectionError):
                await proc.stdin.wait_closed()
        if proc.returncode is None and eof_wait_seconds > 0:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), timeout=eof_wait_seconds)
        if proc.returncode is None:
            validate_live_child_pid(proc.pid)
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
            if term_wait_seconds > 0:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(proc.wait(), timeout=term_wait_seconds)
        return proc.returncode is not None
    finally:
        if proc.stdin is not None and not proc.stdin.is_closing():
            proc.stdin.close()
