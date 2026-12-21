"""Unit tests for zero-SIGKILL, zero-killpg direct-child process termination."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from unittest.mock import MagicMock

import pytest

from mcp_agy_link.agy.proc_safety import (
    UnsafeProcessHandleError,
    safe_terminate_async,
    safe_terminate_sync,
    validate_live_child_pid,
)


@pytest.mark.parametrize(
    "bad_pid",
    [
        None,
        True,
        False,
        0,
        1,
        -1,
        -99,
        "1234",
        123.0,
        MagicMock(),
        MagicMock().pid,
    ],
)
def test_validate_live_child_pid_rejects_non_int_and_low_pids(bad_pid: object) -> None:
    with pytest.raises(UnsafeProcessHandleError, match="Refusing to signal unsafe PID"):
        validate_live_child_pid(bad_pid)


def test_validate_live_child_pid_rejects_self_and_parent() -> None:
    with pytest.raises(UnsafeProcessHandleError, match="self/parent PID"):
        validate_live_child_pid(os.getpid())
    with pytest.raises(UnsafeProcessHandleError, match="self/parent PID"):
        validate_live_child_pid(os.getppid())
    assert validate_live_child_pid(999_999) == 999_999


def test_safe_terminate_rejects_fake_handles() -> None:
    fake = MagicMock()
    with pytest.raises(UnsafeProcessHandleError, match="Expected real subprocess.Popen"):
        safe_terminate_sync(fake)


@pytest.mark.asyncio
async def test_safe_terminate_async_rejects_fake_handles() -> None:
    fake = MagicMock()
    with pytest.raises(UnsafeProcessHandleError, match="Expected real asyncio.subprocess.Process"):
        await safe_terminate_async(fake)


def test_safe_terminate_sync_eof_and_sigterm_and_ignored_sigterm() -> None:
    # Case 1: Child exits cleanly as soon as stdin closes (EOF).
    eof_proc = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.read()"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert safe_terminate_sync(eof_proc, eof_wait_seconds=2.0, term_wait_seconds=1.0) is True
    assert eof_proc.poll() == 0

    # Case 2: Child ignores stdin and sleeps; terminated via direct-child SIGTERM.
    sleep_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert safe_terminate_sync(sleep_proc, eof_wait_seconds=0.05, term_wait_seconds=2.0) is True
    assert sleep_proc.poll() is not None

    # Case 3: Child temporarily ignores SIGTERM -> returns False without ever sending SIGKILL.
    ignore_script = (
        "import signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "sys.stdout.write('ready\\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(0.4)\n"
    )
    ign_proc = subprocess.Popen(
        [sys.executable, "-c", ignore_script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert ign_proc.stdout is not None
    assert ign_proc.stdout.readline().strip() == "ready"
    exited = safe_terminate_sync(ign_proc, eof_wait_seconds=0.02, term_wait_seconds=0.05)
    assert exited is False
    # Reap natural exit after 0.4s sleep completes
    ign_proc.wait(timeout=3.0)
    assert ign_proc.poll() == 0


@pytest.mark.asyncio
async def test_safe_terminate_async_eof_sigterm_and_ignored_sigterm() -> None:
    # Case 1: Child exits on stdin EOF.
    eof_proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import sys; sys.stdin.read()",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert await safe_terminate_async(eof_proc, eof_wait_seconds=2.0, term_wait_seconds=1.0) is True
    assert eof_proc.returncode == 0

    # Case 2: Child sleeps without stdin; terminated via direct-child SIGTERM.
    sleep_proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(10)",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert (
        await safe_terminate_async(sleep_proc, eof_wait_seconds=0.05, term_wait_seconds=2.0) is True
    )
    assert sleep_proc.returncode is not None

    # Case 3: Child ignores SIGTERM briefly -> returns False without SIGKILL, exits naturally.
    ignore_script = (
        "import signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "sys.stdout.write('ready\\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(0.4)\n"
    )
    ign_proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        ignore_script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert ign_proc.stdout is not None
    line = await ign_proc.stdout.readline()
    assert line.decode("utf-8").strip() == "ready"
    exited = await safe_terminate_async(ign_proc, eof_wait_seconds=0.02, term_wait_seconds=0.05)
    assert exited is False
    await asyncio.wait_for(ign_proc.wait(), timeout=3.0)
    assert ign_proc.returncode == 0

    # Case 4: Immediate terminate path (eof_wait=0, term_wait=0) & already-exited proc
    done_proc = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    done_proc.wait(timeout=2.0)
    assert safe_terminate_sync(done_proc, eof_wait_seconds=0.0, term_wait_seconds=0.0) is True

    async_done = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "pass",
    )
    await async_done.wait()
    assert (
        await safe_terminate_async(async_done, eof_wait_seconds=0.0, term_wait_seconds=0.0) is True
    )

    # Case 5: Live child terminated with eof_wait_seconds=0, term_wait_seconds=0 & pre-closed stdin
    live_sync = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert live_sync.stdin is not None
    live_sync.stdin.close()
    safe_terminate_sync(live_sync, eof_wait_seconds=0.0, term_wait_seconds=0.0)
    live_sync.wait(timeout=2.0)

    live_async = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(5)",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert live_async.stdin is not None
    live_async.stdin.close()
    await safe_terminate_async(live_async, eof_wait_seconds=0.0, term_wait_seconds=0.0)
    await asyncio.wait_for(live_async.wait(), timeout=2.0)
