"""Session-wide pytest safety firewall banning OS kill/killpg and SIGKILL."""

from __future__ import annotations

import asyncio.subprocess
import os
import signal
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

# Explicit test-only opt-in for FAKE_AGY_* passthrough (never derived from PYTEST_CURRENT_TEST).
os.environ.setdefault("MCP_AGY_TEST_ALLOW_FAKE_AGY", "1")

_STDLIB_SEND_SIGNAL_MODULES: frozenset[str] = frozenset({"subprocess.py", "base_subprocess.py"})


def _banned_signal_api(api_name: str) -> Callable[..., None]:
    def _raiser(*args: object, **kwargs: object) -> None:
        raise RuntimeError(
            f"FORBIDDEN IN MCP-AGY-LINK: {api_name} called with args={args!r} kwargs={kwargs!r}. "
            "SIGKILL, os.killpg, and os.kill are permanently banned; "
            "use proc_safety SIGTERM helpers."
        )

    return _raiser


def _make_guarded_os_kill(real_os_kill: Callable[[int, int], None]) -> Callable[..., None]:
    """Allow ONLY stdlib Popen/Process.terminate() SIGTERM to a real int child PID > 1."""

    def _guarded_kill(pid: object, sig: object, *extra: object, **kwargs: object) -> None:
        caller = sys._getframe(1)
        caller_file = Path(caller.f_code.co_filename).name
        caller_func = caller.f_code.co_name
        if (
            not extra
            and not kwargs
            and caller_func == "send_signal"
            and caller_file in _STDLIB_SEND_SIGNAL_MODULES
            and isinstance(pid, int)
            and not isinstance(pid, bool)
            and pid > 1
            and pid not in (os.getpid(), os.getppid())
            and isinstance(sig, int)
            and int(sig) == int(signal.SIGTERM)
        ):
            real_os_kill(pid, int(sig))
            return

        raise RuntimeError(
            f"FORBIDDEN IN MCP-AGY-LINK: os.kill called with "
            f"args={(pid, sig, *extra)!r} kwargs={kwargs!r} "
            f"from {caller_file}:{caller_func}. "
            "Direct os.kill, SIGKILL, and pid <= 1 are permanently banned; "
            "use proc_safety SIGTERM helpers."
        )

    return _guarded_kill


@pytest.fixture(autouse=True)
def _ban_destructive_process_signals(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    real_os_kill = os.kill  # noqa: TID251
    monkeypatch.setattr(os, "killpg", _banned_signal_api("os.killpg"), raising=False)
    monkeypatch.setattr(os, "kill", _make_guarded_os_kill(real_os_kill), raising=False)
    monkeypatch.setattr(subprocess.Popen, "kill", _banned_signal_api("subprocess.Popen.kill"))
    monkeypatch.setattr(
        asyncio.subprocess.Process,
        "kill",
        _banned_signal_api("asyncio.subprocess.Process.kill"),
    )
    yield
