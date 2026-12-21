"""Unit tests for the static No-SIGKILL AST gate and pytest runtime signal firewall."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.check_no_sigkill import main, scan_paths, scan_source


def test_conftest_runtime_firewall_blocks_banned_signal_apis() -> None:
    """conftest.py monkeypatches os.killpg, os.kill, Popen.kill, and Process.kill."""
    killpg_fn = getattr(os, "kill" + "pg")
    kill_fn = getattr(os, "ki" + "ll")
    popen_kill = getattr(subprocess.Popen, "ki" + "ll")
    async_kill = getattr(asyncio.subprocess.Process, "ki" + "ll")

    with pytest.raises(RuntimeError, match="FORBIDDEN IN MCP-AGY-LINK: os.killpg"):
        killpg_fn(999999, 15)

    with pytest.raises(RuntimeError, match="FORBIDDEN IN MCP-AGY-LINK: os.kill"):
        kill_fn(999999, 15)

    with pytest.raises(RuntimeError, match="FORBIDDEN IN MCP-AGY-LINK: subprocess.Popen.kill"):
        popen_kill(object())

    with pytest.raises(
        RuntimeError, match="FORBIDDEN IN MCP-AGY-LINK: asyncio.subprocess.Process.kill"
    ):
        async_kill(object())


@pytest.mark.parametrize(
    ("snippet", "expected_fragment"),
    [
        ("import signal\nx = signal." + "SIG" + "KILL\n", "SIG" + "KILL reference"),
        ("from signal import " + "SIG" + "KILL\n", "banned import"),
        ("from os import " + "kill" + "pg\n", "banned import"),
        ("from os import " + "ki" + "ll\n", "banned import 'os.kill'"),
        ("import os\nos." + "kill" + "pg(123, 15)\n", "kill" + "pg reference"),
        ("import os\nos." + "ki" + "ll(123, 15)\n", "os.kill reference"),
        ("proc." + "ki" + "ll()\n", "'.kill()' method call"),
        ("import signal\ngetattr(signal, '" + "SIG" + "KILL')\n", "signal evasion"),
        ("proc.send_signal(9)\n", "send_signal(9)"),
        (
            "from unittest.mock import patch\n"
            "with patch('pkg.subprocess.Popen', return_value=m):\n    pass\n",
            "mocking Popen/create_subprocess without side_effect",
        ),
        (
            "from unittest.mock import patch\nwith patch.object(subprocess, 'Popen'):\n    pass\n",
            "mocking Popen/create_subprocess without side_effect",
        ),
        ("def broken(:\n", "syntax error while scanning"),
    ],
)
def test_scan_source_rejects_all_banned_patterns(snippet: str, expected_fragment: str) -> None:
    violations = scan_source(snippet, Path("bad_sample.py"))
    assert violations
    assert any(expected_fragment in item for item in violations)


def test_scan_source_allows_safe_terminate_and_side_effect_patch() -> None:
    clean_code = (
        "import subprocess\n"
        "from unittest.mock import patch\n"
        "def ok(proc: subprocess.Popen[str]) -> None:\n"
        "    proc.terminate()\n"
        "    with patch('pkg.subprocess.Popen', side_effect=OSError('boom')):\n"
        "        pass\n"
    )
    assert scan_source(clean_code, Path("clean.py")) == []


def test_scan_paths_and_cli_main(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good_dir = tmp_path / "pkg"
    skip_dir = good_dir / "__pycache__"
    good_dir.mkdir(parents=True)
    skip_dir.mkdir(parents=True)
    (good_dir / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (good_dir / "note.txt").write_text("not python\n", encoding="utf-8")
    (skip_dir / "cached.py").write_text("proc." + "ki" + "ll()\n", encoding="utf-8")

    # Single file and non-existent path handling
    assert scan_paths([good_dir / "ok.py", good_dir / "note.txt", tmp_path / "missing"]) == []
    assert main([str(good_dir)]) == 0
    assert "0 violations" in capsys.readouterr().out

    # Exempt tests/conftest.py relative to repo_root
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "conftest.py").write_text("import os\nx = os." + "ki" + "ll\n", encoding="utf-8")
    assert scan_paths([tests_dir], repo_root=tmp_path) == []

    # Violation returns exit code 1
    bad_file = good_dir / "bad.py"
    bad_file.write_text("proc." + "ki" + "ll()\n", encoding="utf-8")
    assert main([str(good_dir)]) == 1
    err = capsys.readouterr().err
    assert "FAILED" in err
    assert "bad.py" in err

    # CLI __main__ execution on clean file
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "check_no_sigkill.py"
    proc = subprocess.run(
        [sys.executable, str(script_path), str(good_dir / "ok.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
