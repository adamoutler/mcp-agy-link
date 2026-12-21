"""Hermetic, MagicMock-free unit tests for `agy/doctor.py` and `mcp-agy-link doctor` CLI."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_agy_link.agy.doctor import run_doctor
from mcp_agy_link.agy.locks import UidSplitBrainError
from mcp_agy_link.cli import main


def _write_python_executable(path: Path, body: str) -> str:
    """Create a real short-lived Python child script command string (zero MagicMock)."""
    path.write_text(body, encoding="utf-8")
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(path))}"


def test_doctor_cli_json_and_human(capsys: pytest.CaptureFixture[str]) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    fake_agy = f"{shlex.quote(sys.executable)} {shlex.quote(str(fake_cli))}"

    rc = main(["doctor", "--json", "--agy-bin", fake_agy, "--workspace", str(repo_root)])
    assert rc == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["healthy"] is True
    assert payload["uid_check_ok"] is True
    assert payload["acp_handshake_ok"] is True
    assert payload["pre_tool_use_ok"] is True

    rc_human = main(["doctor", "--agy-bin", fake_agy, "--workspace", str(repo_root)])
    assert rc_human == 0
    human_out = capsys.readouterr().out
    assert "HEALTHY" in human_out
    assert "acp handshake: OK" in human_out


def test_doctor_missing_and_empty_binary(tmp_path: Path) -> None:
    report = run_doctor(agy_bin="/nonexistent/agy-bin-xyz", workspace_root=tmp_path)
    assert report.healthy is False
    assert report.acp_handshake_ok is False
    assert "not found" in report.acp_handshake_detail

    empty_report = run_doctor(agy_bin="   ", workspace_root=tmp_path)
    assert empty_report.healthy is False
    assert empty_report.acp_handshake_ok is False
    assert "empty agy binary command" in empty_report.acp_handshake_detail


def test_doctor_uid_and_root_checks(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    fake_agy = f"{shlex.quote(sys.executable)} {shlex.quote(str(fake_cli))}"

    # Absent DB path still verifies non-root euid cleanly
    missing_db = tmp_path / "absent_summaries.db"
    rep_absent = run_doctor(agy_bin=fake_agy, workspace_root=repo_root, cli_db_path=missing_db)
    assert rep_absent.healthy is True
    assert rep_absent.uid_check_ok is True
    assert "not yet present" in rep_absent.uid_check_detail

    # Existing matching-UID DB path passes
    db = tmp_path / "conversation_summaries.db"
    db.write_text("db", encoding="utf-8")
    rep_ok = run_doctor(agy_bin=fake_agy, workspace_root=repo_root, cli_db_path=db)
    assert rep_ok.healthy is True
    assert rep_ok.uid_check_ok is True

    # Root euid=0 fails closed even when DB is absent
    with patch("mcp_agy_link.agy.doctor.os.geteuid", return_value=0):
        rep_root = run_doctor(
            agy_bin="/nonexistent/agy",
            workspace_root=tmp_path,
            cli_db_path=missing_db,
        )
        assert rep_root.healthy is False
        assert rep_root.uid_check_ok is False
        assert "euid=0" in rep_root.uid_check_detail

    # Split-brain DB owner mismatch fails closed
    with patch(
        "mcp_agy_link.agy.doctor.verify_uid_and_db_inode",
        side_effect=UidSplitBrainError("split-brain"),
    ):
        rep_split = run_doctor(agy_bin="/nonexistent/agy", workspace_root=tmp_path, cli_db_path=db)
        assert rep_split.uid_check_ok is False
        assert "split-brain" in rep_split.uid_check_detail


def test_doctor_real_subprocess_timeout_and_protocol_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([]) == 2
    assert main(["up"]) == 1
    _ = capsys.readouterr()

    # 1. Real spawn OSError (non-executable file exists on disk -> PermissionError)
    non_exec = tmp_path / "not_executable_agy"
    non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    non_exec.chmod(0o644)
    rep_spawn = run_doctor(agy_bin=str(non_exec), workspace_root=tmp_path)
    assert rep_spawn.acp_handshake_ok is False
    assert "failed to spawn" in rep_spawn.acp_handshake_detail

    # 2. Real subprocess timeout terminated via safe_terminate_sync (SIGTERM only, zero MagicMock)
    sleep_cmd = _write_python_executable(
        tmp_path / "slow_agy.py",
        "import time\ntime.sleep(5.0)\n",
    )
    rep_timeout = run_doctor(
        agy_bin=sleep_cmd,
        workspace_root=tmp_path,
        handshake_timeout=0.15,
    )
    assert rep_timeout.healthy is False
    assert rep_timeout.acp_handshake_ok is False
    assert rep_timeout.acp_handshake_detail == "acp handshake timed out"

    # 3. Child exits early with < 2 lines on stdout
    short_cmd = _write_python_executable(
        tmp_path / "short_agy.py",
        "import sys\nsys.stderr.write('acp boot error\\n')\n",
    )
    rep_short = run_doctor(agy_bin=short_cmd, workspace_root=tmp_path)
    assert rep_short.acp_handshake_ok is False
    assert "acp boot error" in rep_short.acp_handshake_detail

    # 4. Child emits malformed non-JSON stdout lines
    bad_json_cmd = _write_python_executable(
        tmp_path / "bad_json_agy.py",
        "print('not-json')\nprint('more-not-json')\n",
    )
    rep_bad_json = run_doctor(agy_bin=bad_json_cmd, workspace_root=tmp_path)
    assert rep_bad_json.acp_handshake_ok is False
    assert "invalid JSON-RPC" in rep_bad_json.acp_handshake_detail

    # 5. Child emits valid JSON-RPC error objects without 'result'
    rpc_err_cmd = _write_python_executable(
        tmp_path / "rpc_err_agy.py",
        'print(\'{"jsonrpc":"2.0","id":1,"error":{"code":-32600}}\')\n'
        'print(\'{"jsonrpc":"2.0","id":2,"error":{"code":-32600}}\')\n',
    )
    rep_rpc_err = run_doctor(agy_bin=rpc_err_cmd, workspace_root=tmp_path)
    assert rep_rpc_err.acp_handshake_ok is False
    assert "JSON-RPC error" in rep_rpc_err.acp_handshake_detail
