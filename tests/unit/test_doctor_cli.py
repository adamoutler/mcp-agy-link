"""Unit tests for `agy/doctor.py` and `mcp-agy-link doctor` CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from mcp_agy_link.agy.doctor import run_doctor
from mcp_agy_link.cli import main


def test_doctor_cli_json_and_human(
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    fake_agy = f"{sys.executable} {fake_cli}"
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


def test_doctor_missing_binary(tmp_path: Path) -> None:
    report = run_doctor(agy_bin="/nonexistent/agy-bin-xyz", workspace_root=tmp_path)
    assert report.healthy is False
    assert report.acp_handshake_ok is False
    assert "not found" in report.acp_handshake_detail


def test_doctor_uid_mismatch(tmp_path: Path) -> None:
    db = tmp_path / "conversation_summaries.db"
    db.write_text("db", encoding="utf-8")
    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    fake_agy = f"{sys.executable} {fake_cli}"
    report = run_doctor(agy_bin=fake_agy, workspace_root=repo_root, cli_db_path=db)
    assert report.healthy is True
    assert report.uid_check_ok is True


def test_doctor_error_branches(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import subprocess
    from unittest.mock import MagicMock, patch

    from mcp_agy_link.agy.locks import UidSplitBrainError

    assert main([]) == 2
    assert main(["up"]) == 1
    _ = capsys.readouterr()

    db = tmp_path / "conversation_summaries.db"
    db.write_text("db", encoding="utf-8")
    with patch(
        "mcp_agy_link.agy.doctor.verify_uid_and_db_inode",
        side_effect=UidSplitBrainError("split-brain"),
    ):
        rep = run_doctor(agy_bin="/nonexistent/agy", workspace_root=tmp_path, cli_db_path=db)
        assert rep.uid_check_ok is False
        assert "split-brain" in rep.uid_check_detail

    with (
        patch("mcp_agy_link.agy.doctor.shutil.which", return_value="/bin/true"),
        patch("mcp_agy_link.agy.doctor.probe_bwrap", return_value=(True, "ok")),
    ):
        with patch("mcp_agy_link.agy.doctor.subprocess.Popen", side_effect=OSError("boom")):
            rep = run_doctor(agy_bin="/bin/true", workspace_root=tmp_path)
            assert rep.acp_handshake_ok is False
            assert "boom" in rep.acp_handshake_detail

        mock_proc = MagicMock()
        mock_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd="x", timeout=10)
        with patch("mcp_agy_link.agy.doctor.subprocess.Popen", return_value=mock_proc):
            rep = run_doctor(agy_bin="/bin/true", workspace_root=tmp_path)
            assert rep.acp_handshake_ok is False
            assert "timed out" in rep.acp_handshake_detail

        mock_proc2 = MagicMock()
        mock_proc2.communicate.return_value = ("not-json\nmore\n", "")
        with patch("mcp_agy_link.agy.doctor.subprocess.Popen", return_value=mock_proc2):
            rep = run_doctor(agy_bin="/bin/true", workspace_root=tmp_path)
            assert rep.acp_handshake_ok is False
            assert "invalid JSON-RPC" in rep.acp_handshake_detail

        mock_proc3 = MagicMock()
        mock_proc3.communicate.return_value = ('{"error": 1}\n{"error": 2}\n', "")
        with patch("mcp_agy_link.agy.doctor.subprocess.Popen", return_value=mock_proc3):
            rep = run_doctor(agy_bin="/bin/true", workspace_root=tmp_path)
            assert rep.acp_handshake_ok is False
            assert "JSON-RPC error" in rep.acp_handshake_detail
