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


def test_doctor_cli_json_and_human(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_agy_link.agy import doctor as doctor_mod

    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    fake_agy = f"{shlex.quote(sys.executable)} {shlex.quote(str(fake_cli))}"
    fake_db_dir = tmp_path / "fake_db"
    fake_db_dir.mkdir()
    orig_handshake = doctor_mod._run_acp_handshake
    monkeypatch.setattr(
        doctor_mod,
        "_run_acp_handshake",
        lambda *a, **kw: orig_handshake(
            *a,
            **{
                **kw,
                "extra_write_paths": (fake_db_dir,),
                "probe_env_overrides": {"FAKE_AGY_DB_PATH": str(fake_db_dir / "fake.db")},
            },
        ),
    )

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
    fake_db_dir = tmp_path / "fake_uid_db"
    fake_db_dir.mkdir()
    fake_env = {"FAKE_AGY_DB_PATH": str(fake_db_dir / "fake.db")}
    rep_absent = run_doctor(
        agy_bin=fake_agy,
        workspace_root=repo_root,
        cli_db_path=missing_db,
        extra_write_paths=(fake_db_dir,),
        probe_env_overrides=fake_env,
    )
    assert rep_absent.healthy is True
    assert rep_absent.uid_check_ok is True
    assert "not yet present" in rep_absent.uid_check_detail

    # Existing matching-UID DB path passes
    db = tmp_path / "conversation_summaries.db"
    db.write_text("db", encoding="utf-8")
    rep_ok = run_doctor(
        agy_bin=fake_agy,
        workspace_root=repo_root,
        cli_db_path=db,
        extra_write_paths=(fake_db_dir,),
        probe_env_overrides=fake_env,
    )
    assert rep_ok.healthy is True
    assert rep_ok.uid_check_ok is True

    # Root euid=0 fails closed WITHOUT spawning agy acp or mutating overlay_app_data_dir
    root_guard_app_data = tmp_path / "root_guard_app_data"
    with patch("mcp_agy_link.agy.doctor.os.geteuid", return_value=0):
        rep_root = run_doctor(
            agy_bin=fake_agy,
            workspace_root=repo_root,
            cli_db_path=missing_db,
            overlay_app_data_dir=root_guard_app_data,
        )
        assert rep_root.healthy is False
        assert rep_root.uid_check_ok is False
        assert "euid=0" in rep_root.uid_check_detail
        assert rep_root.acp_handshake_ok is False
        assert "skipped" in rep_root.acp_handshake_detail
        assert not root_guard_app_data.exists()

    # Split-brain DB owner mismatch fails closed WITHOUT spawning agy acp
    split_guard_app_data = tmp_path / "split_guard_app_data"
    with patch(
        "mcp_agy_link.agy.doctor.verify_uid_and_db_inode",
        side_effect=UidSplitBrainError("split-brain"),
    ):
        rep_split = run_doctor(
            agy_bin=fake_agy,
            workspace_root=repo_root,
            cli_db_path=db,
            overlay_app_data_dir=split_guard_app_data,
        )
        assert rep_split.uid_check_ok is False
        assert "split-brain" in rep_split.uid_check_detail
        assert rep_split.acp_handshake_ok is False
        assert "skipped" in rep_split.acp_handshake_detail
        assert not split_guard_app_data.exists()

    # Dangling symlink cli_db_path and symlinked/mismatched-UID parent dir fail closed
    dangling_db = tmp_path / "dangling_summaries.db"
    dangling_db.symlink_to(tmp_path / "target_does_not_exist")
    rep_dangling = run_doctor(
        agy_bin=fake_agy,
        workspace_root=repo_root,
        cli_db_path=dangling_db,
        overlay_app_data_dir=split_guard_app_data,
    )
    assert rep_dangling.uid_check_ok is False
    assert "symlink" in rep_dangling.uid_check_detail
    assert rep_dangling.acp_handshake_ok is False

    real_parent = tmp_path / "real_prof"
    real_parent.mkdir()
    sym_parent = tmp_path / "sym_prof"
    sym_parent.symlink_to(real_parent)
    rep_sym_parent = run_doctor(
        agy_bin=fake_agy,
        workspace_root=repo_root,
        cli_db_path=sym_parent / "conversation_summaries.db",
        overlay_app_data_dir=split_guard_app_data,
    )
    assert rep_sym_parent.uid_check_ok is False
    assert "non-symlink directory" in rep_sym_parent.uid_check_detail

    import os as _os

    orig_lstat = _os.lstat

    def _fake_root_parent_lstat(p: object) -> _os.stat_result:
        st = orig_lstat(p)  # type: ignore[arg-type]
        if Path(str(p)) == real_parent:
            vals = list(st)
            vals[4] = 0  # st_uid = 0
            return _os.stat_result(vals)
        return st

    with patch("mcp_agy_link.agy.doctor.os.lstat", side_effect=_fake_root_parent_lstat):
        rep_root_parent = run_doctor(
            agy_bin=fake_agy,
            workspace_root=repo_root,
            cli_db_path=real_parent / "conversation_summaries.db",
            overlay_app_data_dir=split_guard_app_data,
        )
        assert rep_root_parent.uid_check_ok is False
        assert "owned by uid=0" in rep_root_parent.uid_check_detail


def test_doctor_real_subprocess_timeout_and_protocol_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([]) == 2
    assert main(["pair", "--timeout", "0"]) == 2
    _ = capsys.readouterr()

    # 1. Non-executable binary is rejected fail-closed before spawn
    non_exec = tmp_path / "not_executable_agy"
    non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    non_exec.chmod(0o644)
    rep_spawn = run_doctor(agy_bin=str(non_exec), workspace_root=tmp_path)
    assert rep_spawn.acp_handshake_ok is False
    assert "not executable" in rep_spawn.acp_handshake_detail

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
        "import sys\n"
        "sys.stdin.readline()\n"
        'sys.stdout.write(\'{"jsonrpc":"2.0","id":1,"error":{"code":-32600}}\\n\')\n'
        "sys.stdout.flush()\n",
    )
    rep_rpc_err = run_doctor(agy_bin=rpc_err_cmd, workspace_root=tmp_path)
    assert rep_rpc_err.acp_handshake_ok is False
    assert "JSON-RPC error" in rep_rpc_err.acp_handshake_detail

    # 6. Child emits session/update notifications before id=1 and id=2 and validates ACP params
    notif_cmd = _write_python_executable(
        tmp_path / "notif_agy.py",
        "import json, sys\n"
        "req1 = json.loads(sys.stdin.readline())\n"
        "assert req1['params']['protocolVersion'] == 1\n"
        "n = {'jsonrpc':'2.0','method':'session/update','params':{}}\n"
        "sys.stdout.write(json.dumps(n) + '\\n')\n"
        "r1 = {'jsonrpc':'2.0','id':1,'result':{'protocolVersion':1}}\n"
        "sys.stdout.write(json.dumps(r1) + '\\n')\n"
        "sys.stdout.flush()\n"
        "req2 = json.loads(sys.stdin.readline())\n"
        "assert 'cwd' in req2['params'] and req2['params']['mcpServers'] == []\n"
        "sys.stdout.write(json.dumps(n) + '\\n')\n"
        "r2 = {'jsonrpc':'2.0','id':2,'result':{'sessionId':'s-notif'}}\n"
        "sys.stdout.write(json.dumps(r2) + '\\n')\n"
        "sys.stdout.flush()\n",
    )
    rep_notif = run_doctor(
        agy_bin=notif_cmd,
        workspace_root=tmp_path,
        cli_db_path=tmp_path / "no.db",
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert rep_notif.acp_handshake_ok is True
    assert "s-notif" in rep_notif.acp_handshake_detail
    assert rep_notif.pre_tool_use_ok is True

    # 7. Child fails on second request (session/new timeout, EOF, and error)
    sess_err_cmd = _write_python_executable(
        tmp_path / "sess_err_agy.py",
        "import json, sys\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}) + '\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':2,'error':{'code':-1}}) + '\\n')\n"
        "sys.stdout.flush()\n",
    )
    rep_sess_err = run_doctor(
        agy_bin=sess_err_cmd,
        workspace_root=tmp_path,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert rep_sess_err.acp_handshake_ok is False
    assert "JSON-RPC error" in rep_sess_err.acp_handshake_detail

    # 8. Second-request EOF, second-request timeout, non-dict frame, and probe edge cases
    from mcp_agy_link.agy.doctor import (
        _drain_stderr_bounded,
        _extract_staged_hook_cmd,
        _run_pre_tool_use_probe,
    )
    from mcp_agy_link.agy.sandbox import SandboxSpec

    dummy_spec = SandboxSpec(workspace_root=tmp_path, read_paths=(), write_paths=())
    assert _run_pre_tool_use_probe(tmp_path, dummy_spec, 0, None) is False
    assert _run_pre_tool_use_probe(tmp_path, dummy_spec, 0, tmp_path / "missing_ov") is False

    ov_dir = tmp_path / "probe_ov"
    ov_dir.mkdir()
    h_file = ov_dir / "hooks.json"
    s_file = ov_dir / "settings.json"
    h_file.write_text("{bad", encoding="utf-8")
    s_file.write_text("{}", encoding="utf-8")
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    h_file.write_text("{}", encoding="utf-8")
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    s_file.write_text(
        '{"toolPermission": "strict", "allowNonWorkspaceAccess": true}', encoding="utf-8"
    )
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    s_file.write_text(
        '{"toolPermission": "strict", "allowNonWorkspaceAccess": false}',
        encoding="utf-8",
    )
    h_file.write_text("[]", encoding="utf-8")
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    h_file.write_text('{"hooks": "bad"}', encoding="utf-8")
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    h_file.write_text('{"hooks": {"PreToolUse": []}}', encoding="utf-8")
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    h_file.write_text('{"hooks": {"PreToolUse": [{"hooks": []}]}}', encoding="utf-8")
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    h_file.write_text(
        '{"hooks": {"PreToolUse": [{"hooks": [{"command": "   "}]}]}}',
        encoding="utf-8",
    )
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    h_file.write_text(
        '{"hooks": {"PreToolUse": [{"hooks": [{"command": "mcp \\"unclosed"}]}]}}',
        encoding="utf-8",
    )
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    assert _run_pre_tool_use_probe(tmp_path, dummy_spec, 0, ov_dir) is False

    h_file.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {"matcher": "*", "hooks": [{"type": "command", "command": "mcp-agy-link"}]}
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    with patch("mcp_agy_link.agy.doctor.subprocess.run", side_effect=OSError("probe fail")):
        assert _run_pre_tool_use_probe(tmp_path, dummy_spec, 0, ov_dir) is False
    import subprocess as _sp

    with patch(
        "mcp_agy_link.agy.doctor.subprocess.run",
        return_value=_sp.CompletedProcess(args=[], returncode=1, stdout="", stderr=""),
    ):
        assert _run_pre_tool_use_probe(tmp_path, dummy_spec, 0, ov_dir) is False
    with patch(
        "mcp_agy_link.agy.doctor.subprocess.run",
        return_value=_sp.CompletedProcess(args=[], returncode=0, stdout="bad-json", stderr=""),
    ):
        assert _run_pre_tool_use_probe(tmp_path, dummy_spec, 0, ov_dir) is False

    # Live child emits non-JSON banner on stdout then blocks on stdin: must NOT deadlock!
    import time as _time

    live_banner_cmd = _write_python_executable(
        tmp_path / "live_banner_agy.py",
        "import sys\n"
        "sys.stdout.write('WARNING: non-json startup banner\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stdin.read()\n",
    )
    t0 = _time.monotonic()
    rep_banner = run_doctor(
        agy_bin=live_banner_cmd,
        workspace_root=tmp_path,
        handshake_timeout=0.5,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert (_time.monotonic() - t0) < 2.5
    assert rep_banner.acp_handshake_ok is False
    assert "invalid JSON-RPC response" in rep_banner.acp_handshake_detail

    # Second-request non-JSON response on live child + non-dict session/new result + BrokenPipe
    sess_bad_json_cmd = _write_python_executable(
        tmp_path / "sess_bad_json_agy.py",
        "import json, sys\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}) + '\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write('not-json-second\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stdin.read()\n",
    )
    rep_sess_bad = run_doctor(
        agy_bin=sess_bad_json_cmd,
        workspace_root=tmp_path,
        handshake_timeout=0.5,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert rep_sess_bad.acp_handshake_ok is False
    assert "invalid JSON-RPC response" in rep_sess_bad.acp_handshake_detail

    sess_nondict_res_cmd = _write_python_executable(
        tmp_path / "sess_nondict_res.py",
        "import json, sys\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}) + '\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':2,'result':'bad'}) + '\\n')\n"
        "sys.stdout.flush()\n",
    )
    rep_sess_nondict = run_doctor(
        agy_bin=sess_nondict_res_cmd,
        workspace_root=tmp_path,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert rep_sess_nondict.acp_handshake_ok is False
    assert "JSON-RPC error" in rep_sess_nondict.acp_handshake_detail

    # BrokenPipeError path: child closes stdin fd 0 immediately and exits before write completes
    broken_pipe_cmd = _write_python_executable(
        tmp_path / "broken_pipe_agy.py",
        "import json, os, sys, time\n"
        "sys.stdin.readline()\n"
        "os.close(0)\n"
        "sys.stderr.write('closed stdin early\\n')\n"
        "sys.stderr.flush()\n"
        "r = {'jsonrpc':'2.0','id':1,'result':{}}\n"
        "sys.stdout.write(json.dumps(r) + '\\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(0.05)\n",
    )
    rep_bp = run_doctor(
        agy_bin=broken_pipe_cmd,
        workspace_root=tmp_path,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert rep_bp.acp_handshake_ok is False

    p_no_err = _sp.Popen([sys.executable, "-c", "pass"])
    p_no_err.wait(timeout=5)
    assert _drain_stderr_bounded(p_no_err) == ""

    sess_eof_cmd = _write_python_executable(
        tmp_path / "sess_eof_agy.py",
        "import json, sys\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}) + '\\n')\n"
        "sys.stdout.flush()\n",
    )
    rep_sess_eof = run_doctor(
        agy_bin=sess_eof_cmd,
        workspace_root=tmp_path,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert rep_sess_eof.acp_handshake_ok is False
    assert "got 1" in rep_sess_eof.acp_handshake_detail

    sess_timeout_cmd = _write_python_executable(
        tmp_path / "sess_timeout_agy.py",
        "import json, sys, time\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}) + '\\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(5.0)\n",
    )
    rep_sess_to = run_doctor(
        agy_bin=sess_timeout_cmd,
        workspace_root=tmp_path,
        handshake_timeout=0.15,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert rep_sess_to.acp_handshake_ok is False
    assert rep_sess_to.acp_handshake_detail == "acp handshake timed out"

    non_dict_cmd = _write_python_executable(
        tmp_path / "non_dict_agy.py",
        "print('\\n')\nprint('123')\n",
    )
    rep_non_dict = run_doctor(
        agy_bin=non_dict_cmd,
        workspace_root=tmp_path,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_app_data",
    )
    assert rep_non_dict.acp_handshake_ok is False
    assert "invalid JSON-RPC frame" in rep_non_dict.acp_handshake_detail
