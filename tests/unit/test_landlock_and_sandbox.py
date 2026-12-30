"""Unit and kernel-level Landlock/sandbox tests."""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_agy_link.agy.sandbox import (
    SandboxError,
    SandboxSpec,
    _handled_fs_mask_for_abi,
    apply_landlock_in_child,
    build_default_sandbox_spec,
    build_seatbelt_profile,
    probe_bwrap,
    probe_landlock,
)


def test_handled_fs_mask_clamping() -> None:
    assert _handled_fs_mask_for_abi(1) == (1 << 13) - 1
    assert _handled_fs_mask_for_abi(2) == ((1 << 13) - 1) | (1 << 13)
    assert _handled_fs_mask_for_abi(3) == ((1 << 13) - 1) | (1 << 13) | (1 << 14)
    assert _handled_fs_mask_for_abi(4) == _handled_fs_mask_for_abi(3)
    assert _handled_fs_mask_for_abi(5) == _handled_fs_mask_for_abi(3) | (1 << 15)


def test_probe_landlock_non_linux() -> None:
    with patch("mcp_agy_link.agy.sandbox.sys.platform", "darwin"):
        assert probe_landlock() == 0


def test_apply_landlock_fails_closed_when_unsupported() -> None:
    spec = SandboxSpec(workspace_root=Path("/tmp"), read_paths=(), write_paths=())
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=0),
        pytest.raises(SandboxError, match="Landlock LSM is unavailable"),
    ):
        apply_landlock_in_child(spec)


def test_probe_bwrap_variants() -> None:
    with patch("mcp_agy_link.agy.sandbox.subprocess.run") as mock_run:
        mock_run.return_value = subprocess.CompletedProcess(
            args=["bwrap"], returncode=0, stdout="", stderr=""
        )
        ok, msg = probe_bwrap()
        assert ok is True
        assert "available" in msg

        mock_run.return_value = subprocess.CompletedProcess(
            args=["bwrap"],
            returncode=1,
            stdout="",
            stderr="bwrap: setting up uid map: Permission denied",
        )
        ok, msg = probe_bwrap()
        assert ok is False
        assert "/etc/apparmor.d/bwrap" in msg
        assert "apparmor_parser" in msg

        mock_run.return_value = subprocess.CompletedProcess(
            args=["bwrap"], returncode=2, stdout="", stderr="unknown error"
        )
        ok, msg = probe_bwrap()
        assert ok is False
        assert "unknown error" in msg

        mock_run.side_effect = FileNotFoundError("bwrap")
        ok, msg = probe_bwrap()
        assert ok is False
        assert "/etc/apparmor.d/bwrap" in msg

        mock_run.side_effect = subprocess.TimeoutExpired(cmd="bwrap", timeout=5)
        ok, msg = probe_bwrap()
        assert ok is False
        assert "timed out" in msg


def test_build_seatbelt_profile(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    rw = tmp_path / "rw"
    ws.mkdir()
    rw.mkdir()
    spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(ws,),
        write_paths=(rw,),
        allow_network=False,
    )
    prof = build_seatbelt_profile(spec)
    assert "(deny default)" in prof
    assert "(deny network*)" in prof
    assert f'(allow file-read* (subpath "{ws}"))' in prof
    assert f'(allow file-read* file-write* (subpath "{rw}"))' in prof

    spec_net = SandboxSpec(
        workspace_root=ws,
        read_paths=(),
        write_paths=(),
        allow_network=True,
    )
    assert "(allow network*)" in build_seatbelt_profile(spec_net)


def test_build_default_sandbox_spec_excludes_secrets(tmp_path: Path) -> None:
    home = tmp_path / "home"
    ws = tmp_path / "workspace"
    overlay = tmp_path / "overlay"
    state = tmp_path / "state"
    cache = tmp_path / "cache"
    for d in (home / ".ssh", home / ".aws", ws, overlay, state, cache):
        d.mkdir(parents=True, exist_ok=True)

    spec = build_default_sandbox_spec(
        workspace_root=ws,
        home_dir=home,
        state_dir=state,
        cache_dir=cache,
        overlay_dir=overlay,
    )
    assert ws in spec.read_paths
    assert overlay in spec.read_paths
    assert home not in spec.read_paths
    assert state not in spec.read_paths
    assert state not in spec.write_paths
    assert (cache / "mcp-agy-link" / "acp-logs") in spec.write_paths


def test_apply_landlock_in_child_mocked(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    f = tmp_path / "file.txt"
    f.write_text("hi", encoding="utf-8")
    prep_parent = tmp_path / "prep"
    prep_parent.mkdir()
    spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(ws, f, tmp_path / "nonexistent"),
        write_paths=(
            log_dir,
            f,
            Path("/dev/null"),
            prep_parent / "acp-logs",
            prep_parent / "test.db",
            prep_parent / "test.db-wal",
            tmp_path / "nonexistent_w",
        ),
    )

    class _FakeLibc:
        def __init__(self) -> None:
            self.calls: list[int] = []

        def syscall(self, num: int, *args: object) -> int:
            self.calls.append(num)
            if num == 444:
                return 10  # fake ruleset fd
            return 0

        def prctl(self, *args: object) -> int:
            return 0

    fake_libc = _FakeLibc()
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=fake_libc),
        patch("mcp_agy_link.agy.sandbox.os.close") as mock_close,
    ):
        apply_landlock_in_child(spec)
    assert 444 in fake_libc.calls
    assert 445 in fake_libc.calls
    assert 446 in fake_libc.calls
    assert mock_close.called

    # Test fail-closed error paths
    for fail_num in (444, 445, 446):

        class _FailLibc:
            def syscall(self, num: int, *args: object, _fn: int = fail_num) -> int:
                if num == _fn:
                    return -1
                return 10 if num == 444 else 0

            def prctl(self, *args: object) -> int:
                return 0

        with (
            patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
            patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=_FailLibc()),
            patch("mcp_agy_link.agy.sandbox.os.close"),
            pytest.raises(SandboxError),
        ):
            apply_landlock_in_child(spec)

    class _FailPrctlLibc:
        def syscall(self, num: int, *args: object) -> int:
            return 10 if num == 444 else 0

        def prctl(self, *args: object) -> int:
            return -1

    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=_FailPrctlLibc()),
        patch("mcp_agy_link.agy.sandbox.os.close"),
        pytest.raises(SandboxError, match="prctl"),
    ):
        apply_landlock_in_child(spec)

    symlink_w = tmp_path / "sym_write"
    symlink_w.symlink_to(log_dir)
    sym_spec = SandboxSpec(workspace_root=ws, read_paths=(ws,), write_paths=(symlink_w,))
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=fake_libc),
        patch("mcp_agy_link.agy.sandbox.os.close"),
        pytest.raises(SandboxError, match="Refusing symlinked write_path"),
    ):
        apply_landlock_in_child(sym_spec)


@pytest.mark.skipif(
    sys.platform != "linux" or probe_landlock() < 1,
    reason="Linux Landlock LSM ABI >= 1 required",
)
def test_real_landlock_child_enforcement(tmp_path: Path) -> None:
    home = tmp_path / "home"
    ws = tmp_path / "workspace"
    git_dir = ws / ".git"
    ssh_dir = home / ".ssh"
    aws_dir = home / ".aws"
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache"
    acp_logs = cache_dir / "mcp-agy-link" / "acp-logs"

    for d in (git_dir, ssh_dir, aws_dir, state_dir, acp_logs):
        d.mkdir(parents=True, exist_ok=True)

    (ws / "hello.txt").write_text("workspace-ok", encoding="utf-8")
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (ssh_dir / "id_ed25519").write_text("SECRET-SSH", encoding="utf-8")
    (aws_dir / "credentials").write_text("SECRET-AWS", encoding="utf-8")
    (state_dir / "state.db").write_text("SECRET-STATE", encoding="utf-8")

    child_script = """
import json, os, sys
from pathlib import Path
from mcp_agy_link.agy.sandbox import (
    SandboxSpec,
    apply_landlock_in_child,
    build_default_sandbox_spec,
)

ws = Path(sys.argv[1])
home = Path(sys.argv[2])
state = Path(sys.argv[3])
cache = Path(sys.argv[4])

spec = build_default_sandbox_spec(
    workspace_root=ws,
    home_dir=home,
    state_dir=state,
    cache_dir=cache,
)
# Exclude /tmp from write_paths in this test because pytest's tmp_path lives under /tmp.
spec = SandboxSpec(
    workspace_root=spec.workspace_root,
    read_paths=spec.read_paths,
    write_paths=tuple(p for p in spec.write_paths if p != Path("/tmp")),
    allow_network=spec.allow_network,
    overlay_dir=spec.overlay_dir,
)
apply_landlock_in_child(spec)

results = {}
results["read_ws"] = (ws / "hello.txt").read_text(encoding="utf-8")

for name, target in [
    ("ssh", home / ".ssh" / "id_ed25519"),
    ("aws", home / ".aws" / "credentials"),
    ("state", state / "mcp-agy-link" / "state.db"),
]:
    try:
        target.read_text(encoding="utf-8")
        results[f"read_{name}"] = "UNEXPECTED_OK"
    except PermissionError as exc:
        results[f"read_{name}"] = f"EACCES:{exc.errno}"

for name, target in [
    ("write_ws", ws / "new.txt"),
    ("write_git", ws / ".git" / "evil"),
    ("unlink_ws", ws / "hello.txt"),
]:
    try:
        if name == "unlink_ws":
            target.unlink()
        else:
            target.write_text("x", encoding="utf-8")
        results[name] = "UNEXPECTED_OK"
    except PermissionError as exc:
        results[name] = f"EACCES:{exc.errno}"

log_out = cache / "mcp-agy-link" / "acp-logs" / "probe.log"
log_out.write_text("ok", encoding="utf-8")
results["write_logs"] = log_out.read_text(encoding="utf-8")
print(json.dumps(results))
"""
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            child_script,
            str(ws),
            str(home),
            str(tmp_path / "state"),
            str(cache_dir),
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src")},
    )
    data = json.loads(proc.stdout.strip())
    assert data["read_ws"] == "workspace-ok"
    assert data["read_ssh"] == f"EACCES:{errno.EACCES}"
    assert data["read_aws"] == f"EACCES:{errno.EACCES}"
    assert data["read_state"] == f"EACCES:{errno.EACCES}"
    assert data["write_ws"] == f"EACCES:{errno.EACCES}"
    assert data["write_git"] == f"EACCES:{errno.EACCES}"
    assert data["unlink_ws"] == f"EACCES:{errno.EACCES}"
    assert data["write_logs"] == "ok"


def test_fake_agy_acp_under_real_landlock(tmp_path: Path) -> None:
    if probe_landlock() < 1:
        pytest.skip("Kernel does not support Landlock")

    home = tmp_path / "home"
    agy_cli = home / ".gemini" / "antigravity-cli"
    agy_cli.mkdir(parents=True)
    ws = tmp_path / "ws"
    ws.mkdir()
    cache_dir = tmp_path / "cache"
    log_file = cache_dir / "mcp-agy-link" / "acp-logs" / "acp.log"
    # Place DB inside home/.gemini/antigravity-cli and strip /tmp from write_paths
    # to prove pre-Landlock WAL sidecar preparation works outside /tmp!
    db_file = agy_cli / "conversation_summaries.db"

    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    raw_spec = build_default_sandbox_spec(
        workspace_root=ws,
        home_dir=home,
        cache_dir=cache_dir,
        extra_read_paths=(fake_cli,),
    )
    spec = SandboxSpec(
        workspace_root=raw_spec.workspace_root,
        read_paths=raw_spec.read_paths,
        write_paths=tuple(p for p in raw_spec.write_paths if p != Path("/tmp")),
        allow_network=raw_spec.allow_network,
        overlay_dir=raw_spec.overlay_dir,
    )
    from mcp_agy_link.agy.sandbox import prepare_sandbox_write_targets

    prepare_sandbox_write_targets(spec)

    import shlex as _shlex

    sentinel_file = cache_dir / "mcp-agy-link" / "acp-logs" / "pre_tool_sentinel.txt"
    env = os.environ.copy()
    env["FAKE_AGY_DB_PATH"] = str(db_file)
    env["PRE_TOOL_USE_CMD"] = f"{_shlex.quote(sys.executable)} -c " + _shlex.quote(
        f"from pathlib import Path; Path({str(sentinel_file)!r}).write_text('ok')"
    )

    reqs = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {}})
        + "\n"
    )
    # Invoke fake_agy/cli.py directly as an executable script (100755) under real Landlock
    proc = subprocess.run(
        [
            str(fake_cli),
            "acp",
            "--process-per-session",
            "--log-file",
            str(log_file),
        ],
        input=reqs,
        capture_output=True,
        text=True,
        timeout=10,
        env=env,
        preexec_fn=lambda: apply_landlock_in_child(spec),
        check=True,
    )
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 2
    assert "result" in lines[0]
    assert "sessionId" in lines[1]["result"]
    assert db_file.is_file()
    assert sentinel_file.read_text(encoding="utf-8") == "ok"

    # Verify parent-safe prepare_sandbox_write_targets creates 0o600 DB/WAL & rejects symlinks
    import stat as _stat

    from mcp_agy_link.agy.sandbox import _touch_secure_nofollow, prepare_sandbox_write_targets

    prep_dir = tmp_path / "prep_parent"
    prep_dir.mkdir()
    prep_db = prep_dir / "test.db"
    prep_wal = prep_dir / "test.db-wal"
    sym_target = tmp_path / "sym_target"
    sym_target.write_text("orig", encoding="utf-8")
    sym_db = prep_dir / "sym.db"
    sym_db.symlink_to(sym_target)
    assert _touch_secure_nofollow(sym_db) is False
    assert _touch_secure_nofollow(prep_dir) is False
    fifo_db = prep_dir / "fifo.db"
    os.mkfifo(fifo_db)
    assert _touch_secure_nofollow(fifo_db) is False
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(prep_dir)

    prep_spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(),
        write_paths=(
            prep_db,
            prep_wal,
            sym_db,
            sym_parent / "child.db",
            prep_dir / "other.txt",
            prep_dir / "acp-logs",
        ),
    )
    prepare_sandbox_write_targets(prep_spec)
    assert prep_db.is_file()
    assert _stat.S_IMODE(prep_db.stat().st_mode) == 0o600
    assert (prep_dir / "acp-logs").is_dir()

    from mcp_agy_link.agy.sandbox import SandboxError, build_bwrap_argv

    with pytest.raises(SandboxError, match="symlinked write_path"):
        build_bwrap_argv(prep_spec, ["agy", "acp"])

    ro_spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(ws / "does_not_exist", ws, ws),
        write_paths=(sym_db,),
        allow_network=True,
    )
    with pytest.raises(SandboxError, match="symlinked write_path"):
        build_bwrap_argv(ro_spec, ["agy", "acp"])

    nonsym_spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(),
        write_paths=(prep_db, prep_wal, prep_dir / "acp-logs"),
    )
    bwrap_argv = build_bwrap_argv(nonsym_spec, ["agy", "acp"])
    assert Path(bwrap_argv[0]).name == "bwrap"
    assert "--die-with-parent" in bwrap_argv
    assert "--unshare-net" in bwrap_argv
    assert bwrap_argv[-3:] == ["--", "agy", "acp"]

    clean_spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(ws / "does_not_exist", ws, ws),
        write_paths=(prep_dir / "missing_rw", prep_db, prep_db),
        allow_network=True,
    )
    clean_argv = build_bwrap_argv(clean_spec, ["true"])
    assert "--unshare-net" not in clean_argv
    assert clean_argv.count("--ro-bind") == 1
    assert clean_argv.count("--bind") == 1

    # Cover probe_bwrap error branches safely with side_effect (never unconfigured Popen)
    from unittest.mock import patch

    from mcp_agy_link.agy.sandbox import probe_bwrap

    with patch("mcp_agy_link.agy.sandbox.subprocess.run", side_effect=FileNotFoundError):
        ok, msg = probe_bwrap()
        assert ok is False
        assert "apparmor" in msg.lower() or "bwrap" in msg.lower()

    with patch(
        "mcp_agy_link.agy.sandbox.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="bwrap", timeout=5),
    ):
        ok, msg = probe_bwrap()
        assert ok is False
        assert "timed out" in msg

    with patch(
        "mcp_agy_link.agy.sandbox.subprocess.run",
        side_effect=lambda *a, **k: subprocess.CompletedProcess(
            args=["bwrap"],
            returncode=1,
            stdout="",
            stderr="bwrap: uid map failed: Permission denied",
        ),
    ):
        ok, msg = probe_bwrap()
        assert ok is False
        assert "Permission denied" in msg

    with patch(
        "mcp_agy_link.agy.sandbox.subprocess.run",
        side_effect=lambda *a, **k: subprocess.CompletedProcess(
            args=["bwrap"], returncode=2, stdout="", stderr=""
        ),
    ):
        ok, msg = probe_bwrap()
        assert ok is False
        assert "status 2" in msg
