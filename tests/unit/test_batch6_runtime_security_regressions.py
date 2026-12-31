"""Regression tests for Batch 6 (config-cli-container-supply) security findings.

Covers SEC-RUNTIME-001 through SEC-RUNTIME-010.
"""

from __future__ import annotations

import io
import json
import os
import shlex
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_agy_link import cli
from mcp_agy_link.agy.doctor import (
    DoctorReport,
    _read_rpc_response_by_id,
    _run_acp_handshake,
    _run_pre_tool_use_probe,
    _sanitized_probe_env,
    run_doctor,
)
from mcp_agy_link.agy.sandbox import SandboxError, SandboxSpec, apply_landlock_in_child
from mcp_agy_link.config import (
    AppConfig,
    _ensure_bounded_home_workspace,
    ensure_no_project_dir,
    resolve_default_workspace_dir,
    validate_safe_workspace_root,
    validate_trusted_proxies,
)
from mcp_agy_link.mcp_server.http_app import _parse_trusted_networks


def test_sec_runtime_001_dockerfile_and_compose_hardened() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    compose_yml = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")

    assert "bubblewrap" in dockerfile
    assert 'CMD ["up", "--bind", "127.0.0.1", "--port", "8787"]' in dockerfile
    assert 'CMD ["up", "--bind", "0.0.0.0"' not in dockerfile

    assert "network_mode: host" not in compose_yml
    assert '"${MCP_AGY_PUBLISH_HOST:-127.0.0.1}:${MCP_AGY_PORT:-8787}:8787"' in compose_yml
    assert "${MCP_AGY_BIND_HOST:-0.0.0.0}" in compose_yml
    assert "MCP_AGY_NO_YOLO:" in compose_yml
    assert "no-new-privileges:true" in compose_yml
    assert "read_only: true" in compose_yml
    assert "agylink.hackedyour.info" not in compose_yml
    assert "192.168.1.107" not in compose_yml
    assert "storage.googleapis.com" not in compose_yml
    assert "X-Forwarded-Proto" not in compose_yml
    assert 'MCP_AGY_TRUSTED_PROXIES: "${MCP_AGY_TRUSTED_PROXIES:-127.0.0.1,::1}"' in compose_yml


def test_sec_runtime_002_compose_mounts_and_allow_yolo_default(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    compose_yml = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")

    assert "/git:" not in compose_yml
    assert "/gemini-agy-link:" not in compose_yml
    assert "AGY_UID and AGY_GID MUST be non-zero" in compose_yml

    ws = tmp_path / "ws"
    ws.mkdir()
    cfg = AppConfig.from_env(default_dir=ws, env={})
    assert cfg.allow_yolo is True


def test_sec_runtime_003_doctor_fail_closed_without_sandbox_and_early_euid(
    tmp_path: Path,
) -> None:
    # 1. euid=0 fails closed BEFORE resolve_default_workspace_dir or probe_bwrap
    with (
        patch("mcp_agy_link.agy.doctor.os.geteuid", return_value=0),
        patch(
            "mcp_agy_link.agy.doctor.resolve_default_workspace_dir",
            side_effect=AssertionError("should not resolve workspace when euid=0"),
        ),
        patch(
            "mcp_agy_link.agy.doctor.probe_bwrap",
            side_effect=AssertionError("should not probe bwrap when euid=0"),
        ),
    ):
        rep_root = run_doctor(cli_db_path=tmp_path / "absent.db")
    assert rep_root.healthy is False
    assert rep_root.uid_check_ok is False
    assert rep_root.acp_handshake_ok is False

    # 2. landlock_abi < 1 fails closed without spawning probes
    with (
        patch("mcp_agy_link.agy.doctor.probe_landlock", return_value=0),
        patch(
            "mcp_agy_link.agy.doctor._run_acp_handshake",
            side_effect=AssertionError("must not run unsandboxed ACP probe"),
        ),
    ):
        rep_no_ll = run_doctor(workspace_root=tmp_path, cli_db_path=tmp_path / "absent.db")
    assert rep_no_ll.healthy is False
    assert rep_no_ll.acp_handshake_ok is False
    assert rep_no_ll.pre_tool_use_ok is False
    assert rep_no_ll.network_isolation == "none"

    # 3. Direct helper calls also fail closed when landlock_abi < 1
    ok, detail, pre_ok = _run_acp_handshake("agy", tmp_path, 0)
    assert ok is False
    assert pre_ok is False
    assert "landlock_abi < 1" in detail
    assert (
        _run_pre_tool_use_probe(
            tmp_path,
            SandboxSpec(workspace_root=tmp_path, read_paths=(), write_paths=()),
            0,
            tmp_path,
        )
        is False
    )

    # 4. Group/world-writable profile parent directory fails _check_uid_and_db
    bad_parent = tmp_path / "bad_parent"
    bad_parent.mkdir()
    bad_parent.chmod(0o777)
    try:
        rep_bad_mode = run_doctor(
            workspace_root=tmp_path,
            cli_db_path=bad_parent / "conversation_summaries.db",
        )
        assert rep_bad_mode.uid_check_ok is False
        assert "group- or world-writable" in rep_bad_mode.uid_check_detail
    finally:
        bad_parent.chmod(0o700)

    # 5. Healthy report reports actual isolation (never bwrap_unshare_net when bwrap isn't run)
    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    fake_agy = f"{shlex.quote(sys.executable)} {shlex.quote(str(fake_cli))}"
    fake_db_dir = tmp_path / "fake_db"
    fake_db_dir.mkdir()
    rep_ok = run_doctor(
        agy_bin=fake_agy,
        workspace_root=repo_root,
        cli_db_path=tmp_path / "absent.db",
        overlay_app_data_dir=tmp_path / "ov",
        extra_write_paths=(fake_db_dir,),
        probe_env_overrides={"FAKE_AGY_DB_PATH": str(fake_db_dir / "fake.db")},
    )
    assert rep_ok.healthy is True
    assert rep_ok.network_isolation == "hook_guard_only_landlock_fs"


def test_sec_runtime_004_uvicorn_proxy_headers_false_and_wildcard_cidr_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.delenv("MCP_AGY_TRUSTED_PROXIES", raising=False)

    captured_kwargs: dict[str, object] = {}
    captured_proxies: list[tuple[str, ...]] = []

    def _fake_create_http_app(cfg: AppConfig, **kwargs: object) -> object:
        del cfg
        tp = kwargs.get("trusted_proxies")
        assert isinstance(tp, tuple)
        captured_proxies.append(tp)
        return object()

    def _fake_uvicorn_run(app: object, **kwargs: object) -> None:
        del app
        captured_kwargs.update(kwargs)

    monkeypatch.setattr("mcp_agy_link.mcp_server.http_app.create_http_app", _fake_create_http_app)
    monkeypatch.setattr("uvicorn.run", _fake_uvicorn_run)

    rc = cli.main(
        [
            "up",
            "--default-dir",
            str(ws),
            "--trusted-proxy",
            "10.0.0.5",
        ]
    )
    assert rc == 0
    assert captured_kwargs["proxy_headers"] is False
    assert captured_kwargs["forwarded_allow_ips"] == ""
    # Explicit --trusted-proxy replaces defaults rather than appending 127.0.0.1, ::1
    assert captured_proxies == [("10.0.0.5",)]

    # Without --trusted-proxy, defaults from cfg.trusted_proxies are used
    captured_proxies.clear()
    assert cli.main(["up", "--default-dir", str(ws)]) == 0
    assert captured_proxies == [("127.0.0.1", "::1")]

    for bad_cidr in ("0.0.0.0/0", "::/0"):
        with pytest.raises(ValueError, match="Wildcard /0"):
            validate_trusted_proxies([bad_cidr])
        with pytest.raises(ValueError, match="Wildcard /0"):
            _parse_trusted_networks([bad_cidr])
        with pytest.raises(ValueError, match="Wildcard /0"):
            AppConfig.from_env(
                default_dir=ws,
                env={"MCP_AGY_TRUSTED_PROXIES": bad_cidr},
            )


def test_sec_runtime_005_appconfig_fail_closed_booleans_and_field_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # Invalid MCP_AGY_NO_YOLO fails closed with ValueError
    for bad_bool in ("enabled", "tru", "maybe"):
        with pytest.raises(ValueError, match="Invalid boolean"):
            AppConfig.from_env(default_dir=ws, env={"MCP_AGY_NO_YOLO": bad_bool})

    # Blank default_dir is rejected
    with pytest.raises(ValueError, match="blank"):
        resolve_default_workspace_dir("   ")

    # home_dir is preserved and process os.environ XDG_STATE_HOME does not leak
    custom_home = tmp_path / "home"
    custom_home.mkdir()
    ws_in_home = custom_home / "proj"
    ws_in_home.mkdir()
    leaked_state = tmp_path / "leaked_state"
    monkeypatch.setenv("XDG_STATE_HOME", str(leaked_state))
    cfg = AppConfig.from_env(
        default_dir=ws_in_home,
        home_dir=custom_home,
        env={"XDG_STATE_HOME": str(tmp_path / "clean_state")},
    )
    assert cfg.home_dir == custom_home

    # Numeric, title prefix, and URL validations
    with pytest.raises(ValueError, match="session_idle_timeout_seconds"):
        AppConfig(
            default_dir=ws,
            state_dir=tmp_path / "s",
            state_db_path=tmp_path / "s" / "state.db",
            cache_dir=tmp_path / "c",
            session_idle_timeout_seconds=True,
        )
    with pytest.raises(ValueError, match="session_idle_timeout_seconds"):
        AppConfig(
            default_dir=ws,
            state_dir=tmp_path / "s",
            state_db_path=tmp_path / "s" / "state.db",
            cache_dir=tmp_path / "c",
            session_idle_timeout_seconds=99_999_999.0,
        )
    with pytest.raises(ValueError, match="new_title_prefix"):
        AppConfig(
            default_dir=ws,
            state_dir=tmp_path / "s",
            state_db_path=tmp_path / "s" / "state.db",
            cache_dir=tmp_path / "c",
            new_title_prefix="bad\nprefix",
        )
    with pytest.raises(ValueError, match="public_url"):
        AppConfig(
            default_dir=ws,
            state_dir=tmp_path / "s",
            state_db_path=tmp_path / "s" / "state.db",
            cache_dir=tmp_path / "c",
            public_url="ftp://invalid.example.com",
        )

    # _ensure_bounded_home_workspace enforces 0o700 on pre-existing ~/Antigravity
    antigravity_dir = custom_home / "Antigravity"
    antigravity_dir.mkdir(mode=0o755)
    antigravity_dir.chmod(0o755)
    bounded = _ensure_bounded_home_workspace(custom_home)
    assert bounded == antigravity_dir.resolve()
    assert (os.stat(bounded).st_mode & 0o777) == 0o700


def test_sec_runtime_006_os_subtree_rejection_and_expanded_vaults(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()

    # Subtrees of OS roots are rejected
    for os_sub in (Path("/etc/ssl"), Path("/proc/self"), Path("/dev/shm")):
        if os_sub.exists():
            with pytest.raises(ValueError, match="protected OS root"):
                validate_safe_workspace_root(os_sub, home_dir=fake_home)

    # pytest tmp_path under /tmp/pytest-of-* remains valid
    ws = tmp_path / "valid_ws"
    ws.mkdir()
    assert validate_safe_workspace_root(ws, home_dir=fake_home) == ws.resolve()

    # Expanded home vaults are rejected
    for rel_vault in (
        ".local/share/keyrings",
        ".pki",
        ".npmrc",
        ".netrc",
        ".pypirc",
        ".git-credentials",
        ".config/op",
        ".config/1Password",
        ".mozilla",
        ".config/google-chrome",
        ".config/chromium",
    ):
        vault_dir = fake_home / rel_vault
        vault_dir.mkdir(parents=True, exist_ok=True)
        with pytest.raises(ValueError, match="vault"):
            validate_safe_workspace_root(vault_dir, home_dir=fake_home)


def test_sec_runtime_007_hook_guard_bounded_stdin_strict_json_and_casefold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Oversized stdin (> 1 MiB) is denied
    monkeypatch.setattr(sys, "stdin", io.StringIO("x" * (1024 * 1024 + 10)))
    assert cli.main(["hook-guard", "--workspace", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "deny"
    assert "1 MiB" in out["reason"]

    # 2. Non-standard JSON constant (NaN) is denied
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"tool_name": NaN}'))
    assert cli.main(["hook-guard", "--workspace", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "deny"
    assert "Non-standard JSON constant" in out["reason"]

    # 3. Deeply nested JSON triggering RecursionError is denied cleanly
    deep_json = '{"a":' * 2000 + "1" + "}" * 2000
    monkeypatch.setattr(sys, "stdin", io.StringIO(deep_json))
    assert cli.main(["hook-guard", "--workspace", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "deny"

    # 4. Unicode NFKC/casefold colliding keys are rejected
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"ﬁle": 1, "FILE": 2}'))
    assert cli.main(["hook-guard", "--workspace", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "deny"
    assert "Duplicate" in out["reason"]

    # 5. Unexpected exception inside evaluate_pre_tool_use fails closed with JSON deny
    monkeypatch.setattr(
        "mcp_agy_link.security.hook_guard.evaluate_pre_tool_use",
        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"tool_name": "read_file"}'))
    assert cli.main(["hook-guard", "--workspace", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "deny"
    assert "boom" in out["reason"]


def test_sec_runtime_008_toctou_symlink_and_doctor_extra_read_paths(tmp_path: Path) -> None:
    real_ws = tmp_path / "real_ws"
    real_ws.mkdir()
    sym_ws = tmp_path / "sym_ws"
    sym_ws.symlink_to(real_ws)

    spec = SandboxSpec(workspace_root=sym_ws, read_paths=(sym_ws,), write_paths=())
    with pytest.raises(SandboxError, match="symlinked workspace_root"):
        apply_landlock_in_child(spec)

    # _run_acp_handshake does not expand arbitrary cmd[1:] vault tokens into extra_read_paths
    vault_arg = tmp_path / "fake_vault"
    vault_arg.mkdir()
    captured_specs: list[SandboxSpec] = []

    from mcp_agy_link.agy.sandbox import build_default_sandbox_spec

    orig_build = build_default_sandbox_spec

    def _spy_build(**kwargs: object) -> SandboxSpec:
        s = orig_build(**kwargs)  # type: ignore[arg-type]
        captured_specs.append(s)
        return s

    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    cmd_str = (
        f"{shlex.quote(sys.executable)} {shlex.quote(str(fake_cli))} {shlex.quote(str(vault_arg))}"
    )
    with patch("mcp_agy_link.agy.doctor.build_default_sandbox_spec", side_effect=_spy_build):
        _run_acp_handshake(
            cmd_str,
            real_ws,
            1,
            overlay_app_data_dir=tmp_path / "ov",
        )
    assert captured_specs
    assert str(vault_arg) not in {str(p) for p in captured_specs[0].read_paths}


def test_sec_runtime_009_doctor_sanitized_env_bounded_rpc_redaction_and_hook_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MY_SECRET_TOKEN", "ghp_secret1234567890abcdef")
    env_real = _sanitized_probe_env(include_pythonpath=False)
    assert "MY_SECRET_TOKEN" not in env_real
    assert "FAKE_AGY_DB_PATH" not in env_real
    assert env_real["PYTHONSAFEPATH"] == "1"

    # Empty bwrap_detail in to_human() does not raise IndexError
    rep = DoctorReport(
        healthy=False,
        euid=1000,
        uid_check_ok=True,
        uid_check_detail="ok",
        landlock_abi=1,
        bwrap_ok=False,
        bwrap_detail="",
        acp_handshake_ok=False,
        acp_handshake_detail="fail",
        pre_tool_use_ok=False,
    )
    assert "bwrap:         WARN ()" in rep.to_human()

    # Invalid shlex in agy_bin
    ok_shlex, detail_shlex, _ = _run_acp_handshake('agy "unclosed', tmp_path, 1)
    assert ok_shlex is False
    assert "invalid agy binary" in detail_shlex

    # Boolean id: true is NOT treated as integer 1
    import subprocess as _sp
    import time as _time

    with _sp.Popen(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                'sys.stdout.write(\'\\n{"jsonrpc":"2.0","id":true,"result":{}}\\n\'); '
                "sys.stdout.flush()"
            ),
        ],
        stdout=_sp.PIPE,
    ) as proc:
        resp, err = _read_rpc_response_by_id(proc, 1, _time.monotonic() + 5.0)
        assert resp is None
        assert err == "EOF"


def test_sec_runtime_010_ensure_no_project_dir_validates_before_mkdir_or_fchmod(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # Overlapping no_project_dir fails BEFORE creating directory on disk
    bad_no_proj = ws / "nested_no_proj"
    cfg_overlap = AppConfig(
        default_dir=ws,
        state_dir=tmp_path / "state",
        state_db_path=tmp_path / "state" / "state.db",
        cache_dir=tmp_path / "cache" / "acp-logs",
        no_project_dir=bad_no_proj,
    )
    with pytest.raises(ValueError, match="overlaps"):
        ensure_no_project_dir(cfg_overlap, pathway="low")
    assert not bad_no_proj.exists()

    # Non-empty Pathway 1 dir with mode 0o755 fails BEFORE fchmod mutates permissions
    existing_no_proj = tmp_path / "no-project"
    existing_no_proj.mkdir(mode=0o755)
    existing_no_proj.chmod(0o755)
    (existing_no_proj / "planted.txt").write_text("x", encoding="utf-8")
    cfg_non_empty = AppConfig(
        default_dir=ws,
        state_dir=tmp_path / "state",
        state_db_path=tmp_path / "state" / "state.db",
        cache_dir=tmp_path / "cache" / "acp-logs",
        no_project_dir=existing_no_proj,
    )
    with pytest.raises(ValueError, match="non-empty"):
        ensure_no_project_dir(cfg_non_empty, pathway="low")
    assert (os.stat(existing_no_proj).st_mode & 0o777) == 0o755


def test_sec_runtime_batch6_edge_cases_and_branch_coverage(tmp_path: Path) -> None:
    import subprocess as _sp
    import time as _time

    from mcp_agy_link.agy.doctor import _extract_staged_hook_cmd
    from mcp_agy_link.config import _parse_bool, _validate_http_url

    # config.py helper edge cases
    assert _parse_bool("   ", default=True) is True
    assert _parse_bool("unrecognized", default=False, strict=False) is False
    assert validate_trusted_proxies(["127.0.0.1", " ", "127.0.0.1"]) == ("127.0.0.1",)
    assert _validate_http_url("   ", field_name="public_url") is None

    # ensure_no_project_dir parent symlink and 0o777 parent checks
    ws = tmp_path / "ws"
    ws.mkdir()
    real_p = tmp_path / "real_p"
    real_p.mkdir()
    sym_p = tmp_path / "sym_p"
    sym_p.symlink_to(real_p)
    cfg_sym = AppConfig(
        default_dir=ws,
        state_dir=tmp_path / "s",
        state_db_path=tmp_path / "s" / "state.db",
        cache_dir=tmp_path / "c" / "acp-logs",
        no_project_dir=sym_p / "np",
    )
    with pytest.raises(ValueError, match="unsafe no-project parent"):
        ensure_no_project_dir(cfg_sym, pathway="low")

    bad_p = tmp_path / "bad_p"
    bad_p.mkdir()
    bad_p.chmod(0o777)
    try:
        with pytest.raises(ValueError, match="group/world-writable|group- or world-writable"):
            cfg_bad_p = AppConfig(
                default_dir=ws,
                state_dir=tmp_path / "s",
                state_db_path=tmp_path / "s" / "state.db",
                cache_dir=tmp_path / "c" / "acp-logs",
                no_project_dir=bad_p / "np",
            )
            ensure_no_project_dir(cfg_bad_p, pathway="low")
    finally:
        bad_p.chmod(0o700)

    # _extract_staged_hook_cmd symlink and malformed entry checks
    ov = tmp_path / "ov"
    ov.mkdir()
    s_file = ov / "settings.json"
    h_file = ov / "hooks.json"
    s_file.write_text(
        '{"toolPermission":"strict","allowNonWorkspaceAccess":false}', encoding="utf-8"
    )
    real_h = ov / "real_hooks.json"
    real_h.write_text("{}", encoding="utf-8")
    h_file.symlink_to(real_h)
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    h_file.unlink()
    h_file.write_text('{"hooks":{"PreToolUse":["bad"]}}', encoding="utf-8")
    assert _extract_staged_hook_cmd(h_file, s_file) is None
    h_file.write_text('{"hooks":{"PreToolUse":[{"hooks":["bad"]}]}}', encoding="utf-8")
    assert _extract_staged_hook_cmd(h_file, s_file) is None

    # _read_rpc_response_by_id oversized line (> 1 MiB)
    with _sp.Popen(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('x' * (1024 * 1024 + 32)); sys.stdout.flush()",
        ],
        stdout=_sp.PIPE,
    ) as proc:
        resp, err = _read_rpc_response_by_id(proc, 1, _time.monotonic() + 5.0)
        assert resp is None
        assert err is not None and "maximum size" in err

    # _read_rpc_response_by_id handles OSError on os.read
    with (
        _sp.Popen([sys.executable, "-c", "pass"], stdout=_sp.PIPE) as proc_err,
        patch("mcp_agy_link.agy.doctor.os.read", side_effect=OSError("bad fd")),
    ):
        resp_err, err_msg = _read_rpc_response_by_id(proc_err, 1, _time.monotonic() + 5.0)
        assert resp_err is None
        assert err_msg is not None and "RPC read error" in err_msg

    # _run_acp_handshake fails closed if safe_terminate_sync returns False
    repo_root = Path(__file__).resolve().parents[2]
    fake_cli = repo_root / "tests" / "fake_agy" / "cli.py"
    fake_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(fake_cli))}"
    fake_db_term_dir = tmp_path / "fake_term_db"
    fake_db_term_dir.mkdir()
    with patch("mcp_agy_link.agy.doctor.safe_terminate_sync", return_value=False):
        ok_term, detail_term, _ = _run_acp_handshake(
            fake_cmd,
            ws,
            1,
            overlay_app_data_dir=tmp_path / "ov_term",
            extra_read_paths=(fake_cli,),
            extra_write_paths=(fake_db_term_dir,),
            probe_env_overrides={"FAKE_AGY_DB_PATH": str(fake_db_term_dir / "fake.db")},
        )
    assert ok_term is False
    assert "clean termination" in detail_term

    # ensure_no_project_dir rejects symlinked target and POSIX missing O_NOFOLLOW
    sym_target = tmp_path / "sym_np"
    real_target = tmp_path / "real_np"
    real_target.mkdir()
    sym_target.symlink_to(real_target)
    cfg_sym_t = AppConfig(
        default_dir=ws,
        state_dir=tmp_path / "s",
        state_db_path=tmp_path / "s" / "state.db",
        cache_dir=tmp_path / "c" / "acp-logs",
        no_project_dir=sym_target,
    )
    with pytest.raises(ValueError, match="unsafe no-project directory"):
        ensure_no_project_dir(cfg_sym_t, pathway="low")

    with (
        patch("mcp_agy_link.config._O_NOFOLLOW", 0),
        pytest.raises(ValueError, match="O_NOFOLLOW"),
    ):
        ensure_no_project_dir(cfg_sym_t, pathway="low")

    # _read_rpc_response_by_id skips blank lines and _read_overlay_json_nofollow rejects empty files
    with _sp.Popen(
        [sys.executable, "-c", "import sys; sys.stdout.write('\\n\\n'); sys.stdout.flush()"],
        stdout=_sp.PIPE,
    ) as proc_blank:
        resp_b, err_b = _read_rpc_response_by_id(proc_blank, 1, _time.monotonic() + 5.0)
        assert resp_b is None
        assert err_b == "EOF"

    empty_h = ov / "empty_hooks.json"
    empty_h.write_text("", encoding="utf-8")
    assert _extract_staged_hook_cmd(empty_h, s_file) is None

    # no_project_dir_path rejects invalid pathway
    from mcp_agy_link.config import no_project_dir_path

    with pytest.raises(ValueError, match="Unsupported pathway"):
        no_project_dir_path(cfg_sym_t, pathway="invalid")
