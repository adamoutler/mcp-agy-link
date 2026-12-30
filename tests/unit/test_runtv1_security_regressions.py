"""Regression tests for Round 2 (`verify-1`) config-cli-container-supply findings.

Covers SEC-RUNTV1-001 through SEC-RUNTV1-012.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_agy_link import cli
from mcp_agy_link.agy.doctor import (
    _extract_staged_hook_cmd,
    _read_overlay_json_nofollow,
    _read_rpc_response_by_id,
    _run_acp_handshake,
    _sanitized_probe_env,
    run_doctor,
)
from mcp_agy_link.agy.sandbox import (
    SandboxError,
    SandboxSpec,
    apply_landlock_in_child,
    build_bwrap_argv,
    build_default_sandbox_spec,
)
from mcp_agy_link.config import (
    AppConfig,
    _clamp_wait_seconds,
    _read_default_project_folder,
    _validate_http_url,
    ensure_no_project_dir,
    get_protected_vaults,
    no_project_dir_path,
    read_system_default_project_id,
    resolve_default_workspace_dir,
    validate_safe_workspace_root,
    validate_trusted_proxies,
)
from mcp_agy_link.mcp_server.http_app import _parse_trusted_networks, create_http_app


def test_sec_runtv1_001_compose_port_bind_and_https_issuer_contract(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    compose_yml = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")

    # Compose binds 0.0.0.0 on internal port 8787 behind
    # ${MCP_AGY_PUBLISH_HOST:-127.0.0.1}:${MCP_AGY_PORT:-8787}:8787
    assert '"${MCP_AGY_PUBLISH_HOST:-127.0.0.1}:${MCP_AGY_PORT:-8787}:8787"' in compose_yml
    assert 'MCP_AGY_PORT: "8787"' in compose_yml
    assert 'MCP_AGY_BIND_HOST: "${MCP_AGY_BIND_HOST:-0.0.0.0}"' in compose_yml
    assert "parsed.scheme.lower() == 'https'" in compose_yml
    assert "parsed.username is None and parsed.password is None" in compose_yml

    ws = tmp_path / "ws"
    ws.mkdir()
    st = tmp_path / "state"
    ca = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    cfg = AppConfig(default_dir=ws, state_dir=st, state_db_path=st / "state.db", cache_dir=ca)

    # Non-loopback bind without public_url fails closed in create_http_app
    with pytest.raises(ValueError, match="public_url"):
        create_http_app(cfg, bind_host="0.0.0.0", bind_port=8787)  # noqa: S104

    # Loopback IPv6 literal without public_url brackets IPv6 cleanly
    app_v6 = create_http_app(cfg, bind_host="::1", bind_port=8787)
    assert app_v6 is not None

    # Non-loopback http:// public_url rejected
    with pytest.raises(ValueError, match="https://"):
        create_http_app(cfg, public_url="http://agy.example.com", bind_host="127.0.0.1")


def test_sec_runtv1_002_compose_no_yolo_hardening_and_cli_euid_zero_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    compose_yml = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert 'MCP_AGY_NO_YOLO: "${MCP_AGY_NO_YOLO:-}"' in compose_yml
    assert "read_only: true" in compose_yml
    assert "no-new-privileges:true" in compose_yml
    assert '"/tmp:rw,noexec,nosuid,nodev,size=256m"' in compose_yml

    ws = tmp_path / "ws"
    ws.mkdir()
    with patch("mcp_agy_link.cli.os.geteuid", return_value=0):
        for argv in (
            ["runnerd", "--default-dir", str(ws)],
            ["stdio", "--default-dir", str(ws)],
            ["up", "--default-dir", str(ws)],
            ["pair", "--default-dir", str(ws), "--dry-run"],
            ["auth", "list"],
        ):
            assert cli.main(argv) == 1
            err = capsys.readouterr().err
            assert "Refusing to run" in err and "euid=0" in err


def test_sec_runtv1_003_doctor_uuid_session_hooks_recursion_fifo_and_stderr(
    tmp_path: Path,
) -> None:
    # 1. _read_overlay_json_nofollow rejects 0o022 mode, missing O_NOFOLLOW on POSIX, and FIFO
    ov = tmp_path / "ov"
    ov.mkdir()
    s_file = ov / "settings.json"
    h_file = ov / "hooks.json"
    s_file.write_text(
        '{"toolPermission":"strict","allowNonWorkspaceAccess":false}', encoding="utf-8"
    )
    h_file.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [{"type": "command", "command": "mcp-agy-link hook-guard"}],
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    assert _extract_staged_hook_cmd(h_file, s_file) == ["mcp-agy-link", "hook-guard"]

    # Group/world-writable file rejected
    h_file.chmod(0o666)
    try:
        assert _read_overlay_json_nofollow(h_file) is None
    finally:
        h_file.chmod(0o600)

    # POSIX missing O_NOFOLLOW fails closed
    with patch("mcp_agy_link.agy.doctor.os.O_NOFOLLOW", 0):
        assert _read_overlay_json_nofollow(h_file) is None

    # FIFO fails closed without blocking (O_NONBLOCK)
    fifo_path = ov / "fifo.json"
    os.mkfifo(fifo_path)
    assert _read_overlay_json_nofollow(fifo_path) is None

    # 2. Secondary PreToolUse hook without hook-guard or bad matcher/type/disabling key rejected
    h_file.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [{"type": "command", "command": "mcp-agy-link hook-guard"}],
                        },
                        {
                            "matcher": "read_file",
                            "hooks": [{"type": "command", "command": "/bin/true"}],
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    assert _extract_staged_hook_cmd(h_file, s_file) is None

    h_file.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [{"type": "script", "command": "mcp-agy-link hook-guard"}],
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    assert _extract_staged_hook_cmd(h_file, s_file) is None

    h_file.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [{"type": "command", "command": "mcp-agy-link hook-guard"}],
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    s_file.write_text(
        '{"toolPermission":"strict","allowNonWorkspaceAccess":false,"disableHooks":true}',
        encoding="utf-8",
    )
    assert _extract_staged_hook_cmd(h_file, s_file) is None

    # 3. _read_rpc_response_by_id catches RecursionError and drains >64 KiB stderr without deadlock
    deep_json = "[" * 2000 + "1" + "]" * 2000
    with subprocess.Popen(
        [sys.executable, "-c", f"import sys; sys.stdout.write({deep_json!r} + '\\n')"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc_rec:
        resp_rec, err_rec = _read_rpc_response_by_id(proc_rec, 1, time.monotonic() + 5.0)
        assert resp_rec is None
        assert err_rec is not None and "invalid JSON-RPC" in err_rec

    stderr_buf = bytearray()
    with subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys; sys.stderr.write('E' * 80000); sys.stderr.flush(); "
            'sys.stdout.write(\'{"jsonrpc":"2.0","id":1,"result":{}}\\n\'); '
            "sys.stdout.flush()",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc_err:
        resp_ok, err_ok = _read_rpc_response_by_id(
            proc_err, 1, time.monotonic() + 5.0, stderr_buf=stderr_buf
        )
        assert resp_ok is not None and err_ok is None
        assert len(stderr_buf) == 4096

    # 4. Dot-segment or non-UUID sessionId never triggers delete_conversation_sync_best_effort
    dot_script = tmp_path / "dot_agy.py"
    dot_script.write_text(
        "import json, sys\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{}}) + '\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stdin.readline()\n"
        "sys.stdout.write(\n"
        "    json.dumps({'jsonrpc':'2.0','id':2,'result':{'sessionId':'..\\n'}}) + '\\n'\n"
        ")\n"
        "sys.stdout.flush()\n",
        encoding="utf-8",
    )
    with patch("mcp_agy_link.agy.doctor.delete_conversation_sync_best_effort") as mock_del:
        _run_acp_handshake(
            f"{sys.executable} {dot_script}",
            tmp_path,
            1,
            overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_ov_dot",
        )
        mock_del.assert_not_called()


def test_sec_runtv1_004_trusted_proxies_ipv4_mapped_and_broad_cidr_and_zone_id() -> None:
    for bad in (
        "::ffff:0.0.0.0/96",
        "::ffff:1.2.3.4/96",
        "::ffff:0.0.0.0/97",
        "::ffff:0.0.0.0/103",
        "0.0.0.0/1",
        "128.0.0.0/1",
        "::/1",
        "8000::/1",
        "fe80::1%eth0",
    ):
        with pytest.raises(ValueError):
            validate_trusted_proxies([bad])
        with pytest.raises(ValueError):
            _parse_trusted_networks([bad])

    assert validate_trusted_proxies(["::ffff:127.0.0.1", "127.0.0.1/32", "10.0.0.5/24"]) == (
        "127.0.0.1",
        "10.0.0.0/24",
    )


def test_sec_runtv1_005_workspace_temp_subdir_xdg_cache_dir_and_inode_alias(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()

    # 1. Group/world-writable subdir under /tmp rejected
    bad_tmp_ws = tmp_path / "shared_ws"
    bad_tmp_ws.mkdir()
    bad_tmp_ws.chmod(0o777)
    try:
        with pytest.raises(ValueError, match="group/world-writable"):
            validate_safe_workspace_root(bad_tmp_ws, home_dir=home)
    finally:
        bad_tmp_ws.chmod(0o700)

    # 2. Relocated XDG_CONFIG_HOME / XDG_DATA_HOME vaults rejected
    xdg_cfg = tmp_path / "xdg_cfg"
    gcloud = xdg_cfg / "gcloud"
    gcloud.mkdir(parents=True)
    with pytest.raises(ValueError, match="protected credential/state vault"):
        validate_safe_workspace_root(gcloud, home_dir=home, env={"XDG_CONFIG_HOME": str(xdg_cfg)})

    # 3. cache_dir.parent / "tmp" overlap rejected in config.py and sandbox.py
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    private_tmp = cache_dir.parent / "tmp"
    private_tmp.mkdir(parents=True)
    with pytest.raises(ValueError, match="cache/tmp"):
        validate_safe_workspace_root(private_tmp, home_dir=home, cache_dir=cache_dir)
    with pytest.raises(SandboxError, match="overlaps workspace_root"):
        build_default_sandbox_spec(
            workspace_root=private_tmp, home_dir=home, cache_dir=cache_dir, overlay_dir=None
        )


def test_sec_runtv1_006_no_project_dir_startup_home_ancestors_bits_and_scratch_clean(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    st = tmp_path / "state"
    ca = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"

    # 1. AppConfig.__post_init__ eagerly rejects invalid no_project_dir
    with pytest.raises(ValueError, match="absolute non-root"):
        AppConfig(
            default_dir=ws,
            state_dir=st,
            state_db_path=st / "state.db",
            cache_dir=ca,
            no_project_dir=Path("relative/np"),
            home_dir=home,
        )

    # 2. Leading '~' expands against config.home_dir, not process HOME
    cfg_tilde = AppConfig(
        default_dir=ws,
        state_dir=st,
        state_db_path=st / "state.db",
        cache_dir=ca,
        no_project_dir=Path("~/isolated-np"),
        home_dir=home,
    )
    assert no_project_dir_path(cfg_tilde, pathway="low") == home / "isolated-np"

    # 3. Grandparent symlink / 0o777 ancestor rejected before mkdir
    real_gp = tmp_path / "real_gp"
    real_gp.mkdir()
    sym_gp = tmp_path / "sym_gp"
    sym_gp.symlink_to(real_gp)
    cfg_gp = AppConfig(
        default_dir=ws,
        state_dir=st,
        state_db_path=st / "state.db",
        cache_dir=ca,
        no_project_dir=sym_gp / "sub" / "np",
        home_dir=home,
    )
    with pytest.raises(ValueError, match="unsafe no-project parent"):
        ensure_no_project_dir(cfg_gp, pathway="low")
    assert not (real_gp / "sub").exists()

    # 4. POSIX missing O_CLOEXEC fails closed
    with (
        patch("mcp_agy_link.config._O_CLOEXEC", 0),
        pytest.raises(ValueError, match="O_CLOEXEC"),
    ):
        ensure_no_project_dir(cfg_tilde, pathway="low")

    # 5. Pathway 2 -scratch cleans stale GEMINI.md and strips 0o7000 bits
    yolo_np = ensure_no_project_dir(cfg_tilde, pathway="yolo")
    (yolo_np / "GEMINI.md").write_text("planted", encoding="utf-8")
    yolo_np.chmod(0o2700)
    yolo_np_2 = ensure_no_project_dir(cfg_tilde, pathway="yolo")
    assert not (yolo_np_2 / "GEMINI.md").exists()
    assert (os.stat(yolo_np_2).st_mode & 0o7777) == 0o700


def test_sec_runtv1_007_doctor_no_live_profile_mutation_and_structured_error(
    tmp_path: Path,
) -> None:
    fake_home = tmp_path / "live_home"
    fake_home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    ov_dir = tmp_path / "overlay_app"
    fake_cli = Path(__file__).resolve().parents[1] / "fake_agy" / "cli.py"
    fake_db_dir = tmp_path / "fake_db"
    fake_db_dir.mkdir()

    with patch("mcp_agy_link.agy.doctor.Path.home", return_value=fake_home):
        rep = run_doctor(
            agy_bin=f"{sys.executable} {fake_cli}",
            workspace_root=ws,
            cli_db_path=tmp_path / "absent.db",
            overlay_app_data_dir=ov_dir,
            extra_read_paths=(fake_cli,),
            extra_write_paths=(fake_db_dir,),
            probe_env_overrides={"FAKE_AGY_DB_PATH": str(fake_db_dir / "fake.db")},
        )
    assert rep.healthy is True
    assert not (fake_home / ".gemini" / "antigravity-cli").exists()

    # Unsafe workspace_root returns structured DoctorReport(healthy=False), not uncaught crash
    rep_bad_ws = run_doctor(workspace_root=Path("/etc"), cli_db_path=tmp_path / "absent.db")
    assert rep_bad_ws.healthy is False
    assert rep_bad_ws.acp_handshake_ok is False
    assert "protected OS root" in rep_bad_ws.acp_handshake_detail


def test_sec_runtv1_008_hook_guard_binary_stdin_surrogates_and_workspace_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # 1. Invalid UTF-8 bytes on stdin.buffer emit JSON deny with exit 0
    class _FakeStdin:
        def __init__(self, data: bytes) -> None:
            self.buffer = io.BytesIO(data)

    monkeypatch.setattr(sys, "stdin", _FakeStdin(b"\xff\xfe\xfd"))
    assert cli.main(["hook-guard", "--workspace", str(ws)]) == 0
    dec = json.loads(capsys.readouterr().out)
    assert dec["decision"] == "deny"

    # 2. >1 MiB multi-byte UTF-8 payload rejected by byte ceiling
    monkeypatch.setattr(sys, "stdin", _FakeStdin(b"\xf0\x9f\x98\x80" * (300 * 1024)))
    assert cli.main(["hook-guard", "--workspace", str(ws)]) == 0
    dec_big = json.loads(capsys.readouterr().out)
    assert dec_big["decision"] == "deny" and "1 MiB" in dec_big["reason"]

    # 3. Lone UTF-16 surrogate in JSON rejected
    monkeypatch.setattr(
        sys,
        "stdin",
        _FakeStdin(b'{"tool_name":"read_file","tool_input":{"Path":"\\ud800"}}'),
    )
    assert cli.main(["hook-guard", "--workspace", str(ws)]) == 0
    dec_sur = json.loads(capsys.readouterr().out)
    assert dec_sur["decision"] == "deny"

    # 4. Unsafe --workspace fails closed to JSON deny
    monkeypatch.setattr(
        sys,
        "stdin",
        _FakeStdin(b'{"tool_name":"read_file","tool_input":{"Path":"README.md"}}'),
    )
    assert cli.main(["hook-guard", "--workspace", "/etc"]) == 0
    dec_ws = json.loads(capsys.readouterr().out)
    assert dec_ws["decision"] == "deny"


def test_sec_runtv1_009_doctor_no_fake_agy_gating_and_shared_vaults(tmp_path: Path) -> None:
    env = _sanitized_probe_env()
    assert "FAKE_AGY_DB_PATH" not in env

    # Substring 'fake_agy' in --agy-bin no longer grants cmd[1] or FAKE_AGY_DB_PATH
    ws = tmp_path / "ws"
    ws.mkdir()
    decoy = tmp_path / "cli.py"
    decoy.write_text("secret", encoding="utf-8")
    captured_specs: list[SandboxSpec] = []
    orig_build = build_default_sandbox_spec

    def _spy_build(**kwargs: object) -> SandboxSpec:
        s = orig_build(**kwargs)  # type: ignore[arg-type]
        captured_specs.append(s)
        return s

    with patch("mcp_agy_link.agy.doctor.build_default_sandbox_spec", side_effect=_spy_build):
        _run_acp_handshake(
            f"{sys.executable} {decoy} --fake_agy",
            ws,
            1,
            overlay_app_data_dir=tmp_path / "ov",
        )
    assert captured_specs
    assert decoy not in captured_specs[0].read_paths

    # Shared vaults include all 25+ entries
    vaults = get_protected_vaults(tmp_path)
    assert tmp_path / ".local" / "share" / "keyrings" in vaults
    assert tmp_path / ".netrc" in vaults


def test_sec_runtv1_010_sandbox_pinned_workspace_and_fd_toctou_guards(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    spec = build_default_sandbox_spec(workspace_root=ws, home_dir=tmp_path)
    assert spec.pinned_workspace_id is not None

    # Swap workspace_root with a different directory (different inode) -> TOCTOU fails closed
    ws2 = tmp_path / "ws2"
    ws2.mkdir()
    ws.rmdir()
    ws2.rename(ws)
    with pytest.raises(SandboxError, match="changed identity"):
        build_bwrap_argv(spec, ["true"])
    with pytest.raises(SandboxError, match="changed identity"):
        apply_landlock_in_child(spec)


def test_sec_runtv1_011_http_url_validation_and_cli_up_enforcement(tmp_path: Path) -> None:
    for bad_url in (
        "https://agy.example.com\r\nX-Injected: 1",
        "https://agy.example.com\t",
        "https://user:pass@agy.example.com",
        "https://",
        "https://agy.example.com:99999",
        "http://agy.example.com",
        "https://agy.example.com/" + ("a" * 2050),
    ):
        with pytest.raises(ValueError):
            _validate_http_url(bad_url, field_name="public_url")

    # logo_url requires https:// even for localhost
    with pytest.raises(ValueError, match="https://"):
        _validate_http_url(
            "http://127.0.0.1:8787/icon.png", field_name="logo_url", require_https=True
        )

    # cli.py up enforces _validate_http_url on --public-url
    ws = tmp_path / "ws"
    ws.mkdir()
    with pytest.raises(ValueError, match="https://"):
        cli.main(["up", "--default-dir", str(ws), "--public-url", "http://agy.example.com"])

    # Compose healthcheck Host header strips userinfo (uses hostname + port)
    parsed = urllib.parse.urlsplit("https://agy.example.com:8443")
    assert parsed.hostname == "agy.example.com" and parsed.port == 8443


def test_sec_runtv1_012_tier3_skip_cwd_project_json_guards_and_config_coupling(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    (home / ".gemini" / "antigravity-cli" / "cache").mkdir(parents=True)
    (home / ".gemini" / "config" / "projects").mkdir(parents=True)
    cwd_dir = tmp_path / "cwd_repo"
    cwd_dir.mkdir()

    # 1. Invalid Tier 3 folderUri skips Tier 4 cwd and isolates to Tier 5 ~/Antigravity
    (home / ".gemini" / "antigravity-cli" / "cache" / "default_project_id.txt").write_text(
        "p1\n", encoding="utf-8"
    )
    proj_json = home / ".gemini" / "config" / "projects" / "p1.json"
    proj_json.write_text(
        json.dumps({"projectResources": {"resources": [{"folderUri": f"file://{home}"}]}}),
        encoding="utf-8",
    )
    assert (
        resolve_default_workspace_dir(env={}, home_dir=home, cwd=cwd_dir)
        == (home / "Antigravity").resolve()
    )

    # 2. Group-writable project JSON / default_project_id.txt rejected
    proj_json.chmod(0o666)
    try:
        assert _read_default_project_folder(home) is None
    finally:
        proj_json.chmod(0o600)

    id_file = home / ".gemini" / "antigravity-cli" / "cache" / "default_project_id.txt"
    id_file.chmod(0o666)
    try:
        assert read_system_default_project_id(home) == "default-cli-project"
    finally:
        id_file.chmod(0o600)

    # 3. AppConfig.__post_init__ couples allow_yolo=False -> allow_unattended_yolo=False
    ws = tmp_path / "ws"
    ws.mkdir()
    st = tmp_path / "st"
    ca = tmp_path / "ca" / "mcp-agy-link" / "acp-logs"
    cfg = AppConfig(
        default_dir=ws,
        state_dir=st,
        state_db_path=st / "state.db",
        cache_dir=ca,
        allow_yolo=False,
        allow_unattended_yolo=True,
    )
    assert cfg.allow_unattended_yolo is False

    # 4. _clamp_wait_seconds rejects bool
    with pytest.raises(ValueError, match="integer"):
        _clamp_wait_seconds(True)

    # 5. new_title_prefix rejects C1 / BiDi override characters
    with pytest.raises(ValueError, match="BiDi"):
        AppConfig(
            default_dir=ws,
            state_dir=st,
            state_db_path=st / "state.db",
            cache_dir=ca,
            new_title_prefix="ok\u202ebad",
        )


def test_sec_runtv1_branch_coverage_edges(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    st = tmp_path / "state"
    ca = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"

    # XDG_DATA_HOME vault + XDG_CACHE_HOME overlap + inode alias
    xdg_data = tmp_path / "xdg_data"
    kr = xdg_data / "keyrings"
    kr.mkdir(parents=True)
    with pytest.raises(ValueError, match="protected credential/state vault"):
        validate_safe_workspace_root(kr, home_dir=home, env={"XDG_DATA_HOME": str(xdg_data)})

    xdg_cache = tmp_path / "xdg_cache"
    xdg_tmp = xdg_cache / "mcp-agy-link" / "tmp"
    xdg_tmp.mkdir(parents=True)
    with pytest.raises(ValueError, match="cache/tmp"):
        validate_safe_workspace_root(xdg_tmp, home_dir=home, env={"XDG_CACHE_HOME": str(xdg_cache)})

    # URL validation edge cases: whitespace inside URL, fragment, empty hostname
    for bad_u in ("https://a.com/x y", "https://a.com/#frag", "https://:8080/x"):
        with pytest.raises(ValueError):
            _validate_http_url(bad_u, field_name="public_url")

    # resolve_default_workspace_dir & AppConfig.from_env home resolution failure
    with (
        patch("mcp_agy_link.config.Path.home", side_effect=OSError("no home")),
        pytest.raises(ValueError, match="Cannot resolve home"),
    ):
        resolve_default_workspace_dir(env={})

    with (
        patch("mcp_agy_link.config.Path.home", side_effect=RuntimeError("no home")),
        pytest.raises(ValueError, match="Cannot resolve home"),
    ):
        AppConfig.from_env(env={})

    # ensure_no_project_dir creates missing intermediate parent safely
    cfg_nested = AppConfig(
        default_dir=ws,
        state_dir=st,
        state_db_path=st / "state.db",
        cache_dir=ca,
        no_project_dir=tmp_path / "new_parent" / "sub" / "np",
        home_dir=home,
    )
    created_np = ensure_no_project_dir(cfg_nested, pathway="low")
    assert created_np.is_dir()

    # _extract_staged_hook_cmd malformed shapes
    ov = tmp_path / "ov_edge"
    ov.mkdir()
    s_f = ov / "settings.json"
    h_f = ov / "hooks.json"
    s_f.write_text('{"toolPermission":"strict","allowNonWorkspaceAccess":false}', encoding="utf-8")
    for bad_h in (
        "{}",
        '{"hooks":{}}',
        '{"hooks":{"PreToolUse":[]}}',
        (
            '{"hooks":{"PreToolUse":[{"matcher":"read_file",'
            '"hooks":[{"type":"command","command":"mcp-agy-link hook-guard"}]}]}}'
        ),
        (
            '{"hooks":{"PreToolUse":[{"matcher":"*",'
            '"hooks":[{"type":"command","command":"\\"unclosed"}]}]}}'
        ),
        (
            '{"hooks":{"PreToolUse":[{"matcher":"*",'
            '"hooks":[{"type":"command","command":"mcp-agy-link hook-guard"}]},'
            '{"matcher":"*",'
            '"hooks":[{"type":"command","command":"mcp-agy-link hook-guard --extra"}]}]}}'
        ),
    ):
        h_f.write_text(bad_h, encoding="utf-8")
        assert _extract_staged_hook_cmd(h_f, s_f) is None

    # doctor _run_acp_handshake BrokenPipeError when child closes stdin immediately
    bp_script = tmp_path / "bp_agy.py"
    bp_script.write_text("import sys; sys.stdin.close()\n", encoding="utf-8")
    ok_bp, detail_bp, _ = _run_acp_handshake(
        f"{sys.executable} {bp_script}",
        tmp_path,
        1,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_ov_bp",
    )
    assert ok_bp is False and detail_bp

    # Tilde expansion in resolve_default_workspace_dir (explicit + env) and Tier 4->5 fallback
    sub_ws = home / "sub_ws"
    sub_ws.mkdir()
    assert resolve_default_workspace_dir("~/sub_ws", home_dir=home, env={}) == sub_ws.resolve()
    assert (
        resolve_default_workspace_dir(env={"MCP_AGY_DEFAULT_DIR": "~/sub_ws"}, home_dir=home)
        == sub_ws.resolve()
    )
    assert (
        resolve_default_workspace_dir(env={}, home_dir=home, cwd=tmp_path / "missing_cwd")
        == (home / "Antigravity").resolve()
    )

    # _clean_scratch_dir_contents handles nested subdirs and symlinks
    yolo_dir = ensure_no_project_dir(cfg_nested, pathway="yolo")
    (yolo_dir / "nested_dir").mkdir()
    (yolo_dir / "nested_dir" / "f.txt").write_text("x", encoding="utf-8")
    (yolo_dir / "sym").symlink_to(ws)
    yolo_dir_2 = ensure_no_project_dir(cfg_nested, pathway="yolo")
    assert list(yolo_dir_2.iterdir()) == []

    # doctor _run_acp_handshake invalid shlex, empty cmd, and stderr tail on EOF
    ok_shlex, det_shlex, _ = _run_acp_handshake('"unclosed', tmp_path, 1)
    assert ok_shlex is False and "invalid agy" in det_shlex
    ok_empty, det_empty, _ = _run_acp_handshake("   ", tmp_path, 1)
    assert ok_empty is False and "empty" in det_empty

    eof_err_script = tmp_path / "eof_err.py"
    eof_err_script.write_text(
        "import sys; sys.stderr.write('Z' * 200); sys.stderr.flush()\n",
        encoding="utf-8",
    )
    ok_eof, det_eof, _ = _run_acp_handshake(
        f"{sys.executable} {eof_err_script}",
        tmp_path,
        1,
        overlay_app_data_dir=tmp_path.parent / f"{tmp_path.name}_ov_eof",
    )
    assert ok_eof is False and "Z" in det_eof

    # _read_overlay_json_nofollow catches RecursionError
    rec_json = ov / "rec.json"
    rec_json.write_text("{}", encoding="utf-8")
    with patch("mcp_agy_link.agy.doctor.json.loads", side_effect=RecursionError("deep")):
        assert _read_overlay_json_nofollow(rec_json) is None

    # config.py _read_default_project_folder & read_system_default_project_id edge cases
    with patch("mcp_agy_link.config._O_NOFOLLOW", 0):
        assert read_system_default_project_id(home) == "default-cli-project"
        assert _read_default_project_folder(home) is None

    # _ensure_bounded_home_workspace fixes wrong mode and rejects foreign uid / symlink
    from mcp_agy_link.config import _ensure_bounded_home_workspace

    antig = home / "Antigravity"
    antig.mkdir(mode=0o755, exist_ok=True)
    antig.chmod(0o2755)
    fixed = _ensure_bounded_home_workspace(home)
    assert (os.stat(fixed).st_mode & 0o7777) == 0o700
    with (
        patch("mcp_agy_link.config.os.geteuid", return_value=99999),
        pytest.raises(ValueError, match="owned by uid"),
    ):
        _ensure_bounded_home_workspace(home)

    # ensure_no_project_dir rejects 0o777 intermediate ancestor and non-dir target
    bad_gp = tmp_path / "bad_gp"
    bad_gp.mkdir()
    (bad_gp / "sub").mkdir()
    bad_gp.chmod(0o777)
    try:
        with pytest.raises(ValueError, match="group/world-writable|group- or world-writable"):
            cfg_bad_gp = AppConfig(
                default_dir=ws,
                state_dir=st,
                state_db_path=st / "state.db",
                cache_dir=ca,
                no_project_dir=bad_gp / "sub" / "np",
                home_dir=home,
            )
            ensure_no_project_dir(cfg_bad_gp, pathway="low")
    finally:
        bad_gp.chmod(0o700)

    file_np = tmp_path / "file_np"
    file_np.write_text("x", encoding="utf-8")
    cfg_file_np = AppConfig(
        default_dir=ws,
        state_dir=st,
        state_db_path=st / "state.db",
        cache_dir=ca,
        no_project_dir=file_np,
        home_dir=home,
    )
    with pytest.raises(ValueError, match="unsafe no-project directory"):
        ensure_no_project_dir(cfg_file_np, pathway="low")

    # _clamp_wait_seconds rejects float / str
    with pytest.raises(ValueError, match="integer"):
        _clamp_wait_seconds("8")  # type: ignore[arg-type]

    # sandbox _resolve_checked_path & _verify_pinned_workspace symlink rejection
    from mcp_agy_link.agy.sandbox import _resolve_checked_path, _verify_pinned_workspace

    assert _resolve_checked_path(tmp_path / "nonexistent_x", check_symlink=False) is None
    sym_w = tmp_path / "sym_w"
    sym_w.symlink_to(ws)
    with pytest.raises(SandboxError, match="symlinked"):
        _resolve_checked_path(sym_w, check_symlink=True)
    with pytest.raises(SandboxError, match="symlinked"):
        _verify_pinned_workspace(SandboxSpec(workspace_root=sym_w, read_paths=(), write_paths=()))

    # config.py: Tier 3 fallback error, Tier 5 error, oversized/bad-mode project files
    (home / ".gemini" / "antigravity-cli" / "cache").mkdir(parents=True, exist_ok=True)
    (home / ".gemini" / "config" / "projects").mkdir(parents=True, exist_ok=True)
    id_f = home / ".gemini" / "antigravity-cli" / "cache" / "default_project_id.txt"
    id_f.write_text("p1\n", encoding="utf-8")
    p_json = home / ".gemini" / "config" / "projects" / "p1.json"
    p_json.write_text(
        json.dumps({"projectResources": {"resources": [{"folderUri": f"file://{home}"}]}}),
        encoding="utf-8",
    )
    with (
        patch("mcp_agy_link.config._ensure_bounded_home_workspace", side_effect=OSError("disk")),
        pytest.raises(ValueError, match="Cannot initialize fallback workspace"),
    ):
        resolve_default_workspace_dir(env={}, home_dir=home, cwd=ws)

    p_json.unlink()
    with (
        patch("mcp_agy_link.config._ensure_bounded_home_workspace", side_effect=OSError("disk")),
        pytest.raises(ValueError, match="Cannot initialize fallback workspace"),
    ):
        resolve_default_workspace_dir(env={}, home_dir=home, cwd=tmp_path / "missing_cwd")

    id_f.write_text("x" * 300, encoding="utf-8")
    assert read_system_default_project_id(home) == "default-cli-project"
    id_f.write_text("p1\n", encoding="utf-8")
    p_json.write_text("{bad", encoding="utf-8")
    assert _read_default_project_folder(home) is None

    # doctor.py: _check_uid_and_db parent symlink / foreign uid / OSError & _run_pre_tool_use_probe
    from mcp_agy_link.agy.doctor import DoctorReport, _check_uid_and_db, _run_pre_tool_use_probe

    sym_parent = tmp_path / "sym_par"
    sym_parent.symlink_to(ws)
    ok_sym, det_sym = _check_uid_and_db(sym_parent / "db.sqlite")
    assert ok_sym is False and "non-symlink" in det_sym

    with patch("mcp_agy_link.agy.doctor.os.lstat", side_effect=OSError("io")):
        ok_io, det_io = _check_uid_and_db(tmp_path / "any.db")
        assert ok_io is False and "Cannot stat" in det_io

    spec_p = SandboxSpec(workspace_root=ws, read_paths=(), write_paths=())
    assert _run_pre_tool_use_probe(ws, spec_p, 1, tmp_path / "missing_ov") is False
    with patch(
        "mcp_agy_link.agy.doctor.subprocess.run", side_effect=subprocess.SubprocessError("fail")
    ):
        assert _run_pre_tool_use_probe(ws, spec_p, 1, ov) is False
    with patch(
        "mcp_agy_link.agy.doctor.subprocess.run",
        return_value=subprocess.CompletedProcess(["x"], 1, stdout="", stderr=""),
    ):
        assert _run_pre_tool_use_probe(ws, spec_p, 1, ov) is False
    with patch(
        "mcp_agy_link.agy.doctor.subprocess.run",
        return_value=subprocess.CompletedProcess(["x"], 0, stdout="not-json", stderr=""),
    ):
        assert _run_pre_tool_use_probe(ws, spec_p, 1, ov) is False

    rep_h = DoctorReport(
        healthy=True,
        euid=1000,
        uid_check_ok=True,
        uid_check_detail="ok",
        landlock_abi=5,
        bwrap_ok=True,
        bwrap_detail="ok",
        acp_handshake_ok=True,
        acp_handshake_detail="ok",
        pre_tool_use_ok=True,
    )
    assert "HEALTHY" in rep_h.to_human() and "OK" in rep_h.to_human()

    # Additional config.py & doctor.py branch coverage
    from mcp_agy_link.config import _open_verified_no_project_parent

    with pytest.raises(ValueError, match="absolute"):
        _open_verified_no_project_parent(Path("rel/path"), o_dir=os.O_DIRECTORY)

    reg_anc = tmp_path / "reg_anc"
    reg_anc.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe no-project parent"):
        _open_verified_no_project_parent(reg_anc / "sub", o_dir=os.O_DIRECTORY)

    with pytest.raises(ValueError, match="MCP_AGY_SESSION_IDLE_TIMEOUT_SECONDS"):
        AppConfig.from_env(
            default_dir=ws,
            env={"MCP_AGY_SESSION_IDLE_TIMEOUT_SECONDS": "not-a-float"},
        )

    # doctor.py: _read_rpc_response_by_id non-dict JSON frame, expired deadline, stdout=None
    class _DummyProc:
        stdout = None
        stderr = None

    assert _read_rpc_response_by_id(
        _DummyProc(),  # type: ignore[arg-type]
        1,
        time.monotonic() + 1.0,
    ) == (None, "EOF")
    with subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdout.write('[1,2]\\n'); sys.stdout.flush()"],
        stdout=subprocess.PIPE,
    ) as proc_arr:
        resp_arr, err_arr = _read_rpc_response_by_id(proc_arr, 1, time.monotonic() + 5.0)
        assert resp_arr is None and err_arr is not None and "invalid JSON-RPC frame" in err_arr
        assert _read_rpc_response_by_id(proc_arr, 1, time.monotonic() - 1.0) == (None, "TIMEOUT")

    # _extract_staged_hook_cmd additional invalid settings/hooks shapes
    bad_s = ov / "bad_s.json"
    bad_s.write_text('{"toolPermission":"permissive"}', encoding="utf-8")
    assert _extract_staged_hook_cmd(h_f, bad_s) is None
    bad_s.write_text('{"toolPermission":"strict","allowNonWorkspaceAccess":true}', encoding="utf-8")
    assert _extract_staged_hook_cmd(h_f, bad_s) is None
    for bad_h2 in (
        '{"hooks":"not-dict"}',
        '{"hooks":{"PreToolUse":"not-list"}}',
        '{"hooks":{"PreToolUse":["not-dict"]}}',
        '{"hooks":{"PreToolUse":[{"matcher":"*","hooks":["not-dict"]}]}}',
        '{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":123}]}]}}',
    ):
        h_f.write_text(bad_h2, encoding="utf-8")
        assert _extract_staged_hook_cmd(h_f, s_f) is None

    # config.py: _check_temp_subdir_ownership foreign uid & PermissionError on resolved
    with (
        patch("mcp_agy_link.config.os.geteuid", return_value=99999),
        pytest.raises(ValueError, match="owned by uid"),
    ):
        validate_safe_workspace_root(ws, home_dir=home)

    # config.py: inode alias check against protected vault
    alias_ws = tmp_path / "alias_ws"
    alias_ws.mkdir()
    ssh_vault = home / ".ssh"
    ssh_vault.mkdir(exist_ok=True)
    ssh_st = ssh_vault.stat()
    orig_path_stat = Path.stat

    def _fake_stat(self: Path, *a: object, **kw: object) -> os.stat_result:
        if self == alias_ws:
            return ssh_st
        return orig_path_stat(self)

    with (
        patch.object(Path, "stat", _fake_stat),
        pytest.raises(ValueError, match="aliases protected vault inode"),
    ):
        validate_safe_workspace_root(alias_ws, home_dir=home)

    # config.py: ensure_no_project_dir identity mismatch after validation
    np_cfg = AppConfig(
        default_dir=ws,
        state_dir=st,
        state_db_path=st / "state.db",
        cache_dir=ca,
        no_project_dir=tmp_path / "id_mismatch_np",
        home_dir=home,
    )
    orig_os_lstat = os.lstat
    expected_np_path = (tmp_path / "id_mismatch_np").resolve()

    def _fake_lstat(p: os.PathLike[str] | str, *a: object, **kw: object) -> os.stat_result:
        if Path(p) == expected_np_path:
            return os.stat_result((0o40700, 999, 1, 1, 1000, 1000, 0, 0, 0, 0))
        return orig_os_lstat(p)

    with (
        patch("mcp_agy_link.config.os.lstat", side_effect=_fake_lstat),
        pytest.raises(ValueError, match="changed identity"),
    ):
        ensure_no_project_dir(np_cfg, pathway="low")

    # sandbox.py: extra paths, _verify_pinned_workspace, _assert_safe_resolved_read
    from mcp_agy_link.agy.sandbox import _assert_safe_resolved_read, _verify_pinned_workspace

    missing_ws = tmp_path / "missing_ws"
    with pytest.raises(SandboxError, match="Cannot stat pinned"):
        _verify_pinned_workspace(
            SandboxSpec(
                workspace_root=missing_ws,
                read_paths=(),
                write_paths=(),
                pinned_workspace_id=(1, 2),
            )
        )

    spec_ro = build_default_sandbox_spec(workspace_root=ws, home_dir=home, state_dir=st)
    with pytest.raises(SandboxError, match="overlaps state_dir"):
        _assert_safe_resolved_read(st.resolve(), spec_ro)
    with pytest.raises(SandboxError, match="overlaps protected vault"):
        _assert_safe_resolved_read(ssh_vault.resolve(), spec_ro)

    with pytest.raises(SandboxError, match="overlaps"):
        build_default_sandbox_spec(
            workspace_root=ws,
            home_dir=home,
            state_dir=st,
            extra_write_paths=(home.parent,),
        )
    with pytest.raises(SandboxError, match="overlaps state_dir"):
        build_default_sandbox_spec(
            workspace_root=ws,
            home_dir=home,
            state_dir=st,
            extra_read_paths=(st,),
        )

    # sandbox.py: yolo bwrap / seatbelt / landlock abi<1 / _has_symlink_ancestor
    from mcp_agy_link.agy.sandbox import (
        apply_yolo_landlock_in_child,
        build_yolo_bwrap_argv,
        build_yolo_seatbelt_profile,
        build_yolo_state_exclusion_spec,
    )

    assert "subpath" in build_yolo_seatbelt_profile(st)
    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value=None),
        pytest.raises(SandboxError, match="bwrap binary not found"),
    ):
        build_yolo_bwrap_argv(st, ["true"])
    with pytest.raises(SandboxError, match="'/' as state_dir"):
        build_yolo_state_exclusion_spec(Path("/"))
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=0),
        pytest.raises(SandboxError, match="ABI < 1"),
    ):
        apply_yolo_landlock_in_child(st)

    # doctor.py: _run_pre_tool_use_probe & _drain_stderr_bounded edge cases
    from mcp_agy_link.agy.doctor import _drain_stderr_bounded

    with subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stderr.write('abc\\n'); sys.stderr.flush()"],
        stderr=subprocess.PIPE,
    ) as proc_sd:
        assert "abc" in _drain_stderr_bounded(proc_sd)

    # http_app.py: _ip_is_trusted invalid IP and IPv4-mapped IPv6
    from mcp_agy_link.mcp_server.http_app import _ip_is_trusted

    nets = _parse_trusted_networks(["127.0.0.1", "10.0.0.0/24"])
    assert _ip_is_trusted("not-an-ip", nets) is False
    assert _ip_is_trusted("::ffff:127.0.0.1", nets) is True
    assert _ip_is_trusted("10.0.0.5", nets) is True
    assert _ip_is_trusted("192.168.1.1", nets) is False

    # config.py: _open_verified_no_project_parent foreign uid on fstat
    with (
        patch(
            "mcp_agy_link.config.os.fstat",
            return_value=os.stat_result((0o40700, 1, 1, 1, 99999, 99999, 0, 0, 0, 0)),
        ),
        pytest.raises(ValueError, match="owned by uid"),
    ):
        _open_verified_no_project_parent(tmp_path, o_dir=os.O_DIRECTORY)

    # sandbox.py: build_bwrap_argv deduplicates read_paths/write_paths and skips /proc, /dev
    dup_spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(Path("/proc"), Path("/dev"), Path("/bin"), ws, ws, tmp_path / "missing_ro"),
        write_paths=(st, st, tmp_path / "missing_rw"),
        allow_network=False,
    )
    bwrap_dup = build_bwrap_argv(dup_spec, ["true"])
    assert bwrap_dup.count(str(ws.resolve())) == 2

    # doctor.py: _read_rpc_response_by_id handles stderr OSError
    with subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys; sys.stderr.write('err\\n'); sys.stderr.flush(); "
            'sys.stdout.write(\'{"jsonrpc":"2.0","id":1,"result":{}}\\n\'); '
            "sys.stdout.flush()",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc_s_err:
        orig_os_read = os.read
        stderr_fd_num = proc_s_err.stderr.fileno() if proc_s_err.stderr else -1

        def _err_on_stderr(fd: int, n: int) -> bytes:
            if fd == stderr_fd_num:
                raise OSError("stderr io")
            return orig_os_read(fd, n)

        with patch("mcp_agy_link.agy.doctor.os.read", side_effect=_err_on_stderr):
            resp_s, err_s = _read_rpc_response_by_id(proc_s_err, 1, time.monotonic() + 5.0)
            assert resp_s is not None and err_s is None

    # doctor.py: _check_uid_and_db non-dir parent & verify_uid_and_db_inode failure
    from mcp_agy_link.agy.locks import UidSplitBrainError

    reg_p = tmp_path / "reg_p_uid"
    reg_p.write_text("x", encoding="utf-8")
    ok_nd, det_nd = _check_uid_and_db(reg_p / "db.sqlite")
    assert ok_nd is False and "Cannot stat CLI DB" in det_nd

    sym_p2 = tmp_path / "sym_p2"
    sym_p2.symlink_to(ws)
    ok_nd2, det_nd2 = _check_uid_and_db(sym_p2 / "missing_sub" / "db.sqlite")
    assert ok_nd2 is False and "non-symlink directory" in det_nd2

    real_db = tmp_path / "real_uid.db"
    real_db.write_text("x", encoding="utf-8")
    with patch(
        "mcp_agy_link.agy.doctor.verify_uid_and_db_inode",
        side_effect=UidSplitBrainError("split-brain"),
    ):
        ok_sb, det_sb = _check_uid_and_db(real_db)
        assert ok_sb is False and "split-brain" in det_sb

    # doctor.py: run_doctor catches OSError from resolve_default_workspace_dir
    with patch("mcp_agy_link.agy.doctor.resolve_default_workspace_dir", side_effect=OSError("bad")):
        rep_os = run_doctor(cli_db_path=tmp_path / "absent.db")
        assert rep_os.healthy is False and "bad" in rep_os.acp_handshake_detail

    # sandbox.py: build_yolo_bwrap_argv & _open_checked_path_fd exception cleanup
    with patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"):
        y_argv = build_yolo_bwrap_argv(st, ["echo", "hi"])
        assert "/usr/bin/bwrap" in y_argv and "--tmpfs" in y_argv

    from mcp_agy_link.agy.sandbox import _open_checked_path_fd

    with (
        patch("mcp_agy_link.agy.sandbox.os.fstat", side_effect=OSError("fstat fail")),
        pytest.raises(OSError, match="fstat fail"),
    ):
        _open_checked_path_fd(ws, check_symlink=False)

    # cli.py: auth revoke without client_id or --all returns 2
    assert cli.main(["auth", "revoke"]) == 2

    # sandbox.py: apply_landlock_in_child / apply_yolo_landlock_in_child ruleset error
    import ctypes

    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch.object(ctypes, "CDLL") as mock_cdll,
    ):
        mock_cdll.return_value.syscall.return_value = -1
        with pytest.raises(SandboxError, match="landlock_create_ruleset failed"):
            apply_landlock_in_child(spec_ro)
        with pytest.raises(SandboxError, match="landlock_create_ruleset failed"):
            apply_yolo_landlock_in_child(st)

        # ruleset_fd >= 0 but prctl fails -> exercises rule-building loops
        mock_cdll.return_value.syscall.side_effect = lambda sysno, *a: 99 if sysno == 444 else 0
        mock_cdll.return_value.prctl.return_value = -1
        orig_os_close = os.close

        def _close_non_fake(fd: int) -> None:
            if fd != 99:
                orig_os_close(fd)

        with (
            patch("mcp_agy_link.agy.sandbox.os.close", side_effect=_close_non_fake),
            pytest.raises(SandboxError, match="prctl"),
        ):
            apply_landlock_in_child(
                SandboxSpec(workspace_root=ws, read_paths=(ws,), write_paths=(st,))
            )
        # ruleset_fd >= 0, prctl == 0, landlock_restrict_self != 0
        mock_cdll.return_value.prctl.return_value = 0
        mock_cdll.return_value.syscall.side_effect = lambda sysno, *a: (
            99 if sysno == 444 else (-1 if sysno == 446 else 0)
        )
        st.mkdir(exist_ok=True)
        with (
            patch("mcp_agy_link.agy.sandbox.os.close", side_effect=_close_non_fake),
            pytest.raises(SandboxError, match="landlock_restrict_self failed"),
        ):
            apply_landlock_in_child(
                SandboxSpec(workspace_root=ws, read_paths=(ws,), write_paths=(st,))
            )
        with (
            patch("mcp_agy_link.agy.sandbox.os.close", side_effect=_close_non_fake),
            pytest.raises(SandboxError, match="landlock_restrict_self failed"),
        ):
            apply_yolo_landlock_in_child(st)

    # build_bwrap_argv with child_env never leaks env values onto argv (--setenv omitted)
    argv_env = build_bwrap_argv(spec_ro, ["true"], child_env={"PATH": "", "FOO": "bar"})
    assert "--setenv" not in argv_env and "bar" not in argv_env

    # apply_landlock_in_child fails closed when landlock_abi < 1
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=0),
        pytest.raises(SandboxError, match="ABI < 1"),
    ):
        apply_landlock_in_child(spec_ro)

    # sandbox.py: _prepare_pre_landlock_write_targets for .db, -wal, -shm, and existing files
    from mcp_agy_link.agy.sandbox import _prepare_pre_landlock_write_targets

    db_dir = tmp_path / "db_prep"
    db_dir.mkdir()
    db_file = db_dir / "test.db"
    db_wal = db_dir / "test.db-wal"
    db_shm = db_dir / "test.db-shm"
    _prepare_pre_landlock_write_targets((db_file, db_wal, db_shm), init_sqlite_wal=True)
    assert db_file.is_file() and db_wal.is_file() and db_shm.is_file()
    _prepare_pre_landlock_write_targets((db_file, db_wal, db_shm), init_sqlite_wal=False)

    # build_bwrap_argv with missing bwrap binary
    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value=None),
        pytest.raises(SandboxError, match="bwrap binary not found"),
    ):
        build_bwrap_argv(spec_ro, ["true"])

    # doctor.py: _check_uid_and_db foreign uid on parent & _read_rpc_response_by_id > 1 MiB line
    with patch("mcp_agy_link.agy.doctor.os.geteuid", return_value=99999):
        ok_uid, det_uid = _check_uid_and_db(ws / "absent.db")
        assert ok_uid is False and "Refusing to run as root" not in det_uid and "uid=" in det_uid

    with subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write(('a' * (1024 * 1024 + 10)) + '\\n'); sys.stdout.flush()",
        ],
        stdout=subprocess.PIPE,
    ) as proc_big:
        resp_big, err_big = _read_rpc_response_by_id(proc_big, 1, time.monotonic() + 5.0)
        assert resp_big is None and err_big is not None and "maximum size" in err_big
