"""Regression tests for Round 2 (verify-1) sandbox-guard-redaction findings SEC-SBOXV1-001..013."""

from __future__ import annotations

import base64
import json
import logging
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_agy_link.agy.acp_worker import _evaluate_acp_permission, _validate_and_prepare_log_file
from mcp_agy_link.agy.overlay import (
    _sanitize_path_env,
    build_sanitized_child_env,
    stage_overlay,
)
from mcp_agy_link.agy.sandbox import (
    _FS_EXECUTE,
    _FS_MAKE_BLOCK,
    _FS_MAKE_CHAR,
    _FS_MAKE_FIFO,
    _FS_MAKE_SOCK,
    _WRITE_DIR,
    SandboxError,
    SandboxSpec,
    _ensure_secure_dir_nofollow,
    apply_yolo_landlock_in_child,
    build_bwrap_argv,
    build_default_sandbox_spec,
    build_yolo_bwrap_argv,
    build_yolo_seatbelt_profile,
    build_yolo_state_exclusion_spec,
    prepare_sandbox_write_targets,
    probe_bwrap,
    probe_landlock,
)
from mcp_agy_link.cli import build_parser
from mcp_agy_link.logging_utils import (
    RedactingLogFilter,
    build_uvicorn_log_config,
    configure_logging,
)
from mcp_agy_link.mcp_server.formatting import format_tts_reply
from mcp_agy_link.models import ConversationRef
from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use
from mcp_agy_link.security.redactor import (
    StreamingRedactor,
    contains_unredacted_secret,
    redact,
)


def test_sec_sboxv1_001_yolo_state_dir_and_env_isolation(tmp_path: Path) -> None:
    """SEC-SBOXV1-001: yolo env sanitization + OS-level state_dir exclusion."""
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    (state_dir / "state.db").write_text("SECRET_DB", encoding="utf-8")
    (state_dir / ".hmac_key").write_text("SECRET_HMAC", encoding="utf-8")

    with stage_overlay("yolo", ws) as ov:
        assert ov.agy_flags == ("--dangerously-skip-permissions",)
        assert ov.overlay_dir is None

    yolo_env = build_sanitized_child_env(
        {
            "PATH": "/usr/bin",
            "HOME": str(tmp_path),
            "MCP_AGY_SECRET": "leaked",
            "XDG_STATE_HOME": str(tmp_path / "state"),
            "BRIDGE_HMAC_KEY": "leaked",
            "MY_WEBHOOK_SECRET": "leaked",
            "FAKE_AGY_DB_PATH": "/tmp/fake",
            "NORMAL_DEV_VAR": "keep-me",
        },
        pathway="yolo",
    )
    assert "MCP_AGY_SECRET" not in yolo_env
    assert "XDG_STATE_HOME" not in yolo_env
    assert "BRIDGE_HMAC_KEY" not in yolo_env
    assert "MY_WEBHOOK_SECRET" not in yolo_env
    assert "FAKE_AGY_DB_PATH" not in yolo_env
    assert "NORMAL_DEV_VAR" not in yolo_env

    sbpl = build_yolo_seatbelt_profile(state_dir)
    assert "(allow default)" in sbpl
    assert f'(deny file* (subpath "{os.path.realpath(state_dir)}"))' in sbpl

    with patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"):
        bwrap_argv = build_yolo_bwrap_argv(state_dir, ["agy", "acp"])
    assert "--dev-bind" in bwrap_argv
    assert "--tmpfs" in bwrap_argv
    assert os.path.realpath(state_dir) in bwrap_argv
    assert "--unshare-net" not in bwrap_argv

    excl = build_yolo_state_exclusion_spec(state_dir)
    assert excl.state_dir == Path(os.path.realpath(state_dir))
    assert excl.state_dir not in excl.sibling_rwx_paths

    if probe_landlock() >= 1:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import pathlib, sys\n"
                    f"ws = pathlib.Path({str(ws)!r})\n"
                    f"st = pathlib.Path({str(state_dir)!r})\n"
                    "(ws / 'ok.txt').write_text('yes')\n"
                    "print((ws / 'ok.txt').read_text())\n"
                    "try:\n"
                    "  (st / 'state.db').read_text()\n"
                    "  sys.exit(2)\n"
                    "except PermissionError:\n"
                    "  print('blocked')\n"
                ),
            ],
            preexec_fn=lambda: apply_yolo_landlock_in_child(state_dir),
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        assert "yes" in proc.stdout
        assert "blocked" in proc.stdout


def test_sec_sboxv1_002_git_diff_show_pathspec_bypass(tmp_path: Path) -> None:
    """SEC-SBOXV1-002: Reject '.', './', dirs, empty pathspecs, '@', and 4-6 char SHAs."""
    ws = tmp_path / ".env" / "ws"
    (ws / ".git").mkdir(parents=True)
    (ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (ws / "subdir").mkdir()
    (ws / "README.md").write_text("hello", encoding="utf-8")

    for bad_cmd in (
        "git diff -- .",
        "git diff --cached -- .",
        "git diff -U99999 -- README.md",
        "git show HEAD -- .",
        "git show @ -- README.md",
        "git show HEAD -- ./",
        "git show HEAD -- ''",
        "git show abcd -- README.md",
        "git diff -- subdir",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": bad_cmd}},
            ws,
            "low",
            home_dir=tmp_path,
        )
        assert res["decision"] == "deny", f"Expected deny for {bad_cmd}: {res}"

    for good_cmd in (
        "git diff --stat",
        "git show --stat @",
        "git diff -- README.md",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": good_cmd}},
            ws,
            "low",
            home_dir=tmp_path,
        )
        assert res["decision"] == "allow", f"Expected allow for {good_cmd}: {res}"


def test_sec_sboxv1_003_redactor_stage1_stage2_bypasses() -> None:
    """SEC-SBOXV1-003: Quoted cookies, Base64 prefix/+/%3D, Vault/Stripe/URL/double-encoded."""
    assert "real_sid" not in redact('"Cookie": "sid=\\"real_sid\\"; HttpOnly"')
    assert "tok2" not in redact('"Authorization": "Bearer tok1 tok2"')
    assert "my_sk-ant-" not in redact("prefix_sk-ant-" + "A" * 24)
    assert "hvs." not in redact("vault=hvs." + "A" * 20)
    assert "sk_test_" not in redact("sk_test_" + "A" * 24)
    assert "whsec_" not in redact("whsec_" + "A" * 24)
    assert "p@ss" not in redact("amqps://user:p@ss@broker.example.com/vhost")
    assert "mysecret" not in redact('https://x.test/cb?accessToken="mysecret"&ok=1')
    assert "mysecret" not in redact("token%3Dmysecret&code%3Dmycode123")
    assert "mysecret" not in redact("%2522password%2522%253A%2522mysecret%2522")
    assert "tok12345" not in redact("Authorization%253A%2520Bearer%2520tok12345")

    b64_payload = base64.b64encode(b"api-key=secret123456").decode("ascii")
    for wrapped in (
        f"tokens/{b64_payload}",
        f"ab_{b64_payload}",
        f"auth-{b64_payload}",
        f"+{b64_payload}",
    ):
        assert b64_payload not in redact(wrapped), f"Leaked {wrapped}"

    b64_17_pct = base64.b64encode(b"password=12345678").decode("ascii").replace("=", "%3D")
    assert b64_17_pct not in redact(b64_17_pct)


def test_sec_sboxv1_004_base64_linear_time_no_redos() -> None:
    """SEC-SBOXV1-004: 50 KB of repeated '_' + '/' and '/a' + '-' completes in < 0.1s."""
    payload1 = "_" * 50_000 + "/"
    payload2 = "/a" * 25_000 + "-"
    t0 = time.monotonic()
    assert redact(payload1) == payload1
    assert redact(payload2) == payload2
    elapsed = time.monotonic() - t0
    assert elapsed < 0.1, f"ReDoS regression: took {elapsed:.3f}s"


def test_sec_sboxv1_005_ansi_bidi_normalization_and_formatting_order() -> None:
    """SEC-SBOXV1-005: Full ANSI/BiDi normalization without benign false positives."""
    assert contains_unredacted_secret("\x1b[32mAll tests passed\x1b[0m") is False
    assert contains_unredacted_secret("\ufeffhello") is False

    obf = "Authorization:\x1b[?25l\u2060 Bearer\u202e super_secret_tok_999"
    assert "super_secret_tok_999" not in redact(obf)

    ref = ConversationRef(uuid="11111111-1111-4111-8111-111111111111", title=obf)
    rendered = format_tts_reply(obf, ref)
    assert "super_secret_tok_999" not in rendered


def test_sec_sboxv1_006_stage3_camelcase_hash_exemption_and_streaming() -> None:
    """SEC-SBOXV1-006: camelCase/digit tokens, hash-prefixed secrets, short/low-entropy, stream."""
    hex_32 = "0123456789abcdef0123456789abcdef"
    hex_64 = hex_32 * 2
    for key in (
        "authToken",
        "clientSecret",
        "accessToken",
        "privateKey",
        "stripeApiKey",
        "hmac256",
        "DB_PASS",
        "WEBHOOK_SIG",
        "SESSION_ID",
        "MASTER_KEYS",
        "sha256_clientSecret",
        "commit_authToken",
    ):
        val = hex_64 if "sha256" in key or "commit" in key else hex_32
        assert val not in redact(f"{key}={val}"), f"Leaked {key}"

    assert "abcd1234" not in redact("API_KEY=abcd1234")
    assert "abc#1234\\xy" not in redact("DB_PASS=abc#1234\\xy")
    assert "password123" not in redact("DB_PASS=password123")

    sr = StreamingRedactor(tail_chars=64)
    out1 = sr.feed("Hello user\nAuthorization: Bearer ")
    out2 = sr.feed("my_secret_token_987654321\nDone")
    out3 = sr.flush()
    combined = out1 + out2 + out3
    assert "my_secret_token_987654321" not in combined
    assert "[REDACTED]" in combined


def test_sec_sboxv1_007_overlay_state_dir_path_fake_agy_and_xdg_config(tmp_path: Path) -> None:
    """SEC-SBOXV1-007: --state-dir/--home-dir on hook-guard, safe PATH, no FAKE_AGY/XDG_CONFIG."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "bin").mkdir()
    writable_bin = tmp_path / "writable_bin"
    writable_bin.mkdir()
    writable_bin.chmod(0o777)

    safe_path = _sanitize_path_env(f"/tmp:{ws / 'bin'}:{writable_bin}:/usr/bin", workspace_root=ws)
    assert "/tmp" not in safe_path.split(os.pathsep)
    assert str(ws / "bin") not in safe_path.split(os.pathsep)
    assert str(writable_bin) not in safe_path.split(os.pathsep)
    assert "/usr/bin" in safe_path.split(os.pathsep)

    custom_state = tmp_path / "custom_state"
    with stage_overlay("low", ws, app_data_dir=tmp_path / "app", state_dir=custom_state) as ctx:
        assert ctx.overlay_dir is not None
        hooks = json.loads((ctx.overlay_dir / "hooks.json").read_text(encoding="utf-8"))
        cmd = hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        assert "--state-dir" in cmd
        assert "--home-dir" in cmd

    parser = build_parser()
    ns = parser.parse_args(
        [
            "hook-guard",
            "--workspace",
            str(ws),
            "--state-dir",
            str(custom_state),
            "--home-dir",
            str(tmp_path),
        ]
    )
    assert ns.state_dir == str(custom_state)
    assert ns.home_dir == str(tmp_path)

    env = build_sanitized_child_env(
        {"FAKE_AGY_DB_PATH": "/tmp/x", "XDG_CONFIG_HOME": "/tmp/cfg", "PATH": "/usr/bin"},
        pathway="low",
        workspace_root=ws,
    )
    assert "FAKE_AGY_DB_PATH" not in env
    assert "XDG_CONFIG_HOME" not in env
    assert env["GIT_CEILING_DIRECTORIES"] == str(Path(os.path.realpath(ws)).parent)


def test_sec_sboxv1_008_bwrap_clearenv_child_env_and_fail_closed(tmp_path: Path) -> None:
    """SEC-SBOXV1-008: bwrap --clearenv uses sanitized child_env and fails closed if missing."""
    ws = tmp_path / "ws"
    ws.mkdir()
    spec = SandboxSpec(workspace_root=ws, read_paths=(), write_paths=())
    child_env = build_sanitized_child_env({"PATH": ""}, pathway="low", workspace_root=ws)
    with patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"):
        argv = build_bwrap_argv(spec, ["true"], child_env=child_env)
        argv_null_env = build_bwrap_argv(spec, ["true"], child_env=None)
    assert "--setenv" not in argv
    assert "--clearenv" not in argv
    assert "GIT_CONFIG_COUNT" not in argv
    assert "--clearenv" in argv_null_env

    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value=None),
        pytest.raises(SandboxError),
    ):
        build_bwrap_argv(spec, ["true"], child_env=child_env)

    with patch("mcp_agy_link.agy.sandbox.subprocess.run") as mock_run:
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        ok, _ = probe_bwrap()
        assert ok is True
        probed_args = mock_run.call_args.args[0]
        for flag in (
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            "--new-session",
            "--unshare-net",
        ):
            assert flag in probed_args


def test_sec_sboxv1_009_sandbox_spec_state_none_vaults_and_no_fs_execute(tmp_path: Path) -> None:
    """SEC-SBOXV1-009: state_dir=None checks default state, aligned vaults, no _FS_EXECUTE."""
    home = tmp_path / "home"
    home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    default_state = home / ".local" / "state" / "mcp-agy-link"
    with pytest.raises(SandboxError, match="state_dir"):
        build_default_sandbox_spec(
            ws,
            home_dir=home,
            state_dir=None,
            extra_write_paths=(default_state,),
        )

    for vault_rel in (".netrc", ".git-credentials", ".gemini/config"):
        with pytest.raises(SandboxError, match="protected vault"):
            build_default_sandbox_spec(
                ws,
                home_dir=home,
                state_dir=tmp_path / "state",
                extra_write_paths=(home / vault_rel,),
            )

    assert (_WRITE_DIR & _FS_EXECUTE) == 0
    assert (_WRITE_DIR & (_FS_MAKE_CHAR | _FS_MAKE_SOCK | _FS_MAKE_FIFO | _FS_MAKE_BLOCK)) == 0


def test_sec_sboxv1_010_uvicorn_log_config_and_framework_redaction() -> None:
    """SEC-SBOXV1-010: uvicorn log_config filter, framework handlers, nested extra redaction."""
    cfg = build_uvicorn_log_config()
    assert "redacting" in cfg["filters"]
    assert "redacting" in cfg["handlers"]["default"]["filters"]
    assert "redacting" in cfg["handlers"]["access"]["filters"]

    configure_logging("INFO")
    for fw in ("httpx", "httpcore", "starlette", "uvicorn"):
        lgr = logging.getLogger(fw)
        assert any(isinstance(h, logging.StreamHandler) for h in lgr.handlers)

    flt = RedactingLogFilter()
    rec = logging.LogRecord("httpx._client", logging.INFO, "", 0, "ok", (), None)
    rec.__dict__["extra_dict"] = {
        "auth": "Authorization: Bearer secret_tok_123456",
        "bytes": b"ghp_" + b"A" * 36,
    }
    flt.filter(rec)
    extra_dict = rec.__dict__["extra_dict"]
    assert "secret_tok_123456" not in str(extra_dict)
    assert b"A" * 36 not in extra_dict["bytes"]


def test_sec_sboxv1_011_git_modules_symlink_fifo_fd_leak_and_commondir(tmp_path: Path) -> None:
    """SEC-SBOXV1-011: Reject .git/modules symlinks/FIFOs, .git/commondir, submoduleSummary."""
    ws = tmp_path / "ws"
    (ws / ".git" / "modules").mkdir(parents=True)
    (ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

    ext = tmp_path / "ext"
    ext.mkdir()
    (ws / ".git" / "modules" / "evil").symlink_to(ext)
    res_sym = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        ws,
        "low",
        home_dir=tmp_path,
    )
    assert res_sym["decision"] == "deny"

    (ws / ".git" / "modules" / "evil").unlink()
    (ws / ".git" / "modules" / "sub").mkdir()
    os.mkfifo(ws / ".git" / "modules" / "sub" / "config")
    res_fifo = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        ws,
        "low",
        home_dir=tmp_path,
    )
    assert res_fifo["decision"] == "deny"

    (ws / ".git" / "modules" / "sub" / "config").unlink()
    (ws / ".git" / "commondir").write_text("../common\n", encoding="utf-8")
    res_cd = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        ws,
        "low",
        home_dir=tmp_path,
    )
    assert res_cd["decision"] == "deny"

    (ws / ".git" / "commondir").unlink()
    (ws / ".git" / "config").write_text("[status]\n\tsubmoduleSummary = true\n", encoding="utf-8")
    res_sub = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        ws,
        "low",
        home_dir=tmp_path,
    )
    assert res_sub["decision"] == "deny"


def test_sec_sboxv1_012_hook_guard_cwd_realpath_wal_percent2500_and_acp(tmp_path: Path) -> None:
    """SEC-SBOXV1-012: top-level cwd, pushd/env -C, *-wal, %2500, realpath DoS, ACP home_dir."""
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)

    res_top_cwd = evaluate_pre_tool_use(
        {
            "tool_name": "read_file",
            "cwd": str(state_dir.parent),
            "tool_input": {"path": "mcp-agy-link/state.db"},
        },
        ws,
        "yolo",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_top_cwd["decision"] == "deny"

    res_wal = evaluate_pre_tool_use(
        {"tool_name": "read_file", "tool_input": {"path": str(state_dir.parent / "*" / "*-wal")}},
        ws,
        "yolo",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_wal["decision"] == "deny"

    res_pct2500 = evaluate_pre_tool_use(
        {"tool_name": "read_file", "tool_input": {"path": "foo%2500bar"}},
        ws,
        "low",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_pct2500["decision"] == "deny"

    # Dense 1 MiB repeated token payload must not stall on realpath().
    dense = " ".join(["safe_token_123"] * 50_000)
    t0 = time.monotonic()
    res_dense = evaluate_pre_tool_use(
        {"tool_name": "read_file", "tool_input": {"path": "README.md", "note": dense}},
        ws,
        "yolo",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_dense["decision"] == "allow"
    assert time.monotonic() - t0 < 1.0

    # _evaluate_acp_permission forwards home_dir and rejects unexpected toolCall keys.
    assert (
        _evaluate_acp_permission(
            {"toolCall": {"tool_name": "read_file", "rawInput": {"path": "README.md"}, "evil": 1}},
            workspace_root=ws,
            pathway="low",
            state_dir=state_dir,
            home_dir=tmp_path,
        )
        is False
    )


def test_sec_sboxv1_013_secure_dir_walk_wal_0600_and_read_path_validation(tmp_path: Path) -> None:
    """SEC-SBOXV1-013: 0o700 ancestor walk, 0o600 WAL sidecars, resolved read_path checks."""
    old_umask = os.umask(0o022)
    try:
        nested = tmp_path / "a" / "b" / "acp-logs"
        assert _ensure_secure_dir_nofollow(nested) is True
        assert stat.S_IMODE(nested.stat().st_mode) == 0o700
        assert stat.S_IMODE(nested.parent.stat().st_mode) == 0o700

        log_file = tmp_path / "logs" / "sub" / "acp.log"
        _validate_and_prepare_log_file(log_file, tmp_path / "logs")
        assert stat.S_IMODE(log_file.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(log_file.stat().st_mode) == 0o600
    finally:
        os.umask(old_umask)

    db_path = tmp_path / "agy" / "conversation_summaries.db"
    db_path.parent.mkdir(mode=0o700)
    spec = SandboxSpec(
        workspace_root=tmp_path,
        read_paths=(),
        write_paths=(db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")),
    )
    prepare_sandbox_write_targets(spec)
    assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

    # Resolved read_path overlapping state_dir must be rejected in build_bwrap_argv.
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    link_to_state = tmp_path / "ws_link"
    link_to_state.symlink_to(state_dir)
    bad_spec = SandboxSpec(
        workspace_root=tmp_path,
        read_paths=(link_to_state,),
        write_paths=(),
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
        pytest.raises(SandboxError, match="state_dir"),
    ):
        build_bwrap_argv(bad_spec, ["true"])


def test_sec_sboxv1_branch_coverage_helpers(tmp_path: Path) -> None:
    """Exercise StreamingRedactor, logging extras, hook_guard cd variants, and sandbox helpers."""
    # StreamingRedactor: empty chunk, unclosed PEM hold, forced max_buffer_chars cut, flush empty.
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    assert sr.feed("") == ""
    assert sr.flush() == ""
    assert sr.feed("-----BEGIN RSA " + "PRIVATE KEY-----\nAAA") == ""
    assert "[REDACTED_PEM_PRIVATE_KEY]" in sr.flush()
    long_line = "x" * 200
    flushed = sr.feed(long_line) + sr.flush()
    assert len(flushed) == 200

    # Obfuscation with space-separated ANSI sequence
    assert "tok_abc_123" not in redact("Authorization:\x1b[?25lBearer tok_abc_123")

    # logging_utils: list, tuple, cycle, and depth > 16
    flt = RedactingLogFilter()
    rec = logging.LogRecord("httpx", logging.INFO, "", 0, "ok", (), None)
    cyc: list[object] = []
    cyc.append(cyc)
    deep: object = "Authorization: Bearer deep_sec_999"
    for _ in range(18):
        deep = [deep]
    rec.__dict__["items"] = [
        "Authorization: Bearer list_sec_111",
        ("Authorization: Bearer tup_222",),
        cyc,
        deep,
    ]
    flt.filter(rec)
    rec_items = str(rec.__dict__["items"])
    assert "list_sec_111" not in rec_items
    assert "tup_222" not in rec_items

    # hook_guard: cd --, pushd, env -C, -C, --chdir=
    ws = tmp_path / "ws2"
    ws.mkdir()
    st = tmp_path / "st2" / "mcp-agy-link"
    st.mkdir(parents=True)
    for cmd in (
        f"cd -- {st.parent} && cat mcp-agy-link/state.db",
        f"pushd {st.parent} && cat mcp-agy-link/state.db",
        f"env -C {st.parent} cat mcp-agy-link/state.db",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": cmd}},
            ws,
            "yolo",
            state_dir=st,
            home_dir=tmp_path,
        )
        assert res["decision"] == "deny"

    # sandbox: _ensure_secure_dir_nofollow relative path & symlink, _fchmod_existing_nofollow
    assert _ensure_secure_dir_nofollow(Path("relative/path")) is False
    sym = tmp_path / "sym_dir"
    sym.symlink_to(ws)
    assert _ensure_secure_dir_nofollow(sym / "sub") is False

    # acp_worker: _build_yolo_spawn_spec branches
    from mcp_agy_link.agy.acp_worker import AcpTurnRequest, _build_yolo_spawn_spec

    req = AcpTurnRequest(
        job_id="j1",
        workspace_root=ws,
        message="hi",
        pathway="yolo",
        conversation_uuid=None,
        existing_title=None,
        log_file=tmp_path / "j1.log",
        state_dir=st,
        home_dir=tmp_path,
        prefer_bwrap=True,
    )
    with (
        patch("mcp_agy_link.agy.acp_worker.sys.platform", "darwin"),
    ):
        argv_mac, fn_mac = _build_yolo_spawn_spec(req, ["agy"])
        assert argv_mac[0] == "sandbox-exec"
        assert fn_mac is None
    with (
        patch("mcp_agy_link.agy.acp_worker.sys.platform", "linux"),
        patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=0),
        patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(False, "no")),
        pytest.raises(RuntimeError, match="OS-level state_dir isolation"),
    ):
        _build_yolo_spawn_spec(req, ["agy"])
    with (
        patch("mcp_agy_link.agy.acp_worker.sys.platform", "linux"),
        patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=0),
        patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(True, "ok")),
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
    ):
        argv_bw, fn_bw = _build_yolo_spawn_spec(req, ["agy"])
        assert "--tmpfs" in argv_bw
        assert fn_bw is None

    # In-process mocked Landlock coverage for apply_yolo_landlock_in_child & _fchmod
    from unittest.mock import MagicMock

    from mcp_agy_link.agy.sandbox import _fchmod_existing_nofollow, _touch_secure_nofollow

    f_reg = tmp_path / "wal.db-wal"
    f_reg.write_text("x", encoding="utf-8")
    _fchmod_existing_nofollow(f_reg, 0o600)
    assert stat.S_IMODE(f_reg.stat().st_mode) == 0o600
    _fchmod_existing_nofollow(tmp_path / "missing-wal", 0o600)
    sym_wal = tmp_path / "sym-wal"
    sym_wal.symlink_to(f_reg)
    _fchmod_existing_nofollow(sym_wal, 0o600)
    assert _touch_secure_nofollow(sym_wal) is False

    fake_libc = MagicMock()
    fake_libc.syscall.side_effect = [999999] + [0] * 5000
    fake_libc.prctl.return_value = 0
    real_os_close = os.close
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=fake_libc),
        patch(
            "mcp_agy_link.agy.sandbox.os.close",
            side_effect=lambda fd: None if fd == 999999 else real_os_close(fd),
        ),
    ):
        apply_yolo_landlock_in_child(st)

    # Error branches in apply_yolo_landlock_in_child & build_yolo_state_exclusion_spec
    with pytest.raises(SandboxError, match="Refusing"):
        build_yolo_state_exclusion_spec(Path("/"))

    err_libc = MagicMock()
    err_libc.syscall.return_value = -1
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=err_libc),
        pytest.raises(SandboxError, match="landlock_create_ruleset"),
    ):
        apply_yolo_landlock_in_child(st)

    prctl_libc = MagicMock()
    prctl_libc.syscall.return_value = 999999
    prctl_libc.prctl.return_value = -1
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=prctl_libc),
        patch("mcp_agy_link.agy.sandbox.build_yolo_state_exclusion_spec") as mock_excl,
        patch(
            "mcp_agy_link.agy.sandbox.os.close",
            side_effect=lambda fd: None if fd == 999999 else real_os_close(fd),
        ),
        pytest.raises(SandboxError, match="PR_SET_NO_NEW_PRIVS"),
    ):
        from mcp_agy_link.agy.sandbox import YoloStateExclusionSpec

        mock_excl.return_value = YoloStateExclusionSpec(st, (), ())
        apply_yolo_landlock_in_child(st)

    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=0),
        pytest.raises(SandboxError, match="unavailable"),
    ):
        apply_yolo_landlock_in_child(st)

    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
    ):
        argv_no_env = build_bwrap_argv(
            SandboxSpec(workspace_root=ws, read_paths=(), write_paths=()),
            ["x"],
        )
        assert "--clearenv" in argv_no_env and "--setenv" not in argv_no_env

    # Additional hook_guard _inspect_git_modules depth/count & env -C/--chdir= coverage
    deep_git = tmp_path / "deep_git"
    mod_cur = deep_git / ".git" / "modules"
    mod_cur.mkdir(parents=True)
    (deep_git / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    for idx in range(6):
        mod_cur = mod_cur / f"m{idx}"
        mod_cur.mkdir()
    res_depth = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        deep_git,
        "low",
        home_dir=tmp_path,
    )
    assert res_depth["decision"] == "deny"

    res_chdir = evaluate_pre_tool_use(
        {
            "tool_name": "run_command",
            "tool_input": {"command": f"env --chdir={st.parent} cat mcp-agy-link/state.db"},
        },
        ws,
        "yolo",
        state_dir=st,
        home_dir=tmp_path,
    )
    assert res_chdir["decision"] == "deny"

    # Additional branch coverage: StreamingRedactor, placeholders, sandbox, and overlay
    sr2 = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    assert sr2.feed("alpha beta " * 15) != ""
    assert sr2.flush() != ""
    assert redact("API_KEY=changeme") == "API_KEY=changeme"
    assert redact("API_KEY=<your_token>") == "API_KEY=<your_token>"
    assert redact("API_KEY=${MY_SECRET}") == "API_KEY=${MY_SECRET}"
    assert contains_unredacted_secret("") is False
    sr_putty = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    assert sr_putty.feed("PuTTY-User-Key-File-2: ssh-rsa\nPublic-Lines: 1\nAAAA") == ""
    assert "[REDACTED_PEM_PRIVATE_KEY]" in sr_putty.flush()

    assert (
        _evaluate_acp_permission(
            {"toolCall": "not-dict"},
            workspace_root=ws,
            pathway="low",
            state_dir=st,
        )
        is False
    )
    assert (
        _evaluate_acp_permission(
            {"toolCall": {"tool_name": "read_file", "rawInput": "not-dict"}},
            workspace_root=ws,
            pathway="low",
            state_dir=st,
        )
        is False
    )
    assert (
        _evaluate_acp_permission(
            {"toolCall": {"tool_name": "read_file", "tool_input": {"path": "README.md"}}},
            workspace_root=ws,
            pathway="low",
            state_dir=st,
            home_dir=tmp_path,
        )
        is True
    )

    sym_cache = tmp_path / "sym_cache"
    sym_cache.symlink_to(tmp_path)
    with pytest.raises(PermissionError, match="symlinked ACP cache_dir"):
        _validate_and_prepare_log_file(tmp_path / "x.log", sym_cache)
    with pytest.raises(PermissionError, match="must reside inside cache_dir"):
        _validate_and_prepare_log_file(tmp_path / "outside.log", tmp_path / "real_cache")
    b64_ok = base64.b64encode(b"access_token=abc123456").decode("ascii")
    assert b64_ok not in redact(f"prefix_one/prefix_two/{b64_ok}")

    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
    ):
        argv_empty_path = build_bwrap_argv(
            SandboxSpec(workspace_root=ws, read_paths=(tmp_path / "nonexistent",), write_paths=()),
            ["true"],
            child_env={"PATH": "", "HOME": str(tmp_path)},
        )
        assert "--setenv" not in argv_empty_path and "--clearenv" not in argv_empty_path

    vault_dir = tmp_path / ".ssh"
    vault_dir.mkdir()
    vault_spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(vault_dir,),
        write_paths=(),
        state_dir=st,
        home_dir=tmp_path,
    )
    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
        pytest.raises(SandboxError, match="protected vault"),
    ):
        build_bwrap_argv(vault_spec, ["true"])

    restrict_libc = MagicMock()
    restrict_libc.syscall.side_effect = [999999, -1]
    restrict_libc.prctl.return_value = 0
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=restrict_libc),
        patch("mcp_agy_link.agy.sandbox.build_yolo_state_exclusion_spec") as mock_excl2,
        patch(
            "mcp_agy_link.agy.sandbox.os.close",
            side_effect=lambda fd: None if fd == 999999 else real_os_close(fd),
        ),
        pytest.raises(SandboxError, match="landlock_restrict_self"),
    ):
        mock_excl2.return_value = YoloStateExclusionSpec(st, (), ())
        apply_yolo_landlock_in_child(st)

    wide_git = tmp_path / "wide_git"
    (wide_git / ".git" / "modules").mkdir(parents=True)
    (wide_git / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    for idx in range(66):
        (wide_git / ".git" / "modules" / f"m{idx}").mkdir()
    res_wide = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        wide_git,
        "low",
        home_dir=tmp_path,
    )
    assert res_wide["decision"] == "deny"

    # overlay allow_fake_agy=True + build_yolo_bwrap_argv missing binary + _add_fd_landlock_rule err
    yolo_fake = build_sanitized_child_env(
        {"FAKE_AGY_DB_PATH": "/tmp/f", "MCP_AGY_X": "1"},
        pathway="yolo",
        allow_fake_agy=True,
    )
    assert yolo_fake["FAKE_AGY_DB_PATH"] == "/tmp/f"
    assert "MCP_AGY_X" not in yolo_fake

    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value=None),
        pytest.raises(SandboxError, match="not found"),
    ):
        build_yolo_bwrap_argv(st, ["agy"])

    add_err_libc = MagicMock()
    add_err_libc.syscall.side_effect = [999999, -1]
    from mcp_agy_link.agy.sandbox import _add_fd_landlock_rule

    with (
        patch("mcp_agy_link.agy.sandbox.ctypes.get_errno", return_value=22),
        pytest.raises(SandboxError, match="landlock_add_rule"),
    ):
        _add_fd_landlock_rule(add_err_libc, 999999, 1, 1, st)

    # _collect_scan_base_dirs -C<dir> and hook_guard .git/modules file skip
    res_c_attached = evaluate_pre_tool_use(
        {
            "tool_name": "run_command",
            "tool_input": {"command": f"env -C{st.parent} cat mcp-agy-link/state.db"},
        },
        ws,
        "yolo",
        state_dir=st,
        home_dir=tmp_path,
    )
    assert res_c_attached["decision"] == "deny"

    file_git = tmp_path / "file_git"
    (file_git / ".git" / "modules").mkdir(parents=True)
    (file_git / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (file_git / ".git" / "modules" / "README").write_text("hi", encoding="utf-8")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            file_git,
            "low",
            home_dir=tmp_path,
        )["decision"]
        == "allow"
    )

    # overlay _sanitize_path_env non-existent / file / None + stage_overlay XDG_STATE_HOME
    non_dir_file = tmp_path / "not_a_dir"
    non_dir_file.write_text("x", encoding="utf-8")
    assert _sanitize_path_env(None) == "/usr/local/bin:/usr/bin:/bin"
    assert _sanitize_path_env(f"{tmp_path / 'missing'}:{non_dir_file}") == (
        "/usr/local/bin:/usr/bin:/bin"
    )
    with (
        patch.dict(os.environ, {"XDG_STATE_HOME": str(tmp_path / "xdg_st")}),
        stage_overlay("low", ws, app_data_dir=tmp_path / "app2") as ov2,
    ):
        assert ov2.overlay_dir is not None
        assert "xdg_st" in (ov2.overlay_dir / "hooks.json").read_text(encoding="utf-8")

    # redactor: benign obfuscation returns original, invalid base64/mod-4==1/non-secret base64
    assert redact("\x1b[32mhello\x1b[0m") == "\x1b[32mhello\x1b[0m"
    assert redact("A" * 25) == "A" * 25
    b64_benign = base64.b64encode(b"hello_world_benign_text_123").decode("ascii")
    assert redact(b64_benign) == b64_benign

    # sandbox: _resolve_checked_path leaf symlink & _assert_safe_resolved_read with state_dir=None
    from mcp_agy_link.agy.sandbox import _resolve_checked_path

    leaf_sym = tmp_path / "leaf_sym"
    leaf_sym.symlink_to(non_dir_file)
    with pytest.raises(SandboxError, match="Refusing symlinked"):
        _resolve_checked_path(leaf_sym, check_symlink=True)

    # acp_worker: _resolve_effective_state_dir XDG_STATE_HOME & prefer_bwrap=False fallback
    from mcp_agy_link.agy.acp_worker import _resolve_effective_state_dir

    req_no_st = AcpTurnRequest(
        job_id="j2",
        workspace_root=ws,
        message="hi",
        pathway="yolo",
        conversation_uuid=None,
        existing_title=None,
        log_file=tmp_path / "j2.log",
        state_dir=None,
        home_dir=tmp_path,
        prefer_bwrap=False,
    )
    with patch.dict(os.environ, {"XDG_STATE_HOME": str(tmp_path / "xdg2")}):
        assert _resolve_effective_state_dir(req_no_st) == tmp_path / "xdg2" / "mcp-agy-link"
    with patch.dict(os.environ, {"XDG_STATE_HOME": ""}):
        assert _resolve_effective_state_dir(req_no_st) == (
            tmp_path / ".local" / "state" / "mcp-agy-link"
        )
    with (
        patch("mcp_agy_link.agy.acp_worker.sys.platform", "linux"),
        patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=0),
        patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(True, "ok")),
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
    ):
        argv_fb, fn_fb = _build_yolo_spawn_spec(req_no_st, ["agy"])
        assert "--tmpfs" in argv_fb
        assert fn_fb is None
    assert (
        _evaluate_acp_permission(
            {"toolCall": {"tool_name": "", "rawInput": {}}},
            workspace_root=ws,
            pathway="low",
            state_dir=st,
        )
        is False
    )

    # StreamingRedactor no-space forced cut + build_bwrap_argv missing write_path + existing WAL
    sr_nospace = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    assert len(sr_nospace.feed("a" * 140) + sr_nospace.flush()) == 140
    with patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"):
        argv_miss_w = build_bwrap_argv(
            SandboxSpec(workspace_root=ws, read_paths=(), write_paths=(tmp_path / "no_w",)),
            ["true"],
        )
        assert "--" in argv_miss_w
    existing_wal = tmp_path / "existing.db-wal"
    existing_wal.write_text("w", encoding="utf-8")
    prepare_sandbox_write_targets(
        SandboxSpec(workspace_root=ws, read_paths=(), write_paths=(existing_wal,))
    )
    assert stat.S_IMODE(existing_wal.stat().st_mode) == 0o600
    assert (
        redact("Authorization:\x1b[?25lBearer\x1b[?25hsecret_999")
        == "Authorization: Bearer [REDACTED]"
    )
    sr_space = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    assert sr_space.feed(("a" * 70) + " " + ("b" * 70)) == ("a" * 70)
    assert sr_space.flush() == " " + ("b" * 70)
    sr_nl = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    assert sr_nl.feed(("a" * 50) + "\n" + ("b" * 80)) == ("a" * 50) + "\n"
    assert sr_nl.flush() == ("b" * 80)
    # _add_fd_landlock_rule / apply_yolo_landlock_in_child with FIFO sibling
    fifo_dir = tmp_path / "fifo_parent"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / "pipe")
    st_fifo = fifo_dir / "mcp-agy-link"
    st_fifo.mkdir()
    fifo_libc = MagicMock()
    fifo_libc.syscall.side_effect = [999999] + [0] * 5000
    fifo_libc.prctl.return_value = 0
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=fifo_libc),
        patch(
            "mcp_agy_link.agy.sandbox.os.close",
            side_effect=lambda fd: None if fd == 999999 else real_os_close(fd),
        ),
    ):
        apply_yolo_landlock_in_child(st_fifo)

    assert _ensure_secure_dir_nofollow(Path("/usr")) is False
    sr_hold = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    assert sr_hold.feed("a" * 80) == ""
    assert len(sr_hold.feed("b" * 50)) > 0
    assert len(sr_hold.flush()) > 0
    from mcp_agy_link.agy.sandbox import apply_landlock_in_child

    (tmp_path / "extra_w").mkdir(exist_ok=True)
    ll_libc = MagicMock()
    ll_libc.syscall.side_effect = [999999] + [0] * 500
    ll_libc.prctl.return_value = 0
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=ll_libc),
        patch(
            "mcp_agy_link.agy.sandbox.os.close",
            side_effect=lambda fd: None if fd == 999999 else real_os_close(fd),
        ),
    ):
        apply_landlock_in_child(
            SandboxSpec(
                workspace_root=ws,
                read_paths=(ws, ws, tmp_path / "no_r"),
                write_paths=(tmp_path / "extra_w", tmp_path / "extra_w"),
                state_dir=st,
                home_dir=tmp_path,
            )
        )
