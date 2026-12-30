"""Regression tests for Batch 3 security findings SEC-SANDBOX-001 through SEC-SANDBOX-012."""

from __future__ import annotations

import base64
import logging
import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_agy_link.agy.overlay import build_sanitized_child_env, stage_overlay
from mcp_agy_link.agy.sandbox import (
    SandboxError,
    SandboxSpec,
    _prepare_pre_landlock_write_targets,
    build_bwrap_argv,
    build_default_sandbox_spec,
    build_seatbelt_profile,
    probe_bwrap,
)
from mcp_agy_link.logging_utils import RedactingLogFilter, configure_logging
from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use
from mcp_agy_link.security.redactor import contains_unredacted_secret, redact


def test_sec_sandbox_001_yolo_payload_keys_and_state_dir_scan(tmp_path: Path) -> None:
    """SEC-SANDBOX-001: yolo scans all payload keys for state_dir and rejects unknown keys."""
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    state_db = state_dir / "state.db"
    state_db.write_text("secret", encoding="utf-8")

    # Non-standard argument containers carrying state_dir must be denied even in yolo.
    for container_key in ("arguments", "params", "rawInput"):
        res = evaluate_pre_tool_use(
            {"tool_name": "read_file", container_key: {"path": str(state_db)}},
            ws,
            "yolo",
            state_dir=state_dir,
            home_dir=tmp_path,
        )
        assert res["decision"] == "deny"

    # Unknown top-level key without state_dir also fails closed.
    res_unknown = evaluate_pre_tool_use(
        {"tool_name": "read_file", "arguments": {"path": "README.md"}},
        ws,
        "yolo",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_unknown["decision"] == "deny"
    assert "Unknown top-level key" in res_unknown["reason"]

    # stage_overlay("yolo", ...) preserves native shared history (overlay_dir=None).
    with stage_overlay("yolo", ws, app_data_dir=tmp_path / "app") as ctx:
        assert ctx.overlay_dir is None
        assert ctx.agy_flags == ("--dangerously-skip-permissions",)


def test_sec_sandbox_002_git_diff_show_secrets_item_path_and_vaults(tmp_path: Path) -> None:
    """SEC-SANDBOX-002: bare git diff/show, HEAD^, blob SHAs, secret patterns, item_path."""
    ws = tmp_path / "ws"
    (ws / ".git").mkdir(parents=True)
    (ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (ws / "README.md").write_text("hi", encoding="utf-8")
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    home_dir = tmp_path / "home"
    home_dir.mkdir()

    # Bare diff/show, HEAD^, and raw blob hashes must be denied.
    for bad_git in (
        "git diff",
        "git diff --cached",
        "git show",
        "git show --max-count=1",
        "git show HEAD^",
        "git show deadbeef",
        "git diff deadbeef",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": bad_git}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res["decision"] == "deny", f"Expected deny for {bad_git!r}"

    # Summary-only flags and explicit non-secret pathspec after -- are allowed.
    for good_git in (
        "git diff --name-only",
        "git diff --name-status",
        "git show --stat --max-count=1",
        "git diff -- README.md",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": good_git}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res == {"decision": "allow"}, f"Expected allow for {good_git!r}"

    # Expanded secret filenames and item_path/node_path validation.
    for secret_name in (
        "prod.env",
        "id_ed25519",
        "cert.p12",
        "secrets.yaml",
        "service-account-prod.json",
        ".pgpass",
        "state.db",
        ".hmac_key",
        ".git/FETCH_HEAD",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"item_path": secret_name}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res["decision"] == "deny", f"Expected deny for {secret_name}"


def test_sec_sandbox_003_redactor_stage1_and_stage2_bypasses() -> None:
    """SEC-SANDBOX-003: [REDACTED]-prefixed secrets, quoted headers, Base64, new prefixes."""
    # [REDACTED]-prefixed secrets must not short-circuit.
    assert "[REDACTED]real" not in redact("x-csrf-token: [REDACTED]realsecret123")
    assert "realsecret123" not in redact("https://x.test/cb?access_token=[REDACTED]realsecret123")
    assert "realsecret123" not in redact("access_token%3D[REDACTED]realsecret123&ok=1")
    assert "realsecret123" not in redact("access_token%3D%5BREDACTED%5Drealsecret123&ok=1")

    # Quoted Cookie / Authorization values.
    assert "my_cookie_val" not in redact('Cookie: sid="my_cookie_val"')
    assert "my_bearer_val" not in redact('Authorization: Bearer "my_bearer_val"')
    assert "digest_resp" not in redact('Authorization: Digest username="a", response="digest_resp"')

    # Word boundary before sk- avoids false positive on task-/disk-.
    assert redact("task-1234567890abcdef1234") == "task-1234567890abcdef1234"
    assert redact("sk-" + "A" * 24) == "[REDACTED]"

    # Adjacent underscore on AWS key.
    aws_tok = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    assert aws_tok not in redact(f"aws_{aws_tok}_prod")

    # Missing token prefixes: JWT, Slack xoxr/xoxs/xapp, GitLab, HF, Stripe, NPM, PyPI.
    jwt = (
        "eyJ"
        + "hbGciOiJIUzI1NiJ9."
        + "eyJ"
        + "zdWIiOiIxMjM0NTY3ODkwIn0."
        + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    for tok in (
        jwt,
        "xox" + "r-" + "1234567890123456",
        "xox" + "s-" + "1234567890123456",
        "xapp" + "-" + "1234567890123456",
        "gl" + "pat-" + "1234567890abcdef",
        "hf" + "_" + "1234567890abcdef",
        "npm" + "_" + "1234567890abcdef",
        "pypi" + "-" + "1234567890abcdef",
    ):
        assert contains_unredacted_secret(tok) is True
        assert redact(tok) == "[REDACTED]"

    # Base64 after '=' and 16-byte padded payload (22 chars + '==').
    b64_16 = base64.b64encode(b"secret=123456789").decode("ascii")
    assert b64_16 not in redact(f"https://x.test/?data={b64_16}")

    # PGP and PuTTY blocks.
    pgp = (
        "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nabc\n-----END PGP " + "PRIVATE KEY BLOCK-----"
    )
    assert redact(pgp) == "[REDACTED_PEM_PRIVATE_KEY]"
    putty = "PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: deadbeef\n"
    assert "AAAA" not in redact(putty)


def test_sec_sandbox_004_redactor_pure_hex_and_short_secret_assignments() -> None:
    """SEC-SANDBOX-004: pure-case hex secrets, short secret/CSRF assignments, UUID/SHA kept."""
    pure_hex_secret = "0123456789abcdef0123456789abcdef"  # entropy == 4.0
    assert "[REDACTED]" in redact(f"HMAC_SECRET={pure_hex_secret}")
    assert "[REDACTED]" in redact(f"API_KEY={pure_hex_secret.upper()}")

    # Short explicit CSRF / API-KEY assignment (>= 12 chars).
    assert "[REDACTED]" in redact("CSRF_TOKEN=short_csrf_12")
    assert "[REDACTED]" in redact("API-KEY=Ab9XkL2YmP7q")

    # UUIDv4 and labeled SHA hashes remain untouched.
    assert redact("CONVERSATION_ID=f8d47a14-77b3-4ea0-b576-290f1b857a3d") == (
        "CONVERSATION_ID=f8d47a14-77b3-4ea0-b576-290f1b857a3d"
    )
    sha_val = f"{pure_hex_secret}01234567"
    assert redact(f"GITHUB_SHA={sha_val}") == f"GITHUB_SHA={sha_val}"


def test_sec_sandbox_005_allowlist_child_env_strips_hijacks_and_secrets() -> None:
    """SEC-SANDBOX-005: Pathway 1 env uses strict allowlist and strips loader/hijack vars."""
    hostile = {
        "PATH": ".:relative/bin:/usr/bin:/bin",
        "HOME": "/home/user",
        "LANG": "C.UTF-8",
        "LD_PRELOAD": "/tmp/evil.so",
        "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
        "PYTHONPATH": "/tmp/evil_py",
        "NODE_OPTIONS": "--require=/tmp/evil.js",
        "IFS": ":",
        "OPENAI_API_KEY": "sk-secret-value-12345",
        "GIT_ALLOW_PROTOCOL": "ext",
        "GIT_TRACE": "/tmp/trace",
    }
    priv_tmp = Path("/tmp/private-tmp-dir")
    low_env = build_sanitized_child_env(
        hostile, pathway="low", private_tmp_dir=priv_tmp, workspace_root=Path("/nonexistent-ws")
    )
    assert low_env["PATH"] in ("/usr/bin", "/usr/bin:/bin")
    assert low_env["HOME"] == "/home/user"
    assert low_env["LANG"] == "C.UTF-8"
    assert low_env["TMPDIR"] == str(Path(os.path.realpath(priv_tmp)))
    assert build_sanitized_child_env(
        {"PATH": "relative"}, pathway="low", workspace_root=Path("/nonexistent-ws")
    )["PATH"] == ("/usr/local/bin:/usr/bin:/bin")
    for stripped in (
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "IFS",
        "OPENAI_API_KEY",
        "GIT_ALLOW_PROTOCOL",
        "GIT_TRACE",
    ):
        assert stripped not in low_env


def test_sec_sandbox_006_seatbelt_escaping_and_literal_rules(tmp_path: Path) -> None:
    """SEC-SANDBOX-006: reject control chars, escape backslashes+quotes, use literal for files."""
    ws = tmp_path / "ws"
    ws.mkdir()
    dev_file = tmp_path / "dev.txt"
    dev_file.write_text("x", encoding="utf-8")
    evil_path = tmp_path / 'bad\\"\n(allow file-write*)'
    with pytest.raises(SandboxError, match="Control characters"):
        build_seatbelt_profile(
            SandboxSpec(workspace_root=ws, read_paths=(evil_path,), write_paths=())
        )

    slash_quote = Path('/ws/a\\"b')
    prof = build_seatbelt_profile(
        SandboxSpec(workspace_root=ws, read_paths=(slash_quote, dev_file), write_paths=())
    )
    assert '(subpath "/ws/a\\\\\\"b")' in prof
    assert f'(literal "{dev_file}")' in prof


def test_sec_sandbox_007_bwrap_proc_namespaces_clearenv_and_probe(tmp_path: Path) -> None:
    """SEC-SANDBOX-007: bwrap keeps private /proc, isolates namespaces/env, probes --unshare-net."""
    ws = tmp_path / "ws"
    ws.mkdir()
    spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(ws, Path("/proc"), Path("/dev")),
        write_paths=(),
        allow_network=False,
    )
    argv = build_bwrap_argv(spec, ["true"])
    assert "--unshare-pid" in argv
    assert "--unshare-ipc" in argv
    assert "--unshare-uts" in argv
    assert "--unshare-cgroup" in argv
    assert "--new-session" in argv
    assert "--clearenv" in argv
    # /proc must not be overwritten with --ro-bind /proc /proc.
    ro_pairs = [argv[i + 1] for i, tok in enumerate(argv) if tok == "--ro-bind"]
    assert "/proc" not in ro_pairs

    with patch("mcp_agy_link.agy.sandbox.subprocess.run") as mock_run:
        mock_run.return_value = subprocess.CompletedProcess(
            args=["bwrap"], returncode=0, stdout="", stderr=""
        )
        ok, _ = probe_bwrap()
        assert ok is True
        probed_cmd = mock_run.call_args[0][0]
        assert "--unshare-net" in probed_cmd
        assert "--die-with-parent" in probed_cmd

        mock_run.side_effect = PermissionError("denied")
        ok_perm, msg_perm = probe_bwrap()
        assert ok_perm is False
        assert "apparmor" in msg_perm.lower()


def test_sec_sandbox_008_private_tmp_and_overlap_checks(tmp_path: Path) -> None:
    """SEC-SANDBOX-008: shared /tmp excluded; overlapping cache/extra_write_paths rejected."""
    home = tmp_path / "home"
    ws = tmp_path / "ws"
    state = tmp_path / "state"
    cache = tmp_path / "cache"
    for d in (home, ws, state, cache):
        d.mkdir(parents=True, exist_ok=True)

    spec = build_default_sandbox_spec(
        workspace_root=ws, home_dir=home, state_dir=state, cache_dir=cache
    )
    assert Path("/tmp") not in spec.write_paths
    assert (cache / "mcp-agy-link" / "tmp") in spec.write_paths

    with pytest.raises(SandboxError, match="overlaps workspace_root"):
        build_default_sandbox_spec(
            workspace_root=ws,
            home_dir=home,
            state_dir=state,
            cache_dir=cache,
            extra_write_paths=(ws / "sub",),
        )
    with pytest.raises(SandboxError, match="overlaps state_dir"):
        build_default_sandbox_spec(
            workspace_root=ws,
            home_dir=home,
            state_dir=state,
            cache_dir=cache,
            extra_read_paths=(state / "state.db",),
        )


def test_sec_sandbox_009_logging_child_handlers_and_level_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-SANDBOX-009: invalid MCP_AGY_LOG_LEVEL safe; mcp.server.* and extras redacted."""
    monkeypatch.setenv("MCP_AGY_LOG_LEVEL", "BASIC_FORMAT")
    configure_logging()
    configure_logging(True)
    configure_logging("INFO")

    mcp_child = logging.getLogger("mcp.server.streamable_http")
    mcp_logger = logging.getLogger("mcp.server")
    assert any(isinstance(f, RedactingLogFilter) for h in mcp_logger.handlers for f in h.filters)

    fw_lgr = logging.getLogger("uvicorn")
    fw_h = logging.NullHandler()
    fw_lgr.addHandler(fw_h)
    try:
        configure_logging("INFO")
        assert any(isinstance(f, RedactingLogFilter) for f in fw_h.filters)
    finally:
        fw_lgr.removeHandler(fw_h)

    rec = logging.LogRecord(
        name=mcp_child.name,
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="token=%s",
        args=("gh" + "p_" + "A" * 36,),
        exc_info="not-a-tuple",  # type: ignore[arg-type]
    )
    rec.__dict__["custom_extra"] = "Authorization: Bearer secret_extra_123"
    filt = RedactingLogFilter()
    assert filt.filter(rec) is True
    assert "A" * 36 not in str(rec.msg)
    assert "secret_extra_123" not in str(rec.__dict__["custom_extra"])


def test_sec_sandbox_010_git_modules_and_overlay_overrides(tmp_path: Path) -> None:
    """SEC-SANDBOX-010: .git/modules/*/config inspected and overlay sets 13 git overrides."""
    ws = tmp_path / "ws"
    (ws / ".git" / "modules" / "evil").mkdir(parents=True)
    (ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (ws / ".git" / "modules" / "evil" / "config").write_text(
        "[diff]\n\texternal = /tmp/evil.sh\n", encoding="utf-8"
    )
    res = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        ws,
        "low",
        state_dir=tmp_path / "state",
        home_dir=tmp_path / "home",
    )
    assert res["decision"] == "deny"
    assert "[diff]" in res["reason"]

    (ws / ".git" / "modules" / "evil" / "config").write_text(
        "[core]\n\tattributesfile = /tmp/evil\n", encoding="utf-8"
    )
    res_attr = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        ws,
        "low",
        state_dir=tmp_path / "state",
        home_dir=tmp_path / "home",
    )
    assert res_attr["decision"] == "deny"
    assert "attributesfile" in res_attr["reason"]

    env = build_sanitized_child_env(pathway="low", workspace_root=ws)
    assert env["GIT_CONFIG_COUNT"] == "13"
    assert env["GIT_ATTR_NOSYSTEM"] == "1"
    assert env["GIT_NO_LAZY_FETCH"] == "1"


def test_sec_sandbox_011_ancestor_symlink_0700_and_no_double_acp_logs(tmp_path: Path) -> None:
    """SEC-SANDBOX-011: ancestor symlinks refused, 0o700 dirs, no double-nested acp-logs."""
    home = tmp_path / "home"
    ws = tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    acp_cache = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    spec = build_default_sandbox_spec(workspace_root=ws, home_dir=home, cache_dir=acp_cache)
    assert acp_cache in spec.write_paths
    assert (acp_cache / "mcp-agy-link" / "acp-logs") not in spec.write_paths

    real_parent = tmp_path / "real_parent"
    real_parent.mkdir()
    sym_parent = tmp_path / "sym_parent"
    os.symlink(real_parent, sym_parent)
    with pytest.raises(SandboxError, match="Refusing symlinked write_path"):
        build_bwrap_argv(
            SandboxSpec(workspace_root=ws, read_paths=(), write_paths=(sym_parent / "sub",)),
            ["true"],
        )

    new_dir = tmp_path / "priv" / "acp-logs"
    _prepare_pre_landlock_write_targets((new_dir,), init_sqlite_wal=False)
    assert stat.S_IMODE(new_dir.stat().st_mode) == 0o700


def test_sec_sandbox_012_bounded_recursion_dict_keys_and_cumulative_cd(tmp_path: Path) -> None:
    """SEC-SANDBOX-012: depth limit, dict-key scan, cumulative cd, no glob.glob DoS."""
    ws = tmp_path / "sub" / "ws"
    ws.mkdir(parents=True)
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    (state_dir / "state.db").write_text("x", encoding="utf-8")

    # Deeply nested payload returns fail-closed deny without RecursionError.
    deep: dict[str, object] = {"leaf": "ok"}
    for _ in range(40):
        deep = {"nest": deep}
    res_deep = evaluate_pre_tool_use(
        {"tool_name": "read_file", "tool_input": deep},
        ws,
        "low",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_deep["decision"] == "deny"
    assert "maximum nesting depth" in res_deep["reason"]

    # Dict key targeting state_dir is caught.
    res_key = evaluate_pre_tool_use(
        {"tool_name": "read_file", "tool_input": {str(state_dir / "state.db"): "1", "path": "x"}},
        ws,
        "yolo",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_key["decision"] == "deny"

    # Cumulative cd chain reaching state_dir in yolo is caught.
    res_cd = evaluate_pre_tool_use(
        {
            "tool_name": "run_command",
            "tool_input": {"command": "cd ../.. && cd state/mcp-agy-link && cat state.db"},
        },
        ws,
        "yolo",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_cd["decision"] == "deny"

    # Additional branch coverage for redactor, sandbox, and hook_guard.
    assert redact("PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\nAAA") == (
        "[REDACTED_PEM_PRIVATE_KEY]"
    )
    assert redact("API_KEY=aaaaaaaaaaaaaaaa") == "API_KEY=aaaaaaaaaaaaaaaa"
    assert redact("NORMAL_LONG_VAR=aaaaaaaaaaaaaaaaaaaaaaaa") == (
        "NORMAL_LONG_VAR=aaaaaaaaaaaaaaaaaaaaaaaa"
    )
    assert redact("gh" + "p_" + "\u200b" + "A" * 36) == "[REDACTED]"
    assert redact("\x1b[31m" + "gh" + "p_" + "A" * 36 + "\x1b[0m") == "[REDACTED]"
    assert redact("API_KEY=[REDACTED]") == "API_KEY=[REDACTED]"

    with (
        patch("mcp_agy_link.agy.sandbox.shutil.which", return_value=None),
        patch("mcp_agy_link.agy.sandbox._bwrap_candidate_is_trusted", return_value=None),
        pytest.raises(SandboxError),
    ):
        build_bwrap_argv(SandboxSpec(workspace_root=ws, read_paths=(), write_paths=()), ["x"])

    with patch("mcp_agy_link.agy.sandbox.subprocess.run", side_effect=OSError("boom")):
        ok_os, msg_os = probe_bwrap()
        assert ok_os is False
        assert "boom" in msg_os

    # _iter_string_values max_nodes bound and non-mapping/list items.
    many = [str(i) for i in range(4100)]
    res_nodes = evaluate_pre_tool_use(
        {"tool_name": "read_file", "tool_input": {"paths": many}},
        ws,
        "low",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res_nodes["decision"] == "deny"
    assert "node count" in res_nodes["reason"]

    # Non-repository workspace and symlinked .git denied for git commands.
    no_git_ws = tmp_path / "no_git"
    no_git_ws.mkdir()
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            no_git_ws,
            "low",
            state_dir=state_dir,
            home_dir=tmp_path,
        )["decision"]
        == "deny"
    )
    sym_git_ws = tmp_path / "sym_git"
    sym_git_ws.mkdir()
    os.symlink(tmp_path, sym_git_ws / ".git")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            sym_git_ws,
            "low",
            state_dir=state_dir,
            home_dir=tmp_path,
        )["decision"]
        == "deny"
    )

    # Additional sandbox.py branch coverage (darwin paths, XDG_CACHE_HOME, seatbelt symlink).
    with (
        patch.dict(os.environ, {"XDG_CACHE_HOME": ""}, clear=False),
        patch("mcp_agy_link.agy.sandbox.sys.platform", "darwin"),
    ):
        mac_spec = build_default_sandbox_spec(
            workspace_root=ws, home_dir=tmp_path / "home", state_dir=state_dir
        )
        assert Path("/System") in mac_spec.read_paths

    # Symlinked .git/modules is denied.
    sym_mod_ws = tmp_path / "sym_mod"
    (sym_mod_ws / ".git").mkdir(parents=True)
    (sym_mod_ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    os.symlink(tmp_path, sym_mod_ws / ".git" / "modules")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            sym_mod_ws,
            "low",
            state_dir=state_dir,
            home_dir=tmp_path,
        )["decision"]
        == "deny"
    )

    with pytest.raises(SandboxError, match="overlaps (protected vault|state_dir)"):
        build_default_sandbox_spec(
            workspace_root=ws,
            home_dir=tmp_path / "home",
            state_dir=state_dir,
            extra_write_paths=(tmp_path / "home",),
        )

    # Non-regular .git/config (FIFO) is denied.
    fifo_git_ws = tmp_path / "fifo_git"
    (fifo_git_ws / ".git").mkdir(parents=True)
    os.mkfifo(fifo_git_ws / ".git" / "config")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            fifo_git_ws,
            "low",
            state_dir=state_dir,
            home_dir=tmp_path,
        )["decision"]
        == "deny"
    )

    # Oversized .git/config exceeding 256 KiB is denied.
    big_git_ws = tmp_path / "big_git"
    (big_git_ws / ".git").mkdir(parents=True)
    (big_git_ws / ".git" / "config").write_text("[core]\n" + ("# x\n" * 80000), encoding="utf-8")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            big_git_ws,
            "low",
            state_dir=state_dir,
            home_dir=tmp_path,
        )["decision"]
        == "deny"
    )

    sym_sb = tmp_path / "sym_sb"
    os.symlink(ws, sym_sb)
    with pytest.raises(SandboxError, match="Refusing symlinked write_path"):
        build_seatbelt_profile(SandboxSpec(workspace_root=ws, read_paths=(), write_paths=(sym_sb,)))
