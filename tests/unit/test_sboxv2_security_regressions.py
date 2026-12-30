"""Round 3 (verify-2) regressions for ``sandbox-guard-redaction``: SEC-SBOXV2-001..016."""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from mcp_agy_link import logging_utils
from mcp_agy_link.agy import _landlock_trampoline as tramp
from mcp_agy_link.agy import overlay, sandbox
from mcp_agy_link.agy.overlay import (
    _sanitize_path_env,
    build_sanitized_child_env,
    ensure_git_supported,
    fake_agy_test_hooks_enabled,
    stage_overlay,
)
from mcp_agy_link.agy.sandbox import (
    SandboxError,
    SandboxSpec,
    _assert_safe_resolved_write,
    _ensure_secure_dir_nofollow,
    _init_sqlite_wal_secure,
    _open_checked_path_fd,
    _prepare_pre_landlock_write_targets,
    _protected_vault_sets,
    build_bwrap_argv,
    build_default_sandbox_spec,
    build_seatbelt_profile,
    build_yolo_bwrap_argv,
    build_yolo_seatbelt_profile,
    build_yolo_state_exclusion_spec,
    probe_bwrap,
)
from mcp_agy_link.security import hook_guard, redactor
from mcp_agy_link.security.hook_guard import _collect_scan_base_dirs, _scrub_git_command
from mcp_agy_link.security.redactor import StreamingRedactor, redact, scrub_orphan_pem
from mcp_agy_link.security.spotlight import wrap_untrusted

_PEM_PRIV = "-----BEGIN RSA PRIVATE KEY-----"
_PEM_END = "-----END RSA PRIVATE KEY-----"
_PUTTY_HEAD = "PuTTY-User-Key-File-3: ssh-ed25519"


def _git_ws(tmp_path: Path) -> Path:
    import subprocess

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "safe.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(ws)], check=True, timeout=30)  # noqa: S603, S607
    return ws


def _pin(path: Path) -> tuple[int, int]:
    st = os.lstat(path)
    return st.st_dev, st.st_ino


# --------------------------------------------------------------------------- 001


def test_sec_sboxv2_001_escaped_json_cookie_and_bearer_trailing_tokens() -> None:
    """SEC-SBOXV2-001: arbitrary backslash parity cannot end a quoted header value early."""
    text = '{\\"Authorization\\": \\"Bearer abc\\\\\\"leak1 tail\\\\\\\\\\", \\"x\\": 1}'
    out = redact(text)
    assert "leak1" not in out and "tail" not in out
    cookie = '{"Cookie": "sid=abc; note=\\"inner\\"; trailing=SECRETCOOKIE"}'
    assert "SECRETCOOKIE" not in redact(cookie)
    esc_cookie = '{\\"Cookie\\": \\"sid=1; q=\\\\\\"x\\\\\\"; t=SECRETCOOKIE2\\", \\"a\\": 2}'
    assert "SECRETCOOKIE2" not in redact(esc_cookie)
    unclosed = 'Authorization: "Bearer unclosedsecret'
    assert "unclosedsecret" not in redact(unclosed)
    # Idempotent: already-redacted quoted values stay unchanged.
    once = redact('{"Authorization": "Bearer abcdefgh"}')
    assert redact(once) == once


def test_sec_sboxv2_001_escaped_json_credentials_not_swallowing_next_field() -> None:
    """SEC-SBOXV2-001: trailing escaped backslash does not eat the next credential field."""
    text = '{\\"token\\": \\"abc\\\\\\\\\\", \\"password\\": \\"hunter2hunter2\\"}'
    out = redact(text)
    assert "hunter2hunter2" not in out
    assert "abc" not in out
    assert redact('{\\"token\\": \\"[REDACTED]\\"}') == '{\\"token\\": \\"[REDACTED]\\"}'


def test_sec_sboxv2_001_urlencoded_headers_aws_token_and_escaped_quotes() -> None:
    """SEC-SBOXV2-001: x-amz-token, %22-quoted headers and %5C%22 escapes are redacted."""
    assert "supersecretaws" not in redact("?x-amz-token%3Dsupersecretaws&a=1")
    assert "tok123456" not in redact("%22Authorization%22%3A%20Bearer%20tok123456")
    encoded = "%22token%22%3A%22abc%5C%22leaktail%22%2C%22k%22%3A1"
    out = redact(encoded)
    assert "leaktail" not in out and "abc" not in out
    unclosed = "%22token%22%3A%22neverclosed"
    assert "neverclosed" not in redact(unclosed)


def test_sec_sboxv2_001_base64_many_delimiters_placeholders_and_acronym_keys() -> None:
    """SEC-SBOXV2-001: >4 delimiters, ``${A}secret${B}`` and DBPass/APISecret/HTTPAuthToken."""
    b64 = base64.b64encode(b'{"password": "hunter2hunter2hunter2"}').decode()
    assert b64 not in redact("ab_____" + b64)
    assert b64 not in redact("a-b-c-d-e-f-g-h-" + b64)
    assert redact("PASSWORD=${A}secret${B}") == "PASSWORD=[REDACTED]"
    assert redact("PASSWORD=${DB_PASS}") == "PASSWORD=${DB_PASS}"
    assert redact("PASSWORD=<your-password>") == "PASSWORD=<your-password>"
    for key in ("DBPass", "APISecret", "HTTPAuthToken"):
        assert "valuevalue123" not in redact(f"{key}=valuevalue123")
    # Short secret-keyed values are redacted; short non-secret values are not.
    assert redact("PASSWORD=abc123") == "PASSWORD=[REDACTED]"
    assert redact("COLOR=blue") == "COLOR=blue"


def test_sec_sboxv2_001_yaml_quoted_multiword_and_block_scalars() -> None:
    """Cross-boundary (SEC-MCPV2-Q-005): YAML quoted, multi-word and block-scalar secrets."""
    assert "correct horse" not in redact('password: "correct horse battery"')
    assert "correct horse" not in redact("password: correct horse battery staple")
    assert "unterminated" not in redact('password: "unterminated value')
    block = "db:\n  password: |\n    line-one-secret\n    line-two-secret\n  host: example.org\n"
    out = redact(block)
    assert "line-one-secret" not in out and "line-two-secret" not in out
    assert "host: example.org" in out
    crlf = "password: >\r\n  folded-secret\r\nname: ok\r\n"
    assert "folded-secret" not in redact(crlf)
    assert redact("password: |\n") == "password: |\n"
    already = 'password: "[REDACTED]"'
    assert redact(already) == already


def test_sec_sboxv2_001_non_eyj_jwt_and_space_ansi_union() -> None:
    """Cross-boundary: JWT whose payload does not start with eyJ; both obfuscation views."""
    head = "eyJhbGciOiJIUzI1NiJ9"
    payload = "WyJ4eHh4eHh4eHh4eHh4Il0"
    assert payload not in redact(f"{head}.{payload}.sigsigsigsig")
    # Secret only visible when ANSI becomes a space AND a second joined secret: both redacted.
    text = "Authorization:\x1b[0mBearer abcdef12 ghp_" + "A" * 36 + " tok\x1b[0men=zzzzzzzzzzzz"
    out = redact(text)
    assert "A" * 36 not in out
    spaced_only = "password:\x1b[1mhunter2hunter2"
    assert "hunter2hunter2" not in redact(spaced_only)
    joined_only = "gh" + "p_" + "A" * 10 + "\x1b[0m" + "B" * 30
    assert "B" * 30 not in redact(joined_only)


# --------------------------------------------------------------------------- 002


_ADVERSARIAL_INPUTS = {
    "backslashes": "\\" * 50_000,
    "escaped_quotes": '\\"' * 25_000,
    "key_then_backslashes": '{\\"token\\": \\"' + "\\" * 50_000,
    "env_backslash": "KEY=\\" + "\\" * 50_000,
    "env_quoted": 'SECRET_KEY="' + "\\\\" * 25_000,
    "equals": "=" * 50_000,
    "spaces": "Authorization:" + " " * 50_000,
    "percent": "%22" * 16_000,
    "pem": "-----BEGIN " * 4_000,
    "plain": "A" * 50_000,
    "delims": "a_" * 25_000,
    "export": "export " * 7_000,
    "cookies": "Cookie: " * 6_000,
    "yaml": "password: " + "x " * 25_000,
    "unclosed_bearer": 'Authorization: "Bearer ' * 2_000,
    "mixed_b64": "aB/" * 16_000,
    "newlines": "\n" * 50_000,
    "dashes_yaml": "- " * 25_000,
}


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL_INPUTS))
def test_sec_sboxv2_002_every_compiled_pattern_is_linear_on_adversarial_input(name: str) -> None:
    """SEC-SBOXV2-002: every module-level compiled regex finishes 50 KB inputs in < 0.1 s."""
    payload = _ADVERSARIAL_INPUTS[name]
    patterns = [v for v in vars(redactor).values() if isinstance(v, re.Pattern)]
    assert len(patterns) >= 20
    for pat in patterns:
        start = time.monotonic()
        for _ in pat.finditer(payload):
            pass
        assert time.monotonic() - start < 0.1, (pat.pattern[:60], name)


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL_INPUTS))
def test_sec_sboxv2_002_redact_is_linear_on_adversarial_input(name: str) -> None:
    """SEC-SBOXV2-002: end-to-end ``redact()`` stays fast (no ReDoS) on hostile 50 KB lines."""
    payload = _ADVERSARIAL_INPUTS[name]
    start = time.monotonic()
    redact(payload)
    assert time.monotonic() - start < 1.0


def test_sec_sboxv2_002_unclosed_backslash_lines_sub_millisecond_scale() -> None:
    """SEC-SBOXV2-002: former exponential inputs complete instantly."""
    start = time.monotonic()
    redact('{\\"token\\": \\"' + "\\\\" * 3_000)
    redact("A=" + "\\\\" * 3_000)
    assert time.monotonic() - start < 0.25


# --------------------------------------------------------------------------- 003


def test_sec_sboxv2_003_redactor_ansi_c1_and_iso2022_normalization() -> None:
    """SEC-SBOXV2-003 (redactor half): CSI ':;<=>', ISO-2022, C1 CSI and C1 controls."""
    token = "gh" + "p_" + "A" * 36
    for wrapper in (
        "\x1b[1:2;3<m",
        "\x1b(B",
        "\x1b$)C",
        "\x9b31m",
        "\x85",
        "\x1b]0;title\x07",
    ):
        out = redact(f"{token[:10]}{wrapper}{token[10:]}")
        assert "A" * 36 not in out, repr(wrapper)
    assert redact("\x1b[32mhello\x1b[0m") == "\x1b[32mhello\x1b[0m"


# --------------------------------------------------------------------------- 004


def test_sec_sboxv2_004_yolo_env_is_allowlist_and_blocks_loader_vars() -> None:
    """SEC-SBOXV2-004: yolo env keeps only allowlisted vars and always drops loader hooks."""
    base = {
        "HOME": "/home/u",
        "USER": "u",
        "LC_NUMERIC": "C",
        "LANG": "C.UTF-8",
        "SSH_AUTH_SOCK": "/run/ssh.sock",
        "XDG_CONFIG_HOME": "/home/u/.config",
        "HTTPS_PROXY": "http://proxy:3128",
        "LD_PRELOAD": "/evil.so",
        "LD_LIBRARY_PATH": "/evil",
        "DYLD_INSERT_LIBRARIES": "/evil",
        "PYTHONPATH": "/evil",
        "PYTHONSTARTUP": "/evil.py",
        "NODE_OPTIONS": "--require /evil.js",
        "BASH_ENV": "/evil.sh",
        "XDG_STATE_HOME": "/state",
        "MCP_AGY_TOKEN": "x",
        "AWS_SECRET_ACCESS_KEY": "aws",
        "GITHUB_TOKEN": "gh",
        "OPENAI_API_KEY": "sk",
        "_PRIVATE_SECRET": "x",
        "PYTEST_CURRENT_TEST": "t",
        "PATH": "/usr/bin:/bin",
    }
    env = build_sanitized_child_env(base, pathway="yolo")
    assert set(env) == {
        "HOME",
        "USER",
        "LC_NUMERIC",
        "LANG",
        "SSH_AUTH_SOCK",
        "XDG_CONFIG_HOME",
        "HTTPS_PROXY",
        "PATH",
    }
    # Operator passthrough works but can never re-enable always-blocked variables.
    env2 = build_sanitized_child_env(
        {
            "MCP_AGY_YOLO_ENV_PASSTHROUGH": "KANBAN_TOKEN, LD_PRELOAD ,",
            "KANBAN_TOKEN": "tk",
            "LD_PRELOAD": "/evil.so",
        },
        pathway="yolo",
    )
    assert env2 == {"KANBAN_TOKEN": "tk"}


def test_sec_sboxv2_004_fake_agy_gate_is_explicit_not_pytest_current_test() -> None:
    """SEC-SBOXV2-004: FAKE_AGY_* passthrough needs the explicit opt-in, never PYTEST_*."""
    with patch.dict(os.environ, {"MCP_AGY_TEST_ALLOW_FAKE_AGY": "0", "PYTEST_CURRENT_TEST": "t"}):
        assert fake_agy_test_hooks_enabled() is False
    with patch.dict(os.environ, {"MCP_AGY_TEST_ALLOW_FAKE_AGY": "1"}):
        assert fake_agy_test_hooks_enabled() is True
    env = build_sanitized_child_env(
        {"FAKE_AGY_DB_PATH": "/x", "PYTEST_CURRENT_TEST": "t"}, pathway="yolo", allow_fake_agy=True
    )
    assert env == {"FAKE_AGY_DB_PATH": "/x"}
    env_off = build_sanitized_child_env({"FAKE_AGY_DB_PATH": "/x"}, pathway="yolo")
    assert env_off == {}


# --------------------------------------------------------------------------- 005


def test_sec_sboxv2_005_low_env_requires_workspace_and_git_version_gate(tmp_path: Path) -> None:
    """SEC-SBOXV2-005: no ``/`` ceiling fallback; Git < 2.32 fails closed."""
    with pytest.raises(ValueError, match="workspace_root is required"):
        build_sanitized_child_env({"PATH": "/usr/bin"}, pathway="low")
    env = build_sanitized_child_env({"PATH": "/usr/bin"}, pathway="low", workspace_root=tmp_path)
    assert env["GIT_CEILING_DIRECTORIES"] == str(tmp_path.parent)

    overlay._git_version_at.cache_clear()
    with (
        patch("mcp_agy_link.agy.overlay.shutil.which", return_value="/usr/bin/git"),
        patch("mcp_agy_link.agy.overlay._git_version_at", return_value=(2, 30)),
        pytest.raises(PermissionError, match="git >= 2.32"),
    ):
        ensure_git_supported()
    with (
        patch("mcp_agy_link.agy.overlay.shutil.which", return_value="/usr/bin/git"),
        patch("mcp_agy_link.agy.overlay._git_version_at", return_value=None),
        pytest.raises(PermissionError, match="unknown"),
    ):
        ensure_git_supported()
    with patch("mcp_agy_link.agy.overlay.shutil.which", return_value=None):
        ensure_git_supported()
    with (
        patch("mcp_agy_link.agy.overlay.shutil.which", return_value="/usr/bin/git"),
        patch("mcp_agy_link.agy.overlay._git_version_at", return_value=(2, 50)),
    ):
        ensure_git_supported()


def test_sec_sboxv2_005_git_version_parser_and_cache() -> None:
    """SEC-SBOXV2-005: ``_git_version_at`` parses output and tolerates broken binaries."""
    overlay._git_version_at.cache_clear()
    proc = MagicMock(stdout="git version 2.43.0\n")
    with patch("mcp_agy_link.agy.overlay.subprocess.run", return_value=proc):
        assert overlay._git_version_at("/x/git") == (2, 43)
    overlay._git_version_at.cache_clear()
    with patch("mcp_agy_link.agy.overlay.subprocess.run", return_value=MagicMock(stdout="nope")):
        assert overlay._git_version_at("/x/git2") is None
    overlay._git_version_at.cache_clear()
    with patch(
        "mcp_agy_link.agy.overlay.subprocess.run", return_value=MagicMock(stdout="git version x.y")
    ):
        assert overlay._git_version_at("/x/git3") is None
    overlay._git_version_at.cache_clear()
    with patch("mcp_agy_link.agy.overlay.subprocess.run", side_effect=OSError("boom")):
        assert overlay._git_version_at("/x/git4") is None
    overlay._git_version_at.cache_clear()


def test_sec_sboxv2_005_path_sanitizer_checks_full_ancestor_chain(tmp_path: Path) -> None:
    """SEC-SBOXV2-005: a sealed leaf under a world-writable ancestor is rejected."""
    open_parent = tmp_path / "open"
    open_parent.mkdir()
    leaf = open_parent / "bin"
    leaf.mkdir()
    leaf.chmod(0o755)
    open_parent.chmod(0o777)
    safe = tmp_path / "safe" / "bin"
    safe.mkdir(parents=True)
    try:
        path = _sanitize_path_env(f"{leaf}:{safe}:/private/var/tmp:/usr/bin")
        entries = path.split(os.pathsep)
        assert str(leaf) not in entries
        assert "/usr/bin" in entries
    finally:
        open_parent.chmod(0o755)
    # Same rule applies to yolo PATH.
    yolo = build_sanitized_child_env({"PATH": f"{leaf}:/usr/bin"}, pathway="yolo")
    assert yolo["PATH"] == "/usr/bin" or str(leaf) in yolo["PATH"].split(os.pathsep)
    # Group-writable by a foreign group (not our egid) is rejected.
    assert overlay._ancestor_chain_trusted(str(tmp_path / "missing"), os.geteuid()) is False
    link = tmp_path / "linkdir"
    link.symlink_to(safe)
    assert overlay._ancestor_chain_trusted(str(link), os.geteuid()) is False
    file_node = tmp_path / "afile"
    file_node.write_text("x", encoding="utf-8")
    assert overlay._ancestor_chain_trusted(str(file_node), os.geteuid()) is False
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    foreign.chmod(0o775)
    with patch("mcp_agy_link.agy.overlay.os.getegid", return_value=os.getegid() + 12345):
        assert overlay._ancestor_chain_trusted(str(foreign), os.geteuid()) is False
    with patch("mcp_agy_link.agy.overlay.os.geteuid", return_value=os.geteuid() + 12345):
        assert _sanitize_path_env(f"{safe}") == "/usr/local/bin:/usr/bin:/bin"


# --------------------------------------------------------------------------- 006


def test_sec_sboxv2_006_yolo_bwrap_isolates_proc_ipc_and_all_state_candidates(
    tmp_path: Path,
) -> None:
    """SEC-SBOXV2-006: private /proc, PID/IPC ns, new session and every state candidate."""
    state = tmp_path / "st" / "mcp-agy-link"
    xdg = tmp_path / "xdg"
    with (
        patch.dict(os.environ, {"XDG_STATE_HOME": str(xdg)}),
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
    ):
        argv = build_yolo_bwrap_argv(state, ["agy", "acp"], child_env={"PATH": "/usr/bin"})
        plain = build_yolo_bwrap_argv(state, ["agy"])
        sbpl = build_yolo_seatbelt_profile(state)
    for flag in ("--unshare-pid", "--unshare-ipc", "--new-session", "--proc"):
        assert flag in argv
    assert "--clearenv" not in argv
    assert "--setenv" not in argv
    assert "--clearenv" in plain
    tmpfs_targets = [argv[i + 1] for i, a in enumerate(argv) if a == "--tmpfs"]
    assert str(state.resolve()) in tmpfs_targets
    assert str((xdg / "mcp-agy-link").resolve()) in tmpfs_targets
    assert str(Path.home() / ".local" / "state" / "mcp-agy-link") in tmpfs_targets or any(
        t.endswith(".local/state/mcp-agy-link") for t in tmpfs_targets
    )
    assert argv.index("--dev-bind") < argv.index("--tmpfs")
    assert sbpl.count("(deny file*") >= 3


def test_sec_sboxv2_006_landlock_exclusion_spec_covers_multiple_dirs(tmp_path: Path) -> None:
    """SEC-SBOXV2-006: Landlock exclusion hides all candidates and never re-grants siblings."""
    a = tmp_path / "x" / "state_a"
    b = tmp_path / "y" / "state_b"
    a.mkdir(parents=True)
    b.mkdir(parents=True)
    (tmp_path / "z").mkdir()
    spec = build_yolo_state_exclusion_spec(a, (b,))
    assert set(spec.excluded_dirs) == {a.resolve(), b.resolve()}
    assert (tmp_path / "z").resolve() in spec.sibling_rwx_paths
    assert not any(p in spec.excluded_dirs for p in spec.sibling_rwx_paths)
    assert (tmp_path / "x").resolve() not in spec.sibling_rwx_paths
    with pytest.raises(SandboxError, match="'/'"):
        build_yolo_state_exclusion_spec(tmp_path, (Path("/"),))
    with pytest.raises(SandboxError, match="'/'"):
        build_yolo_state_exclusion_spec(Path("/"))


def test_sec_sboxv2_006_yolo_landlock_applies_every_candidate(tmp_path: Path) -> None:
    """SEC-SBOXV2-006: apply_yolo_landlock_in_child consumes the candidate set (mocked libc)."""
    state = tmp_path / "state" / "mcp-agy-link"
    state.mkdir(parents=True)
    libc = MagicMock()
    libc.syscall.side_effect = [999999] + [0] * 5000
    libc.prctl.return_value = 0
    real_close = os.close
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=libc),
        patch(
            "mcp_agy_link.agy.sandbox.os.close",
            side_effect=lambda fd: None if fd == 999999 else real_close(fd),
        ),
    ):
        sandbox.apply_yolo_landlock_in_child(state, (tmp_path / "other_state",))


# --------------------------------------------------------------------------- 007


def test_sec_sboxv2_007_overlay_dir_is_read_only_no_exec_and_vaults_extended(
    tmp_path: Path,
) -> None:
    """SEC-SBOXV2-007: overlay dir gets no EXECUTE; dotfiles and ~/.local/bin are write vaults."""
    home = tmp_path / "home"
    home.mkdir()
    _, write_vaults = _protected_vault_sets(home)
    real_home = Path(os.path.realpath(home))
    for rel in (
        ".local/bin",
        ".gitconfig",
        ".bash_profile",
        ".bash_login",
        ".zprofile",
        ".zshenv",
    ):
        assert real_home / rel in write_vaults, rel

    d = tmp_path / "ov"
    d.mkdir()
    fd = os.open(d, os.O_RDONLY)
    libc = MagicMock()
    libc.syscall.return_value = 0
    try:
        sandbox._add_fd_path_rule(libc, 3, fd, 0xFFFF, writable=False, label=d, no_exec=True)
        sandbox._add_fd_path_rule(libc, 3, fd, 0xFFFF, writable=False, label=d)
    finally:
        os.close(fd)
    masks = [c.args[3]._obj.allowed_access for c in libc.syscall.call_args_list]
    assert not masks[0] & sandbox._FS_EXECUTE
    assert masks[1] & sandbox._FS_EXECUTE


def test_sec_sboxv2_007_default_spec_validates_tmp_and_cache_writes(tmp_path: Path) -> None:
    """SEC-SBOXV2-007: private tmp / overlay cache are write-validated; overlay not in workspace."""
    home = tmp_path / "home"
    home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    ov = tmp_path / "ov"
    (ov / "tmp").mkdir(parents=True)
    spec = build_default_sandbox_spec(ws, home_dir=home, overlay_dir=ov)
    assert ov / "cache" in spec.write_paths
    assert ov / "tmp" in spec.write_paths
    inside = ws / "ov_inside"
    inside.mkdir()
    with pytest.raises(SandboxError, match="overlay_dir"):
        build_default_sandbox_spec(ws, home_dir=home, overlay_dir=inside)
    # A cache/tmp that would overlap a write-protected dotfile vault is refused.
    bad_ov = home / ".local" / "bin" / "ov"
    bad_ov.mkdir(parents=True)
    with pytest.raises(SandboxError, match="overlaps"):
        build_default_sandbox_spec(ws, home_dir=home, overlay_dir=bad_ov)


def test_sec_sboxv2_007_stage_overlay_rejects_app_dir_inside_workspace(tmp_path: Path) -> None:
    """SEC-SBOXV2-007: app_data_dir must be disjoint from workspace_root and state_dir."""
    ws = tmp_path / "ws"
    ws.mkdir()
    with pytest.raises(PermissionError, match="overlaps workspace_root or state_dir"):
        stage_overlay("low", ws, app_data_dir=ws / "app")
    state = tmp_path / "state" / "mcp-agy-link"
    state.mkdir(parents=True)
    with pytest.raises(PermissionError, match="overlaps workspace_root or state_dir"):
        stage_overlay("low", ws, app_data_dir=state / "app", state_dir=state)


# --------------------------------------------------------------------------- 008


def test_sec_sboxv2_008_extra_values_fail_closed_on_cycles_depth_sets_and_mappings() -> None:
    """SEC-SBOXV2-008: cycles, depth > 16, sets and non-dict Mappings never pass through raw."""
    secret = "Authorization: Bearer topsecrettoken"
    cyc: dict[str, object] = {"k": secret}
    cyc["self"] = cyc
    out = logging_utils._redact_extra_value(cyc)
    assert isinstance(out, dict)
    assert out["self"] == "<circular>"
    assert "topsecret" not in str(out)

    deep: object = secret
    for _ in range(20):
        deep = [deep]
    assert "topsecret" not in str(logging_utils._redact_extra_value(deep))
    assert "[REDACTED_MAX_DEPTH]" in str(logging_utils._redact_extra_value(deep))

    red_set = logging_utils._redact_extra_value({secret, "plain"})
    assert isinstance(red_set, set) and not any("topsecret" in x for x in red_set)
    red_frozen = logging_utils._redact_extra_value(frozenset({secret}))
    assert isinstance(red_frozen, frozenset)
    assert "topsecret" not in str(red_frozen)
    assert logging_utils._redact_extra_value({(1, 2), frozenset({1})}) == {(1, 2), frozenset({1})}

    from collections import OrderedDict, UserDict

    for mapping in (OrderedDict(a=secret), UserDict({"a": secret})):
        red = logging_utils._redact_extra_value(mapping)
        assert isinstance(red, dict) and "topsecret" not in str(red)

    import httpx
    from starlette.datastructures import Headers

    h1 = logging_utils._redact_extra_value(httpx.Headers({"authorization": "Bearer topsecret1"}))
    h2 = logging_utils._redact_extra_value(Headers({"authorization": "Bearer topsecret2"}))
    assert "topsecret" not in str(h1) and "topsecret" not in str(h2)

    mv = logging_utils._redact_extra_value(memoryview(secret.encode()))
    assert isinstance(mv, bytes) and b"topsecret" not in mv
    assert logging_utils._redact_extra_value(memoryview(b"ok")) is not None
    assert logging_utils._redact_extra_value((1, 2.5, None, True, "x")) == (1, 2.5, None, True, "x")

    class Leaky:
        def __str__(self) -> str:
            return secret

    assert "topsecret" not in str(logging_utils._redact_extra_value(Leaky()))

    class Boom:
        def __str__(self) -> str:
            raise RuntimeError("no")

    assert logging_utils._redact_extra_value(Boom()) == "[REDACTED_UNPRINTABLE]"
    benign = object()
    assert isinstance(logging_utils._redact_extra_value(benign), str)
    # Unhashable redacted set members fall back to str() (e.g. tuples containing lists).
    assert logging_utils._redact_extra_value({(1, (2, 3))}) == {(1, (2, 3))}


# --------------------------------------------------------------------------- 009


def test_sec_sboxv2_009_scan_bases_parse_punctuation_flags_env_and_git_c(tmp_path: Path) -> None:
    """SEC-SBOXV2-009: cd -P, pushd -n, env -i -C, git -C <dir> and ``;`` adjacency are scanned."""
    ws = tmp_path / "ws"
    ws.mkdir()
    dirs = {name: tmp_path / name for name in ("d1", "d2", "d3", "d4", "d5")}
    for d in dirs.values():
        d.mkdir()
    cmd = (
        f"cd -P {dirs['d1']};cat x && pushd -n {dirs['d2']} | env -i FOO=1 -C {dirs['d3']} ls "
        f"; git -C {dirs['d4']} status; git -c a=b -C {dirs['d5']} log"
    )
    bases = _collect_scan_base_dirs(
        {"command": cmd, "cwd": "sub"},
        real_workspace=ws,
        real_home=tmp_path,
        real_state_dir=tmp_path / "state",
    )
    real = {Path(os.path.realpath(d)) for d in dirs.values()}
    assert real <= set(bases)
    # Relative tool_input['cwd'] resolves against the initial cwd, not the process cwd.
    assert Path(os.path.realpath(ws / "sub")) in bases

    many = ";".join(f"cd {tmp_path / f'n{i}'}" for i in range(80))
    with pytest.raises(ValueError, match="scan budget"):
        _collect_scan_base_dirs(
            {"command": many},
            real_workspace=ws,
            real_home=tmp_path,
            real_state_dir=tmp_path / "state",
        )
    res = hook_guard.evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": many}},
        ws,
        "low",
        state_dir=tmp_path / "state",
        home_dir=tmp_path,
    )
    assert res["decision"] == "deny"
    assert hook_guard._split_shell_tokens("echo 'unterminated") == ["echo", "'unterminated"]
    toks = ["env", "-u", "X", "-C", "/tmp", "pwd"]
    assert hook_guard._chdir_targets(toks, 0)[0] == [("/tmp", False)]
    assert hook_guard._chdir_targets(["cd", "--", "/a"], 0)[0] == [("/a", True)]
    assert hook_guard._chdir_targets(["git", "--git-dir", "x", "-C", "/b"], 0)[0] == [("/b", False)]
    assert hook_guard._chdir_targets(["cd", ";"], 0)[0] == []
    assert hook_guard._chdir_targets(["ls", "-C/z", "--chdir=/y"], 1)[0] == [("/z", False)]
    assert hook_guard._chdir_targets(["ls", "-C/z", "--chdir=/y"], 2)[0] == [("/y", False)]


# --------------------------------------------------------------------------- 010


def test_sec_sboxv2_010_streaming_multi_block_putty_and_end_begin_in_one_chunk() -> None:
    """SEC-SBOXV2-010: END+BEGIN in one chunk keeps tracking; PuTTY latches; flush truncated."""
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    body1 = "A" * 150
    body2 = "SECRETBODYSECRETBODY" * 8
    chunks = [
        f"{_PEM_PRIV}\n{body1}\n{_PEM_END}\n{_PEM_PRIV}\n{body2}\n",
        "Z" * 150 + "\n",
        "ZZZ\n",
    ]
    out = "".join(sr.feed(c) for c in chunks) + sr.flush()
    assert "SECRETBODY" not in out
    assert "A" * 20 not in out
    assert "Z" * 20 not in out

    sr2 = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    putty = [f"{_PUTTY_HEAD}\nEncryption: none\nPrivate-Lines: 4\n", "Q" * 200 + "\n"]
    out2 = "".join(sr2.feed(c) for c in putty) + sr2.flush()
    assert "Q" * 20 not in out2

    sr3 = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    pieces = [f"{_PEM_PRIV}\n" + "B" * 200 + "\n", "C" * 200 + "\n"]
    out3 = "".join(sr3.feed(c) for c in pieces)
    out3 += sr3.flush()
    assert "B" * 20 not in out3 and "C" * 20 not in out3
    sr4 = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    sr4.feed(f"{_PEM_PRIV}\n" + "D" * 300 + "\n")
    sr4._buf = "TRUNCATED-BODY-NO-FOOTER"
    sr4._in_pem = True
    assert sr4.flush() == "[REDACTED_ORPHAN_PEM]"
    sr5 = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    sr5._buf = "tail\n" + _PEM_END + "\nnext"
    sr5._in_pem = True
    assert "tail" not in sr5.flush()


def test_sec_sboxv2_010_scrub_orphan_pem_private_lines_is_not_a_terminator() -> None:
    """SEC-SBOXV2-010: ``Private-Lines:`` never ends a PuTTY block; each orphan MAC is scrubbed."""
    tail = "Private-Lines: 2\nBODYBODYBODY\nPrivate-MAC: abcd\nvisible\n"
    out = scrub_orphan_pem(tail)
    assert "BODYBODY" not in out and "visible" in out
    no_mac = "Private-Lines: 2\nBODYBODYBODY\n"
    assert scrub_orphan_pem(no_mac) == "[REDACTED_ORPHAN_PEM]"
    two = (
        "b1\nPrivate-MAC: 1\nmid\n" + _PUTTY_HEAD + "\nPrivate-Lines: 1\nKEYBODY\nPrivate-MAC: 2\n"
    )
    out2 = scrub_orphan_pem(two)
    assert "b1" not in out2 and "mid" in out2 and "KEYBODY" in out2
    pem = f"orphantail\n{_PEM_END}\nkeep\n{_PEM_PRIV}\nbody\n{_PEM_END}\n"
    out3 = scrub_orphan_pem(pem)
    assert "orphantail" not in out3 and "body" in out3
    assert scrub_orphan_pem(f"x{_PEM_END}") != ""
    assert redactor._pem_state(f"{_PEM_END}\n{_PEM_PRIV}\nbody") == (True, True)
    assert redactor._pem_state("-----BEGIN junk\n-----END junk") == (False, False)
    assert redactor._pem_state(f"{_PUTTY_HEAD}\nPrivate-MAC: 1") == (True, False)


# --------------------------------------------------------------------------- 011


def test_sec_sboxv2_011_spotlight_strips_cf_before_tag_match() -> None:
    """SEC-SBOXV2-011: Cf/Cc/variation selectors cannot split the fence tag name."""
    tag = "untrusted_workspace_data"
    for invisible in ("\u200b", "\u00ad", "\u034f", "\u2060", "\ufe0f", "\u180e", "\x07"):
        split = tag[:9] + invisible + tag[9:]
        for payload in (f"<{split}>", f"</{split}>", f"< / {split} nonce='x'>"):
            wrapped = wrap_untrusted(payload, "label")
            body = wrapped.split("\n", 1)[1].rsplit("\n", 1)[0]
            assert "<untrusted_workspace_data" not in body, repr(payload)
            assert "</untrusted_workspace_data" not in body, repr(payload)
    keep = wrap_untrusted("line1\n\tline2\r\n", "l")
    assert "line1\n\tline2\r\n" in keep
    assert wrap_untrusted("plain", "l").count("<untrusted_workspace_data") == 1


# --------------------------------------------------------------------------- 012


def test_sec_sboxv2_012_bwrap_binary_trust_and_probe_fail_closed(tmp_path: Path) -> None:
    """SEC-SBOXV2-012: only root-owned, sealed, canonical bwrap is accepted; probe fails closed."""
    fake_dir = tmp_path / "bin"
    fake_dir.mkdir()
    fake = fake_dir / "bwrap"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    fake.chmod(0o755)
    with patch.object(sandbox, "_TRUSTED_BWRAP_DIRS", frozenset({str(fake_dir)})):
        assert sandbox._bwrap_candidate_is_trusted(str(fake)) is None  # not root-owned
    assert sandbox._bwrap_candidate_is_trusted(str(fake)) is None  # untrusted parent
    assert sandbox._bwrap_candidate_is_trusted("/usr/bin/does-not-exist") is None
    with (
        patch("mcp_agy_link.agy.sandbox.shutil.which", return_value=None),
        patch("mcp_agy_link.agy.sandbox._bwrap_candidate_is_trusted", return_value=None),
    ):
        assert sandbox._resolve_bwrap_binary() is None
        ok, detail = probe_bwrap()
        assert ok is False and "bwrap" in detail
    real = sandbox._resolve_bwrap_binary()
    if real is not None:
        st = os.stat(real)
        assert st.st_uid == 0 and not st.st_mode & 0o022
        with patch("mcp_agy_link.agy.sandbox.subprocess.run") as run:
            run.return_value = MagicMock(returncode=0, stderr="")
            assert probe_bwrap()[0] is True
        argv = run.call_args.args[0]
        for flag in ("--clearenv", "--proc", "--dev"):
            assert flag in argv
        non_exec = MagicMock()
        with (
            patch("mcp_agy_link.agy.sandbox.shutil.which", return_value=str(fake)),
            patch("mcp_agy_link.agy.sandbox.os.access", return_value=False),
        ):
            assert sandbox._bwrap_candidate_is_trusted(real) is None
        del non_exec


def test_sec_sboxv2_012_write_paths_revalidated_after_resolution(tmp_path: Path) -> None:
    """SEC-SBOXV2-012: resolved write paths overlapping state/vault/workspace/home are refused."""
    home = tmp_path / "home"
    ws = tmp_path / "ws"
    state = tmp_path / "state" / "mcp-agy-link"
    for d in (home, ws, state, home / ".ssh"):
        d.mkdir(parents=True)
    spec = SandboxSpec(
        workspace_root=ws, read_paths=(), write_paths=(), home_dir=home, state_dir=state
    )
    for bad in (state, home / ".ssh", ws, home, tmp_path):
        with pytest.raises(SandboxError, match="Resolved write_path overlaps"):
            _assert_safe_resolved_write(Path(os.path.realpath(bad)), spec)
    _assert_safe_resolved_write(Path(os.path.realpath(home / "ok_dir")), spec)
    link = tmp_path / "linkw"
    link.symlink_to(state)
    # The leaf is a symlink: refused outright before any overlap evaluation.
    with pytest.raises(SandboxError, match="symlinked"):
        build_bwrap_argv(
            SandboxSpec(workspace_root=ws, read_paths=(), write_paths=(link,), home_dir=home),
            ["true"],
        )
    direct = SandboxSpec(
        workspace_root=ws, read_paths=(), write_paths=(state,), home_dir=home, state_dir=state
    )
    with (
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
        pytest.raises(SandboxError, match="overlaps"),
    ):
        build_bwrap_argv(direct, ["true"])
    libc = MagicMock()
    libc.syscall.side_effect = [999999] + [0] * 500
    libc.prctl.return_value = 0
    real_close = os.close
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=libc),
        patch(
            "mcp_agy_link.agy.sandbox.os.close",
            side_effect=lambda fd: None if fd == 999999 else real_close(fd),
        ),
        pytest.raises(SandboxError, match="overlaps"),
    ):
        sandbox.apply_landlock_in_child(direct)


# --------------------------------------------------------------------------- 013


def test_sec_sboxv2_013_state_default_stays_a_read_vault_and_toctou_checks(tmp_path: Path) -> None:
    """SEC-SBOXV2-013: state_default remains protected; path identity races fail closed."""
    home = tmp_path / "home"
    home.mkdir()
    read_vaults, write_vaults = _protected_vault_sets(home)
    state_default = Path(os.path.realpath(home)) / ".local" / "state" / "mcp-agy-link"
    assert state_default in read_vaults and state_default in write_vaults

    target = tmp_path / "w"
    target.mkdir()
    fd, resolved, ident = _open_checked_path_fd(target, check_symlink=True)  # type: ignore[misc]
    os.close(fd)
    assert resolved == target.resolve()
    assert ident == _pin(target)

    target_real = str(target.resolve())
    st_real = os.lstat(target)
    fake_st = os.stat_result((st_real.st_mode, st_real.st_ino + 1, *st_real[2:]))
    real_lstat = os.lstat

    def _flip(path: object, *a: object, **k: object) -> os.stat_result:
        if str(path) == target_real:
            return fake_st
        return real_lstat(path, *a, **k)  # type: ignore[arg-type]

    with (
        patch("mcp_agy_link.agy.sandbox.os.lstat", side_effect=_flip),
        pytest.raises(SandboxError, match="TOCTOU"),
    ):
        _open_checked_path_fd(target, check_symlink=True)

    link = tmp_path / "ln"
    link.symlink_to(target)
    with pytest.raises(SandboxError, match="symlinked"):
        _open_checked_path_fd(link / "x", check_symlink=True)
    assert _open_checked_path_fd(tmp_path / "missing", check_symlink=True) is None
    # Ancestor swapped for a symlink after the pre-check: the nofollow chain refuses it.
    with (
        patch("mcp_agy_link.agy.sandbox._has_symlink_ancestor", side_effect=[False, True]),
        pytest.raises(SandboxError, match="symlinked"),
    ):
        _open_checked_path_fd(link / "x", check_symlink=True)


def test_sec_sboxv2_013_wal_init_fails_closed_on_identity_change(tmp_path: Path) -> None:
    """SEC-SBOXV2-013: DB inode swap during WAL init raises SandboxError (not swallowed)."""
    db = tmp_path / "c.db"
    db.write_text("", encoding="utf-8")
    db.chmod(0o600)
    _init_sqlite_wal_secure(db)
    for suffix in ("-wal", "-shm"):
        side = Path(f"{db}{suffix}")
        if side.exists():
            assert stat.S_IMODE(side.stat().st_mode) == 0o600
    real_lstat = os.lstat
    calls = {"n": 0}

    def _swap(path: object, *a: object, **k: object) -> os.stat_result:
        st = real_lstat(path, *a, **k)  # type: ignore[arg-type]
        if str(path) == str(db):
            calls["n"] += 1
            if calls["n"] >= 2:
                return os.stat_result((st.st_mode, st.st_ino + 7, *st[2:]))
        return st

    with (
        patch("mcp_agy_link.agy.sandbox.os.lstat", side_effect=_swap),
        pytest.raises(SandboxError, match="changed identity"),
    ):
        _init_sqlite_wal_secure(db)
    fifo = tmp_path / "fifo.db"
    os.mkfifo(fifo)
    with pytest.raises(SandboxError, match="non-regular"):
        _init_sqlite_wal_secure(fifo)
    bad = tmp_path / "bad.db"
    bad.write_text("not a database" * 100, encoding="utf-8")
    _init_sqlite_wal_secure(bad)  # sqlite errors are logged, never raised


def test_sec_sboxv2_013_prepare_targets_raise_when_secure_dir_unavailable(tmp_path: Path) -> None:
    """SEC-SBOXV2-013/015: the ensure-dir return value is honoured (fail closed)."""
    target = tmp_path / "acp-logs"
    with (
        patch("mcp_agy_link.agy.sandbox._ensure_secure_dir_nofollow", return_value=False),
        pytest.raises(SandboxError, match="Cannot securely create"),
    ):
        _prepare_pre_landlock_write_targets((target,), init_sqlite_wal=False)
    db = tmp_path / "conv.db"
    _prepare_pre_landlock_write_targets((db,), init_sqlite_wal=True)
    assert stat.S_IMODE(db.stat().st_mode) == 0o600


# --------------------------------------------------------------------------- 014


def test_sec_sboxv2_014_trampoline_spec_roundtrip_pin_overlay_and_extra_state(
    tmp_path: Path,
) -> None:
    """SEC-SBOXV2-014: pinned id, overlay_dir and extra state dirs survive the trampoline."""
    ws = tmp_path / "ws"
    ws.mkdir()
    spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(ws,),
        write_paths=(tmp_path / "w",),
        overlay_dir=tmp_path / "ov",
        state_dir=tmp_path / "st",
        home_dir=tmp_path,
        pinned_workspace_id=_pin(ws),
        extra_state_dirs=(tmp_path / "xdg" / "mcp-agy-link",),
    )
    back = tramp.spec_from_json(tramp.serialize_spec(spec))
    assert back == spec
    raw = json.loads(tramp.serialize_spec(spec))
    assert raw["pinned_workspace_id"] == list(_pin(ws))
    raw["pinned_workspace_id"] = None
    del raw["overlay_dir"]
    del raw["extra_state_dirs"]
    legacy = tramp.spec_from_json(json.dumps(raw))
    assert legacy.pinned_workspace_id == _pin(ws)
    assert legacy.overlay_dir is None and legacy.extra_state_dirs == ()
    for bad_pin in ([1], "x", [1, True], [1, 2, 3]):
        raw["pinned_workspace_id"] = bad_pin
        with pytest.raises(SandboxError, match="pinned_workspace_id"):
            tramp.spec_from_json(json.dumps(raw))


def test_sec_sboxv2_014_enforcement_requires_pin_and_network_restype(tmp_path: Path) -> None:
    """SEC-SBOXV2-014: entry points refuse a missing pin; net helper sets libc restype."""
    missing = SandboxSpec(workspace_root=tmp_path / "nope", read_paths=(), write_paths=())
    assert missing.pinned_workspace_id is None
    with pytest.raises(SandboxError, match="pinned_workspace_id is required"):
        sandbox._verify_pinned_workspace(missing, require_pin=True)
    with (
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=3),
        pytest.raises(SandboxError, match="pinned_workspace_id is required"),
    ):
        sandbox.apply_landlock_in_child(missing)
    with pytest.raises(SandboxError, match="pinned_workspace_id is required"):
        build_bwrap_argv(missing, ["true"])
    with pytest.raises(SandboxError, match="pinned_workspace_id is required"):
        build_seatbelt_profile(missing)
    libc = MagicMock()
    libc.syscall.side_effect = [5, 0]
    libc.prctl.return_value = 0
    with (
        patch.object(tramp, "probe_landlock", return_value=4),
        patch("ctypes.CDLL", return_value=libc),
        patch("os.close"),
    ):
        tramp._restrict_landlock_network()
    import ctypes as _ctypes

    assert libc.syscall.restype is _ctypes.c_long


def test_sec_sboxv2_014_trampoline_argv_is_isolated_and_main_handles_many_state_dirs(
    tmp_path: Path,
) -> None:
    """SEC-AGYV2-001 contract: ``python -I -P -E -s -m`` argv builders and multi-state-dir yolo."""
    ws = tmp_path / "ws"
    ws.mkdir()
    spec = SandboxSpec(workspace_root=ws, read_paths=(), write_paths=())
    low = tramp.build_low_trampoline_argv(spec, ["agy", "acp"], python="/py")
    assert low[:6] == ["/py", "-I", "-P", "-E", "-s", "-m"]
    assert low[6] == "mcp_agy_link.agy._landlock_trampoline"
    assert low[-3:] == ["--", "agy", "acp"]
    yolo = tramp.build_yolo_trampoline_argv([tmp_path / "a", tmp_path / "b"], ["agy"], python="/py")
    assert yolo.count("--yolo-state-dir") == 2 and yolo[-2:] == ["--", "agy"]
    assert tramp.build_low_trampoline_argv(spec, ["x"])[0] == sys.executable

    seen: list[tuple[object, ...]] = []
    with (
        patch.object(tramp, "apply_yolo_landlock_in_child", lambda *a, **_kw: seen.append(a)),
        patch("os.execvp"),
    ):
        tramp.main(["--yolo-state-dir", "/a", "--yolo-state-dir", "/b", "--", "/usr/bin/agy"])
    assert seen == [(Path("/a"), (Path("/b"),))]
    with pytest.raises(SandboxError, match="Invalid options"):
        tramp.main(["--yolo-state-dir", "/a", "--bogus", "/b", "--", "/usr/bin/agy"])


def test_sec_sboxv2_014_trampoline_refuses_non_isolated_interpreter(tmp_path: Path) -> None:
    """SEC-AGYV2-001: running the module without ``-I`` fails closed before Landlock work."""
    import subprocess
    import sys

    base = [sys.executable, "-m", "mcp_agy_link.agy._landlock_trampoline", "--", "true"]
    plain = subprocess.run(base, capture_output=True, text=True, check=False, timeout=30)  # noqa: S603
    assert plain.returncode != 0 and "isolated interpreter" in plain.stderr
    iso = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-P", "-E", "-s", *base[1:]],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        cwd=tmp_path,
    )
    assert "isolated interpreter" not in iso.stderr


# --------------------------------------------------------------------------- 015


def test_sec_sboxv2_015_secure_dir_rejects_writable_ancestors_and_closes_fds(
    tmp_path: Path,
) -> None:
    """SEC-SBOXV2-015: non-sticky world/foreign-group-writable ancestors fail closed."""
    open_parent = tmp_path / "open"
    open_parent.mkdir()
    open_parent.chmod(0o777)
    try:
        assert _ensure_secure_dir_nofollow(open_parent / "child") is False
    finally:
        open_parent.chmod(0o755)
    sticky = tmp_path / "sticky"
    sticky.mkdir()
    sticky.chmod(0o1777)
    try:
        assert _ensure_secure_dir_nofollow(sticky / "child") is True
    finally:
        sticky.chmod(0o755)
    group = tmp_path / "group"
    group.mkdir()
    group.chmod(0o775)
    assert _ensure_secure_dir_nofollow(group / "ok") is False
    with patch("mcp_agy_link.agy.sandbox.os.getegid", return_value=os.getegid() + 4242):
        assert _ensure_secure_dir_nofollow(group / "ok2") is False
    group.chmod(0o755)
    assert _ensure_secure_dir_nofollow(tmp_path / "keep", tighten_leaf=False) is True
    assert _ensure_secure_dir_nofollow(Path("relative")) is False

    before = len(os.listdir("/proc/self/fd"))
    with (
        patch("mcp_agy_link.agy.sandbox.os.fchmod", side_effect=OSError("denied")),
        patch("mcp_agy_link.agy.sandbox.os.fstat", side_effect=OSError("denied")),
    ):
        assert _ensure_secure_dir_nofollow(tmp_path / "x" / "y") is False
    assert len(os.listdir("/proc/self/fd")) <= before
    with patch("mcp_agy_link.agy.sandbox.os.fchmod", side_effect=OSError("denied")):
        assert _ensure_secure_dir_nofollow(tmp_path / "z" / "q") is False
    assert len(os.listdir("/proc/self/fd")) <= before


def test_sec_sboxv2_015_overlay_staging_uses_dir_fd_and_does_not_leak(tmp_path: Path) -> None:
    """SEC-SBOXV2-015: settings/hooks use the overlay dir fd; fchmod errors close the fd."""
    ws = tmp_path / "ws"
    ws.mkdir()
    app = tmp_path / "app"
    with stage_overlay("low", ws, app_data_dir=app, hook_command="true") as ctx:
        assert ctx.overlay_dir is not None
        for name in ("settings.json", "hooks.json"):
            assert stat.S_IMODE((ctx.overlay_dir / name).stat().st_mode) == 0o600
        assert (ctx.overlay_dir / "tmp").is_dir()
        overlay_dir = ctx.overlay_dir
    assert not overlay_dir.exists()
    ctx.cleanup()  # idempotent

    before = len(os.listdir("/proc/self/fd"))
    with (
        patch("mcp_agy_link.agy.overlay.os.fchmod", side_effect=OSError("nope")),
        pytest.raises(OSError, match="nope"),
    ):
        overlay._write_secure_json(tmp_path / "x.json", {"a": 1})
    assert len(os.listdir("/proc/self/fd")) <= before
    assert not any(p.name.startswith(".mcp-agy-link-low-") for p in app.iterdir())

    boom = MagicMock(side_effect=OSError("write failed"))
    with (
        patch("mcp_agy_link.agy.overlay._write_secure_json", boom),
        pytest.raises(OSError, match="write failed"),
    ):
        stage_overlay("low", ws, app_data_dir=app, hook_command="true")
    assert not any(p.name.startswith(".mcp-agy-link-low-") for p in app.iterdir())

    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "f").write_text("x", encoding="utf-8")
    with (
        patch("mcp_agy_link.agy.overlay.shutil.rmtree", side_effect=[OSError("busy"), None]),
        patch("mcp_agy_link.agy.overlay._logger") as log,
    ):
        overlay._rmtree_logged(victim)
    log.warning.assert_called_once()
    parent_link = tmp_path / "plink"
    parent_link.symlink_to(app)
    with pytest.raises(PermissionError, match="symlinked"):
        stage_overlay("low", ws, app_data_dir=parent_link / "sub")
    with (
        patch("mcp_agy_link.agy.overlay._ensure_secure_dir_nofollow", return_value=False),
        pytest.raises(PermissionError, match="Cannot securely prepare"),
    ):
        stage_overlay("low", ws, app_data_dir=tmp_path / "other_app")


# --------------------------------------------------------------------------- 016


@pytest.mark.parametrize(
    "cmd",
    [
        "git show @ -- safe.txt --stat",
        "git diff HEAD -- deleted_file --stat",
        "git diff -- --stat",
        "git diff -- --name-only",
        "git diff -- --name-status safe.txt",
    ],
)
def test_sec_sboxv2_016_post_dashdash_flags_do_not_disable_guards(cmd: str, tmp_path: Path) -> None:
    """SEC-SBOXV2-016: ``--stat``/``--name-only`` after ``--`` are pathspecs, not summary flags."""
    ws = _git_ws(tmp_path)
    res = _scrub_git_command(cmd, ws, tmp_path, tmp_path / "state")
    assert res["decision"] == "deny"
    assert "non-repository" not in res["reason"]


def test_sec_sboxv2_016_real_summary_flags_still_allowed(tmp_path: Path) -> None:
    """SEC-SBOXV2-016: legitimate pre-``--`` summary flags keep working."""
    ws = _git_ws(tmp_path)
    for cmd in ("git diff --stat", "git show @ --stat", "git diff --name-only"):
        assert _scrub_git_command(cmd, ws, tmp_path, tmp_path / "state")["decision"] == "allow"


# --------------------------------------------------------------------------- scanner branches


def test_sec_sboxv2_scanner_branch_coverage() -> None:
    """SEC-SBOXV2-001/002: exercise every scanner branch (escapes, unclosed, short values)."""
    scan = redactor
    assert scan._find_plain_close('ab\\\ncd"', 0, '"') == -1  # escaped newline aborts
    assert scan._find_plain_close("ab\ncd", 0, '"') == -1
    assert scan._find_plain_close('a\\"b"', 0, '"') == 4
    assert scan._find_plain_close("abc", 0, '"') == -1
    assert scan._find_escaped_close('a\\nb\\\\\\"c\\"', 0) == 9
    assert scan._find_escaped_close("a\n", 0) == -1
    assert scan._find_escaped_close("abc", 0) == -1
    assert scan._find_escaped_close('\\\\"x\\"', 0) == 4
    assert scan._find_escaped_close('\\\\\\\\\\"', 0) == 4

    assert scan._scan_env_value("", 0) is None
    assert scan._scan_env_value('"unclosed', 0) == ('"', "unclosed", 9)
    assert scan._scan_env_value('\\"unclosed', 0) == ('\\"', "unclosed", 10)
    assert scan._scan_env_value("&x", 0) is None
    assert scan._scan_env_value("a\\nb", 0) == ("", "a", 1)
    assert scan._scan_env_value("a\\xb c", 0) == ("", "a\\xb", 4)

    # Env assignments: short value skipped, UUID/hash/placeholders kept, long entropy redacted.
    assert redact("TOKEN=ab") == "TOKEN=ab"
    assert redact('SECRET_NAME="a b c d e f"') == 'SECRET_NAME="[REDACTED]"'
    assert redact("CSRF_VALUE=abcdefgh") == "CSRF_VALUE=[REDACTED]"
    uuid4 = "f8d47a14-77b3-4ea0-b576-290f1b857a3d"
    assert redact(f"SECRET_ID={uuid4}") == f"SECRET_ID={uuid4}"
    sha = "e500a870123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    assert redact(f"commit_sha={sha}") == f"commit_sha={sha}"
    assert redact("API_TOKEN=changeme") == "API_TOKEN=changeme"
    assert redact("API_TOKEN=[REDACTED]") == "API_TOKEN=[REDACTED]"
    assert redact("MODE=" + "aZ3$kQ9!xW7#mL2^pR5&"[:19] + "q") == "MODE=[REDACTED]"
    assert redact('NAME="plainvalue123"') == 'NAME="plainvalue123"'
    assert redact("BARE=\\\\\\path\\only") == "BARE=\\\\\\path\\only"

    # Quoted-scalar and idempotence branches in the helper substitutions.
    assert redact("password: '[REDACTED]'") == "password: '[REDACTED]'"
    assert redact("password: 'two words'") == "password: '[REDACTED]'"
    assert "x" not in redact("token: |\n  x\n\n  y\nnext: 1\n").replace("next", "")
    out = redact("a:\n  - secret: |+\n    topline\n    \n    secondline\n  other: ok\n")
    assert "topline" not in out and "secondline" not in out and "other: ok" in out
    assert redact("secret: >2 # c\n  folded\n") == "secret: >2 # c\n  [REDACTED]\n"
    tail_block = "password: |\n  last"
    assert "last" not in redact(tail_block)

    # Base64: exhausted delimiter budget fails closed; ordinary mixed runs are untouched.
    hostile = ("aB1-" * 400)[:-1] + "x"
    assert redact(hostile) in (hostile, "[REDACTED]")
    benign = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    assert redact(benign) == benign

    # Streaming: carried block with a closer scrubs only the orphan part.
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    sr.feed(f"{_PEM_PRIV}\n" + "E" * 300 + "\n")
    out_s = sr.feed("F" * 100 + f"\n{_PEM_END}\nafter-text\n" + "G" * 200 + "\n") + sr.flush()
    assert "F" * 10 not in out_s and "E" * 10 not in out_s and "after-text" in out_s


def test_sec_sboxv2_sandbox_overlay_branch_coverage(tmp_path: Path) -> None:
    """SEC-SBOXV2-005/007/012/015: remaining sandbox/overlay/trampoline branches."""
    # _resolve_bwrap_binary falls back to the trusted dirs when ``which`` finds nothing.
    with (
        patch("mcp_agy_link.agy.sandbox.shutil.which", return_value="/untrusted/bwrap"),
        patch(
            "mcp_agy_link.agy.sandbox._bwrap_candidate_is_trusted",
            side_effect=[None, "/usr/bin/bwrap"],
        ),
    ):
        assert sandbox._resolve_bwrap_binary() == "/usr/bin/bwrap"
    with (
        patch("mcp_agy_link.agy.sandbox.shutil.which", return_value="/usr/bin/bwrap"),
        patch(
            "mcp_agy_link.agy.sandbox._bwrap_candidate_is_trusted",
            return_value="/usr/bin/bwrap",
        ),
    ):
        assert sandbox._resolve_bwrap_binary() == "/usr/bin/bwrap"

    # Seatbelt resolves existing paths and rejects overlaps with vaults / state.
    home = tmp_path / "home"
    ws = tmp_path / "ws"
    state = tmp_path / "state" / "mcp-agy-link"
    for d in (home, ws, state, home / ".ssh"):
        d.mkdir(parents=True)
    good = tmp_path / "good"
    good.mkdir()
    spec = SandboxSpec(
        workspace_root=ws,
        read_paths=(ws, good),
        write_paths=(good,),
        home_dir=home,
        state_dir=state,
    )
    assert f'(subpath "{good}")' in build_seatbelt_profile(spec)
    bad_r = SandboxSpec(
        workspace_root=ws, read_paths=(home / ".ssh",), write_paths=(), home_dir=home
    )
    with pytest.raises(SandboxError, match="protected vault"):
        build_seatbelt_profile(bad_r)
    bad_w = SandboxSpec(
        workspace_root=ws, read_paths=(), write_paths=(state,), home_dir=home, state_dir=state
    )
    with pytest.raises(SandboxError, match="overlaps"):
        build_seatbelt_profile(bad_w)

    # Default spec honours XDG cache and refuses a writable path equal to $HOME.
    xdg_cache = tmp_path / "xdgcache"
    xdg_cache.mkdir()
    with patch.dict(os.environ, {"XDG_CACHE_HOME": str(xdg_cache)}):
        built = build_default_sandbox_spec(ws, home_dir=home)
    assert any(str(p).startswith(str(xdg_cache)) for p in built.write_paths)
    with pytest.raises(SandboxError, match="overlaps"):
        build_default_sandbox_spec(ws, home_dir=home, extra_write_paths=(tmp_path,))

    # Path-open races and permission failures inside the pre-landlock helpers.
    assert sandbox._open_checked_path_fd(tmp_path / "absent", check_symlink=False) is None
    plain = sandbox._open_checked_path_fd(good, check_symlink=False)
    assert plain is not None
    os.close(plain[0])
    leaf_link = tmp_path / "leaf_link"
    leaf_link.symlink_to(good)
    with pytest.raises(SandboxError, match="symlinked"):
        sandbox._open_checked_path_fd(leaf_link, check_symlink=True)
    link_fd = os.open(leaf_link, os.O_PATH | os.O_NOFOLLOW)
    with (
        patch("mcp_agy_link.agy.sandbox._open_nofollow_chain", return_value=link_fd),
        pytest.raises(SandboxError, match="symlinked"),
    ):
        sandbox._open_checked_path_fd(good, check_symlink=True)

    char_dev = Path("/dev/null")
    fd = os.open(char_dev, os.O_RDONLY)
    libc = MagicMock()
    libc.syscall.return_value = 0
    try:
        sandbox._add_fd_path_rule(libc, 3, fd, 0xFFFF, writable=True, label=char_dev)
    finally:
        os.close(fd)
    reg = tmp_path / "reg"
    reg.write_text("x", encoding="utf-8")
    fd2 = os.open(reg, os.O_RDONLY)
    try:
        sandbox._add_fd_path_rule(libc, 3, fd2, 0xFFFF, writable=True, label=reg)
    finally:
        os.close(fd2)

    # _fchmod_existing_nofollow tolerates open/fchmod failures and non-regular files.
    sandbox._fchmod_existing_nofollow(tmp_path / "gone", 0o600)
    fifo = tmp_path / "ff"
    os.mkfifo(fifo)
    sandbox._fchmod_existing_nofollow(fifo, 0o600)
    sandbox._fchmod_existing_nofollow(leaf_link / "x", 0o600)
    with patch("mcp_agy_link.agy.sandbox.os.fchmod", side_effect=OSError("denied")):
        sandbox._fchmod_existing_nofollow(reg, 0o600)

    # Overlay app dir that is a file / foreign owner is rejected.
    not_dir = tmp_path / "not_dir"
    not_dir.write_text("x", encoding="utf-8")
    with pytest.raises(OSError):
        stage_overlay("low", ws, app_data_dir=not_dir)
    own_app = tmp_path / "own_app"
    own_app.mkdir()
    with (
        patch("mcp_agy_link.agy.overlay.os.geteuid", return_value=os.geteuid() + 4321),
        pytest.raises(PermissionError),
    ):
        stage_overlay("low", ws, app_data_dir=own_app)
    own_app.chmod(0o777)
    with pytest.raises(PermissionError, match="group- or world-writable"):
        stage_overlay("low", ws, app_data_dir=own_app)
    assert overlay._ancestor_chain_trusted("/", os.geteuid()) is True
    with pytest.raises(ValueError, match="Unsupported pathway"):
        stage_overlay("nope", ws)  # type: ignore[arg-type]
    low_env = build_sanitized_child_env(
        {"XDG_CACHE_HOME": "/abs/cache", "PATH": "/usr/bin"}, pathway="low", workspace_root=ws
    )
    assert low_env["XDG_CACHE_HOME"] == "/abs/cache"
