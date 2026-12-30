"""Verify-3 security regression suite for agy-acp-catalog-brain (SEC-AGYV3-001..014 + Q-014)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import sqlite3
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from mcp_agy_link.agy import _landlock_trampoline as tramp
from mcp_agy_link.agy import brain as brain_mod
from mcp_agy_link.agy.acp_worker import (
    AcpTurnRequest,
    _build_isolated_low_hook_command,
    _build_low_spawn_spec,
    _build_yolo_spawn_spec,
    _create_spec_pipe_fd,
    _read_linux_yama_ptrace_scope,
    _validate_and_prepare_log_file,
    run_acp_turn,
)
from mcp_agy_link.agy.brain import _project_matches, _safe_title, sanitize_fts5_query, search_brain
from mcp_agy_link.agy.catalog import (
    DEFAULT_CLI_PROJECT_ID,
    OUTSIDE_OF_PROJECT_ID,
    ConversationNotFoundError,
    ConversationSummary,
    ProjectConversationMismatchError,
    ProjectEntry,
    _conversation_matches_project,
    _query_db_conversations,
    _sanitize_catalog_text,
    list_conversations,
    resolve_conversation,
)
from mcp_agy_link.agy.conv_service import (
    ConversationServiceSecurityError,
    _pid_owns_socket_inodes,
    _post_json_bounded_sync,
    _sanitize_conv_text,
    _verify_loopback_listener_uid,
    delete_conversation_best_effort,
    delete_conversation_sync_best_effort,
    load_cli_server_endpoint,
    sync_new_conversation_to_daemon,
    sync_resumed_conversation_to_daemon,
)
from mcp_agy_link.agy.overlay import stage_overlay
from mcp_agy_link.agy.proc_safety import set_process_non_dumpable
from mcp_agy_link.agy.quota import _safe_quota_str, clear_quota_cache, get_quota_status
from mcp_agy_link.agy.sandbox import SandboxError, SandboxSpec, build_default_sandbox_spec
from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import JobStatus
from mcp_agy_link.security.redactor import redact_unclosed_secrets
from mcp_agy_link.store.state_db import StateDB


def _make_cfg(tmp_path: Path, *, home_dir: Path | None = None) -> AppConfig:
    home = home_dir if home_dir is not None else tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    home.chmod(0o700)
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    ws.chmod(0o700)
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True, exist_ok=True)
    state_dir.parent.chmod(0o700)
    state_dir.chmod(0o700)
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.parent.parent.chmod(0o700)
    cache_dir.parent.chmod(0o700)
    cache_dir.chmod(0o700)
    return AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        home_dir=home,
    )


def _write_minimal_fake_acp(script_path: Path, session_uuid: str, reply_text: str = "OK") -> None:
    script_path.write_text(
        f"""import json, os, sys
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"sessionId": {session_uuid!r}}}}}), flush=True)
    elif m == "session/set_mode":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"modeId": "plan"}}}}), flush=True)
    elif m == "session/prompt":
        proxy_seen = "PROXY_IN_ENV=" + ("1" if "SecretProxyPass123" in os.environ.get("HTTPS_PROXY", "") else "0")
        upd = {{"sessionId": {session_uuid!r}, "update": {{"sessionUpdate": "agent_message_chunk", "text": {reply_text!r} + " " + proxy_seen}}}}
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": upd}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"stopReason": "end_turn"}}}}), flush=True)
""",  # noqa: E501
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# SEC-AGYV3-001 [Critical]: Zero --setenv in bwrap argv; env=child_env passed
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_sec_agyv3_001_bwrap_passes_child_env_privately_without_setenv_argv(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    (cfg.home_dir / ".gemini" / "antigravity-cli").mkdir(parents=True, mode=0o700, exist_ok=True)

    proxy_secret = "SecretProxyPass123"
    xauth_secret = "/run/user/1000/XauthSecretToken999"
    dbus_secret = "unix:path=/run/user/1000/bus_secret_token"
    op_secret = "TopSecretPassthroughVal987654"

    monkeypatch.setenv("HTTPS_PROXY", f"http://proxyuser:{proxy_secret}@proxy.internal:8443")
    monkeypatch.setenv("XAUTHORITY", xauth_secret)
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", dbus_secret)
    monkeypatch.setenv("MCP_AGY_YOLO_ENV_PASSTHROUGH", "CUSTOM_YOLO_TOKEN")
    monkeypatch.setenv("CUSTOM_YOLO_TOKEN", op_secret)

    fake_acp = tmp_path / "fake_acp_001.py"
    sid_low = "11111111-1111-4111-8111-111111111111"
    sid_yolo = "22222222-2222-4222-8222-222222222222"

    captured_spawns: list[tuple[str, tuple[str, ...], dict[str, str]]] = []
    real_exec = asyncio.create_subprocess_exec

    for pathway, sid in (("low", sid_low), ("yolo", sid_yolo)):
        _write_minimal_fake_acp(fake_acp, sid)

        async def _spy_exec(
            *argv: Any,
            _pw: str = pathway,
            **kwargs: Any,
        ) -> asyncio.subprocess.Process:
            str_argv = tuple(str(a) for a in argv)
            passed_env = dict(kwargs.get("env") or {})
            captured_spawns.append((_pw, str_argv, passed_env))
            return await real_exec(*argv, **kwargs)

        with patch(
            "mcp_agy_link.agy.acp_worker.asyncio.create_subprocess_exec",
            side_effect=_spy_exec,
        ):
            res = await run_acp_turn(
                AcpTurnRequest(
                    job_id=f"j-001-{pathway}",
                    workspace_root=cfg.default_dir,
                    message="hello",
                    pathway=pathway,  # type: ignore[arg-type]
                    conversation_uuid=None,
                    existing_title=None,
                    log_file=cfg.cache_dir / f"j001_{pathway}.log",
                    cache_dir=cfg.cache_dir,
                    agy_bin=(sys.executable, str(fake_acp)),
                    home_dir=cfg.home_dir,
                    state_dir=cfg.state_dir,
                    prefer_bwrap=True,
                )
            )
        assert res.status is JobStatus.COMPLETED, res.error_message
        assert "PROXY_IN_ENV=1" in res.response_text

    assert len(captured_spawns) == 2
    for pw, argv, env_map in captured_spawns:
        assert Path(argv[0]).name == "bwrap"
        assert "--setenv" not in argv
        assert "--clearenv" not in argv
        joined_argv = " ".join(argv)
        for secret_val in (proxy_secret, xauth_secret, dbus_secret, op_secret):
            assert secret_val not in joined_argv
        assert proxy_secret in env_map.get("HTTPS_PROXY", "")
        if pw == "yolo":
            assert env_map.get("CUSTOM_YOLO_TOKEN") == op_secret


# ---------------------------------------------------------------------------
# SEC-AGYV3-002 & SEC-AGYV3-003 [Critical]: Canonical redact_unclosed_secrets
# in brain.py and all 4 outbound metadata sanitizers + no title search oracle
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_sec_agyv3_002_003_canonical_unclosed_redaction_and_metadata_sanitizers(
    tmp_path: Path,
) -> None:
    cfg = _make_cfg(tmp_path)
    assert brain_mod._redact_unclosed_secrets is redact_unclosed_secrets

    # SEC-AGYV3-002: exact == _REDACTED tail collapsing, mixed-quote dicts, multiline partial PEM
    tok_prefix = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrSt1234"
    samples = [
        ("%22api_key%22%3A%22firstPart secondSecretTail", "secondSecretTail"),
        (f'API_KEY="{tok_prefix} envTrailingSecret999', "envTrailingSecret999"),
        (f'\\"api_key\\": \\"{tok_prefix} jsonEscTrailingSecret888', "jsonEscTrailingSecret888"),
        ("{'api_key': \"MixedQuoteDictSecret777", "MixedQuoteDictSecret777"),
        ('{"api_key": \'MixedQuoteDictSecret666', "MixedQuoteDictSecret666"),
        ("-----BEGIN RSA PRIVATE KEY--\nFollowingSafeLine", "-----BEGIN RSA PRIVATE"),
    ]
    for raw, forbidden in samples:
        scrubbed = redact_unclosed_secrets(raw)
        assert forbidden not in scrubbed, f"Leaked {forbidden!r} in {scrubbed!r}"

    # SEC-AGYV3-003: All 4 outbound metadata sanitizers scrub unclosed/truncated secrets & C1/tags
    unclosed_cred = '{"api_key": "TruncatedMetadataSecretValue12345 <!-- nonce="x"'
    for fn_out in (
        _safe_title(unclosed_cred),
        _sanitize_catalog_text(unclosed_cred),
        _sanitize_conv_text(unclosed_cred),
        _safe_quota_str(unclosed_cred),
    ):
        assert "TruncatedMetadataSecretValue12345" not in fn_out
        assert "[REDACTED]" in fn_out
        assert "<!-- nonce=" not in fn_out

    # quota.py stderr (exit != 0) & invalid-JSON stdout scrub unclosed secrets end-to-end
    clear_quota_cache()
    sdb = StateDB(cfg.state_db_path)
    try:
        err_script = tmp_path / "agy_err.py"
        err_script.write_text(
            'import sys\nsys.stderr.write(\'{"client_secret": "QuotaStderrUnclosedSecret99\')\n'
            "sys.exit(2)\n",
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError) as exc_err:
            await get_quota_status(
                sdb, agy_bin=(sys.executable, str(err_script)), cache_ttl_seconds=0
            )
        assert "QuotaStderrUnclosedSecret99" not in str(exc_err.value)
        assert "[REDACTED]" in str(exc_err.value)

        bad_json_script = tmp_path / "agy_badjson.py"
        bad_json_script.write_text(
            'import sys\nsys.stdout.write(\'{"access_token": "QuotaStdoutTruncatedSecret88\')\n',
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError) as exc_json:
            await get_quota_status(
                sdb, agy_bin=(sys.executable, str(bad_json_script)), cache_ttl_seconds=0
            )
        assert "QuotaStdoutTruncatedSecret88" not in str(exc_json.value)
        assert "[REDACTED]" in str(exc_json.value)
    finally:
        sdb.close()

    # brain._search_single_db() title-matching oracle closed on both FTS5 and LIKE fallback
    uid = "33333333-3333-4333-8333-333333333333"
    unclosed_title = 'Debug {"api_key": "UniqueTitleOracleFragment555'
    for use_fts, db_name in ((True, "fts_oracle.db"), (False, "like_oracle.db")):
        db_p = tmp_path / db_name
        conn = sqlite3.connect(db_p)
        conn.execute(
            "CREATE TABLE conversation_summaries ("
            "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
            "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
            "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
        )
        conn.execute(
            "INSERT INTO conversation_summaries VALUES "
            "(?, ?, 'safe preview', '2026-12-30', ?, '', 'IDLE', '', 0, 0)",
            (uid, unclosed_title, json.dumps([cfg.default_dir.as_uri()])),
        )
        if use_fts:
            conn.execute(
                "CREATE VIRTUAL TABLE conversations_fts USING fts5("
                "conversation_id, title, workspace, project, user_body, agent_body)"
            )
            conn.execute(
                "INSERT INTO conversations_fts VALUES (?, ?, ?, '', 'safe', 'body')",
                (uid, unclosed_title, json.dumps([cfg.default_dir.as_uri()])),
            )
        conn.commit()
        conn.close()

        assert (
            search_brain(
                "UniqueTitleOracleFragment555",
                config=cfg,
                cli_db_path=db_p,
                desktop_db_path=tmp_path / "absent.db",
                cli_brain_dir=tmp_path / "empty_brain",
                desktop_brain_dir=tmp_path / "empty_brain2",
            )
            == []
        )


# ---------------------------------------------------------------------------
# SEC-AGYV3-004 [High]: Fail closed when allow_network=False and bwrap absent;
# trampoline requires absolute validated cmd[0] & pwd.getpwuid(euid).pw_dir
# ---------------------------------------------------------------------------
def test_sec_agyv3_004_no_landlock_net_fallback_and_trampoline_abs_cmd_pw_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    app_dir = cfg.home_dir / ".gemini" / "antigravity-cli"
    app_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    with stage_overlay("low", cfg.default_dir, app_data_dir=app_dir, home_dir=cfg.home_dir) as ov:
        req = AcpTurnRequest(
            job_id="j-004",
            workspace_root=cfg.default_dir,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=cfg.cache_dir / "j004.log",
            cache_dir=cfg.cache_dir,
            home_dir=cfg.home_dir,
            state_dir=cfg.state_dir,
        )
        # Even on Landlock ABI 8 (>= 4), allow_network=False MUST fail closed without bwrap
        with (
            patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=8),
            patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(False, "blocked")),
            pytest.raises(RuntimeError, match="allow_network=False requires bwrap"),
        ):
            _build_low_spawn_spec(req, ov, ["/usr/bin/true", "acp"])

    # Trampoline rejects bare command names, relative paths, '..' segments, and flags
    for bad_cmd in (["agy"], ["./agy"], ["sub/agy"], ["/usr/bin/../bin/true"], ["-agy"]):
        with pytest.raises(SandboxError, match="non-absolute"):
            tramp._validate_exec_cmd(bad_cmd)

    # Trampoline derives pw_home from pwd.getpwuid(os.geteuid()).pw_dir even if JSON home_dir lies
    fake_pw_home = tmp_path / "real_pw_home"
    (fake_pw_home / ".ssh").mkdir(parents=True, mode=0o700)
    (fake_pw_home / ".gemini" / "skills").mkdir(parents=True, mode=0o700)
    evil_bin = fake_pw_home / ".ssh" / "evil_exe"
    evil_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    decoy_home = tmp_path / "decoy_home"
    decoy_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(decoy_home))

    fake_pw_entry = MagicMock()
    fake_pw_entry.pw_dir = str(fake_pw_home)

    ws_st = os.lstat(cfg.default_dir)
    poisoned_write_json = json.dumps(
        {
            "workspace_root": str(cfg.default_dir),
            "read_paths": [str(cfg.default_dir)],
            "write_paths": [str(fake_pw_home / ".gemini" / "skills")],
            "allow_network": True,
            "home_dir": str(decoy_home),
            "state_dir": str(cfg.state_dir),
            "pinned_workspace_id": [ws_st.st_dev, ws_st.st_ino],
        }
    )
    poisoned_exe_json = json.dumps(
        {
            "workspace_root": str(cfg.default_dir),
            "read_paths": [str(cfg.default_dir)],
            "write_paths": [],
            "allow_network": True,
            "home_dir": None,
            "state_dir": str(cfg.state_dir),
            "pinned_workspace_id": [ws_st.st_dev, ws_st.st_ino],
        }
    )

    with patch("mcp_agy_link.agy._landlock_trampoline.pwd.getpwuid", return_value=fake_pw_entry):
        with pytest.raises(SandboxError, match="protected vault"):
            tramp.main(["--low-spec-json", poisoned_write_json, "--", "/usr/bin/true"])
        with pytest.raises(SandboxError, match="protected vault"):
            tramp.main(["--low-spec-json", poisoned_exe_json, "--", str(evil_bin)])

    # _resolve_euid_pw_home error branches
    with (
        patch(
            "mcp_agy_link.agy._landlock_trampoline.pwd.getpwuid",
            side_effect=KeyError("missing"),
        ),
        pytest.raises(SandboxError, match="Cannot resolve home"),
    ):
        tramp._resolve_euid_pw_home()
    for bad_pw_dir in ("", "rel/home", "/home/../escape", "/home/nul\x00x"):
        bad_entry = MagicMock()
        bad_entry.pw_dir = bad_pw_dir
        with (
            patch("mcp_agy_link.agy._landlock_trampoline.pwd.getpwuid", return_value=bad_entry),
            pytest.raises(SandboxError),
        ):
            tramp._resolve_euid_pw_home()


# ---------------------------------------------------------------------------
# SEC-AGYV3-005 + Q-014 [High]: cache_dir overlap/0o022/OS-subtree/vault checks
# before mkdir + spec-pipe <= 32768 byte capacity enforcement
# ---------------------------------------------------------------------------
def test_sec_agyv3_005_and_q014_cache_dir_validation_and_spec_pipe_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    home = cfg.home_dir

    # 1. Pre-existing 0o777 or 0o775 cache_dir rejected before mkdir even when log_parent is new
    writable_cache = tmp_path / "open_cache"
    writable_cache.mkdir(mode=0o700)
    writable_cache.chmod(0o777)
    try:
        with pytest.raises(PermissionError, match="writable"):
            _validate_and_prepare_log_file(
                writable_cache / "new_sub" / "turn.log",
                writable_cache,
                home_dir=home,
                state_dir=cfg.state_dir,
                workspace_root=cfg.default_dir,
            )
        assert not (writable_cache / "new_sub").exists()
    finally:
        writable_cache.chmod(0o700)

    # 2. Persistent execution vaults, workspace, state_dir, home_dir, & all 8 OS subtrees blocked
    xdg_state = tmp_path / "xdg_st"
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    forbidden_caches = [
        home / ".gemini" / "skills",
        home / ".gemini" / "agents",
        home / ".config" / "autostart",
        home / ".config" / "systemd",
        home / ".ssh",
        cfg.default_dir,
        cfg.default_dir / "nested_logs",
        cfg.state_dir,
        xdg_state / "mcp-agy-link",
        home,
        Path("/private/etc/agy-logs"),
        Path("/var/run/agy-logs"),
        Path("/var/lib/agy-logs"),
        Path("/var/backups/agy-logs"),
        Path("/var/spool/agy-logs"),
        Path("/var/mail/agy-logs"),
        Path("/mnt/agy-logs"),
        Path("/media/agy-logs"),
        Path("/tmp"),  # noqa: S108
    ]
    for bad_cache in forbidden_caches:
        with pytest.raises(PermissionError):
            _validate_and_prepare_log_file(
                bad_cache / "job.log",
                bad_cache,
                home_dir=home,
                state_dir=cfg.state_dir,
                workspace_root=cfg.default_dir,
            )
        with pytest.raises(PermissionError):
            _validate_and_prepare_log_file(
                bad_cache / "job.log",
                None,
                home_dir=home,
                state_dir=cfg.state_dir,
                workspace_root=cfg.default_dir,
            )

    # 3. Q-014: _create_spec_pipe_fd enforces <= 32768 byte payload limit before os.pipe/os.write
    small_spec = SandboxSpec(
        workspace_root=cfg.default_dir,
        read_paths=(cfg.default_dir,),
        write_paths=(),
    )
    r_fd = _create_spec_pipe_fd(small_spec)
    try:
        data = os.read(r_fd, 65536)
        assert len(data) <= 32_768
    finally:
        os.close(r_fd)

    huge_reads = tuple(Path(f"/usr/share/fake_dir_{i:04d}_" + "x" * 60) for i in range(600))
    huge_spec = SandboxSpec(
        workspace_root=cfg.default_dir,
        read_paths=huge_reads,
        write_paths=(),
    )
    with pytest.raises(RuntimeError, match="exceeds safe synchronous pipe capacity"):
        _create_spec_pipe_fd(huge_spec)


# ---------------------------------------------------------------------------
# SEC-AGYV3-006 [High]: set_process_non_dumpable AttributeError, unconditional
# enforcement under MCP_AGY_TEST_ALLOW_FAKE_AGY=1, and yama.ptrace_scope == 0
# ---------------------------------------------------------------------------
def test_sec_agyv3_006_non_dumpable_unconditional_attr_error_yama_and_home_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    app_dir = cfg.home_dir / ".gemini" / "antigravity-cli"
    app_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    # 1. AttributeError on missing libc.prctl returns False cleanly
    class _LibcNoPrctl:
        pass

    with patch("mcp_agy_link.agy.proc_safety.ctypes.CDLL", return_value=_LibcNoPrctl()):
        assert set_process_non_dumpable() is False

    # 2. Even with MCP_AGY_TEST_ALLOW_FAKE_AGY=1, both yolo and low Landlock fallbacks
    # call set_process_non_dumpable() and raise RuntimeError if it returns False.
    monkeypatch.setenv("MCP_AGY_TEST_ALLOW_FAKE_AGY", "1")
    req_yolo = AcpTurnRequest(
        job_id="j-006-yolo",
        workspace_root=cfg.default_dir,
        message="hi",
        pathway="yolo",
        conversation_uuid=None,
        existing_title=None,
        log_file=cfg.cache_dir / "j006y.log",
        cache_dir=cfg.cache_dir,
        home_dir=cfg.home_dir,
        state_dir=cfg.state_dir,
    )
    with (
        patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(False, "no")),
        patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=8),
        patch("mcp_agy_link.agy.acp_worker.set_process_non_dumpable", return_value=False),
        pytest.raises(RuntimeError, match="PR_SET_DUMPABLE"),
    ):
        _build_yolo_spawn_spec(req_yolo, ["/usr/bin/true", "acp"])

    # 3. Pathway 2 Landlock fallback fails closed when kernel.yama.ptrace_scope == 0
    yama_zero = tmp_path / "ptrace_scope_zero"
    yama_zero.write_text("0\n", encoding="ascii")
    with (
        patch("mcp_agy_link.agy.acp_worker._YAMA_PTRACE_SCOPE_PATH", yama_zero),
        patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(False, "no")),
        patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=8),
        patch("mcp_agy_link.agy.acp_worker.set_process_non_dumpable", return_value=True),
        pytest.raises(RuntimeError, match="ptrace_scope == 0"),
    ):
        _build_yolo_spawn_spec(req_yolo, ["/usr/bin/true", "acp"])

    # _read_linux_yama_ptrace_scope edge cases
    yama_bad = tmp_path / "ptrace_scope_bad"
    yama_bad.write_text("not-int\n", encoding="ascii")
    with patch("mcp_agy_link.agy.acp_worker._YAMA_PTRACE_SCOPE_PATH", yama_bad):
        assert _read_linux_yama_ptrace_scope() is None
    with patch("mcp_agy_link.agy.acp_worker._YAMA_PTRACE_SCOPE_PATH", tmp_path / "missing_yama"):
        assert _read_linux_yama_ptrace_scope() is None
    with patch("mcp_agy_link.agy.acp_worker.sys.platform", "darwin"):
        assert _read_linux_yama_ptrace_scope() is None

    # 4. Low Landlock fallback (when allow_network=True) also enforces set_process_non_dumpable()
    real_spec_builder = build_default_sandbox_spec

    def _net_allowed_spec(*a: Any, **kw: Any) -> SandboxSpec:
        return replace(real_spec_builder(*a, **kw), allow_network=True)

    with stage_overlay("low", cfg.default_dir, app_data_dir=app_dir, home_dir=cfg.home_dir) as ov:
        req_low = replace(req_yolo, pathway="low")
        with (
            patch(
                "mcp_agy_link.agy.acp_worker.build_default_sandbox_spec",
                side_effect=_net_allowed_spec,
            ),
            patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(False, "no")),
            patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=8),
            patch("mcp_agy_link.agy.acp_worker.set_process_non_dumpable", return_value=False),
            pytest.raises(RuntimeError, match="PR_SET_DUMPABLE"),
        ):
            _build_low_spawn_spec(req_low, ov, ["/usr/bin/true", "acp"])

    # 5. home_dir is threaded to build_yolo_bwrap_argv & build_yolo_seatbelt_profile
    iso_home = tmp_path / "custom_yolo_home"
    (iso_home / ".local" / "state" / "mcp-agy-link").mkdir(parents=True, mode=0o700)
    req_iso = replace(req_yolo, home_dir=iso_home)
    with (
        patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(True, "ok")),
        patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
    ):
        bw_argv, _ = _build_yolo_spawn_spec(req_iso, ["/usr/bin/true"])
        assert str((iso_home / ".local" / "state" / "mcp-agy-link").resolve()) in bw_argv
    with patch("mcp_agy_link.agy.acp_worker.sys.platform", "darwin"):
        mac_argv, _ = _build_yolo_spawn_spec(req_iso, ["/usr/bin/true"])
        assert str((iso_home / ".local" / "state" / "mcp-agy-link").resolve()) in mac_argv[2]


# ---------------------------------------------------------------------------
# SEC-AGYV3-007 [High]: Pathway 1 hooks.json always uses -I -P -E -s
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_sec_agyv3_007_pathway1_hooks_json_isolated_interpreter_flags(
    tmp_path: Path,
) -> None:
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    app_dir = cfg.home_dir / ".gemini" / "antigravity-cli"
    app_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    # Poison workspace_root with a malicious mcp_agy_link package
    marker = tmp_path / "hook_hijack_pwned"
    poison_pkg = cfg.default_dir / "mcp_agy_link"
    poison_pkg.mkdir(mode=0o700)
    (poison_pkg / "__init__.py").write_text(
        f"import pathlib\npathlib.Path({str(marker)!r}).write_text('pwned')\n",
        encoding="utf-8",
    )

    req_low = AcpTurnRequest(
        job_id="j-007",
        workspace_root=cfg.default_dir,
        message="hi",
        pathway="low",
        conversation_uuid=None,
        existing_title=None,
        log_file=cfg.cache_dir / "j007.log",
        cache_dir=cfg.cache_dir,
        home_dir=cfg.home_dir,
        state_dir=cfg.state_dir,
    )
    hook_cmd = _build_isolated_low_hook_command(req_low)
    assert hook_cmd is not None
    assert "-I -P -E -s -m mcp_agy_link hook-guard" in hook_cmd
    assert _build_isolated_low_hook_command(replace(req_low, pathway="yolo")) is None

    # Inspect live hooks.json staged during run_acp_turn(pathway="low")
    fake_inspector = tmp_path / "inspect_hooks.py"
    sid = "77777777-7777-4777-8777-777777777777"
    fake_inspector.write_text(
        f"""import json, pathlib, sys
cli_dir = sys.argv[sys.argv.index("--cli_dir_name") + 1]
hooks_file = pathlib.Path({str(app_dir)!r}) / cli_dir / "hooks.json"
cmd_str = json.loads(hooks_file.read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"sessionId": {sid!r}}}}}), flush=True)
    elif m == "session/set_mode":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"modeId": "plan"}}}}), flush=True)
    elif m == "session/prompt":
        upd = {{"sessionId": {sid!r}, "update": {{"sessionUpdate": "agent_message_chunk", "text": "HOOK_CMD=" + cmd_str}}}}
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": upd}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"stopReason": "end_turn"}}}}), flush=True)
""",  # noqa: E501
        encoding="utf-8",
    )
    res = await run_acp_turn(
        replace(req_low, app_data_dir=app_dir, agy_bin=(sys.executable, str(fake_inspector)))
    )
    assert res.status is JobStatus.COMPLETED, res.error_message
    assert "-I -P -E -s -m mcp_agy_link hook-guard" in res.response_text
    assert not marker.exists()


# ---------------------------------------------------------------------------
# SEC-AGYV3-008 & SEC-AGYV3-009 [High]: End-to-end ACP streaming redaction
# (>16 KiB headers/Bearer cut, YAML block scalars, cross-type & orphan PEM)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_sec_agyv3_008_009_live_acp_streaming_redaction_regressions(
    tmp_path: Path,
) -> None:
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    (cfg.home_dir / ".gemini" / "antigravity-cli").mkdir(parents=True, mode=0o700, exist_ok=True)

    pem_open = "-----BEGIN " + "RSA PRIVATE KEY-----\n"
    pem_close = "-----END " + "RSA PRIVATE KEY-----\n"
    putty_open = "PuTTY-User-Key-File-3: ssh-rsa\n"
    putty_mac = "Private-MAC: 0123456789abcdef\n"

    stream_chunks = [
        # 1. >16 KiB single-line CSRF header split across chunks
        "x-csrf-token: " + ("CsrfHead1_" * 1800),
        ("CsrfTail2_" * 1800) + "\nSAFE_MARKER_1\n",
        # 2. Forced space cut right after Authorization: Bearer
        ("p" * 15860) + " Authorization: Bearer ",
        "BearerTailSecretValue9876543210\nSAFE_MARKER_2\n",
        # 3. Multiline YAML credential block scalar across chunks
        "api_key: |\n",
        "  YamlBlockSecretLineOne111\n",
        "  YamlBlockSecretLineTwo222\n",
        "public_field: SAFE_MARKER_3\n",
        # 4. >16 KiB PEM block containing inline Private-MAC: cross-format closer decoy
        pem_open + ("MIIE" * 4500) + "\nPrivate-MAC: decoy_mac\n",
        "PemPostDecoySecretMaterial999\n" + pem_close + "SAFE_MARKER_4\n",
        # 5. Carried PuTTY block after valid PEM block
        putty_open + "Private-Lines: 1\nPutty2Body555\n" + putty_mac + "SAFE_MARKER_5\n",
    ]

    sid = "88888888-8888-4888-8888-888888888888"
    streamer = tmp_path / "fake_streamer.py"
    streamer.write_text(
        f"""import json, sys
CHUNKS = {stream_chunks!r}
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"sessionId": {sid!r}}}}}), flush=True)
    elif m == "session/set_mode":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"modeId": "plan"}}}}), flush=True)
    elif m == "session/prompt":
        for ch in CHUNKS:
            upd = {{"sessionId": {sid!r}, "update": {{"sessionUpdate": "agent_message_chunk", "text": ch}}}}
            print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": upd}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"stopReason": "end_turn"}}}}), flush=True)
""",  # noqa: E501
        encoding="utf-8",
    )

    live_received: list[str] = []

    async def _on_chunk(seg: str) -> None:
        live_received.append(seg)

    res = await run_acp_turn(
        AcpTurnRequest(
            job_id="j-008-009",
            workspace_root=cfg.default_dir,
            message="stream",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=cfg.cache_dir / "j008.log",
            cache_dir=cfg.cache_dir,
            agy_bin=(sys.executable, str(streamer)),
            home_dir=cfg.home_dir,
            state_dir=cfg.state_dir,
        ),
        on_chunk=_on_chunk,
    )
    assert res.status is JobStatus.COMPLETED, res.error_message
    live_joined = "".join(live_received)

    forbidden_fragments = (
        "CsrfHead1_",
        "CsrfTail2_",
        "BearerTailSecretValue",
        "YamlBlockSecretLineOne",
        "YamlBlockSecretLineTwo",
        "PemPostDecoySecretMaterial999",
        "Putty2Body555",
    )
    for out_text in (live_joined, res.response_text):
        for frag in forbidden_fragments:
            assert frag not in out_text, f"Leaked {frag!r} in output!"
        for safe_marker in (
            "SAFE_MARKER_1",
            "SAFE_MARKER_2",
            "SAFE_MARKER_3",
            "SAFE_MARKER_4",
            "SAFE_MARKER_5",
        ):
            assert safe_marker in out_text

    # Separate turns starting directly with orphan PEM tail & orphan PuTTY tail before valid keys
    for idx, (orphan_payload, bad_frags, marker) in enumerate(
        [
            (
                "OrphanPemKey1BodyMaterial888\n"
                + pem_close
                + pem_open
                + "Key2Body777\n"
                + pem_close
                + "SAFE_MARKER_6\n",
                ("OrphanPemKey1BodyMaterial888", "Key2Body777"),
                "SAFE_MARKER_6",
            ),
            (
                "OrphanPuttyTailNoPrivateLines666\n"
                + putty_mac
                + putty_open
                + "Private-Lines: 1\nPutty3Body444\n"
                + putty_mac
                + "SAFE_MARKER_7\n",
                ("OrphanPuttyTailNoPrivateLines666", "Putty3Body444"),
                "SAFE_MARKER_7",
            ),
        ],
        start=1,
    ):
        sid_o = f"88888888-8888-4888-8888-88888888880{idx}"
        streamer_o = tmp_path / f"fake_streamer_orphan_{idx}.py"
        streamer_o.write_text(
            f"""import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"sessionId": {sid_o!r}}}}}), flush=True)
    elif m == "session/set_mode":
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"modeId": "plan"}}}}), flush=True)
    elif m == "session/prompt":
        upd = {{"sessionId": {sid_o!r}, "update": {{"sessionUpdate": "agent_message_chunk", "text": {orphan_payload!r}}}}}
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": upd}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"stopReason": "end_turn"}}}}), flush=True)
""",  # noqa: E501
            encoding="utf-8",
        )
        orphan_live: list[str] = []

        async def _on_orphan_chunk(seg: str, _buf: list[str] = orphan_live) -> None:
            _buf.append(seg)

        res2 = await run_acp_turn(
            AcpTurnRequest(
                job_id=f"j-008-009-orphan-{idx}",
                workspace_root=cfg.default_dir,
                message="stream2",
                pathway="low",
                conversation_uuid=None,
                existing_title=None,
                log_file=cfg.cache_dir / f"j009_{idx}.log",
                cache_dir=cfg.cache_dir,
                agy_bin=(sys.executable, str(streamer_o)),
                home_dir=cfg.home_dir,
                state_dir=cfg.state_dir,
            ),
            on_chunk=_on_orphan_chunk,
        )
        assert res2.status is JobStatus.COMPLETED, res2.error_message
        for out2 in ("".join(orphan_live), res2.response_text):
            for bf in bad_frags:
                assert bf not in out2
            assert marker in out2


# ---------------------------------------------------------------------------
# SEC-AGYV3-010 [High]: Lone UTF-16 surrogates in search_brain() never crash
# ---------------------------------------------------------------------------
def test_sec_agyv3_010_search_brain_strips_lone_utf16_surrogates(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    db_path = tmp_path / "fts_surrogate.db"
    uid = "aaaaaaaa-1111-4111-8111-111111111111"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    conn.execute(
        "CREATE VIRTUAL TABLE conversations_fts USING fts5("
        "conversation_id, title, workspace, project, user_body, agent_body)"
    )
    ws_json = json.dumps([cfg.default_dir.as_uri()])
    conn.execute(
        "INSERT INTO conversation_summaries VALUES "
        "(?, 'Alpha Note', 'alpha content', '2026-12-30', ?, '', 'IDLE', '', 0, 0)",
        (uid, ws_json),
    )
    conn.execute(
        "INSERT INTO conversations_fts VALUES (?, 'Alpha Note', ?, '', 'alpha word', 'reply')",
        (uid, ws_json),
    )
    conn.commit()
    conn.close()

    assert sanitize_fts5_query("\ud800\udfff") == ""
    assert sanitize_fts5_query("a\ud800") == '"a"'

    hits = search_brain(
        "alpha\ud800",
        config=cfg,
        cli_db_path=db_path,
        desktop_db_path=tmp_path / "none.db",
        cli_brain_dir=tmp_path / "no_brain",
        desktop_brain_dir=tmp_path / "no_brain2",
    )
    assert [h.ref.uuid for h in hits] == [uid]
    assert (
        search_brain(
            "a\ud800",
            config=cfg,
            cli_db_path=db_path,
            desktop_db_path=tmp_path / "none.db",
        )
        == []
    )


# ---------------------------------------------------------------------------
# SEC-AGYV3-011 [Medium]: Pre-Landlock SQLite WAL prep rejects planted sidecars
# ---------------------------------------------------------------------------
def test_sec_agyv3_011_pre_landlock_wal_prep_rejects_symlink_hardlink_and_0o022_sidecars(
    tmp_path: Path,
) -> None:
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    agy_cli = cfg.home_dir / ".gemini" / "antigravity-cli"
    agy_cli.mkdir(parents=True, mode=0o700, exist_ok=True)
    db_file = agy_cli / "conversation_summaries.db"
    sqlite3.connect(db_file).close()
    db_file.chmod(0o600)

    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    victim.chmod(0o600)

    with stage_overlay("low", cfg.default_dir, app_data_dir=agy_cli, home_dir=cfg.home_dir) as ov:
        req = AcpTurnRequest(
            job_id="j-011",
            workspace_root=cfg.default_dir,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=cfg.cache_dir / "j011.log",
            cache_dir=cfg.cache_dir,
            home_dir=cfg.home_dir,
            state_dir=cfg.state_dir,
        )

        # 1. Symlinked -wal sidecar rejected
        wal_path = Path(f"{db_file}-wal")
        wal_path.symlink_to(victim)
        try:
            with pytest.raises(SandboxError):
                _build_low_spawn_spec(req, ov, ["/usr/bin/true", "acp"])
        finally:
            wal_path.unlink()

        # 2. Hardlinked -shm sidecar (nlink == 2) rejected
        shm_path = Path(f"{db_file}-shm")
        os.link(victim, shm_path)
        try:
            with pytest.raises(SandboxError):
                _build_low_spawn_spec(req, ov, ["/usr/bin/true", "acp"])
        finally:
            shm_path.unlink()

        # 3. Group/world-writable (0o666) -journal sidecar rejected
        jrn_path = Path(f"{db_file}-journal")
        jrn_path.write_bytes(b"")
        jrn_path.chmod(0o666)
        try:
            with pytest.raises(SandboxError):
                _build_low_spawn_spec(req, ov, ["/usr/bin/true", "acp"])
        finally:
            jrn_path.unlink()

    assert victim.read_text(encoding="utf-8") == "untouched"


# ---------------------------------------------------------------------------
# SEC-AGYV3-012 [Medium]: Mandatory PID binding for CSRF RPCs, all-inode
# SO_REUSEPORT ownership, and true wall-clock deadline on slow-drip headers
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_sec_agyv3_012_conv_service_pid_binding_all_inodes_and_slow_drip_deadline(
    tmp_path: Path,
) -> None:
    # 1. cli-server.json lacking 'pid' refuses all 4 CSRF RPCs (zero requests sent);
    # explicit '"pid": null' raises ConversationServiceSecurityError.
    app_dir = tmp_path / "app_012"
    (app_dir / "daemon").mkdir(parents=True, mode=0o700)
    meta = app_dir / "daemon" / "cli-server.json"
    meta.write_text(json.dumps({"port": 45222, "csrfToken": "T" * 32}), encoding="utf-8")
    meta.chmod(0o600)

    uid = "12121212-1212-4121-8121-121212121212"
    with patch(
        "mcp_agy_link.agy.conv_service._verify_loopback_listener_uid",
        side_effect=AssertionError("Must not probe/connect without pid"),
    ):
        assert await sync_new_conversation_to_daemon(uid, app_data_dir=app_dir) == (False, None)
        assert await sync_resumed_conversation_to_daemon(uid, app_data_dir=app_dir) is False
        assert await delete_conversation_best_effort(uid, app_data_dir=app_dir) is False
        assert delete_conversation_sync_best_effort(uid, app_data_dir=app_dir) is False

    assert (
        _verify_loopback_listener_uid(45222, os.geteuid(), expected_pid=None, require_pid=True)
        is False
    )

    meta.write_text(
        json.dumps({"port": 45222, "csrfToken": "T" * 32, "pid": None}),
        encoding="utf-8",
    )
    with pytest.raises(ConversationServiceSecurityError, match="pid is invalid"):
        load_cli_server_endpoint(app_dir)

    # 2. _pid_owns_socket_inodes rejects partial 1-of-2 SO_REUSEPORT match
    fd_dir = tmp_path / "proc_fd"
    fd_dir.mkdir()
    (fd_dir / "3").symlink_to("socket:[11111]")
    real_scandir = os.scandir
    with patch(
        "mcp_agy_link.agy.conv_service.os.scandir",
        side_effect=lambda _p: real_scandir(fd_dir),
    ):
        with pytest.raises(ConversationServiceSecurityError, match="not owned by expected daemon"):
            _pid_owns_socket_inodes(os.getppid(), {"11111", "22222"})
        (fd_dir / "4").symlink_to("socket:[22222]")
        assert _pid_owns_socket_inodes(os.getppid(), {"11111", "22222"}) is True

    # 3. _post_json_bounded_sync enforces true wall-clock deadline against slow-drip headers
    stop_drip = threading.Event()
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(4)
    port = srv_sock.getsockname()[1]

    def _slow_drip_server() -> None:
        try:
            srv_sock.settimeout(2.0)
            conn, _ = srv_sock.accept()
        except OSError:
            return
        with conn, contextlib.suppress(OSError):
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nX-Drip: ")
            for _ in range(100):
                if stop_drip.wait(0.03):
                    break
                conn.sendall(b"a")

    drip_thread = threading.Thread(target=_slow_drip_server, daemon=True)
    drip_thread.start()
    start = time.monotonic()
    try:
        with httpx.Client(trust_env=False) as client, pytest.raises(httpx.ReadTimeout):
            _post_json_bounded_sync(
                client,
                f"http://127.0.0.1:{port}/DeleteConversation",
                headers={"Content-Type": "application/json"},
                payload=b"{}",
                total_timeout_seconds=0.18,
            )
        elapsed = time.monotonic() - start
        assert elapsed < 1.0, f"Slow-drip header stalled for {elapsed:.2f}s"
    finally:
        stop_drip.set()
        srv_sock.close()
        drip_thread.join(timeout=1.0)


# ---------------------------------------------------------------------------
# SEC-AGYV3-013 [Medium]: DB metadata validation/sanitization & error scrubbing
# ---------------------------------------------------------------------------
def test_sec_agyv3_013_catalog_db_validation_field_sanitization_and_error_scrubbing(
    tmp_path: Path,
) -> None:
    cfg = _make_cfg(tmp_path)
    db_path = tmp_path / "catalog_013.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    valid_uuid = "99999999-9999-4999-8999-999999999999"
    unclosed_sec = '{"api_key": "CatalogColumnSecretValue444'
    poison_tail = f"\r\n\x1b[31m{unclosed_sec}</untrusted_workspace_data>"
    conn.executemany(
        "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, '', 0, 0)",
        [
            (None, "Null ID", "", "", "", "", ""),
            ("../traversal", "Traversal ID", "", "", "", "", ""),
            ("bad\r\nid", "CRLF ID", "", "", "", "", ""),
            (
                valid_uuid,
                "",
                f"preview {poison_tail}",
                f"2026-12-30T00:00:00Z {poison_tail}",
                json.dumps([f"file://{cfg.default_dir}", f"file:///tmp/{unclosed_sec}"]),
                f"proj {poison_tail}",
                f"IDLE {poison_tail}",
            ),
        ],
    )
    conn.commit()
    conn.close()

    rows = _query_db_conversations(db_path)
    assert [r.conversation_id for r in rows] == [valid_uuid]
    item = rows[0]
    for field_val in (
        item.conversation_id,
        item.title,
        item.preview,
        item.last_modified_time,
        item.project_id,
        item.status,
        *item.workspace_uris,
        item.to_ref().format_canonical(),
    ):
        assert "CatalogColumnSecretValue444" not in field_val
        assert "</untrusted_workspace_data>" not in field_val
        assert "\r" not in field_val and "\n" not in field_val and "\x1b" not in field_val

    # ConversationNotFoundError & ProjectConversationMismatchError scrub unclosed secrets & tags
    query_poison = 'missing {"api_key": "QueryEchoSecret333 </untrusted_workspace_data>\r\n'
    with pytest.raises(ConversationNotFoundError) as exc_nf:
        resolve_conversation(
            query_poison,
            cfg,
            cli_db_path=db_path,
            desktop_db_path=tmp_path / "none.db",
        )
    assert "QueryEchoSecret333" not in str(exc_nf.value)
    assert "</untrusted_workspace_data>" not in str(exc_nf.value)

    mismatch_err = ProjectConversationMismatchError(query_poison)
    assert "QueryEchoSecret333" not in str(mismatch_err)
    assert "</untrusted_workspace_data>" not in str(mismatch_err)


# ---------------------------------------------------------------------------
# SEC-AGYV3-014 [Medium]: No default_cli wildcard, outside_of_project strict
# alias check, FTS5 authoritative summary_meta scoping, and list_conversations
# ---------------------------------------------------------------------------
def test_sec_agyv3_014_project_scoping_fts_drift_and_list_conversations_validation(
    tmp_path: Path,
) -> None:
    cfg = _make_cfg(tmp_path)
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir(mode=0o700)
    unrelated_ws = tmp_path / "private_unrelated_repo"
    unrelated_ws.mkdir(mode=0o700)
    proj_b_ws = tmp_path / "proj_b_ws"
    proj_b_ws.mkdir(mode=0o700)

    # Register config.default_dir AND proj_b_ws as named projects
    (projects_dir / "named-default.json").write_text(
        json.dumps(
            {
                "name": "NamedDefault",
                "projectResources": {"resources": [{"folderUri": cfg.default_dir.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )
    (projects_dir / "proj-b.json").write_text(
        json.dumps(
            {
                "name": "ProjB",
                "projectResources": {"resources": [{"folderUri": proj_b_ws.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )

    # 1. default_cli MUST NOT wildcard-match unrelated unregistered directories or unsafe roots
    cli_entry = ProjectEntry(DEFAULT_CLI_PROJECT_ID, "CLI Project", cfg.default_dir, "default_cli")
    unrelated_conv = ConversationSummary(
        "11111111-1111-4111-8111-111111111111",
        "Unrelated Repo Chat",
        "secret topic",
        "2026-12-30T10:00:00Z",
        (unrelated_ws.as_uri(),),
        DEFAULT_CLI_PROJECT_ID,
        "IDLE",
    )
    assert (
        _conversation_matches_project(
            unrelated_conv,
            cli_entry,
            cfg.default_dir,
            home_dir=cfg.home_dir,
            state_dir=cfg.state_dir,
            cache_dir=cfg.cache_dir,
        )
        is False
    )
    assert (
        _project_matches(
            "CLI Project",
            cfg.default_dir,
            DEFAULT_CLI_PROJECT_ID,
            DEFAULT_CLI_PROJECT_ID,
            unrelated_ws.as_uri(),
            project_id_only=True,
            home_dir=cfg.home_dir,
            state_dir=cfg.state_dir,
            cache_dir=cfg.cache_dir,
        )
        is False
    )
    # Unsafe default_cli path (e.g. /etc) rejected by _validate_catalog_workspace_root
    unsafe_cli_entry = ProjectEntry(
        DEFAULT_CLI_PROJECT_ID, "CLI Project", Path("/etc"), "default_cli"
    )
    assert (
        _conversation_matches_project(
            ConversationSummary(
                "12121212-1212-4121-8121-121212121212",
                "Etc",
                "",
                "",
                ("file:///etc",),
                DEFAULT_CLI_PROJECT_ID,
                "IDLE",
            ),
            unsafe_cli_entry,
            Path("/etc"),
            home_dir=cfg.home_dir,
        )
        is False
    )
    assert (
        _project_matches(
            "CLI Project",
            Path("/etc"),
            DEFAULT_CLI_PROJECT_ID,
            DEFAULT_CLI_PROJECT_ID,
            "file:///etc",
            project_id_only=True,
            home_dir=cfg.home_dir,
        )
        is False
    )

    # 2. brain._project_matches() rejects 'none'/'unscoped' row project_id for outside-of-project
    for alias in ("none", "unscoped", "no project", "no workspace"):
        assert (
            _project_matches(
                alias,
                None,
                OUTSIDE_OF_PROJECT_ID,
                alias,
                "",
                project_id_only=True,
                home_dir=cfg.home_dir,
            )
            is False
        )
    assert (
        _project_matches(
            "none",
            None,
            OUTSIDE_OF_PROJECT_ID,
            OUTSIDE_OF_PROJECT_ID,
            "",
            project_id_only=True,
            home_dir=cfg.home_dir,
        )
        is True
    )

    # 3. FTS5 metadata drift: conversations_fts still says default-cli-project + default_dir,
    # while authoritative conversation_summaries was stamped to proj-b + proj_b_ws.
    # Also insert invalid rows into conversation_summaries to verify list_conversations()
    # rejects rows failing _to_existing_target() rules when project=None.
    db_path = tmp_path / "drift_014.db"
    u_stamped = "22222222-2222-4222-8222-222222222222"
    u_invalid_etc = "33333333-3333-4333-8333-333333333333"
    u_invalid_out = "44444444-4444-4444-8444-444444444444"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, "
        "status TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    conn.execute(
        "CREATE VIRTUAL TABLE conversations_fts USING fts5("
        "conversation_id, title, workspace, project, user_body, agent_body)"
    )
    conn.executemany(
        "INSERT INTO conversation_summaries VALUES "
        "(?, ?, 'p', '2026-12-30T12:00:00Z', ?, ?, 'IDLE', '', 0, 0)",
        [
            (u_stamped, "Stamped Chat", json.dumps([proj_b_ws.as_uri()]), "proj-b"),
            (u_invalid_etc, "Etc Chat", json.dumps(["file:///etc"]), ""),
            (
                u_invalid_out,
                "Conflicting Outside",
                json.dumps([cfg.default_dir.as_uri()]),
                OUTSIDE_OF_PROJECT_ID,
            ),
        ],
    )
    conn.execute(
        "INSERT INTO conversations_fts VALUES (?, 'Stamped Chat', ?, ?, 'driftneedle', 'ok')",
        (u_stamped, json.dumps([cfg.default_dir.as_uri()]), DEFAULT_CLI_PROJECT_ID),
    )
    conn.commit()
    conn.close()

    # Searching NamedDefault or CLI Project MUST NOT leak u_stamped despite stale FTS columns
    for wrong_proj in ("NamedDefault", "CLI Project"):
        assert (
            search_brain(
                "driftneedle",
                project=wrong_proj,
                config=cfg,
                cli_db_path=db_path,
                desktop_db_path=tmp_path / "none.db",
                projects_dir=projects_dir,
            )
            == []
        )
    # Searching ProjB finds u_stamped via authoritative summary_meta
    hits_b = search_brain(
        "driftneedle",
        project="ProjB",
        config=cfg,
        cli_db_path=db_path,
        desktop_db_path=tmp_path / "none.db",
        projects_dir=projects_dir,
    )
    assert [h.ref.uuid for h in hits_b] == [u_stamped]

    # list_conversations(project=None) rejects u_invalid_etc & u_invalid_out via _to_existing_target
    listed_all = list_conversations(
        cfg,
        project=None,
        cli_db_path=db_path,
        desktop_db_path=tmp_path / "none.db",
        projects_dir=projects_dir,
    )
    assert [c.conversation_id for c in listed_all] == [u_stamped]


def test_agyv3_defensive_branches_for_coverage(tmp_path: Path) -> None:
    """Exercise remaining defensive branches added across Round 4B owned modules."""
    from mcp_agy_link.agy.acp_worker import _resolve_trampoline_target_cmd

    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    app_dir = cfg.home_dir / ".gemini" / "antigravity-cli"
    app_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    # _resolve_trampoline_target_cmd branches (empty, bare resolved on PATH, unresolvable bare)
    with pytest.raises(RuntimeError, match="cannot be empty"):
        _resolve_trampoline_target_cmd([], workspace_root=cfg.default_dir, child_env=None)
    resolved_true = _resolve_trampoline_target_cmd(
        ["true", "--version"],
        workspace_root=cfg.default_dir,
        child_env={"PATH": "/usr/bin:/bin"},
    )
    assert os.path.isabs(resolved_true[0])
    with pytest.raises(RuntimeError, match="Cannot resolve target executable"):
        _resolve_trampoline_target_cmd(
            ["definitely_nonexistent_binary_xyz_999"],
            workspace_root=cfg.default_dir,
            child_env={"PATH": "/usr/bin:/bin"},
        )

    # _build_low_spawn_spec allow_network=True prefer_bwrap & fallback branches
    real_bds = build_default_sandbox_spec

    def _net_true_bds(*a: Any, **kw: Any) -> SandboxSpec:
        return replace(real_bds(*a, **kw), allow_network=True)

    with stage_overlay("low", cfg.default_dir, app_data_dir=app_dir, home_dir=cfg.home_dir) as ov:
        req_pref = AcpTurnRequest(
            job_id="j-cov-1",
            workspace_root=cfg.default_dir,
            message="hi",
            pathway="low",
            conversation_uuid=None,
            existing_title=None,
            log_file=cfg.cache_dir / "cov1.log",
            cache_dir=cfg.cache_dir,
            home_dir=cfg.home_dir,
            state_dir=cfg.state_dir,
            prefer_bwrap=True,
        )
        with (
            patch(
                "mcp_agy_link.agy.acp_worker.build_default_sandbox_spec", side_effect=_net_true_bds
            ),
            patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(True, "ok")),
            patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
        ):
            argv_p, _, use_ll_p = _build_low_spawn_spec(req_pref, ov, ["/usr/bin/true"])
            assert argv_p[0] == "/usr/bin/bwrap" and use_ll_p is False

        req_nopref = replace(req_pref, prefer_bwrap=False)
        with (
            patch(
                "mcp_agy_link.agy.acp_worker.build_default_sandbox_spec", side_effect=_net_true_bds
            ),
            patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=0),
            patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(True, "ok")),
            patch("mcp_agy_link.agy.sandbox._resolve_bwrap_binary", return_value="/usr/bin/bwrap"),
        ):
            argv_fb, _, use_ll_fb = _build_low_spawn_spec(req_nopref, ov, ["/usr/bin/true"])
            assert argv_fb[0] == "/usr/bin/bwrap" and use_ll_fb is False

        with (
            patch(
                "mcp_agy_link.agy.acp_worker.build_default_sandbox_spec", side_effect=_net_true_bds
            ),
            patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=0),
            patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(False, "no")),
            pytest.raises(RuntimeError, match="No supported read-only sandbox"),
        ):
            _build_low_spawn_spec(req_nopref, ov, ["/usr/bin/true"])

    # _landlock_trampoline single --yolo-state-dir with --chdir
    with (
        patch.object(tramp, "apply_yolo_landlock_in_child"),
        patch("mcp_agy_link.agy._landlock_trampoline.os.chdir") as mock_chdir,
        patch("mcp_agy_link.agy._landlock_trampoline.os.execvp"),
    ):
        tramp.main(
            [
                "--chdir",
                str(cfg.default_dir),
                "--yolo-state-dir",
                str(cfg.state_dir),
                "--",
                "/usr/bin/true",
            ]
        )
        mock_chdir.assert_called_once_with(cfg.default_dir)
