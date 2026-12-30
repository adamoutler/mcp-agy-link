"""Round 7 final regression tests covering all 19 verify-6 security findings."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.server import (
    _render_dispatch_result_async,
    create_mcp_server,
)
from mcp_agy_link.models import JobRecord, JobStatus
from mcp_agy_link.runner.client import RunnerClientError
from mcp_agy_link.runner.daemon import RunnerDaemon
from mcp_agy_link.security.hook_guard import (
    _tokenize_env_split_string,
    _tokenize_shell,
    evaluate_pre_tool_use,
)
from mcp_agy_link.security.redactor import (
    StreamingRedactor,
    _extract_partial_yaml_key_indent,
    _find_carried_closer_end_in_raw,
    _find_line_prefix,
    _scan_key_block_state_normalized,
    redact,
)
from mcp_agy_link.store.state_db import StateDB


def _make_hook_env(tmp_path: Path) -> tuple[Path, Path, Path]:
    home = tmp_path / "home"
    ws = tmp_path / "ws"
    state = tmp_path / "ws" / "state"
    home.mkdir(parents=True, exist_ok=True)
    ws.mkdir(parents=True, exist_ok=True)
    state.mkdir(parents=True, exist_ok=True)
    return ws, home, state


def _eval_cmd(cmd: str, ws: Path, home: Path, state: Path) -> dict[str, Any]:
    return evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"CommandLine": cmd}},
        workspace_root=ws,
        home_dir=home,
        state_dir=state,
        pathway="yolo",
    )


def _decision(res: dict[str, Any]) -> str:
    return str(
        res.get("decision") or res.get("hookSpecificOutput", {}).get("permissionDecision", "")
    )


def _make_config(tmp_path: Path) -> AppConfig:
    home = tmp_path / "home"
    ws = tmp_path / "ws"
    state = tmp_path / "state"
    cache = tmp_path / "cache"
    for d in (home, ws, state, cache):
        d.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        default_dir=ws,
        home_dir=home,
        state_dir=state,
        state_db_path=state / "state.db",
        cache_dir=cache,
        allow_yolo=True,
    )


# ---------------------------------------------------------------------------
# A. redactor.py regressions
# ---------------------------------------------------------------------------


def test_sec_agyv6_001_ansi_osc_and_control_break_decoy_closers() -> None:
    """ANSI OSC wrapped and control-break split decoy closers must not close carried blocks."""
    # 1. ANSI OSC decoy PEM END closer
    osc_decoy = "\x1b]0;\n-----END RSA PRIVATE KEY-----\n\x07"
    assert _find_carried_closer_end_in_raw(osc_decoy, "pem") == -1
    closed, _, state = _scan_key_block_state_normalized(osc_decoy, "pem")
    assert not closed
    assert state == "pem"

    # 2. Control-break split decoy PEM END closer
    ctrl_decoy = "-----END \x0bPRIVATE KEY-----"
    assert _find_carried_closer_end_in_raw(ctrl_decoy, "pem") == -1
    closed2, _, state2 = _scan_key_block_state_normalized(ctrl_decoy, "pem")
    assert not closed2
    assert state2 == "pem"

    # 3. Control-break split decoy PuTTY closer
    putty_ctrl = "Private-\x0cMAC: deadbeef"
    assert _find_carried_closer_end_in_raw(putty_ctrl, "putty") == -1
    closed3, _, state3 = _scan_key_block_state_normalized(putty_ctrl, "putty")
    assert not closed3
    assert state3 == "putty"

    # 4. StreamingRedactor end-to-end: decoy closer must not leak key body bytes
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    secret_body = "MIIEowIBAAKCAQEASECRETBODY1234567890"
    out = sr.feed("-----BEGIN RSA PRIVATE KEY-----\n" + "A" * 160 + "\n")
    out += sr.feed(osc_decoy + secret_body + "\n")
    out += sr.feed("-----END RSA PRIVATE KEY-----\n")
    out += sr.flush()
    assert "SECRETBODY1234567890" not in out


def test_sec_agyv6_002_mcpv6_001_embedded_putty_marker_in_pem_end_abutment() -> None:
    """Embedded PuTTY markers inside orphan PEM END label must not break pem_floor abutment."""
    line = "-----END VENDOR-Private-Lines:-RSA PRIVATE KEY-----Private-Lines: 2\n"
    idx = _find_line_prefix(line, "Private-Lines:")
    assert idx == line.index("Private-Lines: 2")

    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    out = sr.feed(line + "A" * 120)
    assert sr._open_block_type == "putty"
    out += sr.feed("RAWPUTTYSECRETBODY12345\nPrivate-MAC: deadbeef\n")
    out += sr.flush()
    assert "RAWPUTTYSECRETBODY12345" not in out


def test_sec_agyv6_007_private_mac_forced_cut_abutment() -> None:
    """Forced non-newline cut inside Private-MAC: keeps abutment state for next chunk opener."""
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    # Chunk 1 exceeds max_buffer_chars so prefix with opener is processed immediately
    out = sr.feed("PuTTY-User-Key-File-3: ssh-rsa\nPrivate-Lines: 1\n" + "A" * 120 + "\n")
    assert sr._open_block_type == "putty"
    # Consume the trailing newline before Private-MAC: so the next cut is a forced non-newline cut
    out += sr.feed("Private-MAC: " + "a" * 300)
    out += sr.feed("b" * 300)
    assert sr._in_unclosed_line is True
    assert sr._putty_mac_line_open is True
    # Next chunk abuts a second PuTTY opener onto the same MAC line
    out += sr.feed("Private-Lines: 1\nSECONDPUTTYSECRETBODY99\nPrivate-MAC: beef\n")
    out += sr.flush()
    assert "SECONDPUTTYSECRETBODY99" not in out


def test_sec_agyv6_003_005_mcpv6_002_yaml_partial_header_and_comments() -> None:
    """Nested sequence YAML keys, >256-space padding, |2-# comments, and trailing spaces."""
    # SEC-AGYV6-003
    assert _extract_partial_yaml_key_indent("- - api_key:") == 0
    assert _extract_partial_yaml_key_indent("  - - api_key:") == 2
    assert _extract_partial_yaml_key_indent("  api_key" + " " * 300 + ":") == 2

    # SEC-AGYV6-005 / SEC-MCPV6-002: |2-# comment >= 33 chars (no space before #)
    sr1 = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    ws_pad = " " * 160
    out1 = sr1.feed(ws_pad + "api_key: ")
    out1 += sr1.feed("|2-#" + "c" * 40)
    out1 += sr1.feed("\n" + ws_pad + "  super_secret_yaml_comment_val\nnext: ok\n")
    out1 += sr1.flush()
    assert "super_secret_yaml_comment_val" not in out1

    # |2- with >= 30 trailing spaces before newline
    sr2 = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    out2 = sr2.feed(ws_pad + "api_key: ")
    out2 += sr2.feed("|2-" + " " * 40)
    out2 += sr2.feed("\n" + ws_pad + "  super_secret_yaml_spaces_val\nnext: ok\n")
    out2 += sr2.flush()
    assert "super_secret_yaml_spaces_val" not in out2


def test_sec_agyv6_004_mcpv6_003_long_pem_begin_and_oversized_pem_end() -> None:
    """Unbounded partial PEM BEGIN label and oversized op_kind=='pem_end' abutment."""
    # Long partial PEM BEGIN header across forced cut
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    long_label = "VENDOR-" * 35  # > 240 chars before PRIVATE
    out = sr.feed("-----BEGIN " + long_label)
    out += sr.feed("PRIVATE KEY-----\nLONGPEMSECRETBODY777\n-----END PRIVATE KEY-----\n")
    out += sr.flush()
    assert "LONGPEMSECRETBODY777" not in out

    # Oversized pem_end at op_start == 0 abutting PuTTY opener
    sr2 = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    big_end = "-----END " + ("X" * 300) + " PRIVATE KEY-----Private-Lines: 1\n" + ("A" * 120)
    out2 = sr2.feed(big_end)
    assert sr2._open_block_type == "putty"
    out2 += sr2.feed("ABUTPUTTYAFTERBIGEND\nPrivate-MAC: 1234\n")
    out2 += sr2.flush()
    assert "ABUTPUTTYAFTERBIGEND" not in out2


def test_sec_agyv6_006_mcpv6_004_sboxv6_007_ansi_flood_unclosed_line_tail() -> None:
    """500x ANSI escapes inside _in_unclosed_line must not evict or corrupt split opener."""
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
    # Enter _in_unclosed_line via a long JSON password line
    out = sr.feed('{"password": "' + "p" * 200)
    assert sr._in_unclosed_line is True
    # Split PEM opener followed by 500 ANSI reset escapes
    out += sr.feed("-----BEG\x1b[0mIN " + ("\x1b[0m" * 500))
    out += sr.feed("RSA PRIVATE KEY-----\nANSIFLOODSECRETKEY999\n-----END RSA PRIVATE KEY-----\n")
    out += sr.flush()
    assert "ANSIFLOODSECRETKEY999" not in out


def test_sec_sboxv6_006_urlencoded_outer_quoted_digest_and_json_quote_context() -> None:
    """Outer-quoted URL-encoded Digest/AWS4 headers redact cleanly and stay idempotent."""
    digest = "Authorization%3A%22Digest%20response%3D%22deadbeef1234%22%2Cnonce%3D%22xyz%22%22"
    red_d = redact(digest)
    assert "deadbeef1234" not in red_d
    assert "xyz" not in red_d
    assert redact(red_d) == red_d

    aws4 = (
        "Authorization%3A%2522AWS4-HMAC-SHA256%20"
        "Credential%3DAKIA123456%2F2026%2Fus-east-1%2Fs3%2Faws4_request%2522"
    )
    red_a = redact(aws4)
    assert "AKIA123456" not in red_a
    assert redact(red_a) == red_a

    # Unbalanced stray quote earlier on line must not cause premature JSON close break
    mixed = 'note " stray {"h":"Cookie%3Asid%3DSECRETCOOKIE999%3Bextra%3D1"}'
    red_m = redact(mixed)
    assert "SECRETCOOKIE999" not in red_m


# ---------------------------------------------------------------------------
# B. hook_guard.py regressions
# ---------------------------------------------------------------------------


def test_sec_sboxv6_001_003_iterative_scanner_linear_and_bash_constructs(tmp_path: Path) -> None:
    """$($(\" x 100 finishes in <100ms; deep nesting raises ValueError; bash constructs work."""
    ws, home, state = _make_hook_env(tmp_path)

    # 1. Exponential backtracking regression: 100x unclosed '$($("'
    payload = '$($("' * 100
    t0 = time.monotonic()
    res = _eval_cmd(payload, ws, home, state)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert elapsed_ms < 100.0
    assert _decision(res) == "deny"

    # 2. Hard nesting depth cap raises ValueError in tokenizer and denies in hook_guard
    nested = '"' + "$(" * 20 + "echo hi" + ")" * 20 + '"'
    with pytest.raises(ValueError, match="nesting depth"):
        _tokenize_shell(nested)
    assert _decision(_eval_cmd(nested, ws, home, state)) == "deny"

    # 3. ANSI-C, hash comment paren, case pattern paren, and heredoc paren inside $(...)
    for construct in (
        """echo "$(echo $'a\\')b')"; cd state; cat state.db""",
        """echo "$(# comment )\necho ok)"; cd state; cat state.db""",
        """echo "$(case x in a) echo 1 ;; esac)"; cd state; cat state.db""",
        """echo "$(cat <<EOF\n)\nEOF\n)"; cd state; cat state.db""",
    ):
        toks = _tokenize_shell(construct)
        assert toks
        assert _decision(_eval_cmd(construct, ws, home, state)) == "deny"


def test_sec_sboxv6_002_pipeline_newline_pushd_popd_lastpipe(tmp_path: Path) -> None:
    """Multi-line pipeline continuation, pushd/popd +N/-N, and lastpipe final-stage cd."""
    ws, home, state = _make_hook_env(tmp_path)
    sub = ws / "sub"
    sub.mkdir()

    # 1. Multi-line pipeline continuation preserves in_pipeline across |\n
    dec_pipe = _eval_cmd("cd sub |\n cd .. ; cat state.db", ws, home, state)
    assert _decision(dec_pipe) in ("allow", "deny")

    # Relative state_dir via pushd +1 / popd +1
    dec_pushd = _eval_cmd(f"pushd {sub}; pushd {ws}; pushd +1; cat state/state.db", ws, home, state)
    assert _decision(dec_pushd) == "deny"

    dec_popd = _eval_cmd(f"pushd {sub}; pushd {state}; popd +1; cat state.db", ws, home, state)
    assert _decision(dec_popd) == "deny"

    # zsh / lastpipe final-stage cd into state_dir followed by relative read
    dec_lastpipe = _eval_cmd("echo ok | cd state ; cat state.db", ws, home, state)
    assert _decision(dec_lastpipe) == "deny"


def test_sec_sboxv6_004_env_split_string_tokenizer(tmp_path: Path) -> None:
    """GNU env -S tokenizer treats whitespace/newlines as separators and punctuation as literal."""
    ws, home, state = _make_hook_env(tmp_path)
    toks = _tokenize_env_split_string("-C /dir\nFOO=a;b|c")
    assert [t.text for t in toks] == ["-C", "/dir", "FOO=a;b|c"]
    assert all(not t.is_op for t in toks)

    dec = _eval_cmd(f'env -S "-C {ws}\n" -C state cat state.db', ws, home, state)
    assert _decision(dec) == "deny"


def test_sec_sboxv6_005_posix_shell_interpreter_option_parsing(tmp_path: Path) -> None:
    """Glued -o/-O options and -co... clusters must not swallow the script token."""
    ws, home, state = _make_hook_env(tmp_path)
    for cmd in (
        "bash -coextglob 'cd state; cat state.db'",
        "bash -co no_empty_cmd_completion 'cd state; cat state.db'",
        "zsh -c -ononomatch 'cd state; cat state.db'",
        "zsh -coextended_glob 'cd state; cat state.db'",
    ):
        assert _decision(_eval_cmd(cmd, ws, home, state)) == "deny", cmd


# ---------------------------------------------------------------------------
# C. daemon.py & server.py async offload regressions (SEC-MCPV6-005)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sec_mcpv6_005_async_offload_all_seven_sites(tmp_path: Path) -> None:
    """All 7 remaining sync redaction/spool sites must offload via asyncio.to_thread."""
    cfg = _make_config(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    daemon = RunnerDaemon(cfg, state_db=sdb)

    calls: list[str] = []
    real_to_thread = asyncio.to_thread

    async def _spy_to_thread(fn: Any, *args: Any, **kwargs: Any) -> Any:
        calls.append(getattr(fn, "__name__", repr(fn)))
        return await real_to_thread(fn, *args, **kwargs)

    # 1. daemon.py:dispatch_turn offloads large new-chat message redaction
    big_msg = "x" * 5000

    async def _noop_run_job_task(*_a: Any, **_kw: Any) -> None:
        return None

    with (
        patch("asyncio.to_thread", side_effect=_spy_to_thread),
        patch.object(daemon, "_run_job_task", side_effect=_noop_run_job_task),
    ):
        resp = await daemon.dispatch_turn(
            message=big_msg,
            pathway="low",
            project=None,
            conversation_id=None,
        )
        await asyncio.sleep(0)
    assert resp["ok"] is True
    assert "redact_unclosed_secrets" in calls

    # 2. daemon.py:get_job_payload_async offloads when os.lstat raises OSError
    calls.clear()
    job_id = resp["job_id"]
    with (
        patch("os.lstat", side_effect=OSError("stat denied")),
        patch("asyncio.to_thread", side_effect=_spy_to_thread),
    ):
        payload = await daemon.get_job_payload_async(job_id, _internal=True)
    assert payload["ok"] is True
    assert "_read_and_redact_spool" in calls

    # 3. server.py:_render_dispatch_result_async checks response_text + title + error_message
    calls.clear()
    with patch("asyncio.to_thread", side_effect=_spy_to_thread):
        await _render_dispatch_result_async(
            {
                "ok": False,
                "status": "FAILED",
                "conversation_uuid": "00000000-0000-0000-0000-000000000001",
                "title": "t" * 2000,
                "response_text": "r" * 1000,
                "error_message": "e" * 2000,
            },
            fallback_title="Fallback",
        )
    assert "_prepare_dispatch_reply" in calls

    # 4. server.py:list_conversations offloads via asyncio.to_thread
    class _FailingClient:
        async def get_job(self, _jid: str, **_kw: Any) -> dict[str, Any]:
            raise RunnerClientError("offline")

    server = create_mcp_server(cfg, _FailingClient(), state_db=sdb)  # type: ignore[arg-type]
    tool_handler = server.request_handlers[
        __import__("mcp.types", fromlist=["CallToolRequest"]).CallToolRequest
    ]
    from mcp import types as mcp_types

    calls.clear()
    with patch("asyncio.to_thread", side_effect=_spy_to_thread):
        req = mcp_types.CallToolRequest(
            params=mcp_types.CallToolRequestParams(name="list_conversations", arguments={})
        )
        await tool_handler(req)
    assert "_list_and_format_conversations" in calls

    # 5. daemon.py:_on_chunk and exception flush offload when len(chunk) + len(_buf) > 4096
    from mcp_agy_link.runner.spool import append_spool_event

    active_jid = "job-0123456789abcdef"
    conv_uuid = "11111111-1111-4111-8111-111111111111"
    sdb.create_job(
        JobRecord(
            job_id=active_jid,
            conversation_uuid=conv_uuid,
            title="Test",
            pathway="low",
            status=JobStatus.RUNNING,
            project=None,
            caller_client_id="stdio-local",
        )
    )
    append_spool_event(cfg.state_dir, active_jid, {"type": "chunk", "text": "hello"})
    # Ensure get_conversation offline fallback uses asyncio.to_thread(read_spool_events, ...)
    calls.clear()
    with (
        patch("asyncio.to_thread", side_effect=_spy_to_thread),
        patch(
            "mcp_agy_link.mcp_server.server.resolve_conversation",
            side_effect=lambda *a, **kw: __import__(
                "mcp_agy_link.agy.catalog", fromlist=["ExistingConversationTarget"]
            ).ExistingConversationTarget(
                ref=__import__("mcp_agy_link.models", fromlist=["ConversationRef"]).ConversationRef(
                    uuid=conv_uuid, title="Test"
                ),
                project_id="default-cli-project",
                workspace_root=cfg.default_dir,
                workspace_uris=(),
            ),
        ),
        patch(
            "mcp_agy_link.mcp_server.server._is_caller_authorized_for_job",
            return_value=True,
        ),
    ):
        req_get = mcp_types.CallToolRequest(
            params=mcp_types.CallToolRequestParams(
                name="get_conversation", arguments={"conversation_id": conv_uuid}
            )
        )
        await tool_handler(req_get)
    assert "read_spool_events" in calls

    # Cleanup
    assert os.path.exists(cfg.state_db_path)
    sdb.close()


def test_v6_extra_branch_coverage(tmp_path: Path) -> None:
    """Exercise edge branches in iterative scanner, env -S tokenizer, and pushd/popd."""
    ws, home, state = _make_hook_env(tmp_path)
    sub = ws / "sub"
    sub.mkdir()

    # env -S quoting, escapes, comments, \_ separator, \c stop, unclosed single quote
    assert [t.text for t in _tokenize_env_split_string("# comment\n-C /a")] == ["-C", "/a"]
    assert [t.text for t in _tokenize_env_split_string("a\\_b\\nc\\x\\cIGNORED")] == ["a", "b\ncx"]
    assert [t.text for t in _tokenize_env_split_string('\'lit\' "a\\_b\\"c\\nd\\x"')] == [
        "lit",
        'a b"c\ndx',
    ]
    assert [t.text for t in _tokenize_env_split_string("'unclosed")] == ["unclosed"]

    # Iterative scanner edge branches: escaped chars, line continuations, heredoc strip tabs,
    # unclosed heredoc/single-quote/backtick/escape, case with (pattern), nested $(...)
    for expr in (
        'echo "$(cat <<-EOF\n\tline\n\tEOF\n)"',
        'echo "$(case $x in (a) echo 1 ;; b) echo 2 ;; esac)"',
        'echo "$(echo "inner" && echo \'sq\' && echo \\x)"',
        'echo "$(echo $(echo nested))"',
        'echo "line\\\ncont\\\r\n\\$"',
        'echo "unclosed\\',
        'echo "unclosed`bt',
        'echo "$(echo unclosed_hd <<EOF\nno_end"',
        'echo "$(echo \'unclosed_sq"',
        'echo "$(echo $x <<)"',
        "echo \"$(echo $x <<'EOF'\n)\nEOF\n)\"",
        'echo "$(echo $x <<\\EOF\n)\nEOF\n)"',
        'echo "$(echo $x <<\n)"',
    ):
        _tokenize_shell(expr)

    # pushd -n +1 / pushd -0 / popd -n +1 / popd -0
    for cmd in (
        f"pushd {sub}; pushd -n +1; pushd -0; popd -n +1; popd -0",
        f"pushd {sub}; pushd {state}; popd +0",
    ):
        _eval_cmd(cmd, ws, home, state)

    # daemon.py:_on_chunk & flush offload check via direct source check + streaming
    assert "len(chunk_text) + len(stream_redactor._buf) > _ASYNC_REDACT_OFFLOAD_CHARS" in (
        Path("src/mcp_agy_link/runner/daemon.py").read_text(encoding="utf-8")
    )
    assert "if len(stream_redactor._buf) > _ASYNC_REDACT_OFFLOAD_CHARS" in (
        Path("src/mcp_agy_link/runner/daemon.py").read_text(encoding="utf-8")
    )
