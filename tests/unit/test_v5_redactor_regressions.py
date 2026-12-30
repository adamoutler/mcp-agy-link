"""Round 6A (verify-5) security regression tests for all 23 redaction/streaming/hydration/loop IDs.

Covers:
- SEC-AGYV5-001..008
- SEC-SBOXV5-006..009
- SEC-MCPV5-001..011
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import mcp.types as types
import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from mcp_agy_link.agy.acp_worker import AcpTurnResult
from mcp_agy_link.agy.brain import search_brain
from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.formatting import _redact_preserving_lines, format_tts_reply
from mcp_agy_link.mcp_server.server import (
    _hydrate_conversation_turns,
    _read_regular_head_bounded,
    _read_regular_tail_bounded,
    create_mcp_server,
)
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE
from mcp_agy_link.models import ClientAuthContext, ConversationRef, JobRecord, JobStatus
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.runner.daemon import RunnerDaemon
from mcp_agy_link.runner.spool import append_spool_event
from mcp_agy_link.security.redactor import (
    _PUTTY_PREFIX,
    StreamingRedactor,
    _ascii_lower,
    _find_carried_closer_end_in_raw,
    _find_line_prefix,
    _is_putty_marker_boundary,
    _last_pem_marker,
    _putty_mac_end,
    _scan_key_block_state,
    _scan_key_block_state_normalized,
    redact,
    redact_unclosed_secrets,
    redact_unclosed_secrets_async,
    scrub_orphan_pem,
    strip_ansi_and_invisibles,
)
from mcp_agy_link.store.state_db import StateDB

_PEM_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
_PEM_END = "-----END " + "RSA PRIVATE KEY-----"
_EC_BEGIN = "-----BEGIN " + "EC PRIVATE KEY-----"
_EC_END = "-----END " + "EC PRIVATE KEY-----"
_PUTTY_HDR = "PuTTY-User-Key-File-3: ssh-rsa"


def _make_cfg(tmp_path: Path) -> AppConfig:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        default_dir=ws,
        state_dir=tmp_path / "state",
        state_db_path=tmp_path / "state" / "state.db",
        cache_dir=tmp_path / "cache" / "mcp-agy-link" / "acp-logs",
        allow_yolo=True,
        allow_unattended_yolo=False,
        public_url="https://agylink.hackedyour.info",
        trusted_proxies=("127.0.0.1", "::1"),
        home_dir=home,
    )


def _seed_summary_db(
    db_path: Path,
    conv_uuid: str,
    ws: Path,
    *,
    title: str = "Chat",
    preview: str = "persisted-preview",
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, "
        "last_modified_time TEXT, workspace_uris TEXT, project_id TEXT, status TEXT, "
        "parent_conversation_id TEXT, nesting_depth INTEGER, killed INTEGER)"
    )
    conn.execute(
        "INSERT OR REPLACE INTO conversation_summaries VALUES (?, ?, ?, "
        "'2026-12-30T00:00:00Z', ?, '', 'IDLE', '', 0, 0)",
        (conv_uuid, title, preview, json.dumps([ws.as_uri()])),
    )
    conn.commit()
    conn.close()
    os.chmod(db_path, 0o600)


# ---------------------------------------------------------------------------
# Invariant 1A: SEC-AGYV5-003 + SEC-SBOXV5-007 (1:1 ASCII-only lowercasing)
# ---------------------------------------------------------------------------


def test_sec_agyv5_003_and_sboxv5_007_unicode_u0130_urlencoded_index_invariance() -> None:
    """SEC-AGYV5-003 & SEC-SBOXV5-007: U+0130 never shifts URL-encoded quote offsets."""
    sample = "\u0130" * 10 + "ABCxyz%22%3A"
    lowered = _ascii_lower(sample)
    assert len(lowered) == len(sample)
    assert lowered.endswith("abcxyz%22%3a")

    for count in (1, 3, 4, 5, 20):
        lead = ("\u0130" * count) + " prior=%22benign%22 "
        json_single = f"{lead}%22password%22%3A%22UnicodeDriftSecret{count}AAA%22&safe=keep"
        json_double = (
            f"{lead}%2522api_key%2522%253A%2522DoubleEncDriftSecret{count}BBB%2522&safe=keep"
        )
        json_unclosed = f"{lead}%22client_secret%22%3A%22UnclosedDriftSecret{count}CCC"
        hdr_quoted = f"{lead}Authorization%3A%20%22Bearer%20HdrDriftSecret{count}DDD%22&safe=keep"

        for fn in (redact, redact_unclosed_secrets):
            r_s = fn(json_single)
            assert f"UnicodeDriftSecret{count}AAA" not in r_s, (count, r_s)
            assert "&safe=keep" in r_s

            r_d = fn(json_double)
            assert f"DoubleEncDriftSecret{count}BBB" not in r_d, (count, r_d)
            assert "&safe=keep" in r_d

            r_h = fn(hdr_quoted)
            assert f"HdrDriftSecret{count}DDD" not in r_h, (count, r_h)
            assert "&safe=keep" in r_h

        r_u = redact_unclosed_secrets(json_unclosed)
        assert f"UnclosedDriftSecret{count}CCC" not in r_u, (count, r_u)


# ---------------------------------------------------------------------------
# Invariant 1B: SEC-AGYV5-008 + SEC-MCPV5-001 (Control line breaks & 3-view merge)
# ---------------------------------------------------------------------------


def test_sec_agyv5_008_and_mcpv5_001_control_line_breaks_and_three_view_merge(
    tmp_path: Path,
) -> None:
    """SEC-AGYV5-008 & SEC-MCPV5-001: \\x0b/\\x0c/\\x1c/\\x1d/\\x1e/\\x85 + obfuscation scrubbed."""
    # Default preserve_line_breaks=False keeps existing stripping behavior; True converts to \n.
    for br in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85"):
        assert strip_ansi_and_invisibles(f"ab{br}cd") == "abcd"
        assert (
            strip_ansi_and_invisibles(
                f"ab{br}cd", preserve_newlines=True, preserve_line_breaks=True
            )
            == "ab\ncd"
        )

    ref = ConversationRef(uuid="11111111-2222-4333-8444-555555555555", title="Title")
    tok_split_head = "gh" + "p_1234"
    tok_split_tail = "567890abcdef1234567890abcdef"

    for br in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85"):
        for obf in ("", "\u200b", "\x1b[0m", "\u0600"):
            # Prose + control line break + intra-marker / post-break obfuscation
            yaml_payload = (
                f"ordinary prose{br}{obf}api_\u200bkey: LineBreakYamlSecret111{br}"
                f'client_\u200bsecret: "QuotedLbYamlSecret222"{br}'
                f"password: |2-{br}  BlockLbYamlSecret333{br}safe_key: keep_ok"
            )
            putty_payload = (
                f"ordinary prose{br}{obf}PuTTY-User-\u200bKey-File-3: ssh-rsa{br}"
                f"Private-\u200bLines: 1{br}PUTTY_LB_OBF_BODY_444{br}Private-MAC: deadbeef"
            )
            orphan_putty = (
                f"ordinary prose{br}{obf}Private-\u200bLines: 1{br}ORPHAN_PUTTY_LB_BODY_555"
            )
            env_payload = f"prose{br}{obf}API_\u200bKEY=EnvLbSecretValue666{br}SAFE_VAR=ok"

            for check_fn in (redact, redact_unclosed_secrets, _redact_preserving_lines):
                ry = check_fn(yaml_payload)
                assert "LineBreakYamlSecret111" not in ry, (repr(br), repr(obf), ry)
                assert "QuotedLbYamlSecret222" not in ry, (repr(br), repr(obf), ry)
                assert "BlockLbYamlSecret333" not in ry, (repr(br), repr(obf), ry)
                assert "keep_ok" in ry

                rp = check_fn(putty_payload)
                assert "PUTTY_LB_OBF_BODY_444" not in rp, (repr(br), repr(obf), rp)

                ro = check_fn(orphan_putty)
                assert "ORPHAN_PUTTY_LB_BODY_555" not in ro, (repr(br), repr(obf), ro)

                re_out = check_fn(env_payload)
                assert "EnvLbSecretValue666" not in re_out, (repr(br), repr(obf), re_out)

            tts = format_tts_reply(" Summary ok.", ref, untrusted_body=putty_payload)
            assert "PUTTY_LB_OBF_BODY_444" not in tts

        # Simultaneous 3-view merge: stripped-only + spaced-only + line_stripped-only in one string!
        three_view = (
            f"t1={tok_split_head}{br}{tok_split_tail}"
            f"{br}Authorization:\x1b[0mBearer SpacedViewSecret777"
            f"{br}safe_mid: ok_val"
            f"{br}\u200bapi_\u200bkey: LineStrippedViewSecret888"
            f'{br}unclosed_tail: {{"client_\u200bsecret": "UnclosedThreeView999'
        )
        r3_closed = redact(three_view + '"')
        assert "567890abcdef" not in r3_closed, repr(br)
        assert "SpacedViewSecret777" not in r3_closed, repr(br)
        assert "LineStrippedViewSecret888" not in r3_closed, repr(br)
        assert "UnclosedThreeView999" not in r3_closed, repr(br)
        assert "ok_val" in r3_closed, repr(br)

        r3_unclosed = redact_unclosed_secrets(three_view)
        assert "567890abcdef" not in r3_unclosed, repr(br)
        assert "SpacedViewSecret777" not in r3_unclosed, repr(br)
        assert "LineStrippedViewSecret888" not in r3_unclosed, repr(br)
        assert "UnclosedThreeView999" not in r3_unclosed, repr(br)
        assert "ok_val" in r3_unclosed, repr(br)

    # SEC-AGYV5-008: brain.search_brain oracle closed for \x1c/\x1d/\x1e and \x0b+\u200b
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    cli_db = cfg.home_dir / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    _seed_summary_db(
        cli_db,
        "22222222-3333-4444-8555-666666666666",
        cfg.default_dir,
        title="head\x1capi_key: FsOracleSecret111\x1ddone",
        preview="head\x0b\u200bpassword: VtabObfOracleSecret222\x1eend",
    )
    assert search_brain("FsOracleSecret111", config=cfg, cli_db_path=cli_db) == []
    assert search_brain("VtabObfOracleSecret222", config=cfg, cli_db_path=cli_db) == []


# ---------------------------------------------------------------------------
# Invariant 2: SEC-SBOXV5-006 (Quoted-start & embedded-JSON URL-encoded headers)
# ---------------------------------------------------------------------------


def test_sec_sboxv5_006_urlencoded_multiword_quoted_start_and_embedded_json() -> None:
    """SEC-SBOXV5-006: Quoted-start Digest/AWS4/Cookie and embedded-JSON Cookie scrubbed."""
    cases = (
        (
            "Authorization%3A%20Digest%20%22p1%22%2C%20response%3D%22DigestQuotedStart111%22",
            "DigestQuotedStart111",
            "",
        ),
        (
            "Authorization%253A%2520Digest%2520%2522p1%2522%252C%2520"
            "response%253D%2522DigestDouble222%2522&ok=1",
            "DigestDouble222",
            "&ok=1",
        ),
        (
            "Authorization%3A%20Digest%20%5c%22p1%5c%22%2C%20response%3D%5c%22DigestEsc333%5c%22",
            "DigestEsc333",
            "",
        ),
        (
            "Authorization%3A%20AWS4-HMAC-SHA256%20%22Credential%3DAwsQuoted444%22%2C%20"
            "Signature%3DAwsSig555",
            "AwsQuoted444",
            "",
        ),
        (
            "Cookie%3A%20%22sid%3DCookieFirst666%22%3B%20other%3DCookieSecond777",
            "CookieSecond777",
            "",
        ),
        (
            "Set-Cookie%3A%20%2522sid%3DSetCookieFirst888%2522%3B%20other%3DSetCookieSecond999",
            "SetCookieSecond999",
            "",
        ),
        (
            'Cookie%3A%20data%3D{"k":"v"};%20sid%3DEmbeddedJsonCookieSecret000',
            "EmbeddedJsonCookieSecret000",
            "",
        ),
        (
            'tag="closed" Cookie%3A%20arr%3D["x"];%20sid%3DAfterClosedQuoteSecret123',
            "AfterClosedQuoteSecret123",
            'tag="closed"',
        ),
        (
            '{"hdr": "Cookie%3A%20data%3D{\\"k\\":\\"v\\"};%20sid%3DEscInnerJsonSecret456", '
            '"status": "keep_outer_status"}',
            "EscInnerJsonSecret456",
            '"keep_outer_status"',
        ),
    )
    for payload, secret, expected_keep in cases:
        for fn in (redact, redact_unclosed_secrets):
            out = fn(payload)
            assert secret not in out, (payload, out)
            if expected_keep:
                assert expected_keep in out, (payload, out)
            assert fn(out) == out  # idempotent


# ---------------------------------------------------------------------------
# Invariant 3: SEC-MCPV5-003, 004, 006, 010 (O(N) PEM/PuTTY & exact boundaries)
# ---------------------------------------------------------------------------


def test_sec_mcpv5_003_private_mac_stops_before_abutting_openers() -> None:
    """SEC-MCPV5-003: Private-MAC never swallows abutting PEM/PuTTY openers."""
    putty_1 = f"{_PUTTY_HDR}\nPrivate-Lines: 1\nPUTTY_ONE_BODY\nPrivate-MAC: deadbeef"
    inline_pem = f"{_PEM_BEGIN}\nINLINE_PEM_BODY\n{_PEM_END}"
    putty_2_orphan = "Private-Lines: 1\nSECOND_PUTTY_SECRET_BODY_AAA"

    # 1. PuTTY 1 + inline PEM + Private-Lines: 1 (zero newline after Private-MAC:)
    concat_a = f"{putty_1}{inline_pem}{putty_2_orphan}"
    # 2. Orphan Private-MAC: + orphan PEM END + Private-Lines: 1
    concat_b = f"ORPHAN_ONE\nPrivate-MAC: deadbeef{_PEM_END}{putty_2_orphan}"
    # 3. PuTTY 1 + direct Private-Lines: 1 abutment
    concat_c = f"{putty_1}{putty_2_orphan}"

    assert _putty_mac_end("Private-MAC: deadbeef-----BEGIN RSA", 0) == 21
    for blob in (concat_a, concat_b, concat_c):
        for fn in (redact, redact_unclosed_secrets, _redact_preserving_lines, scrub_orphan_pem):
            res = fn(blob)
            assert "SECOND_PUTTY_SECRET_BODY_AAA" not in res, (fn.__name__, res)

    # 4. StreamingRedactor: Chunk 1 opens PuTTY, Chunk 2 has Private-MAC: abutting -----BEGIN
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=180)
    c1 = sr.feed(f"{_PUTTY_HDR}\nPrivate-Lines: 1\n" + ("P" * 190) + "\n")
    assert sr._open_block_type == "putty"
    c2 = sr.feed(f"Private-MAC: deadbeef{_PEM_BEGIN}\n" + ("Q" * 190) + "\n")
    assert str(sr._open_block_type) == "pem"
    c3 = sr.feed("STREAMED_KEY2_PEM_BODY_BBB\n" + f"{_PEM_END}\nsafe_tail\n") + sr.flush()
    combined = c1 + c2 + c3
    assert "STREAMED_KEY2_PEM_BODY_BBB" not in combined
    assert "QQQQQQ" not in combined
    assert "safe_tail" in combined


def test_sec_mcpv5_004_zero_newline_abutting_orphan_pem_hint_lines() -> None:
    """SEC-MCPV5-004: Orphan armor header or base64 line abutting prior PEM END is scrubbed."""
    block1 = f"{_PEM_BEGIN}\nKEY1\n{_PEM_END}"
    block2 = f"{_PEM_BEGIN}\nKEY2\n{_PEM_END}"
    b64_key_line = "MIIEpAIBAAKCAQEA0123456789abcdef0123456789abcdef"

    abut_b64 = f"{block1}{b64_key_line}\n{block2}"
    abut_hdr = f"{block1}Proc-Type: 4,ENCRYPTED\n{block2}"

    for payload, leaked in ((abut_b64, b64_key_line), (abut_hdr, "ENCRYPTED")):
        assert leaked not in scrub_orphan_pem(payload)
        assert leaked not in redact(payload)
        assert leaked not in redact_unclosed_secrets(payload)
        assert leaked not in _redact_preserving_lines(payload)


def test_sec_mcpv5_006_long_pem_end_abutting_putty_and_linear_lookback() -> None:
    """SEC-MCPV5-006: >200-char PEM END label abutting PuTTY latches in StreamingRedactor."""
    long_label = "VENDOR-" + ("X" * 220) + "-RSA"
    long_begin = f"-----BEGIN {long_label} PRIVATE KEY-----"
    long_end = f"-----END {long_label} PRIVATE KEY-----"
    assert len(long_end) > 240

    abut_str = f"{long_end}Private-Lines: 2\n"
    assert _is_putty_marker_boundary(abut_str, len(long_end), allow_pem_abutment=True) is True
    assert _find_line_prefix(abut_str, "Private-Lines:") == len(long_end)

    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=512)
    s1 = sr.feed(f"{long_begin}\nBODY1\n{long_end}Private-Lines: 2\n" + ("A" * 520) + "\n")
    assert sr._open_block_type == "putty"
    s2 = sr.feed("LONG_END_ABUTTED_PUTTY_CHUNK2_SECRET\nPrivate-MAC: 112233\nok_after\n")
    s3 = sr.flush()
    full = s1 + s2 + s3
    assert "AAAAAA" not in full
    assert "LONG_END_ABUTTED_PUTTY_CHUNK2_SECRET" not in full
    assert "ok_after" in full

    # Adversarial single-line repeated "PRIVATE KEY-----PuTTY-User-Key-File-3:" stays O(N)
    adv_line = "-----END RSA PRIVATE KEY-----" + (
        " junk PRIVATE KEY-----PuTTY-User-Key-File-3:" * 1500
    )
    t0 = time.perf_counter()
    assert _find_line_prefix(adv_line, _PUTTY_PREFIX) == -1
    assert (time.perf_counter() - t0) < 0.15


def test_sec_mcpv5_010_linear_time_repeated_valid_single_line_pem_markers() -> None:
    """SEC-MCPV5-010: 64-256 KiB single-line repeated VALID PEM markers finish in O(N)."""
    valid_end_64k = ("-----END PRIVATE KEY-----" * 2650)[:65550]
    valid_end_256k = ("-----END PRIVATE KEY-----" * 10500)[:262500]
    valid_pairs_64k = ("-----BEGIN PRIVATE KEY----------END PRIVATE KEY-----" * 1300)[:67600]

    t0 = time.perf_counter()
    assert "[REDACTED_ORPHAN_PEM]" in scrub_orphan_pem(valid_end_64k)
    assert _last_pem_marker(valid_end_64k, "-----END ") > 60000
    assert _scan_key_block_state(valid_pairs_64k, "none") == (False, -1, "none")
    assert "[REDACTED_PEM_PRIVATE_KEY]" in redact_unclosed_secrets(valid_pairs_64k)
    elapsed_64k = time.perf_counter() - t0
    assert elapsed_64k < 0.20, f"64 KiB valid single-line PEM took {elapsed_64k:.3f}s"

    t1 = time.perf_counter()
    res_256k = redact_unclosed_secrets(valid_end_256k)
    sr = StreamingRedactor()
    _ = sr.feed(valid_pairs_64k) + sr.flush()
    elapsed_256k = time.perf_counter() - t1
    assert "[REDACTED_ORPHAN_PEM]" in res_256k
    assert elapsed_256k < 0.35, f"256 KiB valid single-line PEM took {elapsed_256k:.3f}s"


# ---------------------------------------------------------------------------
# Invariant 4: StreamingRedactor (SEC-AGYV5-001, 002, 004, 005, 006, 007;
#              SEC-SBOXV5-008, 009; SEC-MCPV5-002, 007, 008, 009)
# ---------------------------------------------------------------------------


def test_sec_agyv5_001_sboxv5_008_mcpv5_009_close_then_reopen_obfuscated_blocks() -> None:
    """Closing carried block & reopening spaced/vtab block in same chunk keeps state armed."""
    # Clean closer + vtab opener closes and reopens; ZWSP-split decoy closer stays open
    # under multi-view consensus (SEC-AGYV7-003).
    combos = (
        (
            f"{_PEM_BEGIN}\n",
            "-----END RSA PRIV\u200bATE KEY-----\n-----BEGIN\x1b[0mRSA PRIVATE KEY-----\n",
            "pem",
            "CHUNK3_REOPENED_PEM_DER_SECRET_111",
            False,
        ),
        (
            f"{_PEM_BEGIN}\n",
            f"{_PEM_END}\nprose\x0bPuTTY-User-Key-File-3: ssh-rsa\x0bPrivate-Lines: 2\n",
            "putty",
            "CHUNK3_REOPENED_VTAB_PUTTY_SECRET_222",
            True,
        ),
        (
            f"{_PUTTY_HDR}\nPrivate-Lines: 1\n",
            "Private-\u200bMAC: deadbeef\x0b\u200bPrivate-\u200bLines: 2\n",
            "putty",
            "CHUNK3_REOPENED_OBF_PUTTY_SECRET_333",
            False,
        ),
    )
    for opener1, chunk2_transition, expected_state, chunk3_secret, expect_closed in combos:
        closed, close_end, next_state = _scan_key_block_state_normalized(
            chunk2_transition, "pem" if "BEGIN" in opener1 else "putty"
        )
        assert closed is expect_closed
        if expect_closed:
            assert close_end > 0
        else:
            assert close_end == -1
        assert next_state == expected_state

        sr = StreamingRedactor(tail_chars=64, max_buffer_chars=180)
        o1 = sr.feed(opener1 + ("A" * 190) + "\n")
        o2 = sr.feed(chunk2_transition + ("B" * 190) + "\n")
        assert sr._open_block_type == expected_state
        o3 = sr.feed(f"{chunk3_secret}\n" + ("C" * 190) + "\n") + sr.flush()
        full = o1 + o2 + o3
        assert chunk3_secret not in full, (chunk2_transition, full)
        assert "BBBBBB" not in full and "CCCCCC" not in full


def test_sec_agyv5_002_sboxv5_009_mcpv5_002_no_destructive_flattening_after_obf_closer() -> None:
    """ZWSP-split closer fails closed under consensus (SEC-AGYV7-003); clean closer keeps tail."""
    obf_end = "-----END RSA PRIV\u200bATE KEY-----"
    assert _find_carried_closer_end_in_raw(f"BODY\n{obf_end}\nTAIL", "pem") == -1
    assert _find_carried_closer_end_in_raw(f"BODY\n{_PEM_END}\nTAIL", "pem") == len(
        f"BODY\n{_PEM_END}"
    )

    trailing_payloads = (
        (
            "\nAuthorization: Bearer\x1b[0mTrailingAnsiBearerSecretAAA\nsafe_ok\n",
            "TrailingAnsiBearerSecretAAA",
        ),
        (
            "\n-----BEGIN\x1b[0mRSA PRIVATE KEY-----\nTrailingAnsiPemBodyBBB\n"
            f"{_PEM_END}\nsafe_ok\n",
            "TrailingAnsiPemBodyBBB",
        ),
        (
            "prose\x0bapi_key: TrailingVtabYamlSecretCCC\x0bsafe_ok\n",
            "TrailingVtabYamlSecretCCC",
        ),
        (
            "prose\x0bPrivate-Lines: 1\x0bTrailingVtabPuttySecretDDD\x0b"
            "Private-MAC: deadbeef\nsafe_ok\n",
            "TrailingVtabPuttySecretDDD",
        ),
    )

    for tail_text, secret in trailing_payloads:
        # 1. Via feed() (chunk > max_buffer_chars / tail_chars) with clean closer
        sr_feed = StreamingRedactor(tail_chars=64, max_buffer_chars=180)
        f1 = sr_feed.feed(f"{_PEM_BEGIN}\n" + ("K" * 190) + "\n")
        f2 = sr_feed.feed(f"{_PEM_END}{tail_text}" + ("pad\n" * 30))
        f3 = sr_feed.flush()
        assert secret not in (f1 + f2 + f3), ("feed", secret, f1 + f2 + f3)
        assert "safe_ok" in (f1 + f2 + f3)

        # 2. Via flush() directly (buffered without triggering feed emission) with clean closer
        sr_flush = StreamingRedactor(tail_chars=512, max_buffer_chars=16384)
        fl1 = sr_flush.feed(f"{_PEM_BEGIN}\n" + ("K" * 16500) + "\n")
        assert sr_flush._open_block_type == "pem"
        fl2 = sr_flush.feed(f"{_PEM_END}{tail_text}")
        fl3 = sr_flush.flush()
        assert secret not in (fl1 + fl2 + fl3), ("flush", secret, fl1 + fl2 + fl3)
        assert "safe_ok" in (fl1 + fl2 + fl3)

        # 3. With ZWSP-split decoy closer, block stays closed (fail closed, secret redacted)
        sr_decoy = StreamingRedactor(tail_chars=64, max_buffer_chars=180)
        d1 = sr_decoy.feed(f"{_PEM_BEGIN}\n" + ("K" * 190) + "\n")
        d2 = sr_decoy.feed(f"{obf_end}{tail_text}" + ("pad\n" * 30))
        d3 = sr_decoy.flush()
        assert secret not in (d1 + d2 + d3)


def test_sec_agyv5_004_forced_cut_inside_yaml_block_header_inline_comment() -> None:
    """SEC-AGYV5-004: Forced cut inside YAML header # comment latches _in_unclosed_line."""
    # Case A: key_indent >= 1 with spaces inside comment
    sr_a = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    c1_a = sr_a.feed("  api_key: |2- # " + ("comment " * 45))
    assert sr_a._yaml_block_indent == 2
    assert sr_a._in_unclosed_line is True
    c2_a = sr_a.feed("rest of comment\n    IndentedYamlSecretAAA\n  safe: 1\n") + sr_a.flush()
    assert "IndentedYamlSecretAAA" not in (c1_a + c2_a)
    assert "safe: 1" in (c1_a + c2_a)

    # Case B: key_indent == 0 with no spaces inside comment (cut = limit)
    sr_b = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    c1_b = sr_b.feed("api_key:|#" + ("c" * 300))
    assert sr_b._yaml_block_indent == 0
    assert sr_b._in_unclosed_line is True
    c2_b = sr_b.feed("tail\n  ZeroIndentYamlSecretBBB\nhost: ok\n") + sr_b.flush()
    assert "ZeroIndentYamlSecretBBB" not in (c1_b + c2_b)
    assert "host: ok" in (c1_b + c2_b)


def test_sec_agyv5_005_006_007_and_mcpv5_007_008_forced_cut_streaming_invariants() -> None:
    """SEC-AGYV5-005..007 & SEC-MCPV5-007..008: Forced cuts keep openers and redactions."""
    # 1. SEC-AGYV5-005 & SEC-MCPV5-008: Split/inline PEM inside unclosed JSON/Cookie/env line
    for lead_ctx in (
        '{"api_key": "' + ("x " * 140),
        "Cookie: sid=" + ("x " * 140),
        'API_KEY="' + ("x " * 140),
    ):
        sr = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
        p1 = sr.feed(lead_ctx + "-----BEGIN RSA " + "PRIVATE KEY-----\n" + ("M" * 40))
        p2 = sr.feed("JSON_WRAPPED_PEM_BODY_SECRET_111\n" + f"{_PEM_END}\nafter_ok\n")
        p3 = sr.flush()
        full = p1 + p2 + p3
        assert "JSON_WRAPPED_PEM_BODY_SECRET_111" not in full, (lead_ctx[:20], full)
        assert "after_ok" in full

    # Multi-chunk newline-free _in_unclosed_line discard carrying split ANSI-padded PEM opener
    sr_mc = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    m1 = sr_mc.feed('{"password": "' + ("z" * 300))
    assert sr_mc._in_unclosed_line is True
    m2 = sr_mc.feed("still_unclosed -----BEGIN" + ("\x1b[0m" * 180))
    m3 = sr_mc.feed("RSA PRIVATE KEY-----\nMULTICHUNK_DISCARD_PEM_SECRET_222\n")
    m4 = sr_mc.feed(f"{_PEM_END}\nclean_end\n") + sr_mc.flush()
    assert "MULTICHUNK_DISCARD_PEM_SECRET_222" not in (m1 + m2 + m3 + m4)
    assert "clean_end" in (m1 + m2 + m3 + m4)

    # 2. SEC-AGYV5-006: Forced cut right after dangling secret prefix before PEM or YAML |2-
    sr_d_pem = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    dp1 = sr_d_pem.feed((" " * 250) + "api_key: ")
    dp2 = sr_d_pem.feed(f"{_PEM_BEGIN}\nDANGLING_PREFIX_PEM_SECRET_333\n{_PEM_END}\nok1\n")
    dp3 = sr_d_pem.flush()
    assert "DANGLING_PREFIX_PEM_SECRET_333" not in (dp1 + dp2 + dp3)
    assert "ok1" in (dp1 + dp2 + dp3)

    sr_d_yaml = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    dy1 = sr_d_yaml.feed((" " * 250) + "api_key: ")
    dy2 = sr_d_yaml.feed("|2-\n" + (" " * 252) + "DANGLING_YAML12_SECRET_444\nhost: ok2\n")
    dy3 = sr_d_yaml.flush()
    assert "DANGLING_YAML12_SECRET_444" not in (dy1 + dy2 + dy3)
    assert "host: ok2" in (dy1 + dy2 + dy3)

    # Also test when api_key: |2- straddles cut inside single feed()
    sr_d_yaml2 = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
    dy2_1 = sr_d_yaml2.feed((" " * 248) + "api_key: |2-")
    dy2_2 = sr_d_yaml2.feed("\n" + (" " * 250) + "STRADDLED_YAML12_SECRET_555\nhost: ok3\n")
    dy2_3 = sr_d_yaml2.flush()
    assert "STRADDLED_YAML12_SECRET_555" not in (dy2_1 + dy2_2 + dy2_3)
    assert "host: ok3" in (dy2_1 + dy2_2 + dy2_3)

    # 3. SEC-AGYV5-007: Split short EC PEM BEGIN where END sits inside preview/tail window
    sr_ec = StreamingRedactor()  # default tail_chars=512, max_buffer_chars=16384
    ec_lead = ("word " * 3194) + "pad "  # 15,974 chars
    ec_chunk1 = (
        ec_lead + "-----BEGIN EC " + f"PRIVATE KEY-----\nSHORT_EC_PRIVATE_BODY_666\n{_EC_END}"
    )
    ec_out1 = sr_ec.feed(ec_chunk1)
    # Next chunk places cut right after SHORT_EC_PRIVATE_BODY_666\n while END stays in 512-char tail
    ec_out2 = sr_ec.feed(" " * 490)
    ec_out3 = sr_ec.flush()
    ec_total = ec_out1 + ec_out2 + ec_out3
    assert "SHORT_EC_PRIVATE_BODY_666" not in ec_total
    assert "-----BEGIN EC" not in ec_total

    # 4. SEC-MCPV5-007: Dual straddle (Secret 1 at len(prefix)-256 AND Secret 2 straddling cut)
    sr_dual = StreamingRedactor()  # default tail_chars=512, max_buffer_chars=16384
    nospace_before = ("x" * (16384 - 270)) + ";Authorization:Bearer\t"
    sec1_val = "TabBearerMinus256Secret777"
    filler_after_sec1 = ";" + ("y" * (270 - len(";Authorization:Bearer\t") - len(sec1_val) - 8))
    # Prefix up to limit (16384) ends with ";ghp_123" while self._buf starts with the token tail.
    chunk_dual = (
        nospace_before
        + sec1_val
        + filler_after_sec1
        + ";"
        + ("gh" + "p_123")
        + ("4567890abcdef1234567890abcdef" + "z" * 500)
    )
    d_out1 = sr_dual.feed(chunk_dual)
    d_out2 = sr_dual.feed("\nafter_dual_ok\n") + sr_dual.flush()
    d_total = d_out1 + d_out2
    assert "TabBearerMinus256Secret777" not in d_total
    assert "4567890abcdef" not in d_total
    assert "gh" + "p_123" not in d_total
    assert "after_dual_ok" in d_total

    # Also test space-cut dual straddle: Authorization: Bearer at -256 + space-cut Authorization:
    sr_dual_space = StreamingRedactor()
    head_pad = "w " * 7858  # 15,716 chars
    sec1_space = "Authorization: Bearer PriorSpaceCutSecret888 "
    mid_pad = "m" * 200 + " "
    chunk_dual_space = (
        head_pad
        + sec1_space
        + mid_pad
        + "Authorization: Bearer "
        + ("SpaceCutSecondSecret999 " + ("t " * 260))
    )
    ds_out1 = sr_dual_space.feed(chunk_dual_space)
    ds_out2 = sr_dual_space.feed("\nafter_space_dual_ok\n") + sr_dual_space.flush()
    ds_total = ds_out1 + ds_out2
    assert "PriorSpaceCutSecret888" not in ds_total
    assert "SpaceCutSecondSecret999" not in ds_total
    assert "after_space_dual_ok" in ds_total


# ---------------------------------------------------------------------------
# Invariant 5: SEC-MCPV5-005 (brain/*.md head read) & SEC-MCPV5-011 (to_thread)
# ---------------------------------------------------------------------------


def test_sec_mcpv5_005_brain_markdown_head_read_and_utf8_expansion_safety(
    tmp_path: Path,
) -> None:
    """SEC-MCPV5-005: >32 KiB brain/*.md and invalid UTF-8 never drop multi-line openers."""
    # Symlink and FIFO rejected by _read_regular_head_bounded
    real_f = tmp_path / "real.md"
    real_f.write_text("hello", encoding="utf-8")
    sym_f = tmp_path / "sym.md"
    sym_f.symlink_to(real_f)
    assert _read_regular_head_bounded(sym_f) is None
    fifo_f = tmp_path / "fifo.md"
    os.mkfifo(fifo_f)
    assert _read_regular_head_bounded(fifo_f) is None

    # _read_regular_tail_bounded with st_size <= max_bytes and invalid UTF-8 preserves line 1
    utf8_tail_file = tmp_path / "utf8_expand.txt"
    raw_utf8_payload = b"api_key: |\n  TailUtf8ExpandSecret111\n" + (b"\xff" * 600)
    assert len(raw_utf8_payload) < 1024
    utf8_tail_file.write_bytes(raw_utf8_payload)
    tail_read = _read_regular_tail_bounded(utf8_tail_file, max_bytes=1024, scrub_orphans=False)
    assert tail_read is not None
    assert tail_read.startswith("api_key: |\n")

    app_dir = tmp_path / "app_data"

    # 1. brain/<uuid>/*.md > 32 KiB (45 KiB) with YAML block scalar & PuTTY opener at line 1
    uuid_big = "44444444-5555-4666-8777-888888888888"
    conv_big = app_dir / "brain" / uuid_big
    conv_big.mkdir(parents=True)
    big_yaml_md = "client_secret: |\n" + ("  BigMdYamlSecretLine_" + ("Y" * 30) + "\n") * 900
    assert len(big_yaml_md) > 45_000
    (conv_big / "01_notes.md").write_text(big_yaml_md, encoding="utf-8")

    big_putty_md = (
        f"{_PUTTY_HDR}\nPrivate-Lines: 900\n" + ("BigMdPuttyBodyLine_" + ("P" * 20) + "\n") * 1000
    )
    assert len(big_putty_md) > 38_000
    (conv_big / "02_key.md").write_text(big_putty_md, encoding="utf-8")

    hydrated_big = _hydrate_conversation_turns(
        uuid_big,
        max_turns=5,
        app_data_dirs=(app_dir,),
        fallback_preview="",
        spooled_output="",
    )
    assert "BigMdYamlSecretLine_" not in hydrated_big
    assert "BigMdPuttyBodyLine_" not in hydrated_big

    # 2. brain/<uuid>/*.md <= 32 KiB (22 KiB) with invalid UTF-8 bytes expanding > 32 KiB
    uuid_utf8 = "55555555-6666-4777-8888-999999999999"
    conv_utf8 = app_dir / "brain" / uuid_utf8
    conv_utf8.mkdir(parents=True)
    raw_md = b"password: |\n" + (b"  Utf8MdYamlSecretLine_ZZZZZZZZ\n" * 400) + (b"\xff" * 8000)
    assert len(raw_md) < 32_768
    assert len(raw_md.decode("utf-8", errors="replace").encode("utf-8")) > 32_768
    (conv_utf8 / "artifact.md").write_bytes(raw_md)

    hydrated_utf8 = _hydrate_conversation_turns(
        uuid_utf8,
        max_turns=5,
        app_data_dirs=(app_dir,),
        fallback_preview="",
        spooled_output="",
    )
    assert "Utf8MdYamlSecretLine_" not in hydrated_utf8


@pytest.mark.asyncio
async def test_sec_mcpv5_011_async_thread_offloading_across_redactor_server_and_daemon(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-MCPV5-011: >4 KiB redaction, hydration, and spool reads run on worker threads."""
    main_tid = threading.get_ident()

    # 1. redact_unclosed_secrets_async offloads > 4096 chars and runs inline <= 4096 chars
    small_out = await redact_unclosed_secrets_async("api_key: SmallSecret123")
    assert "SmallSecret123" not in small_out

    observed_tids: list[int] = []
    orig_redact = redact_unclosed_secrets

    def _recording_redact(text: str) -> str:
        if len(text) > 4096:
            observed_tids.append(threading.get_ident())
        return orig_redact(text)

    monkeypatch.setattr("mcp_agy_link.security.redactor.redact_unclosed_secrets", _recording_redact)
    large_payload = ("clean line\n" * 500) + "api_key: OffloadedLargeSecret999\n"
    assert len(large_payload) > 4096
    large_out = await redact_unclosed_secrets_async(large_payload)
    assert "OffloadedLargeSecret999" not in large_out
    assert observed_tids and all(tid != main_tid for tid in observed_tids)
    monkeypatch.setattr("mcp_agy_link.security.redactor.redact_unclosed_secrets", orig_redact)

    # 2. RunnerDaemon._run_job_task & get_job_payload_async / handle_rpc("get_job") offload > 4 KiB
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    conv_uuid = "66666666-7777-4888-8999-aaaaaaaaaaaa"
    cli_home = cfg.home_dir / ".gemini" / "antigravity-cli"
    _seed_summary_db(cli_home / "conversation_summaries.db", conv_uuid, cfg.default_dir)

    sdb = StateDB(cfg.state_db_path)
    daemon = RunnerDaemon(cfg, state_db=sdb, socket_path=tmp_path / "v5.sock", skip_uid_check=True)
    try:
        job_id = "job-v5-async-offload"
        sdb.create_job(
            JobRecord(
                job_id=job_id,
                conversation_uuid=conv_uuid,
                title="Async Offload",
                pathway="low",
                status=JobStatus.RUNNING,
                caller_client_id="client-v5",
                caller_token_family="grant:fam-v5",
            )
        )
        append_spool_event(
            cfg.state_dir,
            job_id,
            {
                "type": "chunk",
                "text": ("spool prose line\n" * 400) + "API_KEY=SpoolOffloadSecret888\n",
            },
        )

        spool_tids: list[int] = []
        orig_spool_helper = RunnerDaemon._read_and_redact_spool

        def _spy_spool_helper(state_dir: Path, jid: str) -> str:
            spool_tids.append(threading.get_ident())
            return orig_spool_helper(state_dir, jid)

        monkeypatch.setattr(RunnerDaemon, "_read_and_redact_spool", staticmethod(_spy_spool_helper))
        rpc_resp = await daemon.handle_rpc(
            {
                "action": "get_job",
                "job_id": job_id,
                "caller_client_id": "client-v5",
                "caller_token_family": "grant:fam-v5",
                "caller_scopes": [READ_SCOPE],
            }
        )
        assert rpc_resp["ok"] is True
        assert "SpoolOffloadSecret888" not in rpc_resp["response_text"]
        assert spool_tids and all(tid != main_tid for tid in spool_tids)

        # Also verify _run_job_task with > 4 KiB chunk & response offloads cleanly
        job_run_id = "job-v5-run-task"
        sdb.create_job(
            JobRecord(
                job_id=job_run_id,
                conversation_uuid=conv_uuid,
                title="Run Task",
                pathway="low",
                status=JobStatus.QUEUED,
                caller_client_id="client-v5",
                caller_token_family="grant:fam-v5",
            )
        )

        async def _fake_turn(*_a: Any, **kw: Any) -> AcpTurnResult:
            on_chunk = kw["on_chunk"]
            await on_chunk(("stream line\n" * 450) + "SECRET_KEY=StreamChunkSecret777\n")
            return AcpTurnResult(
                job_id=job_run_id,
                status=JobStatus.COMPLETED,
                conversation_uuid=conv_uuid,
                title="Done",
                response_text=("final line\n" * 450) + "SECRET_KEY=FinalRespSecret666\n",
                error_message=None,
            )

        monkeypatch.setattr("mcp_agy_link.runner.daemon.run_acp_turn", _fake_turn)
        monkeypatch.setattr(daemon, "_spawn_quarantine", lambda *_a, **_k: None)
        daemon._cancel_events[job_run_id] = asyncio.Event()
        daemon._done_events[job_run_id] = asyncio.Event()
        await daemon._run_job_task(
            job_id=job_run_id,
            workspace_root=cfg.default_dir,
            message="hi",
            pathway="low",
            conversation_uuid=conv_uuid,
            existing_title="Run Task",
            project=None,
            enable_browser=False,
            slash_command=None,
        )
        cached_resp = await daemon.get_job_payload_async(
            job_run_id,
            caller_client_id="client-v5",
            caller_token_family="grant:fam-v5",
        )
        assert "FinalRespSecret666" not in cached_resp["response_text"]

        # 3. server.py offloads _hydrate_conversation_turns & >4 KiB format_tts_reply via to_thread
        logs_dir = cli_home / "brain" / conv_uuid / ".system_generated" / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        (logs_dir / "transcript.jsonl").write_text(
            json.dumps(
                {
                    "role": "assistant",
                    "text": ("hydrated prose\n" * 400) + "api_key: HydratedOffloadSecret555\n",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        hydrate_tids: list[int] = []
        tts_tids: list[int] = []
        orig_hydrate = _hydrate_conversation_turns
        orig_tts = format_tts_reply

        def _spy_hydrate(*a: Any, **kw: Any) -> str:
            hydrate_tids.append(threading.get_ident())
            return orig_hydrate(*a, **kw)

        def _spy_tts(*a: Any, **kw: Any) -> str:
            body = kw.get("untrusted_body")
            if isinstance(body, str) and len(body) > 4096:
                tts_tids.append(threading.get_ident())
            return orig_tts(*a, **kw)

        monkeypatch.setattr(
            "mcp_agy_link.mcp_server.server._hydrate_conversation_turns", _spy_hydrate
        )
        monkeypatch.setattr("mcp_agy_link.mcp_server.server.format_tts_reply", _spy_tts)

        auth_ctx = ClientAuthContext(
            client_id="client-v5",
            token_family="grant:fam-v5",
            scopes=frozenset({READ_SCOPE}),
        )
        mcp_srv = create_mcp_server(
            cfg,
            runner_client=RunnerClient(tmp_path / "unused.sock"),
            state_db=sdb,
            default_auth_ctx=auth_ctx,
        )
        async with create_connected_server_and_client_session(mcp_srv) as client_sess:
            res = await client_sess.call_tool(
                "get_conversation",
                {"conversation_id": conv_uuid, "max_turns": 3, "wait_seconds": 0},
            )
            rendered = "\n".join(c.text for c in res.content if isinstance(c, types.TextContent))
            assert "HydratedOffloadSecret555" not in rendered
            assert hydrate_tids and all(tid != main_tid for tid in hydrate_tids)
            assert tts_tids and all(tid != main_tid for tid in tts_tids)

        # 4. Additional branch coverage for get_job_payload_async (denied, small spool, >1MiB cap)
        denied_resp = await daemon.get_job_payload_async(
            job_id,
            caller_client_id="wrong-client",
            caller_token_family="grant:fam-v5",
        )
        assert denied_resp["ok"] is False

        small_job_id = "job-v5-small-spool"
        sdb.create_job(
            JobRecord(
                job_id=small_job_id,
                conversation_uuid=conv_uuid,
                title="Small Spool",
                pathway="low",
                status=JobStatus.RUNNING,
                caller_client_id="client-v5",
                caller_token_family="grant:fam-v5",
            )
        )
        append_spool_event(
            cfg.state_dir,
            small_job_id,
            {"type": "chunk", "text": "api_key: SmallSpoolSecret123\n"},
        )
        small_resp = await daemon.get_job_payload_async(
            small_job_id,
            caller_client_id="client-v5",
            caller_token_family="grant:fam-v5",
        )
        assert small_resp["ok"] is True
        assert "SmallSpoolSecret123" not in small_resp["response_text"]

        daemon._record_job_output(small_job_id, "x" * 1_060_000)
        capped_resp = await daemon.get_job_payload_async(
            small_job_id,
            caller_client_id="client-v5",
            caller_token_family="grant:fam-v5",
        )
        assert len(capped_resp["response_text"]) == 1_048_576 + 4096
    finally:
        sdb.close()


def test_v5_streaming_edge_branches(tmp_path: Path) -> None:
    """Exercise 2x buffer cap, obfuscated dangling prefixes, and flush discard branches."""
    assert _read_regular_head_bounded(tmp_path / "does_not_exist.md") is None

    # 1. Opener starting at offset 0 exceeding 2 * max_buffer_chars (PEM and YAML)
    sr_zero_pem = StreamingRedactor(tail_chars=64, max_buffer_chars=160)
    assert sr_zero_pem.feed("-----BEGIN" + ("\x1b[0m" * 50)) == ""
    out_zpem = sr_zero_pem.feed(("\x1b[0m" * 50) + "RSA PRIVATE KEY-----" + ("B" * 80))
    assert "[REDACTED_ORPHAN_PEM]" in out_zpem
    assert sr_zero_pem._open_block_type == "pem"
    assert "BBBBBB" not in sr_zero_pem.flush()

    # Partial unclosed opener at offset 0 exceeding 2 * max_buffer_chars
    sr_zero_part = StreamingRedactor(tail_chars=64, max_buffer_chars=160)
    out_zpart = sr_zero_part.feed("-----BEGIN" + ("\x1b[0m" * 110))
    assert out_zpart == "[REDACTED_ORPHAN_PEM]"
    assert sr_zero_part._open_block_type == "pem"
    assert sr_zero_part.flush() == ""

    # YAML header at offset 0 exceeding 2 * max_buffer_chars before block indicator
    sr_zero_yaml = StreamingRedactor(tail_chars=64, max_buffer_chars=160)
    out_zy1 = sr_zero_yaml.feed((" " * 330) + "api_key: |2-")
    out_zy2 = sr_zero_yaml.feed("\n" + (" " * 332) + "DeepIndentYamlSecret123\nok: 1\n")
    out_zy3 = sr_zero_yaml.flush()
    assert "DeepIndentYamlSecret123" not in (out_zy1 + out_zy2 + out_zy3)

    # 2. Obfuscated dangling secret prefixes (stripped-only & spaced-only) + YAML # comment carry
    sr_obf_d1 = StreamingRedactor(tail_chars=64, max_buffer_chars=160)
    od1 = sr_obf_d1.feed((" " * 165) + "api_\u200bkey:")
    od2 = sr_obf_d1.feed(" |2- # " + ("c" * 200))
    od3 = sr_obf_d1.feed("\n" + (" " * 167) + "ObfDanglingYamlSecret456\n") + sr_obf_d1.flush()
    assert "ObfDanglingYamlSecret456" not in (od1 + od2 + od3)

    sr_obf_d2 = StreamingRedactor(tail_chars=64, max_buffer_chars=160)
    od2_1 = sr_obf_d2.feed(("w " * 85) + "Authorization:\x1b[0mBearer")
    od2_2 = sr_obf_d2.feed(" ObfSpacedDanglingSecret789")
    od2_3 = sr_obf_d2.flush()  # flush while _in_unclosed_line has no newline!
    assert "ObfSpacedDanglingSecret789" not in (od2_1 + od2_2 + od2_3)

    # 3. Flush while _in_unclosed_line DOES have a newline + inline PEM opener in skipped!
    sr_fl_inline = StreamingRedactor(tail_chars=64, max_buffer_chars=160)
    fi1 = sr_fl_inline.feed('{"api_key": "' + ("x" * 200))
    sr_fl_inline._buf += f"tail {_PEM_BEGIN}\nFLUSH_SKIPPED_PEM_SECRET_999\n"
    fi2 = sr_fl_inline.flush()
    assert "FLUSH_SKIPPED_PEM_SECRET_999" not in (fi1 + fi2)

    # 4. Inline close + reopen inside discarded unclosed line
    sr_cr = StreamingRedactor(tail_chars=64, max_buffer_chars=160)
    _ = sr_cr.feed('{"api_key": "' + ("x" * 200))
    _ = sr_cr.feed(f"{_PEM_BEGIN} inline ")
    assert sr_cr._open_block_type == "pem"
    cr_out = sr_cr.feed(f"{_PEM_END} {_PUTTY_HDR}\nPUTTY_AFTER_INLINE_CLOSE_SECRET\n")
    cr_fl = sr_cr.flush()
    assert "PUTTY_AFTER_INLINE_CLOSE_SECRET" not in (cr_out + cr_fl)
