"""Round 4C (verify-3) security regression tests for SEC-MCPV3-001 through SEC-MCPV3-009."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import sqlite3
import time
from collections.abc import MutableMapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import mcp.types as types
import pytest
from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import AnyUrl

import mcp_agy_link.mcp_server.http_app as http_mod
from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.formatting import format_tts_reply
from mcp_agy_link.mcp_server.http_app import (
    _AuthFailThrottle,
    _MCPProtectedEndpoint,
    _sid_prefix,
)
from mcp_agy_link.mcp_server.server import (
    _hydrate_conversation_turns,
    _read_regular_tail_bounded,
    _scrub_orphan_pem,
    create_mcp_server,
)
from mcp_agy_link.mcp_server.yolo_gate import READ_SCOPE, YOLO_SCOPE
from mcp_agy_link.models import ClientAuthContext, ConversationRef, JobRecord, JobStatus
from mcp_agy_link.oauth.endpoints import (
    AgyAuthorizationCode,
    AgyOAuthProvider,
    SlidingWindowRateLimiter,
    mint_access_token,
    verify_access_token_tag,
)
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.runner.daemon import RunnerDaemon
from mcp_agy_link.runner.spool import append_spool_event
from mcp_agy_link.security.redactor import StreamingRedactor, redact, scrub_orphan_pem
from mcp_agy_link.store.state_db import StateDB, hash_token


def _make_cfg(tmp_path: Path, *, allow_yolo: bool = True) -> AppConfig:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        default_dir=ws,
        state_dir=tmp_path / "state",
        state_db_path=tmp_path / "state" / "state.db",
        cache_dir=tmp_path / "cache" / "mcp-agy-link" / "acp-logs",
        allow_yolo=allow_yolo,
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


def _extract_text(res: types.CallToolResult) -> str:
    return "\n".join(c.text for c in res.content if isinstance(c, types.TextContent))


@pytest.mark.asyncio
async def test_sec_mcpv3_001_auth_fail_throttle_deque_cap_bounded_evict_and_lockout_expiry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-MCPV3-001: Cap per-IP deque to limit, bound 4096-bucket scan to 64, expire lockout."""
    fake_now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: fake_now[0])

    # 1. Direct record_failure caps deque length strictly to limit
    th = _AuthFailThrottle(max_keys=128)
    for _ in range(250):
        th.record_failure("203.0.113.9", limit=5, window_seconds=60.0)
    assert len(th._buckets["203.0.113.9"]) == 5

    # 2. At saturation (> _EVICT_SCAN_LIMIT=64 buckets), record_failure scans at most 64 buckets
    th_sat = _AuthFailThrottle(max_keys=80)
    for idx in range(80):
        ip = f"198.51.100.{idx}"
        for _ in range(3):
            th_sat.record_failure(ip, limit=3, window_seconds=60.0)
    assert len(th_sat._buckets) == 80
    # Place a non-throttled entry beyond _EVICT_SCAN_LIMIT (index 75): bounded scan stops at 64
    # and falls back to O(1) popitem(last=False) without scanning all 80 buckets.
    th_sat._buckets["198.51.100.75"].pop()
    th_sat.record_failure("192.0.2.250", limit=3, window_seconds=60.0)
    assert len(th_sat._buckets) == 80
    assert "198.51.100.0" not in th_sat._buckets
    assert "198.51.100.75" in th_sat._buckets

    # 3. Endpoint stops calling record_failure once already_fail_throttled=True so lockout expires
    monkeypatch.setattr(http_mod, "_MAX_AUTH_FAIL_PER_MINUTE", 3)
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        provider = AgyOAuthProvider(
            cfg,
            sdb,
            public_issuer="https://agylink.hackedyour.info",
        )
        ep = _MCPProtectedEndpoint(
            provider,
            lambda: SimpleNamespace(max_sessions=16, _server_instances={}),  # type: ignore[arg-type, return-value]
        )

        async def _head(bearer: str | None) -> int:
            sent: list[dict[str, Any]] = []
            hdrs = [(b"authorization", f"Bearer {bearer}".encode())] if bearer else []
            await ep(
                {
                    "type": "http",
                    "method": "HEAD",
                    "path": "/mcp",
                    "client": ("203.0.113.77", 443),
                    "headers": hdrs,
                },
                lambda: asyncio.sleep(0, result={"type": "http.request", "body": b""}),
                lambda m: asyncio.sleep(0, result=sent.append(m)),  # type: ignore[arg-type, func-returns-value]
            )
            return int(sent[0]["status"])

        # 3 initial failures at t=1000.0 trigger throttle
        for i in range(3):
            assert await _head(f"bad-init-{i}") == 401
        assert len(ep._auth_fail_throttle._buckets["203.0.113.77"]) == 3

        # Cached-bad and uncached invalid hits at t=1030.0 and t=1050.0 return 429 WITHOUT
        # extending deque timestamps or growing deque past 3!
        fake_now[0] = 1030.0
        for _ in range(20):
            assert await _head("bad-init-0") == 429
            assert await _head(mint_access_token(sdb.hmac_key)) == 429
        fake_now[0] = 1050.0
        assert await _head("bad-uncached-late") == 429
        assert len(ep._auth_fail_throttle._buckets["203.0.113.77"]) == 3

        # At t=1060.5 (60.5s after the original 3 failures), lockout has cleanly expired -> 401!
        fake_now[0] = 1060.5
        assert await _head(None) == 401
    finally:
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv3_002_and_003_putty_inline_mac_obfuscated_orphan_and_post_mac_orphan(
    tmp_path: Path,
) -> None:
    """SEC-MCPV3-002 & 003: Line-anchored Private-MAC:, Cf/ANSI orphan markers, post-MAC orphan."""
    # 1. SEC-MCPV3-002a: Inline 'Private-MAC:' in Comment or mid-body cannot terminate redaction
    inline_comment_putty = (
        "PuTTY-User-Key-File-2: ssh-rsa\n"
        "Comment: Private-MAC: inline-decoy-note\n"
        "Private-Lines: 2\n"
        "PUTTY_INLINE_COMMENT_SECRET_LINE_1\n"
        "PUTTY_INLINE_COMMENT_SECRET_LINE_2\n"
    )
    inline_mid_body_putty = (
        "Private-Lines: 2\nprefix Private-MAC: mid-line-decoy\nPUTTY_MID_BODY_SECRET_LINE_2\n"
    )
    for payload, leaked_marker in (
        (inline_comment_putty, "PUTTY_INLINE_COMMENT_SECRET_LINE_1"),
        (inline_mid_body_putty, "PUTTY_MID_BODY_SECRET_LINE_2"),
    ):
        assert leaked_marker not in _scrub_orphan_pem(payload)
        assert leaked_marker not in redact(payload)
        rendered = format_tts_reply(
            "Summary.",
            ConversationRef(uuid="11111111-2222-4333-8444-555555555555", title="T"),
            untrusted_body=payload,
        )
        assert leaked_marker not in rendered

    # 2. SEC-MCPV3-002b: ANSI/C1/Cf/filler/variation-selector-split orphan PEM & PuTTY markers
    obfuscated_orphans = [
        (
            "ORPHAN_ZWSP_KEY_BODY_111\n-----END\u200b RSA PRIVATE KEY-----",
            "ORPHAN_ZWSP_KEY_BODY_111",
        ),
        (
            "ORPHAN_ANSI_KEY_BODY_222\n-----END \x1b[31mRSA PRIVATE KEY-----",
            "ORPHAN_ANSI_KEY_BODY_222",
        ),
        (
            "ORPHAN_VS16_KEY_BODY_333\n-----END RSA\ufe0f PRIVATE KEY-----",
            "ORPHAN_VS16_KEY_BODY_333",
        ),
        (
            "ORPHAN_HANGUL_KEY_BODY_444\n-----END RSA \u3164PRIVATE KEY-----",
            "ORPHAN_HANGUL_KEY_BODY_444",
        ),
        ("Private-\u200bLines: 1\nORPHAN_PUTTY_ZWSP_555", "ORPHAN_PUTTY_ZWSP_555"),
        ("Private-\x9b31mLines: 1\nORPHAN_PUTTY_C1_666", "ORPHAN_PUTTY_C1_666"),
        ("Private-\ufe0eLines: 1\nORPHAN_PUTTY_VS15_777", "ORPHAN_PUTTY_VS15_777"),
    ]
    ref = ConversationRef(uuid="11111111-2222-4333-8444-555555555555", title="OrphanCheck")
    for raw_payload, secret_body in obfuscated_orphans:
        assert secret_body not in redact(raw_payload), repr(raw_payload)
        assert secret_body not in format_tts_reply("Lead.", ref, untrusted_body=raw_payload)

    # 3. SEC-MCPV3-003: Preceding PuTTY header+MAC (no Private-Lines:) followed by orphan tail
    post_mac_orphan = (
        "PuTTY-User-Key-File-2: ssh-rsa\n"
        "Private-MAC: 0123456789abcdef\n"
        "Private-Lines: 2\n"
        "POST_MAC_ORPHAN_PUTTY_KEY_AAA111\n"
        "POST_MAC_ORPHAN_PUTTY_KEY_BBB222"
    )
    assert "POST_MAC_ORPHAN_PUTTY_KEY_AAA111" not in scrub_orphan_pem(post_mac_orphan)
    assert "POST_MAC_ORPHAN_PUTTY_KEY_AAA111" not in _scrub_orphan_pem(post_mac_orphan)
    assert "POST_MAC_ORPHAN_PUTTY_KEY_AAA111" not in redact(post_mac_orphan)

    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=512)
    streamed = sr.feed(post_mac_orphan) + sr.flush()
    assert "POST_MAC_ORPHAN_PUTTY_KEY_AAA111" not in streamed

    # Verify end-to-end through RunnerDaemon.get_job_payload & _hydrate_conversation_turns
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    daemon = RunnerDaemon(cfg, state_db=sdb, socket_path=tmp_path / "d.sock", skip_uid_check=True)
    try:
        sdb.create_job(
            JobRecord(
                job_id="job-putty-v3",
                conversation_uuid="11111111-2222-4333-8444-555555555555",
                title="PuTTY V3",
                pathway="low",
                status=JobStatus.RUNNING,
                caller_client_id="c1",
                caller_token_family="grant:g1",
            )
        )
        append_spool_event(
            cfg.state_dir,
            "job-putty-v3",
            {
                "type": "chunk",
                "text": post_mac_orphan + "\n" + obfuscated_orphans[0][0],
            },
        )
        got = daemon.get_job_payload(
            "job-putty-v3",
            caller_client_id="c1",
            caller_token_family="grant:g1",
        )
        assert got["ok"] is True
        assert "POST_MAC_ORPHAN_PUTTY_KEY_AAA111" not in got["response_text"]
        assert "ORPHAN_ZWSP_KEY_BODY_111" not in got["response_text"]
    finally:
        sdb.close()


def test_sec_mcpv3_006_linear_time_50kib_putty_pairs_bounded_sqlite_steps_and_spool(
    tmp_path: Path,
) -> None:
    """SEC-MCPV3-006: O(N) 50 KiB repeated PuTTY pairs; bounded SQLite steps & spool reads."""
    # 1. 50 KiB+ repeated PuTTY-User-Key-File- + Private-Lines: pairs without Private-MAC:/BEGIN
    pair_a = "PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\nPAIR_KEY_MATERIAL_A\n"
    blob_a = pair_a * 900  # ~61 KiB
    assert len(blob_a) > 50 * 1024

    # 50 KiB+ repeated Private-Lines: + non-key BEGIN pairs without PuTTY headers
    pair_b = "Private-Lines: 1\nPAIR_KEY_MATERIAL_B\n-----BEGIN NOT_A_KEY\n"
    blob_b = pair_b * 950  # ~58 KiB
    assert len(blob_b) > 50 * 1024

    t0 = time.perf_counter()
    out_a = _scrub_orphan_pem(blob_a)
    out_b = _scrub_orphan_pem(blob_b)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.20
    assert "PAIR_KEY_MATERIAL_A" not in out_a
    assert "PAIR_KEY_MATERIAL_B" not in out_b

    # 2. _read_regular_tail_bounded scrub_orphans=False vs True
    sample = tmp_path / "tail_sample.txt"
    sample.write_text("ORPHAN_RAW_TAIL\n-----END RSA PRIVATE KEY-----\n", encoding="utf-8")
    assert "ORPHAN_RAW_TAIL" in (_read_regular_tail_bounded(sample, scrub_orphans=False) or "")
    assert "ORPHAN_RAW_TAIL" not in (_read_regular_tail_bounded(sample, scrub_orphans=True) or "")

    # 3. Oversized 1.5 MiB SQLite steps.payload row bounded in SQL & unclosed secret scrubbed
    app_dir = tmp_path / "app"
    conv_dir_db = app_dir / "conversations"
    conv_dir_db.mkdir(parents=True)
    conv_uuid = "22222222-3333-4444-8555-666666666666"
    db_file = conv_dir_db / f"{conv_uuid}.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, payload TEXT)")
    # Place an unclosed JSON secret right across the 64 KiB substr boundary
    boundary_payload = (
        ("safe_line\n" * 6500)  # 65,000 chars
        + '{"access_token": "'
        + ("BOUNDARY_STEP_SECRET_" * 40000)  # ~800 KiB unclosed value
        + '"'
    )
    conn.execute("INSERT INTO steps (payload) VALUES (?)", (boundary_payload,))
    conn.commit()
    conn.close()
    os.chmod(db_file, 0o600)

    t1 = time.perf_counter()
    hydrated = _hydrate_conversation_turns(
        conv_uuid,
        max_turns=3,
        app_data_dirs=(app_dir,),
        fallback_preview="",
        spooled_output="spool line\n" * 10000,
    )
    assert (time.perf_counter() - t1) < 1.0
    assert "BOUNDARY_STEP_SECRET_" not in hydrated

    # 4. Transcript > max_turns reverse-collection & oversized turn content bounding
    t_uuid = "33333333-4444-4555-8666-777777777777"
    logs_dir = app_dir / "brain" / t_uuid / ".system_generated" / "logs"
    logs_dir.mkdir(parents=True)
    jsonl_lines = [
        json.dumps({"role": "user", "text": f"turn-{idx}-" + ("P" * (70_000 if idx == 5 else 20))})
        for idx in range(6)
    ]
    (logs_dir / "transcript.jsonl").write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8")
    hydrated_t = _hydrate_conversation_turns(
        t_uuid,
        max_turns=2,
        app_data_dirs=(app_dir,),
        fallback_preview="",
        spooled_output="",
    )
    assert "turn-4-" in hydrated_t
    assert "turn-0-" not in hydrated_t

    # 5. Daemon get_job_payload bounds multi-chunk spool > 256 KiB cleanly
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    daemon = RunnerDaemon(cfg, state_db=sdb, socket_path=tmp_path / "d6.sock", skip_uid_check=True)
    try:
        sdb.create_job(
            JobRecord(
                job_id="job-big-spool",
                conversation_uuid=t_uuid,
                title="Big Spool",
                pathway="low",
                status=JobStatus.RUNNING,
                caller_client_id="c1",
                caller_token_family="grant:g1",
            )
        )
        append_spool_event(cfg.state_dir, "job-big-spool", {"type": "chunk", "text": ""})
        for idx in range(5):
            append_spool_event(
                cfg.state_dir,
                "job-big-spool",
                {"type": "chunk", "text": f"chunk-{idx}-" + ("S" * 80_000)},
            )
        payload = daemon.get_job_payload(
            "job-big-spool",
            caller_client_id="c1",
            caller_token_family="grant:g1",
        )
        assert payload["ok"] is True
        assert len(payload["response_text"]) <= 262_144
        assert "chunk-4-" in payload["response_text"]
    finally:
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv3_004_shared_nat_hmac_token_tag_and_post_read_revocation_cache_eviction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-MCPV3-004: O(1) HMAC token tag blocks NAT mcp-bearer-verify exhaustion; cache evict."""
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        # 1. Direct mint_access_token & verify_access_token_tag unit validations
        minted = mint_access_token(sdb.hmac_key)
        assert verify_access_token_tag(minted, sdb.hmac_key) is True
        assert verify_access_token_tag(minted, b"X" * 32) is False
        assert verify_access_token_tag("plain-random-token", sdb.hmac_key) is False
        assert verify_access_token_tag("agyt1.nodot", sdb.hmac_key) is False
        assert verify_access_token_tag("agyt1.a.b.c", sdb.hmac_key) is False
        assert verify_access_token_tag("agyt1..short", sdb.hmac_key) is False
        assert verify_access_token_tag("agyt1.é." + ("a" * 22), sdb.hmac_key) is False
        tampered = minted[:-1] + ("A" if minted[-1] != "A" else "B")
        assert verify_access_token_tag(tampered, sdb.hmac_key) is False

        # 2. Mint real OAuth tokens via AgyOAuthProvider (initial + refreshed + evicted)
        provider = AgyOAuthProvider(
            cfg,
            sdb,
            public_issuer="https://agylink.hackedyour.info",
        )
        client = OAuthClientInformationFull(
            client_id="nat-legit-client",
            client_name="NAT Legit",
            redirect_uris=[AnyUrl("https://gemini.google.com/oauth/cb")],
            token_endpoint_auth_method="none",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            scope=f"{READ_SCOPE} {YOLO_SCOPE}",
        )
        await provider.register_client(client)

        async def _mint_pair() -> tuple[str, str]:
            raw_code = provider.issue_authorization_code(
                client_id="nat-legit-client",
                raw_redirect_uri="https://gemini.google.com/oauth/cb",
                code_challenge="a" * 43,
                scopes=[READ_SCOPE],
                resource_aud="https://agylink.hackedyour.info/mcp",
            )
            ac = await provider.load_authorization_code(client, raw_code)
            assert ac is not None and isinstance(ac, AgyAuthorizationCode)
            tok = await provider.exchange_authorization_code(client, ac)
            assert tok.refresh_token is not None
            return tok.access_token, tok.refresh_token

        fresh_access, fresh_rt = await _mint_pair()
        evicted_access, _ = await _mint_pair()
        rt_loaded = await provider.load_refresh_token(client, fresh_rt)
        assert rt_loaded is not None
        refreshed_tok = await provider.exchange_refresh_token(client, rt_loaded, [READ_SCOPE])
        refreshed_access = refreshed_tok.access_token

        assert provider.has_valid_access_token_tag(fresh_access) is True
        assert provider.has_valid_access_token_tag(refreshed_access) is True
        assert provider.has_valid_access_token_tag(evicted_access) is True

        # Count actual StateDB load_access_token queries during a shared-NAT flood
        monkeypatch.setattr(http_mod, "_MAX_AUTH_FAIL_PER_MINUTE", 3)
        monkeypatch.setattr(http_mod, "_MAX_BEARER_VERIFY_PER_MINUTE", 5)
        db_loads = {"count": 0}
        orig_load = provider.load_access_token

        async def _counted_load(tok: str) -> AccessToken | None:
            db_loads["count"] += 1
            return await orig_load(tok)

        monkeypatch.setattr(provider, "load_access_token", _counted_load)
        mgr_instances: dict[str, Any] = {"sid-post": SimpleNamespace(_requests_in_flight=0)}
        mgr = SimpleNamespace(
            max_sessions=16,
            _server_instances=mgr_instances,
            handle_request=lambda *_a, **_kw: asyncio.sleep(0),
            _discard_session=lambda sid, _t: asyncio.sleep(0, result=mgr_instances.pop(sid, None)),
        )
        ep = _MCPProtectedEndpoint(provider, lambda: mgr)  # type: ignore[arg-type, return-value]

        # Seed evicted_access once, then evict it from _verified_token_digests
        async def _head(ip: str, bearer: str | None) -> int:
            sent: list[dict[str, Any]] = []
            hdrs = [(b"authorization", f"Bearer {bearer}".encode())] if bearer else []
            await ep(
                {
                    "type": "http",
                    "method": "HEAD",
                    "path": "/mcp",
                    "client": (ip, 443),
                    "headers": hdrs,
                },
                lambda: asyncio.sleep(0, result={"type": "http.request", "body": b""}),
                lambda m: asyncio.sleep(0, result=sent.append(m)),  # type: ignore[arg-type, func-returns-value]
            )
            return int(sent[0]["status"])

        nat_ip = "198.51.100.88"
        assert await _head(nat_ip, evicted_access) == 200
        ep._verified_token_digests.clear()

        # NAT neighbor triggers already_fail_throttled (3 headerless requests), then floods 50
        # distinct random syntactically valid invalid Bearer tokens (>> _MAX_BEARER_VERIFY=5).
        for _ in range(3):
            assert await _head(nat_ip, None) == 401
        loads_before_flood = db_loads["count"]
        for idx in range(50):
            assert await _head(nat_ip, f"random-syntactically-valid-tok-{idx:04d}") == 429
        # Zero DB lookups and zero mcp-bearer-verify consumption during random-token flood!
        assert db_loads["count"] == loads_before_flood

        # Brand-new, refreshed, and LRU-evicted valid tokens on the SAME NAT all succeed with 200!
        assert await _head(nat_ip, fresh_access) == 200
        assert await _head(nat_ip, refreshed_access) == 200
        assert await _head(nat_ip, evicted_access) == 200

        # 3. Revoking a verified token mid-POST body read evicts _verified_token_digests
        rev_digest = hashlib.sha256(fresh_access.encode("utf-8")).hexdigest()
        assert rev_digest in ep._verified_token_digests

        async def _recv_revoking() -> dict[str, Any]:
            sdb.revoke_oauth_token_digest(
                hash_token(fresh_access, key=sdb.hmac_key),
                expected_client_id="nat-legit-client",
            )
            return {
                "type": "http.request",
                "body": b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
                "more_body": False,
            }

        sent_post: list[dict[str, Any]] = []
        await ep(
            {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "client": ("198.51.100.99", 443),
                "headers": [(b"authorization", f"Bearer {fresh_access}".encode())],
            },
            _recv_revoking,
            lambda m: asyncio.sleep(0, result=sent_post.append(m)),  # type: ignore[arg-type, func-returns-value]
        )
        assert sent_post[0]["status"] == 401
        assert rev_digest not in ep._verified_token_digests
        assert rev_digest in ep._bad_token_cache

        # 4. Revoking a verified token mid-SSE stream also evicts _verified_token_digests
        monkeypatch.setattr(http_mod, "_SSE_INITIAL_RECHECK_SECONDS", 0.01)
        monkeypatch.setattr(http_mod, "_SSE_TOKEN_RECHECK_SECONDS", 0.01)
        sse_digest = hashlib.sha256(refreshed_access.encode("utf-8")).hexdigest()
        assert sse_digest in ep._verified_token_digests
        sdb.revoke_oauth_token_digest(
            hash_token(refreshed_access, key=sdb.hmac_key),
            expected_client_id="nat-legit-client",
        )
        sent_sse: list[dict[str, Any]] = []

        async def _send_sse(m: MutableMapping[str, Any]) -> None:
            sent_sse.append(dict(m))

        await ep._run_with_sse_auth_monitor(
            scope={"type": "http", "method": "GET", "path": "/mcp", "headers": []},
            receive=lambda: asyncio.sleep(0, result={"type": "http.request", "body": b""}),
            send=_send_sse,
            authed_app=lambda *_a: asyncio.sleep(1.0),
            authed_scope={"type": "http"},
            monitored_receive=lambda: asyncio.sleep(
                0, result={"type": "http.request", "body": b""}
            ),
            send_pinning_sid=_send_sse,
            manager=mgr,  # type: ignore[arg-type]
            req_sid="sid-post",
            token_str=refreshed_access,
            client_id="nat-legit-client",
            req_scopes=frozenset({READ_SCOPE}),
            token_family="grant:any",
        )
        assert sent_sse[0]["status"] == 401
        assert sse_digest not in ep._verified_token_digests
        assert sse_digest in ep._bad_token_cache
    finally:
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv3_005_constant_mcp_init_bucket_and_outer_rate_limiter_cap(
    tmp_path: Path,
) -> None:
    """SEC-MCPV3-005: Constant 'mcp-init' outer bucket + bounded outer _buckets map."""
    # 1. SlidingWindowRateLimiter prunes expired outer buckets & caps active outer buckets by LRU
    rl = SlidingWindowRateLimiter(max_keys=4, max_buckets=3)
    assert rl.allow("exp-b1", "1.1.1.1", limit=2, window_seconds=0.01) is True
    assert rl.allow("exp-b2", "1.1.1.1", limit=2, window_seconds=0.01) is True
    await asyncio.sleep(0.02)
    assert rl.allow("live-b1", "1.1.1.1", limit=2, window_seconds=60.0) is True
    # Adding live-b2 triggers _evict_outer_buckets -> prunes exp-b1 & exp-b2 while keeping live-b1!
    assert rl.allow("live-b2", "1.1.1.1", limit=2, window_seconds=60.0) is True
    assert "exp-b1" not in rl._buckets and "exp-b2" not in rl._buckets
    assert "live-b1" in rl._buckets and "live-b2" in rl._buckets

    # Touch live-b1 so live-b2 becomes LRU, fill to 3, then add live-b4 -> evicts live-b2
    assert rl.allow("live-b3", "1.1.1.1", limit=2, window_seconds=60.0) is True
    assert rl.allow("live-b1", "1.1.1.1", limit=2, window_seconds=60.0) is True
    assert rl.allow("live-b4", "1.1.1.1", limit=2, window_seconds=60.0) is True
    assert len(rl._buckets) == 3
    assert "live-b2" not in rl._buckets
    assert "live-b1" in rl._buckets

    # Also exercise > _EVICT_SCAN_LIMIT (64) outer/inner scan bounds
    rl_big = SlidingWindowRateLimiter(max_keys=70, max_buckets=70)
    for b_idx in range(70):
        rl_big.allow(f"b-{b_idx}", "1.1.1.1", limit=5, window_seconds=60.0)
    for k_idx in range(70):
        rl_big.allow("b-0", f"10.0.0.{k_idx}", limit=5, window_seconds=60.0)
    assert rl_big.allow("b-71", "1.1.1.1", limit=5, window_seconds=60.0) is True
    assert len(rl_big._buckets) == 70

    # 2. _MCPProtectedEndpoint uses constant 'mcp-init' bucket across arbitrary grant churn
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        limiter = SlidingWindowRateLimiter(max_keys=16, max_buckets=8)
        mgr = SimpleNamespace(
            max_sessions=64,
            _server_instances={},
            handle_request=lambda *_a, **_kw: asyncio.sleep(0),
        )
        ep = _MCPProtectedEndpoint(
            SimpleNamespace(
                public_issuer="https://agylink.hackedyour.info",
                state_db=sdb,
                load_access_token=lambda t: asyncio.sleep(
                    0, result=AccessToken(token=t, client_id=f"c-{t}", scopes=[READ_SCOPE])
                ),
            ),  # type: ignore[arg-type]
            lambda: mgr,  # type: ignore[arg-type, return-value]
            rate_limiter=limiter,
        )
        init_body = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        for idx in range(40):
            await ep(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/mcp",
                    "headers": [(b"authorization", f"Bearer tok-grant-{idx}".encode())],
                },
                lambda: asyncio.sleep(
                    0, result={"type": "http.request", "body": init_body, "more_body": False}
                ),
                lambda _m: asyncio.sleep(0),
            )
        assert list(limiter._buckets.keys()) == ["mcp-init"]
        assert len(limiter._buckets["mcp-init"]) <= 16
    finally:
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv3_007_escaped_sid_prefix_quoted_sid_and_quoted_tool_logs(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """SEC-MCPV3-007: _sid_prefix strips C1/CSI/Cf, logs sid=%r & path=%r, server logs tool=%r."""
    # 1. Direct _sid_prefix sanitization on RFC 9110 obs-text C1 NEL (0x85) & 8-bit CSI (0x9B)
    assert _sid_prefix("") == "-"
    assert _sid_prefix("\x85\x9b31m\u200b") == "-"
    assert _sid_prefix("ab\x85\x9b31mcd x=1_extra") == "abcd x=1"

    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        caplog.set_level(logging.INFO)
        ep = _MCPProtectedEndpoint(
            SimpleNamespace(
                public_issuer="https://agylink.hackedyour.info",
                state_db=sdb,
                load_access_token=lambda _t: asyncio.sleep(0, result=None),
            ),  # type: ignore[arg-type]
            lambda: SimpleNamespace(max_sessions=16, _server_instances={}),  # type: ignore[arg-type, return-value]
        )
        # Raw latin-1 header bytes containing 0x85 (C1 NEL) and 0x9b (8-bit CSI)
        hostile_sid = "s1\x85\x9b31m x=1".encode("latin-1")
        await ep(
            {
                "type": "http",
                "method": "GET",
                "path": "/mcp",
                "headers": [(b"mcp-session-id", hostile_sid)],
            },
            lambda: asyncio.sleep(0, result={"type": "http.request", "body": b""}),
            lambda _m: asyncio.sleep(0),
        )
        auth_logs = [
            r.getMessage() for r in caplog.records if "mcp.http.auth_failed" in r.getMessage()
        ]
        assert auth_logs
        assert "path='/mcp' sid='s1 x=1'" in auth_logs[-1]
        assert "\x85" not in auth_logs[-1] and "\x9b" not in auth_logs[-1]

        # 2. server.py logs space/key=val tool names with quoted tool=%r
        caplog.clear()
        srv = create_mcp_server(
            cfg,
            RunnerClient(tmp_path / "none.sock"),
            state_db=sdb,
            default_auth_ctx=ClientAuthContext(client_id="c7", scopes=frozenset()),
        )
        raw_handler = srv.request_handlers[types.CallToolRequest]
        await raw_handler(
            types.CallToolRequest(
                method="tools/call",
                params=types.CallToolRequestParams(
                    name="forged tool client_id='admin'\x85\x9b31m",
                    arguments={},
                ),
            )
        )
        tool_logs = [r.getMessage() for r in caplog.records if "mcp.tool." in r.getMessage()]
        assert len(tool_logs) >= 2
        for msg in tool_logs:
            assert "\x85" not in msg and "\x9b" not in msg
            assert "tool=\"forged tool client_id='admin'\"" in msg
    finally:
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv3_008_session_discard_lock_synchronization_and_live_delete_in_flight(
    tmp_path: Path,
) -> None:
    """SEC-MCPV3-008: Centralized locked discard, guarded stale pops, live DELETE in-flight."""
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        discard_started = asyncio.Event()
        release_discard = asyncio.Event()
        fail_discard = {"raise": False}
        discard_count = {"n": 0}
        delete_started = asyncio.Event()
        release_delete = asyncio.Event()

        class _SyncMgr:
            max_sessions = 4

            def __init__(self) -> None:
                self._server_instances: dict[str, Any] = {
                    "sid-evict": SimpleNamespace(_requests_in_flight=0),
                    "sid-keep-on-err": SimpleNamespace(_requests_in_flight=0),
                    "sid-del": SimpleNamespace(_requests_in_flight=0),
                }

            async def _discard_session(self, sid: str, _t: Any) -> None:
                discard_count["n"] += 1
                discard_started.set()
                await release_discard.wait()
                if fail_discard["raise"]:
                    raise RuntimeError("simulated transport close error")
                self._server_instances.pop(sid, None)

            async def handle_request(self, scope: dict[str, Any], _r: Any, send: Any) -> None:
                if scope.get("method") == "DELETE":
                    delete_started.set()
                    await release_delete.wait()
                    self._server_instances.pop("sid-del", None)
                    await send({"type": "http.response.start", "status": 200, "headers": []})
                    await send({"type": "http.response.body", "body": b"", "more_body": False})

        mgr = _SyncMgr()
        ep = _MCPProtectedEndpoint(
            SimpleNamespace(
                public_issuer="https://agylink.hackedyour.info",
                state_db=sdb,
                load_access_token=lambda t: asyncio.sleep(
                    0,
                    result=AccessToken(
                        token=t,
                        client_id="owner" if t == "tok-owner" else "other",
                        scopes=[READ_SCOPE],
                    ),
                ),
            ),  # type: ignore[arg-type]
            lambda: mgr,  # type: ignore[arg-type, return-value]
        )
        for s_name in ("sid-evict", "sid-keep-on-err", "sid-del"):
            ep._record_session_binding(
                s_name,
                "owner",
                frozenset({READ_SCOPE}),
                "tok:owner",
                manager=mgr,  # type: ignore[arg-type]
            )
        # Override token_family to match _resolve_token_family for SimpleNamespace state_db
        owner_fam = ep._resolve_token_family(
            "tok-owner", AccessToken(token="tok-owner", client_id="owner", scopes=[READ_SCOPE])
        )
        for s_name in ("sid-evict", "sid-keep-on-err", "sid-del"):
            ep._record_session_binding(
                s_name,
                "owner",
                frozenset({READ_SCOPE}),
                owner_fam,
                manager=mgr,  # type: ignore[arg-type]
            )

        # 1. Empty or missing-transport discard returns False cleanly
        assert await ep._discard_and_cleanup_session(mgr, "") is False  # type: ignore[arg-type]
        ep._session_bindings["sid-ghost"] = ("owner", frozenset({READ_SCOPE}), owner_fam)
        assert await ep._discard_and_cleanup_session(mgr, "sid-ghost") is False  # type: ignore[arg-type]
        assert "sid-ghost" not in ep._session_bindings
        await ep._prune_stale_sid_if_dead(mgr, "")  # type: ignore[arg-type]

        # 2. Concurrent _discard_and_cleanup_session calls & stale DELETE/POST while evicting
        t_disc_1 = asyncio.create_task(ep._discard_and_cleanup_session(mgr, "sid-evict"))  # type: ignore[arg-type]
        await discard_started.wait()
        # Second concurrent discard exits immediately with False (no double _discard_session!)
        assert await ep._discard_and_cleanup_session(mgr, "sid-evict") is False  # type: ignore[arg-type]
        assert discard_count["n"] == 1

        # Cross-tenant DELETE and non-live POST while sid-evict is in _evicting_sids MUST NOT pop
        # _session_bindings["sid-evict"]!
        for method, body in (
            ("DELETE", b""),
            ("POST", b'{"jsonrpc":"2.0","id":1,"method":"ping"}'),
        ):
            sent_probe: list[dict[str, Any]] = []

            async def _recv_probe() -> dict[str, Any]:
                return {"type": "http.request", "body": body, "more_body": False}  # noqa: B023

            async def _send_probe(m: MutableMapping[str, Any]) -> None:
                sent_probe.append(dict(m))  # noqa: B023

            await ep(
                {
                    "type": "http",
                    "method": method,
                    "path": "/mcp",
                    "headers": [
                        (b"authorization", b"Bearer tok-other"),
                        (b"mcp-session-id", b"sid-evict"),
                    ],
                },
                _recv_probe,
                _send_probe,
            )
            assert sent_probe[0]["status"] in (204, 404)
            assert "sid-evict" in ep._session_bindings

        release_discard.set()
        assert await t_disc_1 is True
        assert "sid-evict" not in ep._session_bindings

        # 3. If _discard_session raises leaving sid in _server_instances, binding stays intact!
        fail_discard["raise"] = True
        with pytest.raises(RuntimeError, match="simulated transport close error"):
            await ep._discard_and_cleanup_session(mgr, "sid-keep-on-err")  # type: ignore[arg-type]
        assert "sid-keep-on-err" not in ep._evicting_sids
        assert "sid-keep-on-err" in ep._session_bindings
        fail_discard["raise"] = False

        # 4. Live DELETE tracks _in_flight_counts (blocking idle eviction) and cleans up on finish;
        #    also test live DELETE returning 204 when session is concurrently marked evicting
        ep._in_flight_counts["sid-del"] = 1  # Simulate another concurrent in-flight stream
        sent_del: list[dict[str, Any]] = []
        del_task = asyncio.create_task(
            ep(
                {
                    "type": "http",
                    "method": "DELETE",
                    "path": "/mcp",
                    "headers": [
                        (b"authorization", b"Bearer tok-owner"),
                        (b"mcp-session-id", b"sid-del"),
                    ],
                },
                lambda: asyncio.sleep(0, result={"type": "http.request", "body": b""}),
                lambda m: asyncio.sleep(0, result=sent_del.append(m)),  # type: ignore[arg-type, func-returns-value]
            )
        )
        await delete_started.wait()
        assert ep._in_flight_counts["sid-del"] == 2
        assert ep._is_session_idle(mgr, "sid-del") is False  # type: ignore[arg-type]
        release_delete.set()
        await del_task
        assert sent_del[0]["status"] == 200
        assert "sid-del" not in ep._session_bindings
        assert "sid-del" not in ep._in_flight_counts

        # Live DELETE when session enters _evicting_sids right before lock returns 204
        ep._evicting_sids.add("sid-keep-on-err")
        # Pass pre-check as live by removing from _evicting_sids, then test lock check via helper
        ep._evicting_sids.discard("sid-keep-on-err")
        orig_get_mgr = ep._get_manager

        def _mgr_marking_evicting() -> Any:
            # First call is in __call__ before lock; mark evicting right after is_live_session!
            return mgr

        ep._get_manager = _mgr_marking_evicting
        try:
            # Simulate concurrent eviction starting before DELETE acquires _admission_lock
            hold_lock = asyncio.create_task(ep._admission_lock.acquire())
            await hold_lock
            del_race_sent: list[dict[str, Any]] = []
            race_task = asyncio.create_task(
                ep(
                    {
                        "type": "http",
                        "method": "DELETE",
                        "path": "/mcp",
                        "headers": [
                            (b"authorization", b"Bearer tok-owner"),
                            (b"mcp-session-id", b"sid-keep-on-err"),
                        ],
                    },
                    lambda: asyncio.sleep(0, result={"type": "http.request", "body": b""}),
                    lambda m: asyncio.sleep(0, result=del_race_sent.append(m)),  # type: ignore[arg-type, func-returns-value]
                )
            )
            await asyncio.sleep(0.02)
            ep._evicting_sids.add("sid-keep-on-err")
            ep._admission_lock.release()
            await race_task
            assert del_race_sent[0]["status"] == 204
        finally:
            ep._evicting_sids.discard("sid-keep-on-err")
            ep._get_manager = orig_get_mgr
    finally:
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv3_009_get_conversation_uniform_response_no_cross_grant_oracle(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """SEC-MCPV3-009: Cross-grant get_conversation returns uniform idle history (isError=False)."""
    cfg = _make_cfg(tmp_path)
    app_dir = cfg.home_dir / ".gemini" / "antigravity-cli"  # type: ignore[operator]
    run_uuid = "88888888-1111-4222-8333-444444444444"
    queued_uuid = "88888888-2222-4333-8444-555555555555"
    idle_uuid = "88888888-3333-4444-8555-666666666666"
    for cid in (run_uuid, queued_uuid, idle_uuid):
        _seed_summary_db(
            app_dir / "conversation_summaries.db",
            cid,
            cfg.default_dir,
            title="Uniform Title",
            preview="Shared persisted summary line",
        )

    sdb = StateDB(cfg.state_db_path)
    sock = tmp_path / "r9.sock"
    daemon = RunnerDaemon(
        cfg,
        state_db=sdb,
        socket_path=sock,
        cli_db_path=app_dir / "conversation_summaries.db",
        app_data_dir=app_dir,
        skip_uid_check=True,
    )
    await daemon.start()
    try:
        sdb.create_job(
            JobRecord(
                job_id="job-active-run",
                conversation_uuid=run_uuid,
                title="Uniform Title",
                pathway="yolo",
                status=JobStatus.RUNNING,
                caller_client_id="shared-cimd",
                caller_token_family="grant:grant-owner",
            )
        )
        append_spool_event(
            cfg.state_dir,
            "job-active-run",
            {"type": "chunk", "text": "TOP_SECRET_ACTIVE_SPOOL_CHUNK"},
        )
        sdb.create_and_enqueue_turn(
            job=JobRecord(
                job_id="job-active-queued",
                conversation_uuid=queued_uuid,
                title="Uniform Title",
                pathway="low",
                status=JobStatus.QUEUED,
                caller_client_id="shared-cimd",
                caller_token_family="grant:grant-owner",
            ),
            turn_id="turn-active-queued",
            message="queued message",
            enable_browser=False,
            slash_command=None,
            workspace_root=str(cfg.default_dir.resolve()),
            expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        )

        # Sibling grant probe: RUNNING, QUEUED, and IDLE conversations must be indistinguishable
        caplog.set_level(logging.WARNING)
        sibling_srv = create_mcp_server(
            cfg,
            RunnerClient(sock),
            state_db=sdb,
            app_data_dir=app_dir,
            default_auth_ctx=ClientAuthContext(
                client_id="shared-cimd",
                scopes=frozenset({READ_SCOPE}),
                token_family="grant:grant-sibling",
            ),
        )
        async with create_connected_server_and_client_session(sibling_srv) as cl_sib:
            t0 = time.perf_counter()
            res_run = await cl_sib.call_tool(
                "get_conversation", {"conversation_id": run_uuid, "wait_seconds": 5}
            )
            elapsed_run = time.perf_counter() - t0
            res_queued = await cl_sib.call_tool(
                "get_conversation", {"conversation_id": queued_uuid, "wait_seconds": 5}
            )
            res_idle = await cl_sib.call_tool(
                "get_conversation", {"conversation_id": idle_uuid, "wait_seconds": 5}
            )

        # No wait_seconds timing oracle when unauthorized
        assert elapsed_run < 1.0
        for res, expected_uuid in (
            (res_run, run_uuid),
            (res_queued, queued_uuid),
            (res_idle, idle_uuid),
        ):
            assert res.isError is False
            txt = _extract_text(res)
            lead = txt.split("\n\n", maxsplit=1)[0]
            assert lead == "Retrieved up to 3 recent conversation turns."
            assert f"(UUID: {expected_uuid})" in txt
            assert "Shared persisted summary line" in txt
            assert "TOP_SECRET_ACTIVE_SPOOL_CHUNK" not in txt
            assert "currently running" not in txt
            assert "queued waiting for quota" not in txt
            assert "Access denied" not in txt

        denial_logs = [
            r.getMessage()
            for r in caplog.records
            if "mcp.tool.get_conversation_denied" in r.getMessage()
        ]
        assert len(denial_logs) == 2

        # Offline spool fallback with oversized multi-chunk spool exercises bounded tail branch
        dead_rc = RunnerClient(tmp_path / "offline9.sock", timeout_seconds=0.1)
        append_spool_event(cfg.state_dir, "job-active-run", {"type": "chunk", "text": ""})
        append_spool_event(
            cfg.state_dir,
            "job-active-run",
            {"type": "chunk", "text": "off-old-head-" + ("z " * 35_000)},
        )
        append_spool_event(
            cfg.state_dir,
            "job-active-run",
            {"type": "chunk", "text": "off-mid-chunk\n"},
        )
        append_spool_event(
            cfg.state_dir,
            "job-active-run",
            {"type": "chunk", "text": "off-latest-chunk\n"},
        )
        owner_srv = create_mcp_server(
            cfg,
            dead_rc,
            state_db=sdb,
            app_data_dir=app_dir,
            default_auth_ctx=ClientAuthContext(
                client_id="shared-cimd",
                scopes=frozenset({READ_SCOPE, YOLO_SCOPE}),
                token_family="grant:grant-owner",
            ),
        )
        async with create_connected_server_and_client_session(owner_srv) as cl_own:
            res_own_off = await cl_own.call_tool(
                "get_conversation", {"conversation_id": run_uuid, "wait_seconds": 0}
            )
            txt_own_off = _extract_text(res_own_off)
            assert res_own_off.isError is False
            assert "currently running" in txt_own_off
            assert "off-old-head-" not in txt_own_off
    finally:
        await daemon.stop()
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv3_touched_module_branch_coverage_completeness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise remaining defensive security branches in http_app.py and server.py (>=95% cov)."""
    from mcp_agy_link.agy.quota import QuotaStatus
    from mcp_agy_link.models import RunnerTelemetry

    cfg = _make_cfg(tmp_path)
    app_dir = cfg.home_dir / ".gemini" / "antigravity-cli"  # type: ignore[operator]
    desk_dir = cfg.home_dir / ".gemini" / "antigravity"  # type: ignore[operator]
    conv_uuid = "99999999-1111-4222-8333-444444444444"
    _seed_summary_db(app_dir / "conversation_summaries.db", conv_uuid, cfg.default_dir)

    # 1. server.py hydration fallback branches (missing/empty first DB -> second DB, empty quota,
    #    explicit project filter, post-elicitation allow_yolo toggle, invalid workspace stat)
    (app_dir / "conversations").mkdir(parents=True, exist_ok=True)
    empty_db = app_dir / "conversations" / f"{conv_uuid}.db"
    c1 = sqlite3.connect(empty_db)
    c1.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, payload TEXT)")
    c1.execute("INSERT INTO steps (payload) VALUES ('   ')")
    c1.commit()
    c1.close()
    os.chmod(empty_db, 0o600)

    (desk_dir / "conversations").mkdir(parents=True, exist_ok=True)
    second_db = desk_dir / "conversations" / f"{conv_uuid}.db"
    c2 = sqlite3.connect(second_db)
    c2.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, payload TEXT)")
    c2.execute("INSERT INTO steps (payload) VALUES ('desk-step-recovered')")
    c2.commit()
    c2.close()
    os.chmod(second_db, 0o600)

    hydrated = _hydrate_conversation_turns(
        conv_uuid,
        max_turns=2,
        app_data_dirs=(app_dir, desk_dir),
        fallback_preview="",
        spooled_output="",
    )
    assert "desk-step-recovered" in hydrated

    sdb = StateDB(cfg.state_db_path)
    try:

        async def _empty_quota(*_a: Any, **_kw: Any) -> QuotaStatus:
            return QuotaStatus(
                raw_mode="test",
                cached=False,
                groups=(),
                telemetry=RunnerTelemetry(active_turns=(), queued_count=0, active_job_ids=()),
            )

        monkeypatch.setattr("mcp_agy_link.mcp_server.server.get_quota_status", _empty_quota)
        srv = create_mcp_server(
            cfg,
            RunnerClient(tmp_path / "none.sock"),
            state_db=sdb,
            app_data_dir=app_dir,
            desktop_data_dir=desk_dir,
            default_auth_ctx=ClientAuthContext(
                client_id="cov-client",
                scopes=frozenset({READ_SCOPE, YOLO_SCOPE}),
                supports_elicitation=True,
            ),
        )

        # Toggle config.allow_yolo during elicitation to hit post-elicitation allow_yolo recheck
        async def _elicit_disable(
            context: Any, params: types.ElicitRequestParams
        ) -> types.ElicitResult | types.ErrorData:
            del context, params
            object.__setattr__(cfg, "allow_yolo", False)
            return types.ElicitResult(action="accept", content={"approved": True})

        async with create_connected_server_and_client_session(
            srv, elicitation_callback=_elicit_disable
        ) as cl:
            q_res = await cl.call_tool("get_quota_status", {})
            assert q_res.isError is False
            l_res = await cl.call_tool("list_conversations", {"project": "outside-of-project"})
            assert l_res.isError is False
            y_res = await cl.call_tool("send_msg_yolo", {"message": "test postcheck"})
            assert y_res.isError is True
            assert "disabled" in _extract_text(y_res).lower()
        object.__setattr__(cfg, "allow_yolo", True)

        # Invalid workspace stat precheck in send_msg_yolo
        with monkeypatch.context() as mp_stat:
            mp_stat.setattr("mcp_agy_link.mcp_server.server.pin_directory_stat", lambda _p: None)
            async with create_connected_server_and_client_session(srv) as cl2:
                y_bad_stat = await cl2.call_tool("send_msg_yolo", {"message": "bad stat"})
                assert y_bad_stat.isError is True

        # 2. http_app.py branches: _record_session_binding dead pruning & full rejection,
        #    per_grant LRU eviction & exhaustion, non-init POST without sid, chunked 413
        mgr_instances2: dict[str, Any] = {
            "sid-live-1": SimpleNamespace(_requests_in_flight=0),
            "sid-busy-1": SimpleNamespace(_requests_in_flight=1),
        }
        mgr = SimpleNamespace(
            max_sessions=16,
            _server_instances=mgr_instances2,
            handle_request=lambda *_a, **_kw: asyncio.sleep(0),
            _discard_session=lambda sid, _t: asyncio.sleep(0, result=mgr_instances2.pop(sid, None)),
        )
        ep = _MCPProtectedEndpoint(
            SimpleNamespace(
                public_issuer="https://agylink.hackedyour.info",
                state_db=sdb,
                load_access_token=lambda t: asyncio.sleep(
                    0, result=AccessToken(token=t, client_id="c-http", scopes=[READ_SCOPE])
                ),
            ),  # type: ignore[arg-type]
            lambda: mgr,  # type: ignore[arg-type, return-value]
        )

        with monkeypatch.context() as mp_cap:
            mp_cap.setattr(http_mod, "_MAX_PINNED_SESSIONS", 1)
            # manager=None evicts oldest binding; dead sid in manager is pruned; live full -> False
            assert ep._record_session_binding(
                "sid-dead-1", "c-http", frozenset({READ_SCOPE}), "g1", manager=None
            )
            assert ep._record_session_binding(
                "sid-dead-2", "c-http", frozenset({READ_SCOPE}), "g1", manager=None
            )
            assert ep._record_session_binding(
                "sid-live-1",
                "c-http",
                frozenset({READ_SCOPE}),
                "g1",
                manager=mgr,  # type: ignore[arg-type]
            )
            assert (
                ep._record_session_binding(
                    "sid-overflow",
                    "c-http",
                    frozenset({READ_SCOPE}),
                    "g1",
                    manager=mgr,  # type: ignore[arg-type]
                )
                is False
            )

        with monkeypatch.context() as mp_grant:
            mp_grant.setattr(http_mod, "_MAX_SESSIONS_PER_CLIENT", 1)
            # Evicts idle sid-live-1 via per_grant branch
            assert await ep._admit_new_session(mgr, "c-http", "g1") is True  # type: ignore[arg-type]
            ep._release_admission_slot("c-http", "g1")
            # Busy session cannot be evicted -> client_session_cap_exhausted returns False
            ep._record_session_binding(
                "sid-busy-1",
                "c-http",
                frozenset({READ_SCOPE}),
                "g1",
                manager=mgr,  # type: ignore[arg-type]
            )
            assert await ep._admit_new_session(mgr, "c-http", "g1") is False  # type: ignore[arg-type]

        # Non-initialize POST without Mcp-Session-Id -> 400; chunked > max_bytes -> 413
        sent_400: list[dict[str, Any]] = []
        await ep(
            {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [(b"authorization", b"Bearer tok-ok")],
            },
            lambda: asyncio.sleep(
                0,
                result={
                    "type": "http.request",
                    "body": b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                    "more_body": False,
                },
            ),
            lambda m: asyncio.sleep(0, result=sent_400.append(m)),  # type: ignore[arg-type, func-returns-value]
        )
        assert sent_400[0]["status"] == 400

        async def _fake_too_large(
            _recv: Any, *_a: Any, **_kw: Any
        ) -> tuple[None, http_mod._PostBodyStatus]:
            return None, http_mod._PostBodyStatus.TOO_LARGE

        with monkeypatch.context() as mp_max:
            mp_max.setattr(http_mod, "_buffer_post_body_bounded", _fake_too_large)
            sent_413: list[dict[str, Any]] = []
            await ep(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/mcp",
                    "headers": [
                        (b"authorization", b"Bearer tok-ok"),
                        (b"transfer-encoding", b"chunked"),
                    ],
                },
                lambda: asyncio.sleep(
                    0,
                    result={"type": "http.request", "body": b"x", "more_body": False},
                ),
                lambda m: asyncio.sleep(0, result=sent_413.append(m)),  # type: ignore[arg-type, func-returns-value]
            )
            assert sent_413[0]["status"] == 413
    finally:
        sdb.close()
