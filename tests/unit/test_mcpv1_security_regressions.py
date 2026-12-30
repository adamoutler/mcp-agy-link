"""Round 2 (verify-1) security regression tests for SEC-MCPV1-001 through SEC-MCPV1-014."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import time
from collections.abc import MutableMapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import mcp.types as types
import pytest
from mcp.server.auth.provider import AccessToken

from mcp_agy_link.agy.catalog import NewConversationTarget
from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.formatting import format_tts_reply
from mcp_agy_link.mcp_server.http_app import (
    _AuthFailThrottle,
    _buffer_post_body_bounded,
    _MCPProtectedEndpoint,
    _parse_trusted_networks,
    _peek_jsonrpc_method,
    _PostBodyStatus,
    _ProxyHostOriginCORSFirewall,
)
from mcp_agy_link.mcp_server.server import (
    _canonicalize_target_project,
    _render_dispatch_result,
    _scrub_orphan_pem,
    create_mcp_server,
)
from mcp_agy_link.mcp_server.yolo_gate import (
    READ_SCOPE,
    YOLO_SCOPE,
    YoloGateDeniedError,
    build_yolo_approval_proof,
    enforce_yolo_launch_gate,
    pin_directory_stat,
    validate_slash_command,
    verify_yolo_approval_proof,
)
from mcp_agy_link.models import ClientAuthContext, ConversationRef, JobRecord, JobStatus
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.runner.daemon import RunnerDaemon
from mcp_agy_link.security.redactor import StreamingRedactor, redact, scrub_orphan_pem
from mcp_agy_link.store.state_db import StateDB


def _make_cfg(tmp_path: Path, *, allow_yolo: bool = True) -> AppConfig:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    return AppConfig(
        default_dir=ws,
        state_dir=tmp_path / "state",
        state_db_path=tmp_path / "state" / "state.db",
        cache_dir=tmp_path / "cache",
        allow_yolo=allow_yolo,
        allow_unattended_yolo=False,
        public_url="https://agylink.hackedyour.info",
        trusted_proxies=("127.0.0.1", "::1"),
    )


@pytest.mark.asyncio
async def test_sec_mcpv1_001_live_post_toctou_chunk_cap_and_content_length(
    tmp_path: Path,
) -> None:
    """SEC-MCPV1-001: Chunk cap, timeout, strict Content-Length, and post-read revalidation."""

    # 1. Zero-byte chunk loop is bounded by max_chunks
    async def _zero_chunks() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": True}

    body, status = await _buffer_post_body_bounded(_zero_chunks, max_chunks=5)
    assert body is None and status == _PostBodyStatus.TOO_LARGE

    # 2. Timeout aborts cleanly with distinct TIMEOUT status
    async def _slow_recv() -> dict[str, Any]:
        await asyncio.sleep(0.5)
        return {"type": "http.request", "body": b"{}", "more_body": False}

    body_t, status_t = await _buffer_post_body_bounded(_slow_recv, timeout_seconds=0.02)
    assert body_t is None and status_t == _PostBodyStatus.TIMEOUT

    # 3. Strict Content-Length & post-read token revocation on live POST
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        sdb.upsert_oauth_client(
            client_id="client-1",
            client_name="Client 1",
            redirect_uris='["https://gemini.google.com/callback"]',
            scopes="agy:read",
        )
        tok = "tok-live-post-1"
        sdb.store_oauth_token_digest(
            token_digest=hmac.new(sdb.hmac_key, tok.encode("utf-8"), hashlib.sha256).hexdigest(),
            client_id="client-1",
            scopes="agy:read",
            resource_aud="https://agylink.hackedyour.info/mcp",
            grant_id="grant-1",
            expires_at="2099-01-01T00:00:00+00:00",
        )

        class _FakeMgr:
            max_sessions = 16

            def __init__(self) -> None:
                self._server_instances: dict[str, Any] = {
                    "sid-live": SimpleNamespace(_requests_in_flight=0)
                }

            async def handle_request(self, *_a: Any, **_kw: Any) -> None:
                raise AssertionError("Should not reach handle_request after revocation")

        mgr = _FakeMgr()
        revoked = {"flag": False}
        provider = SimpleNamespace(
            public_issuer="https://agylink.hackedyour.info",
            state_db=sdb,
            load_access_token=lambda t: asyncio.sleep(
                0,
                result=(
                    None
                    if revoked["flag"]
                    else AccessToken(token=t, client_id="client-1", scopes=["agy:read"])
                ),
            ),
        )
        ep = _MCPProtectedEndpoint(provider, lambda: mgr)  # type: ignore[arg-type, return-value]
        ep._record_session_binding(
            "sid-live",
            "client-1",
            frozenset({"agy:read"}),
            "grant:grant-1",
            manager=mgr,  # type: ignore[arg-type]
        )

        # Bad Content-Length formats (underscore, plus sign, mismatch) -> 400
        for cl_hdr, payload in ((b"1_0", b"{}"), (b"+2", b"{}"), (b"10", b"{}")):
            sent: list[dict[str, Any]] = []

            async def _recv_once(p: bytes = payload) -> dict[str, Any]:
                return {"type": "http.request", "body": p, "more_body": False}

            async def _send(msg: MutableMapping[str, Any]) -> None:
                sent.append(dict(msg))  # noqa: B023

            scope = {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [
                    (b"authorization", f"Bearer {tok}".encode()),
                    (b"mcp-session-id", b"sid-live"),
                    (b"content-length", cl_hdr),
                ],
            }
            await ep(scope, _recv_once, _send)
            assert sent[0]["status"] == 400

        # Revoke token while POST body streams -> 401 before handle_request
        sent_rev: list[dict[str, Any]] = []

        async def _recv_and_revoke() -> dict[str, Any]:
            assert ep._in_flight_counts.get("sid-live", 0) == 1
            revoked["flag"] = True
            return {
                "type": "http.request",
                "body": b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                "more_body": False,
            }

        async def _send_rev(msg: MutableMapping[str, Any]) -> None:
            sent_rev.append(dict(msg))

        await ep(
            {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [
                    (b"authorization", f"Bearer {tok}".encode()),
                    (b"mcp-session-id", b"sid-live"),
                ],
            },
            _recv_and_revoke,
            _send_rev,
        )
        assert sent_rev[0]["status"] == 401
        assert "sid-live" not in ep._in_flight_counts
    finally:
        sdb.close()


def test_sec_mcpv1_002_orphan_pem_second_begin_streaming_and_redactor() -> None:
    """SEC-MCPV1-002: Second-BEGIN orphan PEM bypass, PuTTY orphan, YAML/query/JWT gaps."""
    orphan_plus_second = (
        "MIIEpAIBAAKCAQEA_LEAKED_KEY_1_BODY\n"
        "-----END RSA PRIVATE KEY-----\n"
        "some text\n"
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEI_KEY_2\n"
        "-----END EC PRIVATE KEY-----\n"
    )
    scrubbed = _scrub_orphan_pem(orphan_plus_second)
    assert "MIIEpAIBAAKCAQEA_LEAKED_KEY_1_BODY" not in scrubbed
    assert "[REDACTED_ORPHAN_PEM]" in scrubbed
    assert "-----BEGIN EC PRIVATE KEY-----" in scrubbed
    assert "[REDACTED_PEM_PRIVATE_KEY]" in redact(scrubbed)

    putty_orphan = "Private-Lines: 1\nAAAA\nPrivate-MAC: deadbeef\nafter_line\n"
    assert "deadbeef" not in scrub_orphan_pem(putty_orphan)
    assert "after_line" in scrub_orphan_pem(putty_orphan)

    # New redactor patterns: SECRET KEY BLOCK, unquoted YAML, expanded keys, query, JWT
    pgp_secret = (
        "-----BEGIN PGP SECRET KEY BLOCK-----\n"
        "lQOYBFSecretBodyHere==\n"
        "-----END PGP SECRET KEY BLOCK-----"
    )
    assert "lQOYBFSecretBodyHere" not in redact(pgp_secret)

    yaml_text = "aws_secret_access_key: supersecretvalue123\ncode_verifier: myverifier999\n"
    red_yaml = redact(yaml_text)
    assert "supersecretvalue123" not in red_yaml
    assert "myverifier999" not in red_yaml

    url = "https://example.com/cb?session_token=sess_abc123&auth_token=auth_xyz&bearer_token=bt_1"
    red_url = redact(url)
    assert "sess_abc123" not in red_url
    assert "auth_xyz" not in red_url
    assert "bt_1" not in red_url

    unsigned_jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."
    assert unsigned_jwt not in redact(f"tok={unsigned_jwt}")

    # StreamingRedactor buffers PEM across chunks
    sr = StreamingRedactor(tail_chars=64, max_buffer_chars=4096)
    p1 = sr.feed("-----BEGIN RSA PRIVATE KEY-----\n" + ("A" * 100))
    assert p1 == ""
    p2 = sr.feed("BBBB\n-----END RSA PRIVATE KEY-----\n") + sr.flush()
    assert "BBBB" not in p2
    assert "[REDACTED_PEM_PRIVATE_KEY]" in p2


@pytest.mark.asyncio
async def test_sec_mcpv1_003_yolo_elicitation_sanitize_preview_outside_warning_and_errors(
    tmp_path: Path,
) -> None:
    """SEC-MCPV1-003: Sanitize before redact, head+tail, 64-hex hash, outside warning, errors."""
    cfg = _make_cfg(tmp_path)
    auth = ClientAuthContext(client_id="c1", scopes=frozenset({READ_SCOPE, YOLO_SCOPE}))
    secret = "gh" + "p_" + "Z" * 36
    # Split secret with DCS sequence and BiDi char
    split_secret = secret[:6] + "\x1bPignored_dcs\x1b\\" + "\u202e" + secret[6:]
    msg = f"HEAD_MARKER {split_secret} " + ("mid " * 120) + " TAIL_MARKER"

    prompts: list[str] = []

    class _AcceptSession:
        client_params = SimpleNamespace(
            capabilities=SimpleNamespace(elicitation=SimpleNamespace(form={}, url=None))
        )

        async def elicit_form(
            self, *, message: str, requestedSchema: Any, related_request_id: Any
        ) -> types.ElicitResult:
            prompts.append(message)
            return types.ElicitResult(action="accept", content={"approved": True})

    await enforce_yolo_launch_gate(
        config=cfg,
        auth_ctx=auth,
        session=_AcceptSession(),  # type: ignore[arg-type]
        related_request_id=1,
        target_workspace_label="/tmp/outside",
        target_chat_label="New Chat",
        message=msg,
        pinned_project_id="outside-of-project",
    )
    prompt = prompts[0]
    assert secret not in prompt
    assert "ignored_dcs" not in prompt
    assert "HEAD_MARKER" in prompt
    assert "TAIL_MARKER" in prompt
    assert "Outside-of-Project directory is UNSANDBOXED" in prompt
    expected_sha = hashlib.sha256(msg.encode("utf-8")).hexdigest()
    assert f"sha256={expected_sha}" in prompt
    assert f"raw_chars={len(msg)}" in prompt

    # Unexpected exception in elicit_form is caught and redacted
    class _BrokenSession(_AcceptSession):
        async def elicit_form(
            self, *, message: str, requestedSchema: Any, related_request_id: Any
        ) -> types.ElicitResult:
            raise RuntimeError(f"boom token={secret}")

    with pytest.raises(YoloGateDeniedError) as exc_info:
        await enforce_yolo_launch_gate(
            config=cfg,
            auth_ctx=auth,
            session=_BrokenSession(),  # type: ignore[arg-type]
            related_request_id=2,
            target_workspace_label="/tmp/ws",
            target_chat_label="New Chat",
            message="hello",
        )
    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_sec_mcpv1_004_peek_jsonrpc_recursion_dup_keys_and_nan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-MCPV1-004: Catch RecursionError, duplicate keys, and NaN/Infinity in JSON-RPC peek."""
    dup = b'{"method":"tools/list","method":"initialize"}'
    assert _peek_jsonrpc_method(dup) == "invalid_json"
    nan_payload = b'{"method":"initialize","x":NaN}'
    assert _peek_jsonrpc_method(nan_payload) == "invalid_json"
    inf_payload = b'{"method":"initialize","x":Infinity}'
    assert _peek_jsonrpc_method(inf_payload) == "invalid_json"

    def _raise_recursion(*_a: Any, **_kw: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr("mcp_agy_link.mcp_server.http_app.json.loads", _raise_recursion)
    assert _peek_jsonrpc_method(b'{"method":"initialize"}') == "invalid_json"


@pytest.mark.asyncio
async def test_sec_mcpv1_005_auth_fail_throttle_ipv6_eviction_and_bearer_ascii(
    tmp_path: Path,
) -> None:
    """SEC-MCPV1-005: IPv6 /64 grouping, smart eviction, and DEL/non-ASCII Bearer rejection."""
    throttle = _AuthFailThrottle(max_keys=2)
    for i in range(5):
        throttle.record_failure(f"2001:db8:1:2::{i}", limit=5)
    assert throttle.is_limited("2001:db8:1:2::ff", limit=5) is True

    # Adding a new key evicts a non-throttled bucket before the throttled IPv6 /64 bucket
    throttle.record_failure("198.51.100.1", limit=5)
    throttle.record_failure("198.51.100.2", limit=5)
    assert throttle.is_limited("2001:db8:1:2::1", limit=5) is True

    # DEL (0x7f) and non-ASCII Bearer tokens are rejected pre-DB
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    db_calls = {"n": 0}

    async def _load(t: str) -> None:
        db_calls["n"] += 1
        return None

    provider = SimpleNamespace(
        public_issuer="https://agylink.hackedyour.info",
        state_db=sdb,
        load_access_token=_load,
    )
    ep = _MCPProtectedEndpoint(provider, lambda: SimpleNamespace(_server_instances={}))  # type: ignore[arg-type, return-value]
    for bad_tok in ("tok\x7fbad", "tok\u00e9bad"):
        sent: list[dict[str, Any]] = []

        async def _recv() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: MutableMapping[str, Any]) -> None:
            sent.append(dict(msg))  # noqa: B023

        await ep(
            {
                "type": "http",
                "method": "HEAD",
                "path": "/mcp",
                "headers": [(b"authorization", f"Bearer {bad_tok}".encode("latin-1"))],
            },
            _recv,
            _send,
        )
        assert sent[0]["status"] == 401
    assert db_calls["n"] == 0
    sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv1_006_cross_grant_scope_and_missing_binding_uniform_404(
    tmp_path: Path,
) -> None:
    """SEC-MCPV1-006: token_family checked before scopes; missing binding returns 404/204."""
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        sdb.upsert_oauth_client(
            client_id="shared-cimd",
            client_name="Shared CIMD",
            redirect_uris='["https://gemini.google.com/callback"]',
            scopes="agy:read agy:yolo",
        )
        tok_a = "tok-a-yolo"
        tok_b = "tok-b-ro"
        for tok, gid, scopes in (
            (tok_a, "grant-a", "agy:read agy:yolo"),
            (tok_b, "grant-b", "agy:read"),
        ):
            digest = hmac.new(sdb.hmac_key, tok.encode("utf-8"), hashlib.sha256).hexdigest()
            sdb.store_oauth_token_digest(
                token_digest=digest,
                client_id="shared-cimd",
                scopes=scopes,
                resource_aud="https://agylink.hackedyour.info/mcp",
                grant_id=gid,
                expires_at="2099-01-01T00:00:00+00:00",
            )

        mgr = SimpleNamespace(
            max_sessions=16,
            _server_instances={"sid-a": SimpleNamespace(_requests_in_flight=0)},
        )

        async def _load(t: str) -> AccessToken | None:
            if t == tok_a:
                return AccessToken(
                    token=t, client_id="shared-cimd", scopes=["agy:read", "agy:yolo"]
                )
            if t == tok_b:
                return AccessToken(token=t, client_id="shared-cimd", scopes=["agy:read"])
            return None

        provider = SimpleNamespace(
            public_issuer="https://agylink.hackedyour.info",
            state_db=sdb,
            load_access_token=_load,
        )
        ep = _MCPProtectedEndpoint(provider, lambda: mgr)  # type: ignore[arg-type, return-value]
        ep._record_session_binding(
            "sid-a",
            "shared-cimd",
            frozenset({"agy:read", "agy:yolo"}),
            "grant:grant-a",
            manager=mgr,  # type: ignore[arg-type]
        )

        async def _call(method: str, tok: str) -> int:
            sent: list[dict[str, Any]] = []

            async def _recv() -> dict[str, Any]:
                return {"type": "http.request", "body": b"{}", "more_body": False}

            async def _send(msg: MutableMapping[str, Any]) -> None:
                sent.append(dict(msg))  # noqa: B023

            await ep(
                {
                    "type": "http",
                    "method": method,
                    "path": "/mcp",
                    "headers": [
                        (b"authorization", f"Bearer {tok}".encode()),
                        (b"mcp-session-id", b"sid-a"),
                    ],
                },
                _recv,
                _send,
            )
            return int(sent[0]["status"])

        # Cross-grant different scopes -> uniform 404 (HEAD/POST) / 204 (DELETE), NOT 403!
        assert await _call("HEAD", tok_b) == 404
        assert await _call("POST", tok_b) == 404
        assert await _call("DELETE", tok_b) == 204

        # Missing binding on live session -> uniform 404 / 204, NOT 403!
        ep._session_bindings.pop("sid-a", None)
        assert await _call("HEAD", tok_a) == 404
        assert await _call("POST", tok_a) == 404
        assert await _call("DELETE", tok_a) == 204
    finally:
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv1_007_cancel_turn_owner_scopes_no_latest_and_no_yolo_leak(
    tmp_path: Path,
) -> None:
    """SEC-MCPV1-007: Fail-closed caller_scopes, owner binding, no default 'latest', no leak."""
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    sdb.create_job(
        JobRecord(
            job_id="job-owned-1",
            conversation_uuid="11111111-2222-4333-8444-555555555555",
            title="Owned",
            pathway="low",
            status=JobStatus.QUEUED,
            caller_client_id="owner-client",
        )
    )
    daemon = RunnerDaemon(cfg, state_db=sdb, socket_path=tmp_path / "r.sock", skip_uid_check=True)

    # Non-list or omitted caller_scopes in handle_rpc fails closed
    bad_rpc_1 = await daemon.handle_rpc({"action": "cancel_turn", "job_id": "job-owned-1"})
    assert bad_rpc_1["ok"] is False
    bad_rpc_2 = await daemon.handle_rpc(
        {"action": "cancel_turn", "job_id": "job-owned-1", "caller_scopes": "agy:yolo"}
    )
    assert bad_rpc_2["ok"] is False

    # Wrong caller_client_id cannot cancel owner-client's job
    wrong_owner = await daemon.cancel_turn(
        job_id="job-owned-1",
        caller_scopes=["agy:read"],
        caller_client_id="attacker-client",
    )
    assert wrong_owner["ok"] is False
    assert "does not own" in wrong_owner["error"]

    # Omitted job_id and conversation_id does NOT default to 'latest'
    no_target = await daemon.cancel_turn(caller_scopes=["agy:read"])
    assert no_target["ok"] is False

    # MCP cancel_turn without conversation_id fails closed
    from mcp.shared.memory import create_connected_server_and_client_session

    srv = create_mcp_server(
        cfg,
        RunnerClient(tmp_path / "r.sock"),
        state_db=sdb,
        default_auth_ctx=ClientAuthContext(client_id="ro", scopes=frozenset({READ_SCOPE})),
    )
    async with create_connected_server_and_client_session(srv) as cl:
        res = await cl.call_tool("cancel_turn", {})
        assert res.isError is True
        assert "conversation_id is required" in res.content[0].text  # type: ignore[union-attr]
    sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv1_008_slash_command_fail_closed_browser_variants_and_daemon_recheck(
    tmp_path: Path,
) -> None:
    """SEC-MCPV1-008: enable_browser=False default, /browser:* blocked, redact before slice."""
    with pytest.raises(YoloGateDeniedError):
        validate_slash_command("/browser")
    with pytest.raises(YoloGateDeniedError):
        validate_slash_command("/browser:open", enable_browser=False)
    with pytest.raises(YoloGateDeniedError):
        validate_slash_command("/browser-agent", enable_browser=False)
    with pytest.raises(YoloGateDeniedError):
        validate_slash_command("/unlisted", enable_browser=False)

    secret = "gh" + "p_" + "Q" * 36
    with pytest.raises(YoloGateDeniedError) as exc_info:
        validate_slash_command(f"/bad!{secret}", enable_browser=False)
    assert secret[:20] not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)

    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    daemon = RunnerDaemon(cfg, state_db=sdb, socket_path=tmp_path / "d.sock", skip_uid_check=True)
    res = await daemon.dispatch_turn(
        message="hi",
        pathway="yolo",
        enable_browser=False,
        slash_command="/browser:open",
    )
    assert res["ok"] is False
    sdb.close()


def test_sec_mcpv1_009_parse_trusted_networks_rejects_ipv4_mapped_wildcard() -> None:
    """SEC-MCPV1-009: ::ffff:0:0/96 and ::ffff:0.0.0.0/96 must not unwrap to 0.0.0.0/0."""
    for bad_cidr in ("0.0.0.0/0", "::/0", "::ffff:0:0/96", "::ffff:0.0.0.0/96"):
        with pytest.raises(ValueError):
            _parse_trusted_networks([bad_cidr])
    nets = _parse_trusted_networks(["::ffff:127.0.0.0/104"])
    assert str(nets[0]) == "127.0.0.0/8"


@pytest.mark.asyncio
async def test_sec_mcpv1_010_workspace_stat_pinning_unmodified_root_and_hmac_proof(
    tmp_path: Path,
) -> None:
    """SEC-MCPV1-010: (st_dev, st_ino) pinning, HMAC proof replay rejection, _canonicalize."""
    ws = tmp_path / "ws"
    ws.mkdir()
    ws_other = tmp_path / "ws_other"
    ws_other.mkdir()
    st = pin_directory_stat(ws)
    assert st is not None

    key = b"k" * 32
    proof = build_yolo_approval_proof(
        key,
        message="run",
        workspace_root=str(ws.resolve()),
        st_dev=st[0],
        st_ino=st[1],
        conversation_id=None,
        enable_browser=False,
        slash_command=None,
    )
    assert (
        verify_yolo_approval_proof(
            key,
            proof,
            message="run",
            workspace_root=str(ws.resolve()),
            st_dev=st[0],
            st_ino=st[1],
            conversation_id=None,
            enable_browser=False,
            slash_command=None,
        )
        is not None
    )
    assert (
        verify_yolo_approval_proof(
            key,
            proof,
            message="tampered",
            workspace_root=str(ws.resolve()),
            st_dev=st[0],
            st_ino=st[1],
            conversation_id=None,
            enable_browser=False,
            slash_command=None,
        )
        is None
    )

    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path, hmac_key=key)
    daemon = RunnerDaemon(cfg, state_db=sdb, socket_path=tmp_path / "p.sock", skip_uid_check=True)
    # Stat mismatch (e.g. symlink swap) fails closed
    bad_stat_res = await daemon.dispatch_turn(
        message="run",
        pathway="yolo",
        pinned_workspace_root=str(ws.resolve()),
        pinned_workspace_stat=(st[0], st[1] + 99999),
    )
    assert bad_stat_res["ok"] is False
    assert "inode" in bad_stat_res["error"]

    # _canonicalize_target_project does not leak raw_project on empty project_id
    empty_target = NewConversationTarget(
        workspace_root=ws,
        project_id="",
        project_name="",
    )
    assert _canonicalize_target_project(empty_target, "raw-untrusted-proj") is None
    sdb.close()


def test_sec_mcpv1_011_formatting_tilde_fence_long_s_cf_dcs_and_lead_escape() -> None:
    """SEC-MCPV1-011: Standalone tilde fence, long-s, Cf/DCS, O(N) fences, static lead."""
    ref = ConversationRef(uuid="11111111-2222-4333-8444-555555555555", title="Safe")
    lead = (
        "Summary ok.\x1bPdcs_hidden\x1b\\\u061c\u00ad "
        "<untrusted_work\u017fpace_data>breakout</untrusted_work\u017fpace_data> "
        "~~~python\nhidden_tilde_code\n"
    )
    out = format_tts_reply(lead, ref)
    lead_line = out.split("\n\n", maxsplit=1)[0]
    assert "dcs_hidden" not in lead_line
    assert "\u061c" not in lead_line
    assert "\u00ad" not in lead_line
    assert "~~~" not in lead_line
    assert "<untrusted_" not in lead_line

    # Decreasing unclosed fence runs execute in O(N) time
    adv = " ".join("~" * i for i in range(400, 3, -1))
    t0 = time.perf_counter()
    format_tts_reply(adv, ref)
    assert (time.perf_counter() - t0) < 0.2

    # _render_dispatch_result does not interpolate raw title into lead_summary
    rendered = _render_dispatch_result(
        {
            "ok": True,
            "status": JobStatus.COMPLETED.value,
            "conversation_uuid": ref.uuid,
            "title": "UNTRUSTED_TITLE_IN_LEAD",
            "response_text": "done",
        },
        fallback_title="fb",
    )
    lead_part = rendered.content[0].text.split("\n\n", maxsplit=1)[0]  # type: ignore[union-attr]
    assert "UNTRUSTED_TITLE_IN_LEAD" not in lead_part


@pytest.mark.asyncio
async def test_sec_mcpv1_012_xff_malformed_break_ipv6_zone_q014_and_rightmost_xfp_xfh() -> None:
    """SEC-MCPV1-012 & Q-014: Malformed XFF breaks, %zone no 500, rightmost XFP/XFH."""
    captured: list[dict[str, Any]] = []

    async def _inner(scope: dict[str, Any], _recv: Any, send: Any) -> None:
        captured.append(dict(scope))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    fw = _ProxyHostOriginCORSFirewall(
        _inner,  # type: ignore[arg-type]
        issuer="https://agylink.hackedyour.info",
        trusted_proxies=("127.0.0.1",),
    )

    async def _run(headers: list[tuple[bytes, bytes]]) -> int:
        sent: list[dict[str, Any]] = []

        async def _recv() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: MutableMapping[str, Any]) -> None:
            sent.append(dict(msg))  # noqa: B023

        await fw(
            {
                "type": "http",
                "method": "GET",
                "path": "/mcp",
                "scheme": "http",
                "client": ("127.0.0.1", 12345),
                "headers": headers,
            },
            _recv,
            _send,
        )
        return int(sent[0]["status"])

    # Malformed rightmost XFF hop breaks instead of trusting attacker-controlled 1.2.3.4
    assert (
        await _run(
            [
                (b"host", b"agylink.hackedyour.info"),
                (b"x-forwarded-proto", b"http, https"),
                (b"x-forwarded-host", b"evil.example, agylink.hackedyour.info"),
                (b"x-forwarded-for", b"1.2.3.4, not-an-ip"),
            ]
        )
        == 200
    )
    assert captured[-1]["scheme"] == "https"
    assert captured[-1]["state"]["true_client_ip"] == "127.0.0.1"

    # Q-014: IPv6 %zone in XFF does not crash with HTTP 500
    assert (
        await _run(
            [
                (b"host", b"agylink.hackedyour.info"),
                (b"x-forwarded-proto", b"https"),
                (b"x-forwarded-for", b"fe80::1%eth0"),
            ]
        )
        == 200
    )
    assert captured[-1]["state"]["true_client_ip"] == "fe80::/64"


@pytest.mark.asyncio
async def test_sec_mcpv1_013_cross_grant_idle_eviction_isolated_under_shared_cimd(
    tmp_path: Path,
) -> None:
    """SEC-MCPV1-013: Distinct grants sharing public CIMD client_id cannot evict each other."""
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        sdb.upsert_oauth_client(
            client_id="public-cimd-client",
            client_name="Public CIMD",
            redirect_uris='["https://gemini.google.com/callback"]',
            scopes="agy:read",
        )
        tok_a = "tok-cimd-a"
        tok_b = "tok-cimd-b"
        for tok, gid in ((tok_a, "grant-a"), (tok_b, "grant-b")):
            digest = hmac.new(sdb.hmac_key, tok.encode("utf-8"), hashlib.sha256).hexdigest()
            sdb.store_oauth_token_digest(
                token_digest=digest,
                client_id="public-cimd-client",
                scopes="agy:read",
                resource_aud="https://agylink.hackedyour.info/mcp",
                grant_id=gid,
                expires_at="2099-01-01T00:00:00+00:00",
            )

        class _Mgr:
            max_sessions = 1

            def __init__(self) -> None:
                self._server_instances = {"sid-a": SimpleNamespace(_requests_in_flight=0)}

            async def _discard_session(self, sid: str, _t: Any) -> None:
                self._server_instances.pop(sid, None)

        mgr = _Mgr()
        ep = _MCPProtectedEndpoint(
            SimpleNamespace(public_issuer="https://agylink.hackedyour.info", state_db=sdb),  # type: ignore[arg-type]
            lambda: mgr,  # type: ignore[arg-type, return-value]
        )
        ep._record_session_binding(
            "sid-a",
            "public-cimd-client",
            frozenset({"agy:read"}),
            "grant:grant-a",
            manager=mgr,  # type: ignore[arg-type]
        )
        # Grant B cannot evict Grant A's idle session even when max_sessions=1
        admitted = await ep._admit_new_session(mgr, "public-cimd-client", "grant:grant-b")  # type: ignore[arg-type]
        assert admitted is False
        assert "sid-a" in mgr._server_instances
    finally:
        sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv1_014_sse_monitor_exception_503_and_discard_before_pop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-MCPV1-014: Monitor exceptions return 503 (not 401); discard precedes pop."""
    import mcp_agy_link.mcp_server.http_app as http_mod

    monkeypatch.setattr(http_mod, "_SSE_TOKEN_RECHECK_SECONDS", 0.01)
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)

    async def _boom(_t: str) -> None:
        raise RuntimeError("sqlite disk error")

    class _Mgr:
        max_sessions = 16

        def __init__(self) -> None:
            self._server_instances = {"sid-sse": SimpleNamespace(_requests_in_flight=0)}

        async def _discard_session(self, sid: str, _t: Any) -> None:
            self._server_instances.pop(sid, None)

    mgr = _Mgr()
    ep = _MCPProtectedEndpoint(
        SimpleNamespace(public_issuer="https://agylink.hackedyour.info", load_access_token=_boom),  # type: ignore[arg-type]
        lambda: mgr,  # type: ignore[arg-type, return-value]
    )
    ep._record_session_binding(
        "sid-sse",
        "c1",
        frozenset({"agy:read"}),
        "grant:g1",
        manager=mgr,  # type: ignore[arg-type]
    )

    async def _slow_app(_s: Any, _r: Any, _send: Any) -> None:
        await asyncio.sleep(1.0)

    sent: list[dict[str, Any]] = []

    async def _recv() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg: MutableMapping[str, Any]) -> None:
        sent.append(dict(msg))

    await ep._run_with_sse_auth_monitor(
        scope={"type": "http", "method": "GET", "path": "/mcp", "headers": []},
        receive=_recv,
        send=_send,
        authed_app=_slow_app,
        authed_scope={"type": "http"},
        monitored_receive=_recv,
        send_pinning_sid=_send,
        manager=mgr,  # type: ignore[arg-type]
        req_sid="sid-sse",
        token_str="tok",
        client_id="c1",
        req_scopes=frozenset({"agy:read"}),
        token_family="grant:g1",
    )
    assert sent[0]["status"] == 503
    sdb.close()


@pytest.mark.asyncio
async def test_sec_mcpv1_branch_coverage_push(tmp_path: Path) -> None:
    """Cover remaining branches in http_app, redactor, yolo_gate, and daemon."""
    cfg = _make_cfg(tmp_path)
    sdb = StateDB(cfg.state_db_path)
    try:
        # 1. StreamingRedactor _in_pem mid-block emission & flush
        sr = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        out1 = sr.feed("-----BEGIN RSA PRIVATE KEY-----\n" + ("X" * 150) + "\n")
        assert "[REDACTED_PEM_PRIVATE_KEY]" in out1
        out2 = sr.feed(("Y" * 150) + "\n")
        assert out2 == "[REDACTED_ORPHAN_PEM]"
        out3 = sr.feed("Z" * 10 + "\n-----END RSA PRIVATE KEY-----\n") + sr.flush()
        assert "X" not in out3 and "Y" not in out3 and "Z" not in out3

        # 2. scrub_orphan_pem non-matching / incomplete markers
        assert scrub_orphan_pem("-----END NOT_A_KEY") == "-----END NOT_A_KEY"
        assert scrub_orphan_pem("-----END NOT_A_KEY-----") == "-----END NOT_A_KEY-----"
        assert (
            scrub_orphan_pem("-----BEGIN X\n-----END RSA PRIVATE KEY-----")
            == "[REDACTED_ORPHAN_PEM]"
        )

        # 3. _AuthFailThrottle expired-bucket purge + all-throttled fallback eviction
        th = _AuthFailThrottle(max_keys=2)
        th.record_failure("192.0.2.1", window_seconds=0.0)
        th.record_failure("192.0.2.2", window_seconds=0.0)
        th.record_failure("192.0.2.3", window_seconds=60.0)
        assert th.is_limited("192.0.2.1", limit=1, window_seconds=60.0) is False

        th2 = _AuthFailThrottle(max_keys=2)
        th2.record_failure("192.0.2.10", limit=1)
        th2.record_failure("192.0.2.11", limit=1)
        th2.record_failure("192.0.2.12", limit=1)
        assert th2.is_limited("192.0.2.12", limit=1) is True

        # 4. _MCPProtectedEndpoint: _bad_token_cache hit + expiry, _admit_new_session eviction,
        #    _release_admission_slot decrement, invalid JSON 400, and post-read 404
        sdb.upsert_oauth_client(
            client_id="c-cov",
            client_name="Cov",
            redirect_uris='["https://gemini.google.com/callback"]',
            scopes="agy:read",
        )
        tok = "tok-cov-1"
        digest = hmac.new(sdb.hmac_key, tok.encode("utf-8"), hashlib.sha256).hexdigest()
        sdb.store_oauth_token_digest(
            token_digest=digest,
            client_id="c-cov",
            scopes="agy:read",
            resource_aud="https://agylink.hackedyour.info/mcp",
            grant_id="g-cov",
            expires_at="2099-01-01T00:00:00+00:00",
        )

        class _MgrCov:
            max_sessions = 1

            def __init__(self) -> None:
                self._server_instances: dict[str, Any] = {
                    "sid-idle": SimpleNamespace(_requests_in_flight=0)
                }

            async def _discard_session(self, sid: str, _t: Any) -> None:
                self._server_instances.pop(sid, None)

            async def handle_request(self, *_a: Any, **_kw: Any) -> None:
                return None

        mgr = _MgrCov()

        async def _load(t: str) -> AccessToken | None:
            if t == tok:
                return AccessToken(token=t, client_id="c-cov", scopes=["agy:read"])
            return None

        ep = _MCPProtectedEndpoint(
            SimpleNamespace(
                public_issuer="https://agylink.hackedyour.info",
                state_db=sdb,
                load_access_token=_load,
            ),  # type: ignore[arg-type]
            lambda: mgr,  # type: ignore[arg-type, return-value]
        )
        ep._record_session_binding(
            "sid-idle",
            "c-cov",
            frozenset({"agy:read"}),
            "grant:g-cov",
            manager=mgr,  # type: ignore[arg-type]
        )
        # Evict same-grant idle session via _admit_new_session, hit global cap, then release
        assert await ep._admit_new_session(mgr, "c-cov", "grant:g-cov") is True  # type: ignore[arg-type]
        assert await ep._admit_new_session(mgr, "c-cov", "grant:g-cov") is False  # type: ignore[arg-type]
        ep._release_admission_slot("c-cov", "grant:g-cov")

        # _bad_token_cache hit + expiry
        sent_bad: list[dict[str, Any]] = []

        async def _recv_empty() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send_cap(msg: MutableMapping[str, Any]) -> None:
            sent_bad.append(dict(msg))

        for _ in range(2):
            await ep(
                {
                    "type": "http",
                    "method": "HEAD",
                    "path": "/mcp",
                    "headers": [(b"authorization", b"Bearer wrong-tok")],
                },
                _recv_empty,
                _send_cap,
            )
        assert sent_bad[0]["status"] == 401
        for k in list(ep._bad_token_cache):
            ep._bad_token_cache[k] = 0.0
        await ep(
            {
                "type": "http",
                "method": "HEAD",
                "path": "/mcp",
                "headers": [(b"authorization", b"Bearer wrong-tok")],
            },
            _recv_empty,
            _send_cap,
        )

        # Oversized Content-Length -> 413
        sent_413: list[dict[str, Any]] = []

        async def _send_413(msg: MutableMapping[str, Any]) -> None:
            sent_413.append(dict(msg))

        await ep(
            {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [
                    (b"authorization", f"Bearer {tok}".encode()),
                    (b"content-length", str(5 * 1024 * 1024).encode()),
                ],
            },
            _recv_empty,
            _send_413,
        )
        assert sent_413[0]["status"] == 413

        # Invalid JSON POST returns 400
        sent_json: list[dict[str, Any]] = []

        async def _recv_bad_json() -> dict[str, Any]:
            return {"type": "http.request", "body": b"{bad", "more_body": False}

        async def _send_json(msg: MutableMapping[str, Any]) -> None:
            sent_json.append(dict(msg))

        await ep(
            {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [(b"authorization", f"Bearer {tok}".encode())],
            },
            _recv_bad_json,
            _send_json,
        )
        assert sent_json[0]["status"] == 400

        # Live session discarded during POST body read -> post-read 404
        mgr._server_instances["sid-gone"] = SimpleNamespace(_requests_in_flight=0)
        ep._record_session_binding(
            "sid-gone",
            "c-cov",
            frozenset({"agy:read"}),
            "grant:g-cov",
            manager=mgr,  # type: ignore[arg-type]
        )
        sent_gone: list[dict[str, Any]] = []

        async def _recv_and_discard() -> dict[str, Any]:
            mgr._server_instances.pop("sid-gone", None)
            return {
                "type": "http.request",
                "body": b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                "more_body": False,
            }

        async def _send_gone(msg: MutableMapping[str, Any]) -> None:
            sent_gone.append(dict(msg))

        await ep(
            {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [
                    (b"authorization", f"Bearer {tok}".encode()),
                    (b"mcp-session-id", b"sid-gone"),
                ],
            },
            _recv_and_discard,
            _send_gone,
        )
        assert sent_gone[0]["status"] == 404

        # Live session HEAD scope mismatch -> 403; HEAD missing binding -> 404
        mgr._server_instances["sid-scope"] = SimpleNamespace(_requests_in_flight=0)
        ep._record_session_binding(
            "sid-scope",
            "c-cov",
            frozenset({"agy:read", "agy:yolo"}),
            "grant:g-cov",
            manager=mgr,  # type: ignore[arg-type]
        )
        sent_head_403: list[dict[str, Any]] = []
        await ep(
            {
                "type": "http",
                "method": "HEAD",
                "path": "/mcp",
                "headers": [
                    (b"authorization", f"Bearer {tok}".encode()),
                    (b"mcp-session-id", b"sid-scope"),
                ],
            },
            _recv_empty,
            lambda m: asyncio.sleep(0, result=sent_head_403.append(m)),  # type: ignore[arg-type, func-returns-value]
        )
        assert sent_head_403[0]["status"] == 403

        # 5. Daemon queued slash_command rejection & approval_proof replay
        daemon = RunnerDaemon(
            cfg, state_db=sdb, socket_path=tmp_path / "cov.sock", skip_uid_check=True
        )
        sdb.create_and_enqueue_turn(
            job=JobRecord(
                job_id="j-bad-q-slash",
                conversation_uuid=None,
                title="BadQ",
                pathway="yolo",
                status=JobStatus.QUEUED,
            ),
            turn_id="t-bad-q-slash",
            message="hi",
            enable_browser=False,
            slash_command="/browser:open",
            workspace_root=str(cfg.default_dir.resolve()),
        )
        await daemon._dispatch_queued_row(
            {
                "turn_id": "t-bad-q-slash",
                "job_id": "j-bad-q-slash",
                "pathway": "yolo",
                "message": "hi",
                "enable_browser": 0,
                "slash_command": "/browser:open",
                "workspace_root": str(cfg.default_dir.resolve()),
            }
        )
        q_job = sdb.get_job("j-bad-q-slash")
        assert q_job is not None and q_job.status == JobStatus.FAILED

        bad_proof = await daemon.dispatch_turn(
            message="run",
            pathway="yolo",
            approval_proof="bad-nonce:badsig",
        )
        assert bad_proof["ok"] is False

        # 6. pin_directory_stat on non-existent and file path
        assert pin_directory_stat(tmp_path / "does-not-exist") is None
        f_path = tmp_path / "not-a-dir.txt"
        f_path.write_text("x", encoding="utf-8")
        assert pin_directory_stat(f_path) is None
    finally:
        sdb.close()
