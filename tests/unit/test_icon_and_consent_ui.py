"""Unit and HTTP tests for brand icon assets, SEP-973 MCP icons, and 375px consent UI."""

from __future__ import annotations

import struct
import tempfile
import zipfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp.shared.memory import create_connected_server_and_client_session
from starlette.types import ASGIApp

from mcp_agy_link.assets import (
    ASSET_SPECS,
    build_server_icons,
    encode_ico,
    encode_png_rgba,
    generate_all_brand_assets,
    icon_png64_data_uri,
    icon_svg_data_uri,
    icon_svg_markup,
    read_asset_bytes,
    render_icon_png,
    sample_icon_64,
)
from mcp_agy_link.config import AppConfig
from mcp_agy_link.mcp_server.http_app import PUBLIC_ASSET_ROUTE_MAP, create_http_app
from mcp_agy_link.mcp_server.server import create_mcp_server
from mcp_agy_link.oauth.consent_ui import (
    CONSENT_CSP_HEADER,
    build_consent_csp_header,
    render_consent_page,
)
from mcp_agy_link.oauth.endpoints import compute_s256_challenge
from mcp_agy_link.runner.client import RunnerClient
from mcp_agy_link.store.state_db import StateDB, hash_token


@asynccontextmanager
async def _lifespan_context(app: ASGIApp) -> AsyncIterator[None]:
    import asyncio

    in_events = [{"type": "lifespan.startup"}]
    startup_ev = asyncio.Event()
    shutdown_ev = asyncio.Event()
    trigger_shutdown = asyncio.Event()

    async def _receive() -> dict[str, Any]:
        if in_events:
            return in_events.pop(0)
        await trigger_shutdown.wait()
        return {"type": "lifespan.shutdown"}

    async def _send(msg: dict[str, Any]) -> None:
        if msg["type"] == "lifespan.startup.complete":
            startup_ev.set()
        elif msg["type"] == "lifespan.shutdown.complete":
            shutdown_ev.set()

    inner: Any = getattr(app, "app", app)
    task = asyncio.create_task(
        inner({"type": "lifespan", "asgi": {"version": "3.0"}}, _receive, _send)
    )
    await startup_ev.wait()
    try:
        yield
    finally:
        trigger_shutdown.set()
        await shutdown_ev.wait()
        await task


def test_brand_icon_assets_sdf_rasterizer_and_determinism(tmp_path: Path) -> None:
    # 1. Verify all 5 packaged assets exist, are non-empty, and match format headers
    for name in ASSET_SPECS:
        raw = read_asset_bytes(name)
        assert len(raw) > 100
    with pytest.raises(KeyError):
        read_asset_bytes("nonexistent.png")

    svg = icon_svg_markup()
    assert 'viewBox="0 0 64 64"' in svg
    assert "#1E293B" in svg and "#38BDF8" in svg
    assert icon_svg_data_uri().startswith("data:image/svg+xml;base64,")
    assert icon_png64_data_uri().startswith("data:image/png;base64,")

    # Verify exact PNG dimensions in IHDR for 64, 192, 512
    for expected_dim in (64, 192, 512):
        png = read_asset_bytes(f"icon-{expected_dim}.png")
        assert png[:8] == b"\x89PNG\r\n\x1a\n"
        w, h = struct.unpack(">II", png[16:24])
        assert (w, h) == (expected_dim, expected_dim)

    # Verify multi-size favicon.ico contains 3 entries (16, 32, 48)
    ico = read_asset_bytes("favicon.ico")
    reserved, ico_type, count = struct.unpack("<HHH", ico[:6])
    assert (reserved, ico_type, count) == (0, 1, 3)
    dims = [ico[6 + 16 * i] for i in range(3)]
    assert dims == [16, 32, 48]

    # 2. Verify SDF sample corners/center/apex/arch and deterministic regeneration
    assert sample_icon_64(0.0, 0.0) == (0, 0, 0, 0)
    assert sample_icon_64(32.0, 20.0) == (0xF8, 0xFA, 0xFC, 0xFF)
    assert sample_icon_64(32.0, 36.0) == (0x38, 0xBD, 0xF8, 0xFF)
    assert sample_icon_64(32.0, 50.0) == (0x1E, 0x29, 0x3B, 0xFF)
    assert sample_icon_64(4.0, 32.0) == (0x2A, 0x6B, 0x90, 0xFF)

    p16_a = render_icon_png(16, ssaa=2)
    p16_b = render_icon_png(16, ssaa=2)
    assert p16_a == p16_b
    ico_256 = encode_ico([(256, p16_a)])
    assert ico_256[6] == 0  # 256px encoded as 0 in ICONDIRENTRY

    with pytest.raises(ValueError, match="RGBA bytes"):
        encode_png_rgba(2, 2, b"\x00")
    with pytest.raises(ValueError, match="positive"):
        render_icon_png(0)
    with pytest.raises(ValueError, match="empty"):
        encode_ico([])

    out_dir = tmp_path / "gen_assets"
    written = generate_all_brand_assets(out_dir, dims=(64,), ico_dims=(16, 32), ssaa=4)
    assert set(written.keys()) == {"icon-64.png", "favicon.ico"}
    assert written["icon-64.png"].read_bytes() == read_asset_bytes("icon-64.png")

    # 3. Verify SEP-973 build_server_icons for stdio, HTTP, and CSP-approved external logo_url
    stdio_icons = build_server_icons(None)
    assert len(stdio_icons) == 2
    assert stdio_icons[0].src.startswith("data:image/svg+xml;base64,")
    http_icons = build_server_icons("https://agy.hackedyour.info/")
    assert len(http_icons) == 5
    assert http_icons[0].src.startswith("data:image/svg+xml;base64,")
    assert http_icons[2].src == "https://agy.hackedyour.info/icon.svg"
    assert http_icons[4].sizes == ["512x512"]
    gcs_png = "https://storage.googleapis.com/dash-hackedyour-info-assets/mcp-agy-link/icon-192.png"
    gcs_icons = build_server_icons("https://agy.hackedyour.info/", logo_url=gcs_png)
    assert len(gcs_icons) == 3
    assert gcs_icons[0].src == gcs_png
    assert gcs_icons[0].mimeType == "image/png"
    assert all("agy.hackedyour.info" not in icon.src for icon in gcs_icons)
    gcs_ico = build_server_icons(None, logo_url="https://storage.googleapis.com/b/favicon.ico")
    assert gcs_ico[0].mimeType == "image/x-icon"
    gcs_svg = build_server_icons(None, logo_url="https://storage.googleapis.com/b/icon.svg")
    assert gcs_svg[0].mimeType == "image/svg+xml"


@pytest.mark.asyncio
async def test_http_icon_endpoints_mcp_initialize_icons_and_consent_xss_csp(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "MeatloafBot"
    ws.mkdir()
    sdir = tmp_path / "state"
    cdir = tmp_path / "cache"
    cfg = AppConfig(
        default_dir=ws,
        state_dir=sdir,
        state_db_path=sdir / "state.db",
        cache_dir=cdir,
        allow_yolo=True,
        public_url="https://agy.hackedyour.info",
        trusted_proxies=("127.0.0.1",),
    )

    with StateDB(cfg.state_db_path) as sdb, tempfile.TemporaryDirectory(prefix="agyico-") as sockd:
        rc = RunnerClient(Path(sockd) / "unused.sock")

        # 1. Verify MCP stdio/in-memory `initialize` exposes SEP-973 `serverInfo.icons`
        mcp_srv = create_mcp_server(cfg, rc, state_db=sdb)
        async with create_connected_server_and_client_session(mcp_srv) as session:
            init_res = await session.initialize()
            assert init_res.serverInfo.icons is not None
            assert len(init_res.serverInfo.icons) == 5
            assert init_res.serverInfo.icons[0].src.startswith("data:image/svg+xml;base64,")
            assert init_res.serverInfo.icons[1].src.startswith("data:image/png;base64,")

        # 2. Verify all public HTTP icon routes + CORS `*` + ETag 304 + RFC 8414 `logo_uri`
        app = create_http_app(
            cfg,
            public_url="https://agy.hackedyour.info",
            trusted_proxies=("127.0.0.1",),
            runner_client=rc,
            state_db=sdb,
        )
        async with (
            _lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 56000)),
                base_url="https://agy.hackedyour.info",
            ) as cl,
        ):
            asm = (await cl.get("/.well-known/oauth-authorization-server")).json()
            assert asm["logo_uri"] == "https://agy.hackedyour.info/icon.svg"

        # Verify MCP_AGY_LOGO_URL / logo_url overrides RFC 8414 logo_uri for Gemini img-src CSP
        cfg_gcs = AppConfig.from_env(
            default_dir=ws,
            env={
                "XDG_STATE_HOME": str(tmp_path / "state_gcs"),
                "XDG_CACHE_HOME": str(tmp_path / "cache_gcs"),
                "MCP_AGY_PUBLIC_URL": "https://agy.hackedyour.info",
                "MCP_AGY_LOGO_URL": (
                    "https://storage.googleapis.com/dash-hackedyour-info-assets/"
                    "mcp-agy-link/icon-192.png"
                ),
            },
        )
        app_gcs = create_http_app(
            cfg_gcs,
            public_url="https://agy.hackedyour.info",
            trusted_proxies=("127.0.0.1",),
            runner_client=rc,
            state_db=sdb,
        )
        async with (
            _lifespan_context(app_gcs),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_gcs, client=("127.0.0.1", 56001)),
                base_url="https://agy.hackedyour.info",
            ) as cl_gcs,
        ):
            asm_gcs = (await cl_gcs.get("/.well-known/oauth-authorization-server")).json()
            assert asm_gcs["logo_uri"] == (
                "https://storage.googleapis.com/dash-hackedyour-info-assets/"
                "mcp-agy-link/icon-192.png"
            )
            prm_gcs = (await cl_gcs.get("/.well-known/oauth-protected-resource")).json()
            assert prm_gcs["logo_uri"] == (
                "https://storage.googleapis.com/dash-hackedyour-info-assets/"
                "mcp-agy-link/icon-192.png"
            )

        app_reopen = create_http_app(
            cfg,
            public_url="https://agy.hackedyour.info",
            trusted_proxies=("127.0.0.1",),
            runner_client=rc,
            state_db=sdb,
        )
        async with (
            _lifespan_context(app_reopen),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_reopen, client=("127.0.0.1", 56000)),
                base_url="https://agy.hackedyour.info",
            ) as cl,
        ):
            for route_path, asset_name in PUBLIC_ASSET_ROUTE_MAP.items():
                # Cross-origin fetch from arbitrary third-party web UI succeeds with single ACAO: *
                opt = await cl.options(
                    route_path, headers={"Origin": "https://openwebui.arbitrary.example"}
                )
                assert opt.status_code == 204
                assert opt.headers["access-control-allow-origin"] == "*"

                get_r = await cl.get(
                    route_path, headers={"Origin": "https://openwebui.arbitrary.example"}
                )
                assert get_r.status_code == 200
                assert get_r.headers.get_list("access-control-allow-origin") == ["*"]
                assert get_r.headers["x-content-type-options"] == "nosniff"
                assert get_r.content == read_asset_bytes(asset_name)
                if asset_name.endswith(".svg"):
                    assert "sandbox" in get_r.headers["content-security-policy"]

                head_r = await cl.head(route_path)
                assert head_r.status_code == 200
                assert head_r.content == b""
                assert int(head_r.headers["content-length"]) == len(read_asset_bytes(asset_name))

                etag = get_r.headers["etag"]
                not_mod = await cl.get(route_path, headers={"If-None-Match": etag})
                assert not_mod.status_code == 304

            # 3. Verify `/oauth/authorize` renders clean two-pathway cards, MeatloafBot folder,
            #    strict CSP + X-Frame-Options: DENY, and HTML-escapes `<script>alert(1)</script>`!
            sdb.create_pairing_session(
                session_id="pair-xss",
                code_digest=hash_token("ABCD-2345", key=sdb.hmac_key),
                expires_at=(datetime.now(UTC) + timedelta(seconds=600)).isoformat(),
            )
            xss_name = 'Evil <script>alert(1)</script> "App"'
            xss_redir = "http://localhost:8080/cb?x=%3Cscript%3Ealert(1)%3C/script%3E&a=1"
            dcr = await cl.post(
                "/oauth/register",
                json={"client_name": xss_name, "redirect_uris": [xss_redir]},
            )
            assert dcr.status_code == 201
            cid = dcr.json()["client_id"]
            cc = compute_s256_challenge("v" * 64)

            consent = await cl.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": xss_redir,
                    "code_challenge": cc,
                    "code_challenge_method": "S256",
                    "state": 'st"><script>alert(2)</script>',
                },
            )
            assert consent.status_code == 200
            assert consent.headers["content-security-policy"] == build_consent_csp_header(
                xss_redir, issuer="https://agy.hackedyour.info"
            )
            assert (
                "form-action 'self' http://localhost:8080;"
                in (consent.headers["content-security-policy"])
            )
            assert consent.headers["x-frame-options"] == "DENY"
            body = consent.text
            assert "<script>alert(1)</script>" not in body
            assert "<script>alert(2)</script>" not in body
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
            assert "MeatloafBot" in body
            assert "Pathway 1 - Low Permissions (agy:read):" in body
            assert "Pathway 2 - YOLO Mode (agy:yolo):" in body
            assert "Re-Approved Every Launch" in body
            assert 'name="scope_yolo" value="agy:yolo" checked' not in body

    # 4. Verify `--no-yolo` (`allow_yolo=False`) omits `scope_yolo` and Pathway 2 card completely
    no_yolo_html = render_consent_page(
        client_name="ReadOnly Guest",
        client_id="c-ro",
        redirect_uri="https://gemini.google.com/oauth/callback",
        code_challenge="c" * 43,
        state=None,
        resource="https://agy.hackedyour.info/mcp",
        csrf_token="tok",
        allow_yolo=False,
        default_dir_name="MeatloafBot",
    )
    assert "scope_read" in no_yolo_html
    assert "scope_yolo" not in no_yolo_html
    assert 'name="state"' not in no_yolo_html

    # 5. Verify build_consent_csp_header edge cases (None, bad scheme, userinfo, bad port,
    #    no host, IPv6, unsafe netloc chars, and same-issuer deduplication)
    assert build_consent_csp_header(None) == CONSENT_CSP_HEADER
    assert build_consent_csp_header("ftp://example.com/cb") == CONSENT_CSP_HEADER
    assert build_consent_csp_header("https://u:p@example.com/cb") == CONSENT_CSP_HEADER
    assert build_consent_csp_header("https://example.com:abc/cb") == CONSENT_CSP_HEADER
    assert build_consent_csp_header("https:///cb") == CONSENT_CSP_HEADER
    assert build_consent_csp_header("https://exa;mple.com/cb") == CONSENT_CSP_HEADER
    assert (
        build_consent_csp_header(
            "https://agy.hackedyour.info/cb", issuer="https://agy.hackedyour.info"
        )
        == CONSENT_CSP_HEADER
    )
    assert "form-action 'self' http://[::1]:8080;" in build_consent_csp_header(
        "http://[::1]:8080/cb", issuer="https://agy.hackedyour.info"
    )


def test_built_wheel_bundles_all_brand_assets() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    assert "src/mcp_agy_link/assets/icon.svg" in readme
    wheels = list((repo_root / "dist").glob("*py3-none-any.whl"))
    if wheels:
        with zipfile.ZipFile(wheels[0]) as zf:
            names = set(zf.namelist())
            for asset in ASSET_SPECS:
                assert f"mcp_agy_link/assets/{asset}" in names
