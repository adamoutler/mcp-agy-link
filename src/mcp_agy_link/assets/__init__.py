"""Brand icon assets, deterministic stdlib 4x-SSAA SDF rasterizer, and SEP-973 MCP Icon metadata."""

from __future__ import annotations

import base64
import functools
import math
import struct
import zlib
from collections.abc import Sequence
from importlib.resources import files
from pathlib import Path

from mcp import types

RGBA = tuple[int, int, int, int]

ASSET_SPECS: dict[str, str] = {
    "icon.svg": "image/svg+xml; charset=utf-8",
    "icon-64.png": "image/png",
    "icon-192.png": "image/png",
    "icon-512.png": "image/png",
    "favicon.ico": "image/x-icon",
}

_BG_FILL: RGBA = (0x1E, 0x29, 0x3B, 0xFF)
_BORDER_COL: RGBA = (0x2A, 0x6B, 0x90, 0xFF)
_SKY_400: RGBA = (0x38, 0xBD, 0xF8, 0xFF)
_SLATE_50: RGBA = (0xF8, 0xFA, 0xFC, 0xFF)


@functools.lru_cache(maxsize=16)
def read_asset_bytes(filename: str) -> bytes:
    """Read packaged brand asset bytes via ``importlib.resources``."""
    if filename not in ASSET_SPECS:
        raise KeyError(f"Unknown brand asset: {filename!r}")
    return files("mcp_agy_link.assets").joinpath(filename).read_bytes()


@functools.lru_cache(maxsize=1)
def icon_svg_markup() -> str:
    """Return raw UTF-8 SVG markup for ``icon.svg``."""
    return read_asset_bytes("icon.svg").decode("utf-8").strip()


@functools.lru_cache(maxsize=1)
def icon_svg_data_uri() -> str:
    """Return ``data:image/svg+xml;base64,...`` URI for ``icon.svg``."""
    b64 = base64.b64encode(read_asset_bytes("icon.svg")).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


@functools.lru_cache(maxsize=1)
def icon_png64_data_uri() -> str:
    """Return ``data:image/png;base64,...`` URI for ``icon-64.png``."""
    b64 = base64.b64encode(read_asset_bytes("icon-64.png")).decode("ascii")
    return f"data:image/png;base64,{b64}"


def _infer_icon_mime(url: str) -> str:
    lower = url.split("?", 1)[0].lower()
    if lower.endswith(".png"):
        return "image/png"
    if lower.endswith(".ico"):
        return "image/x-icon"
    return "image/svg+xml"


def build_server_icons(
    public_issuer: str | None = None,
    *,
    logo_url: str | None = None,
) -> list[types.Icon]:
    """Build SEP-973 MCP ``Implementation.icons`` descriptors for stdio and HTTP transports.

    When an external CSP-approved ``logo_url`` (such as ``https://storage.googleapis.com/...``)
    is configured, it is placed first and same-origin ``public_issuer`` URLs are omitted so
    clients like Google Gemini Web UI (``gemini.google.com``) never select a CSP-blocked
    ``https://<fqdn>/icon.svg`` fallback under ``img-src https://*.googleapis.com ... data:``.
    """
    icons: list[types.Icon] = []
    if logo_url:
        icons.append(types.Icon(src=logo_url, mimeType=_infer_icon_mime(logo_url), sizes=["any"]))
    icons.extend(
        [
            types.Icon(src=icon_svg_data_uri(), mimeType="image/svg+xml", sizes=["any"]),
            types.Icon(src=icon_png64_data_uri(), mimeType="image/png", sizes=["64x64"]),
        ]
    )
    if public_issuer and not logo_url:
        base = public_issuer.rstrip("/")
        icons.extend(
            [
                types.Icon(src=f"{base}/icon.svg", mimeType="image/svg+xml", sizes=["any"]),
                types.Icon(
                    src=f"{base}/assets/icon-192.png", mimeType="image/png", sizes=["192x192"]
                ),
                types.Icon(
                    src=f"{base}/assets/icon-512.png", mimeType="image/png", sizes=["512x512"]
                ),
            ]
        )
    return icons


def _sd_round_rect(
    px: float, py: float, cx: float, cy: float, hx: float, hy: float, r: float
) -> float:
    qx = abs(px - cx) - (hx - r)
    qy = abs(py - cy) - (hy - r)
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def _sd_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    t = max(0.0, min(1.0, (wx * vx + wy * vy) / (vx * vx + vy * vy)))
    return math.hypot(wx - t * vx, wy - t * vy)


def sample_icon_64(x: float, y: float) -> RGBA:
    """Evaluate exact 64x64 SVG geometry at subpixel coordinate ``(x, y)``."""
    d_box = _sd_round_rect(x, y, 32.0, 32.0, 28.0, 28.0, 14.0)
    if d_box > 1.0:
        return (0, 0, 0, 0)
    if math.hypot(x - 32.0, y - 20.0) <= 4.0:
        return _SLATE_50
    d_arch = min(
        _sd_segment(x, y, 16.0, 44.0, 32.0, 20.0),
        _sd_segment(x, y, 32.0, 20.0, 48.0, 44.0),
    )
    if d_arch <= 3.0 or _sd_segment(x, y, 22.0, 36.0, 42.0, 36.0) <= 2.0:
        return _SKY_400
    if d_box >= -1.0:
        return _BORDER_COL
    return _BG_FILL


def encode_png_rgba(width: int, height: int, rgba: bytes) -> bytes:
    """Encode raw RGBA pixel buffer into a deterministic RFC 2083 PNG."""
    if len(rgba) != width * height * 4:
        raise ValueError(f"Expected {width * height * 4} RGBA bytes, got {len(rgba)}")

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    stride = width * 4
    scanlines = bytearray()
    for row in range(height):
        scanlines.append(0)
        start = row * stride
        scanlines.extend(rgba[start : start + stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(scanlines), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", compressed)
        + _chunk(b"IEND", b"")
    )


def render_icon_png(size: int, *, ssaa: int = 4) -> bytes:
    """Rasterize the 64x64 brand mark to a ``size x size`` RGBA PNG using premultiplied SSAA."""
    if size <= 0 or ssaa <= 0:
        raise ValueError("size and ssaa must be positive integers")
    scale = 64.0 / float(size)
    samples = ssaa * ssaa
    offsets = [(i + 0.5) / float(ssaa) for i in range(ssaa)]
    buf = bytearray(size * size * 4)
    idx = 0
    for py in range(size):
        ys = [(py + off) * scale for off in offsets]
        for px in range(size):
            xs = [(px + off) * scale for off in offsets]
            pr = pg = pb = pa = 0.0
            for sy in ys:
                for sx in xs:
                    r, g, b, a = sample_icon_64(sx, sy)
                    if a:
                        af = a / 255.0
                        pr += r * af
                        pg += g * af
                        pb += b * af
                        pa += a
            if pa <= 0.0:
                idx += 4
                continue
            out_a = min(255, max(0, round(pa / samples)))
            alpha_sum = pa / 255.0
            out_r = min(255, max(0, round(pr / alpha_sum)))
            out_g = min(255, max(0, round(pg / alpha_sum)))
            out_b = min(255, max(0, round(pb / alpha_sum)))
            buf[idx] = out_r
            buf[idx + 1] = out_g
            buf[idx + 2] = out_b
            buf[idx + 3] = out_a
            idx += 4
    return encode_png_rgba(size, size, bytes(buf))


def encode_ico(png_entries: Sequence[tuple[int, bytes]]) -> bytes:
    """Pack multiple ``(dimension, png_bytes)`` entries into a multi-size ``.ico`` container."""
    if not png_entries:
        raise ValueError("png_entries must not be empty")
    header = struct.pack("<HHH", 0, 1, len(png_entries))
    offset = 6 + 16 * len(png_entries)
    dir_entries: list[bytes] = []
    payloads: list[bytes] = []
    for dim, png_data in png_entries:
        dim_byte = 0 if dim >= 256 else dim
        dir_entries.append(
            struct.pack("<BBBBHHII", dim_byte, dim_byte, 0, 0, 1, 32, len(png_data), offset)
        )
        payloads.append(png_data)
        offset += len(png_data)
    return header + b"".join(dir_entries) + b"".join(payloads)


def generate_all_brand_assets(
    output_dir: Path,
    *,
    dims: Sequence[int] = (64, 192, 512),
    ico_dims: Sequence[int] = (16, 32, 48),
    ssaa: int = 4,
) -> dict[str, Path]:
    """Deterministically generate ``icon-64/192/512.png`` and multi-size ``favicon.ico``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for dim in dims:
        name = f"icon-{dim}.png"
        target = output_dir / name
        target.write_bytes(render_icon_png(dim, ssaa=ssaa))
        written[name] = target
    ico_entries = [(d, render_icon_png(d, ssaa=ssaa)) for d in ico_dims]
    ico_path = output_dir / "favicon.ico"
    ico_path.write_bytes(encode_ico(ico_entries))
    written["favicon.ico"] = ico_path
    read_asset_bytes.cache_clear()
    icon_png64_data_uri.cache_clear()
    return written
