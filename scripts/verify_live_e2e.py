"""Forensic QA bundle auditor for AGYLINK-12 live Gemini App <-> Antigravity E2E verification."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import stat
import struct
import sys
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from mcp_agy_link.agy.catalog import open_readonly_summary_db
from mcp_agy_link.security.redactor import contains_unredacted_secret, redact

REQUIRED_SCREENSHOTS: tuple[str, ...] = (
    "01-kanban-and-connector-icon.png",
    "02-oauth-consent-pairing.png",
    "03-gemini-connected-apps-active.png",
    "04-gemini-live-start-chat-proof.png",
    "05-agy-history-visibility-proof.png",
)

_BINARY_IMAGE_SUFFIXES: frozenset[str] = frozenset({".png", ".ico", ".jpg", ".jpeg", ".webp"})
_MAX_BINARY_BYTES = 16 * 1024 * 1024
_MAX_TEXT_BYTES = 4 * 1024 * 1024
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_KV_LINE_RE = re.compile(r"^([A-Z0-9_]+)=(.*)$", re.MULTILINE)
_MANIFEST_LINE_RE = re.compile(r"^[0-9a-f]{64}  [A-Za-z0-9._/-]+$")

# Build sensitive prefix tokens dynamically so git-diff.patch self-scans never false-positive.
_YA29_PFX = "ya" + "29."
_GHP_PFX = "gh" + "p_"
_GHO_PFX = "gh" + "o_"
_GHU_PFX = "gh" + "u_"
_GHS_PFX = "gh" + "s_"
_GHR_PFX = "gh" + "r_"
_GHPAT_PFX = "github_" + "pat_"
_AIZA_PFX = "AI" + "za"
_GOCSPX_PFX = "GOC" + "SPX-"
_SK_ANT_PFX = "sk-" + "ant-"
_SK_PROJ_PFX = "sk-" + "proj-"
_AKIA_PFX = "AK" + "IA"
_PEM_BEGIN_PFX = "-----BEGIN "

_PROVIDER_RULE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("google_ya29_token", re.compile(rf"\b{re.escape(_YA29_PFX)}[A-Za-z0-9_.-]{{12,}}")),
    ("google_refresh_1slash", re.compile(r"\b1//[A-Za-z0-9_.-]{20,}")),
    ("google_gocspx_secret", re.compile(rf"\b{re.escape(_GOCSPX_PFX)}[A-Za-z0-9_.-]{{12,}}")),
    ("google_aiza_key", re.compile(rf"\b{re.escape(_AIZA_PFX)}[A-Za-z0-9_.-]{{16,}}")),
    (
        "github_pat",
        re.compile(
            rf"\b(?:{re.escape(_GHP_PFX)}|{re.escape(_GHO_PFX)}|{re.escape(_GHU_PFX)}"
            rf"|{re.escape(_GHS_PFX)}|{re.escape(_GHR_PFX)}|{re.escape(_GHPAT_PFX)})"
            r"[A-Za-z0-9_-]{12,}"
        ),
    ),
    (
        "ai_api_key",
        re.compile(
            rf"\b(?:{re.escape(_SK_ANT_PFX)}|{re.escape(_SK_PROJ_PFX)})[A-Za-z0-9_-]{{12,}}"
        ),
    ),
    ("aws_access_key", re.compile(rf"\b{re.escape(_AKIA_PFX)}[A-Z0-9]{{16}}\b")),
    (
        "pem_private_key",
        re.compile(rf"{re.escape(_PEM_BEGIN_PFX)}[A-Z0-9 ]*PRIVATE KEY-----"),
    ),
)

_QA_ARTIFACT_RULE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    *_PROVIDER_RULE_PATTERNS,
    (
        "unredacted_bearer_token",
        re.compile(r"(?i)\bBearer\s+(?!\[REDACTED\])([A-Za-z0-9._~+/=-]{8,})"),
    ),
    (
        "unredacted_oauth_query_param",
        re.compile(
            r"(?i)(?:[?&#]|&amp;)(?:code|access_token|refresh_token|client_secret|id_token)"
            r"(?:=|%3D)(?!\[REDACTED\]|%5BREDACTED%5D)([^&#\s\"'\r\n\\)>\]]{4,})"
        ),
    ),
    (
        "unredacted_oauth_field",
        re.compile(
            r"(?i)[\"']?(?:access_token|refresh_token|client_secret|antigravity-oauth-token)[\"']?"
            r"\s*[:=]\s*[\"']?(?!\[REDACTED\])(?!(?:true|false|null|none|0|1)\b)"
            r"([^\s\"',;}\]\r\n]{4,})"
        ),
    ),
    (
        "unredacted_csrf_cookie",
        re.compile(r"(?i)\b(?:__Host-)?agy_csrf\s*=\s*(?!\[REDACTED\])([^\s;,\"'\\\r\n]{4,})"),
    ),
    (
        "unredacted_cookie_header",
        re.compile(r"(?i)^\s*(?:Set-Cookie|Cookie)\s*:[ \t]*(?!\[REDACTED\]\s*$)(\S.*)"),
    ),
)


@dataclass(frozen=True, slots=True)
class AuditConfig:
    """Configuration for `verify_qa_bundle`."""

    qa_dir: Path
    cli_db_path: Path
    brain_dir: Path
    daemon_meta_path: Path
    min_width: int = 300
    min_height: int = 300


def _read_regular_bytes_nofollow(path: Path, *, max_bytes: int) -> bytes:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing symlink or non-regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > max_bytes:
            raise ValueError(f"Invalid or oversized file ({fst.st_size} bytes): {path}")
        return os.read(fd, max_bytes)
    finally:
        os.close(fd)


def parse_png_dimensions(data: bytes) -> tuple[int, int]:
    """Validate RFC 2083 PNG signature, IHDR CRC32, and IEND trailer; return ``(width, height)``."""
    if len(data) < 45 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Invalid PNG signature or truncated header")
    ihdr_len = struct.unpack(">I", data[8:12])[0]
    if ihdr_len != 13 or data[12:16] != b"IHDR":
        raise ValueError("Missing valid 13-byte IHDR chunk")
    expected_crc = zlib.crc32(data[12:29]) & 0xFFFFFFFF
    actual_crc = struct.unpack(">I", data[29:33])[0]
    if expected_crc != actual_crc:
        raise ValueError("Corrupt PNG IHDR CRC32")
    if b"IEND" not in data[-16:]:
        raise ValueError("Truncated PNG missing IEND chunk")
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


def validate_screenshots(
    qa_dir: Path,
    *,
    min_width: int = 300,
    min_height: int = 300,
) -> list[str]:
    """Verify all 5 required AGYLINK-12 PNG screenshots exist and meet minimum dimensions."""
    screenshots_dir = qa_dir / "screenshots"
    base_dir = (
        screenshots_dir if screenshots_dir.is_dir() and not screenshots_dir.is_symlink() else qa_dir
    )
    errors: list[str] = []
    for name in REQUIRED_SCREENSHOTS:
        candidate = base_dir / name
        if not candidate.exists() and base_dir != qa_dir and (qa_dir / name).exists():
            candidate = qa_dir / name
        try:
            raw = _read_regular_bytes_nofollow(candidate, max_bytes=_MAX_BINARY_BYTES)
            w, h = parse_png_dimensions(raw)
        except (OSError, ValueError) as exc:
            errors.append(f"screenshot {name}: {exc}")
            continue
        if w < min_width or h < min_height:
            errors.append(f"screenshot {name}: dimensions {w}x{h} below {min_width}x{min_height}")
    return errors


def _extract_doctor_json(text: str) -> dict[str, object] | None:
    decoder = json.JSONDecoder()
    idx = 0
    while True:
        brace = text.find("{", idx)
        if brace == -1:
            return None
        try:
            obj, end = decoder.raw_decode(text, brace)
        except json.JSONDecodeError:
            idx = brace + 1
            continue
        if isinstance(obj, dict) and "healthy" in obj and "uid_check_ok" in obj:
            return obj
        idx = max(brace + 1, end)


def _extract_section(text: str, header: str) -> str:
    marker = f"=== {header} ==="
    pos = text.find(marker)
    if pos == -1:
        return ""
    rest = text[pos + len(marker) :]
    next_hdr = rest.find("\n=== ")
    return rest if next_hdr == -1 else rest[:next_hdr]


def validate_coexistence_audit(cfg: AuditConfig) -> list[str]:
    """Verify coexistence-and-session-audit.txt, read-only SQLite summary DB, and brain/<uuid>/."""
    audit_file = cfg.qa_dir / "coexistence-and-session-audit.txt"
    errors: list[str] = []
    try:
        raw = _read_regular_bytes_nofollow(audit_file, max_bytes=_MAX_TEXT_BYTES)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return [f"coexistence-and-session-audit.txt: {exc}"]

    kv = {m.group(1): m.group(2).strip() for m in _KV_LINE_RE.finditer(text)}

    # 1. doctor --json health & UID check
    doc = _extract_doctor_json(text)
    if doc is None or doc.get("healthy") is not True or doc.get("uid_check_ok") is not True:
        errors.append("doctor --json missing or unhealthy in coexistence-and-session-audit.txt")

    # 2. agy remote-control daemon PID stability (or explicit agy 1.5.30 no-daemon fallback)
    pre_pid = kv.get("PRE_REMOTE_CONTROL_PID", "")
    post_pid = kv.get("POST_REMOTE_CONTROL_PID", "")
    daemon_exists = cfg.daemon_meta_path.exists() and not cfg.daemon_meta_path.is_symlink()

    if pre_pid == "NONE_1_5_30" and post_pid == "NONE_1_5_30":
        if daemon_exists:
            errors.append(
                "NONE_1_5_30 fallback rejected because daemon/cli-server.json exists on disk"
            )
    else:
        try:
            pre_int = int(pre_pid)
            post_int = int(post_pid)
            if pre_int <= 1 or pre_int != post_int:
                errors.append(
                    f"remote-control PID unstable or invalid: pre={pre_pid!r} post={post_pid!r}"
                )
        except ValueError:
            errors.append(f"remote-control PID markers invalid: pre={pre_pid!r} post={post_pid!r}")

    # 3. Zero lingering agy acp orphan worker processes
    if kv.get("POST_ACP_WORKER_COUNT") != "0":
        errors.append(f"POST_ACP_WORKER_COUNT must be '0', got {kv.get('POST_ACP_WORKER_COUNT')!r}")

    # 4. Created conversation UUID multi-surface visibility
    created_uuid = kv.get("CREATED_CONVERSATION_UUID", "").lower()
    if not _UUID_RE.fullmatch(created_uuid):
        errors.append(f"Invalid or missing CREATED_CONVERSATION_UUID: {created_uuid!r}")
        return errors

    conv_list_sec = _extract_section(text, "AGY_CONVERSATIONS_LIST").lower()
    if created_uuid not in conv_list_sec and created_uuid[:8] not in conv_list_sec:
        errors.append(f"UUID {created_uuid} missing from === AGY_CONVERSATIONS_LIST === section")

    rc_sec = _extract_section(text, "REMOTE_CONTROL_LIST_CONVERSATIONS").lower()
    if daemon_exists:
        if created_uuid not in rc_sec:
            errors.append(
                f"UUID {created_uuid} missing from === REMOTE_CONTROL_LIST_CONVERSATIONS ==="
            )
    elif (
        created_uuid not in rc_sec
        and "skipped_1_5_30" not in rc_sec
        and kv.get("REMOTE_CONTROL_LIST_CONVERSATIONS_STATUS")
        != "SKIPPED_1_5_30_NO_CLI_SERVER_JSON"
    ):
        errors.append(
            "Missing REMOTE_CONTROL_LIST_CONVERSATIONS UUID or explicit 1.5.30 skip marker"
        )

    # Read-only SQLite summary DB check (?mode=ro + query_only = ON)
    try:
        with contextlib.closing(open_readonly_summary_db(cfg.cli_db_path)) as conn:
            qo = conn.execute("PRAGMA query_only;").fetchone()
            if qo is None or int(qo[0]) != 1:
                errors.append("conversation_summaries.db failed PRAGMA query_only assertion")
            row = conn.execute(
                "SELECT conversation_id FROM conversation_summaries "
                "WHERE lower(conversation_id) = ?",
                (created_uuid,),
            ).fetchone()
            if row is None:
                errors.append(f"UUID {created_uuid} not found in {cfg.cli_db_path}")
    except Exception as exc:
        errors.append(f"conversation_summaries.db check failed: {exc}")

    # brain/<uuid>/ & transcript.jsonl check
    conv_brain = cfg.brain_dir / created_uuid
    if conv_brain.is_symlink() or not conv_brain.is_dir():
        errors.append(f"brain/<uuid>/ directory missing or symlinked: {conv_brain}")
    else:
        transcript = conv_brain / ".system_generated" / "logs" / "transcript.jsonl"
        has_valid_file = False
        if not transcript.is_symlink() and transcript.is_file() and transcript.stat().st_size > 0:
            has_valid_file = True
        else:
            for md in conv_brain.glob("*.md"):
                if not md.is_symlink() and md.is_file() and md.stat().st_size > 0:
                    has_valid_file = True
                    break
        if not has_valid_file:
            errors.append(f"No non-empty transcript.jsonl or .md artifact in {conv_brain}")

    return errors


def scan_qa_dir_for_leaks(qa_dir: Path) -> list[str]:
    """Scan all QA files recursively for unredacted credentials without echoing leaked values."""
    errors: list[str] = []
    for entry in sorted(qa_dir.rglob("*")):
        rel = entry.relative_to(qa_dir)
        st = os.lstat(entry)
        if stat.S_ISLNK(st.st_mode):
            errors.append(f"{rel}: symlink forbidden inside QA proof directory")
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if entry.name.startswith(".env"):
            errors.append(f"{rel}: .env file forbidden inside QA proof directory")
            continue
        suffix = entry.suffix.lower()
        if suffix in _BINARY_IMAGE_SUFFIXES:
            raw_img = _read_regular_bytes_nofollow(entry, max_bytes=_MAX_BINARY_BYTES)
            if suffix == ".png" and raw_img[:8] != b"\x89PNG\r\n\x1a\n":
                errors.append(f"{rel}: .png extension lacks valid PNG magic bytes")
            continue

        try:
            raw_txt = _read_regular_bytes_nofollow(entry, max_bytes=_MAX_TEXT_BYTES)
            content = raw_txt.decode("utf-8")
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            errors.append(f"{rel}: unreadable text artifact ({exc})")
            continue

        if entry.name == "git-diff.patch":
            for lineno, line in enumerate(content.splitlines(), start=1):
                for rule_name, pat in _PROVIDER_RULE_PATTERNS:
                    if pat.search(line):
                        errors.append(f"{rel}:{lineno}: secret detected ({rule_name})")
            continue

        if entry.name == "changed-files-manifest.txt":
            for lineno, line in enumerate(content.splitlines(), start=1):
                if not line.strip():
                    continue
                if not _MANIFEST_LINE_RE.fullmatch(line):
                    errors.append(f"{rel}:{lineno}: malformed sha256sum manifest line")
            continue

        for lineno, line in enumerate(content.splitlines(), start=1):
            for rule_name, pat in _QA_ARTIFACT_RULE_PATTERNS:
                if pat.search(line):
                    errors.append(f"{rel}:{lineno}: unredacted secret detected ({rule_name})")

        if contains_unredacted_secret(content):
            errors.append(f"{rel}: redactor flagged unredacted credential or high-entropy secret")

    return errors


scan_qa_dir_for_secrets = scan_qa_dir_for_leaks


def verify_qa_bundle(cfg: AuditConfig) -> list[str]:
    """Run all AGYLINK-12 forensic checks and return violation descriptions (empty == pass)."""
    if cfg.qa_dir.is_symlink() or not cfg.qa_dir.is_dir():
        return [f"QA directory missing or symlinked: {cfg.qa_dir}"]
    violations: list[str] = []
    violations.extend(
        validate_screenshots(cfg.qa_dir, min_width=cfg.min_width, min_height=cfg.min_height)
    )
    violations.extend(validate_coexistence_audit(cfg))
    violations.extend(scan_qa_dir_for_leaks(cfg.qa_dir))
    return violations


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for `scripts/verify_live_e2e.py`."""
    parser = argparse.ArgumentParser(
        description="Audit AGYLINK-12 live E2E proof packet, native history, and zero secret leaks."
    )
    parser.add_argument(
        "qa_dir",
        nargs="?",
        default="docs/qa/AGYLINK-12",
        help="Path to QA proof packet directory (default: docs/qa/AGYLINK-12).",
    )
    parser.add_argument(
        "--cli-db-path",
        type=Path,
        default=None,
        help="Override path to conversation_summaries.db.",
    )
    parser.add_argument(
        "--brain-dir",
        type=Path,
        default=None,
        help="Override path to Antigravity brain/ directory.",
    )
    parser.add_argument(
        "--daemon-meta-path",
        type=Path,
        default=None,
        help="Override path to daemon/cli-server.json.",
    )
    parser.add_argument("--min-width", type=int, default=300, help="Minimum screenshot width.")
    parser.add_argument("--min-height", type=int, default=300, help="Minimum screenshot height.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 on pass, 1 on audit failure, or 2 on bad CLI arguments."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.min_width <= 0 or args.min_height <= 0:
        print("Error: --min-width and --min-height must be positive integers.", file=sys.stderr)
        return 2

    default_home = Path.home() / ".gemini" / "antigravity-cli"
    cli_db = (
        args.cli_db_path
        if args.cli_db_path is not None
        else (default_home / "conversation_summaries.db")
    )
    brain = args.brain_dir if args.brain_dir is not None else (default_home / "brain")
    daemon_meta = (
        args.daemon_meta_path
        if args.daemon_meta_path is not None
        else (cli_db.parent / "daemon" / "cli-server.json")
    )

    cfg = AuditConfig(
        qa_dir=Path(args.qa_dir),
        cli_db_path=cli_db,
        brain_dir=brain,
        daemon_meta_path=daemon_meta,
        min_width=int(args.min_width),
        min_height=int(args.min_height),
    )
    violations = verify_qa_bundle(cfg)
    if violations:
        print(f"Live E2E QA audit FAILED ({len(violations)} violation(s)):", file=sys.stderr)
        for v in violations:
            print(f"  - {redact(v)}", file=sys.stderr)
        return 1

    print(
        f"Live E2E QA audit PASSED ({len(REQUIRED_SCREENSHOTS)} screenshots, native history, "
        "remote-control coexistence, and 0 unredacted secrets verified)."
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
