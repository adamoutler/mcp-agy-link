"""60-second `mcp-agy-link pair` pre-flight wizard and single-session 10-minute pairing manager."""

from __future__ import annotations

import logging
import secrets
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TextIO

from mcp_agy_link.agy.catalog import discover_projects
from mcp_agy_link.agy.doctor import DoctorReport, run_doctor
from mcp_agy_link.config import AppConfig
from mcp_agy_link.store.state_db import StateDB, hash_token
from mcp_agy_link.tunnel.detect import IngressReport, detect_ingress

PAIRING_TTL_SECONDS = 600.0
_PAIRING_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
logger = logging.getLogger(__name__)


def generate_pairing_code() -> str:
    """Generate an unambiguous 8-character CSPRNG pairing code formatted as ``XXXX-XXXX``."""
    left = "".join(secrets.choice(_PAIRING_ALPHABET) for _ in range(4))
    right = "".join(secrets.choice(_PAIRING_ALPHABET) for _ in range(4))
    return f"{left}-{right}"


def run_pair_wizard(
    config: AppConfig,
    *,
    public_url: str | None = None,
    agy_bin: str | None = None,
    dry_run: bool = False,
    timeout_seconds: float = PAIRING_TTL_SECONDS,
    poll_interval: float = 0.5,
    projects_dir: Path | None = None,
    cli_db_path: Path | None = None,
    doctor_fn: Callable[..., DoctorReport] = run_doctor,
    ingress_fn: Callable[..., IngressReport] = detect_ingress,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Run desk pre-flight checks and manage a single 10-minute OAuth 2.1 pairing window."""
    out_stream = sys.stdout if out is None else out
    err_stream = sys.stderr if err is None else err

    if timeout_seconds <= 0:
        print("Error: --timeout must be greater than 0 seconds.", file=err_stream)
        return 2

    # 1. Fail-closed UID/root, Landlock/bwrap, and live agy acp handshake pre-flight
    doc = doctor_fn(
        agy_bin=agy_bin,
        workspace_root=config.default_dir,
        cli_db_path=cli_db_path,
    )
    if doc.euid == 0 or not doc.uid_check_ok or not doc.healthy:
        print("Pre-flight check FAILED (refusing to open pairing window):", file=err_stream)
        print(doc.to_human(), file=err_stream)
        return 1

    # 2. Default workspace & discovered projects summary
    target_projects_dir = (
        projects_dir
        if projects_dir is not None
        else (Path.home() / ".gemini" / "config" / "projects")
    )
    projects = discover_projects(target_projects_dir, default_dir=config.default_dir)
    yolo_label = (
        "ENABLED (re-approved every launch)" if config.allow_yolo else "DISABLED (--no-yolo)"
    )
    sandbox_label = (
        f"Landlock ABI v{doc.landlock_abi}"
        if doc.landlock_abi > 0
        else ("bubblewrap (bwrap)" if doc.bwrap_ok else "VFS sandbox")
    )

    print("=== mcp-agy-link Pre-Flight Summary ===", file=out_stream)
    print(f"  Default folder (--default-dir): {config.default_dir}", file=out_stream)
    print(
        f"  Discovered projects:            {len(projects)}"
        + (
            f" ({', '.join(p.name for p in projects[:5])})"
            if projects
            else " (default folder ready)"
        ),
        file=out_stream,
    )
    print(f"  UID / Split-brain guard:        OK (uid={doc.euid})", file=out_stream)
    print(
        f"  Pathway 1 (Low Permissions):    OK ({sandbox_label} + PreToolUse guard)",
        file=out_stream,
    )
    print(f"  Pathway 2 (YOLO Mode):          {yolo_label}", file=out_stream)
    print(f"  Antigravity ACP handshake:      OK ({doc.acp_handshake_detail})", file=out_stream)

    # 3. Persistent HTTPS ingress check
    effective_url = public_url if public_url is not None else config.public_url
    ingress = ingress_fn(effective_url)
    for w in ingress.warnings:
        print(
            f"  WARNING: {w}",
            file=err_stream if not ingress.ok or not ingress.persistent else out_stream,
        )

    if not ingress.ok or ingress.mcp_url is None or ingress.public_issuer is None:
        print("\nIngress pre-flight FAILED: no valid remote HTTPS URL configured.", file=err_stream)
        for rem in ingress.remediation:
            print(f"  - {rem}", file=err_stream)
        print(f"  - {ingress.local_stdio_hint}", file=err_stream)
        return 1

    persist_tag = "PERSISTENT" if ingress.persistent else "EPHEMERAL (WARNING: rotates on reboot)"
    print(f"  Ingress ({ingress.kind}):      {ingress.mcp_url} [{persist_tag}]", file=out_stream)
    for rem in ingress.remediation:
        print(f"  Note: {rem}", file=out_stream)

    if dry_run:
        print(
            "\nDry run complete: pre-flight checks passed (no pairing window opened).",
            file=out_stream,
        )
        out_stream.flush()
        return 0

    # 4. Single active 10-minute pairing session in StateDB
    ttl = min(float(timeout_seconds), PAIRING_TTL_SECONDS)
    with StateDB(config.state_db_path) as sdb:
        prior_closed = sdb.invalidate_active_pairing_sessions()
        session_id = f"pair-{secrets.token_hex(16)}"
        raw_code = generate_pairing_code()
        code_digest = hash_token(raw_code, key=sdb.hmac_key)
        expires_at = (datetime.now(UTC) + timedelta(seconds=ttl)).isoformat()
        sdb.create_pairing_session(
            session_id=session_id,
            code_digest=code_digest,
            expires_at=expires_at,
        )

        if prior_closed > 0:
            print(
                f"\nInvalidated {prior_closed} prior active pairing session(s) "
                "(single active code enforced).",
                file=out_stream,
            )

        print("\n=== 60-Second Gemini / MCP Pairing Window OPEN ===", file=out_stream)
        print(f"  MCP Connector URL:   {ingress.mcp_url}", file=out_stream)
        print(f"  One-Time Pair Code:  {raw_code}  (expires in {int(ttl)}s)", file=out_stream)
        print("\nNext Steps:", file=out_stream)
        print(
            f"  1. Ensure HTTP server is running: mcp-agy-link up "
            f"--public-url {ingress.public_issuer} --default-dir {config.default_dir}",
            file=out_stream,
        )
        print(
            "  2. In Google Gemini (https://gemini.google.com/devmode or Connected Apps), "
            f"add custom MCP URL: {ingress.mcp_url}",
            file=out_stream,
        )
        print(
            f"  3. Enter pairing code {raw_code} on the consent screen and click Approve.",
            file=out_stream,
        )
        print("\nWaiting for OAuth 2.1 authorization (press Ctrl+C to cancel)...", file=out_stream)
        out_stream.flush()

        deadline = monotonic_fn() + ttl
        final_status = "active"
        try:
            while True:
                cur_status = sdb.get_pairing_session_status(session_id)
                if cur_status is not None and cur_status != "active":
                    final_status = cur_status
                    break
                remaining = deadline - monotonic_fn()
                if remaining <= 0:
                    break
                sleep_fn(min(poll_interval, remaining))
        except KeyboardInterrupt:
            print("\nPairing cancelled via SIGINT; pairing window closed.", file=err_stream)
            return 130
        finally:
            if final_status == "active":
                sdb.invalidate_pairing_session(session_id)

        if final_status == "approved":
            print(
                "\nPairing complete! Client linked persistently and pairing window closed.",
                file=out_stream,
            )
            out_stream.flush()
            return 0

        if final_status == "locked_out":
            logger.warning("pairing.wizard_locked_out session_id=%s", session_id)
            print(
                "\nPairing FAILED: pairing session locked out after repeated invalid attempts.",
                file=err_stream,
            )
            return 1

        if final_status == "invalidated":
            logger.warning("pairing.wizard_invalidated session_id=%s", session_id)
            print(
                "\nPairing FAILED: pairing session was invalidated before completion.",
                file=err_stream,
            )
            return 1

        print(
            "\nPairing window timed out without authorization; pairing code invalidated.",
            file=err_stream,
        )
        return 1
