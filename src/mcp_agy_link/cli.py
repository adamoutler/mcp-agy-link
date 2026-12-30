"""Command-line interface dispatcher for mcp-agy-link."""

from __future__ import annotations

import argparse
import json
import os
import sys
import unicodedata
from collections.abc import Sequence
from pathlib import Path

from mcp_agy_link import __version__
from mcp_agy_link.agy.proc_safety import set_process_non_dumpable

_MAX_HOOK_STDIN_BYTES = 1024 * 1024
_MAX_HOOK_REASON_LEN = 240
_LOOPBACK_BIND_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})


def _refuse_root_execution(subcommand: str) -> bool:
    """Fail closed when invoked as root (euid == 0)."""
    if os.geteuid() == 0:
        print(
            f"Refusing to run 'mcp-agy-link {subcommand}' as root (euid=0).",
            file=sys.stderr,
        )
        return True
    return False


def _enforce_startup_non_dumpable(subcommand: str) -> bool:
    """Enforce ``prctl(PR_SET_DUMPABLE, 0)`` at CLI startup; fail closed if False on Linux."""
    ok = set_process_non_dumpable()
    if not ok and sys.platform == "linux":
        print(
            f"Refusing to run 'mcp-agy-link {subcommand}': "
            "prctl(PR_SET_DUMPABLE, 0) failed on Linux.",
            file=sys.stderr,
        )
        return False
    return True


def _safe_hook_reason(prefix: str, exc: BaseException) -> str:
    """Return a single-line, redacted, length-bounded hook-guard denial reason."""
    from mcp_agy_link.security.redactor import redact_unclosed_secrets

    raw = f"{prefix}: {type(exc).__name__}: {exc}"
    cleaned = redact_unclosed_secrets(raw).replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:_MAX_HOOK_REASON_LEN]


def _resolve_cli_unattended_yolo(args: argparse.Namespace) -> bool | None:
    """Resolve CLI unattended-YOLO override (None defers to env/default True)."""
    if args.require_yolo_elicitation:
        return False
    if args.allow_unattended_yolo:
        return True
    return None


_SUBCOMMANDS: tuple[tuple[str, str], ...] = (
    ("doctor", "Verify local Antigravity runtime, permissions, and sandbox readiness."),
    ("hook-guard", "Run pre-execution hook guard."),
    ("runnerd", "Start or manage the local async runner daemon."),
    ("stdio", "Run MCP server over stdio."),
    ("up", "Start the Streamable HTTP MCP server."),
    ("pair", "Create or manage a pairing session."),
    ("auth", "Manage OAuth 2.1 clients and tokens."),
)

_RUNTIME_CONFIG_SUBCOMMANDS: frozenset[str] = frozenset({"runnerd", "stdio", "up", "pair"})


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="mcp-agy-link",
        description="Bridge remote and local AI clients to Google Antigravity.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    for name, help_text in _SUBCOMMANDS:
        sub = subparsers.add_parser(name, help=help_text)
        if name == "doctor":
            sub.add_argument(
                "--json",
                action="store_true",
                dest="json_output",
                help="Output diagnostic report as JSON.",
            )
            sub.add_argument(
                "--agy-bin",
                default=None,
                help="Path or command for the agy CLI binary.",
            )
            sub.add_argument(
                "--workspace",
                type=str,
                default=None,
                help="Workspace root to use for the sandboxed ACP probe.",
            )
        elif name == "hook-guard":
            sub.add_argument(
                "--workspace",
                type=str,
                default=".",
                help="Workspace root directory for path validation.",
            )
            sub.add_argument(
                "--pathway",
                choices=("low", "yolo"),
                default="low",
                help="Execution pathway policy (low or yolo).",
            )
            sub.add_argument(
                "--state-dir",
                type=str,
                default=None,
                help="Explicit mcp-agy-link state_dir to protect.",
            )
            sub.add_argument(
                "--home-dir",
                type=str,
                default=None,
                help="Explicit home directory for state_dir/vault resolution.",
            )
        elif name in _RUNTIME_CONFIG_SUBCOMMANDS:
            sub.add_argument(
                "--default-dir",
                type=str,
                default=None,
                help="Default workspace directory when project is omitted.",
            )
            sub.add_argument(
                "--no-yolo",
                action="store_true",
                default=False,
                help="Disable the send_msg_yolo pathway.",
            )
            sub.add_argument(
                "--allow-unattended-yolo",
                action="store_true",
                default=None,
                help=(
                    "Allow send_msg_yolo on headless clients that lack MCP elicitation/create "
                    "(enabled by default when YOLO is enabled)."
                ),
            )
            sub.add_argument(
                "--require-yolo-elicitation",
                action="store_true",
                default=False,
                help=(
                    "Fail closed on send_msg_yolo when a client does not support "
                    "MCP elicitation/create."
                ),
            )
            if name in ("runnerd", "stdio", "up", "pair"):
                sub.add_argument(
                    "--agy-bin",
                    default=None,
                    help="Path or command for the agy CLI binary.",
                )
                sub.add_argument(
                    "--logo-url",
                    type=str,
                    default=None,
                    help=(
                        "CSP-approved external HTTPS icon URL for Gemini UI "
                        "(e.g. https://storage.googleapis.com/.../icon.svg)."
                    ),
                )
            if name in ("runnerd", "stdio", "up"):
                sub.add_argument(
                    "--socket-path",
                    type=str,
                    default=None,
                    help="Override path for the 0600 Unix domain socket.",
                )
            if name == "pair":
                sub.add_argument(
                    "--public-url",
                    type=str,
                    default=None,
                    help="Canonical external HTTPS URL (e.g. https://agy.example.com).",
                )
                sub.add_argument(
                    "--dry-run",
                    action="store_true",
                    default=False,
                    help="Run pre-flight checks without opening a pairing window.",
                )
                sub.add_argument(
                    "--timeout",
                    type=float,
                    default=600.0,
                    help="Seconds to wait for pairing completion (max 600, default 600).",
                )
            if name == "up":
                sub.add_argument(
                    "--public-url",
                    type=str,
                    default=None,
                    help="Canonical external HTTPS URL (e.g. https://agy.example.com).",
                )
                sub.add_argument(
                    "--bind",
                    type=str,
                    default="127.0.0.1",
                    help="Bind address (default 127.0.0.1).",
                )
                sub.add_argument(
                    "--port",
                    type=int,
                    default=8787,
                    help="Bind port (default 8787).",
                )
                sub.add_argument(
                    "--trusted-proxy",
                    action="append",
                    default=None,
                    help="Trusted reverse proxy IP/CIDR (comma-separated or repeatable).",
                )
        elif name == "auth":
            auth_sub = sub.add_subparsers(dest="auth_action", metavar="ACTION")
            list_p = auth_sub.add_parser("list", help="List registered OAuth 2.1 clients.")
            list_p.add_argument(
                "--json",
                action="store_true",
                dest="json_output",
                help="Output client list as JSON.",
            )
            rev_p = auth_sub.add_parser("revoke", help="Revoke OAuth 2.1 client and tokens.")
            rev_p.add_argument(
                "--all",
                action="store_true",
                dest="revoke_all",
                help="Revoke all registered OAuth 2.1 clients and tokens.",
            )
            rev_p.add_argument(
                "client_id",
                nargs="?",
                default=None,
                type=str,
                help="Client ID to revoke (or pass --all).",
            )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command is None:
        parser.print_help()
        return 2
    if args.command == "doctor":
        from mcp_agy_link.agy.doctor import run_doctor

        ws = Path(args.workspace) if args.workspace else None
        report = run_doctor(agy_bin=args.agy_bin, workspace_root=ws)
        print(report.to_json() if args.json_output else report.to_human())
        return 0 if report.healthy else 1
    if args.command == "hook-guard":
        from mcp_agy_link.config import validate_safe_workspace_root
        from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use

        def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
            seen_norm: set[str] = set()
            out: dict[str, object] = {}
            for k, v in pairs:
                k_norm = unicodedata.normalize("NFKC", k).casefold()
                if k_norm in seen_norm:
                    raise ValueError(f"Duplicate or case-colliding JSON key: {k!r}")
                seen_norm.add(k_norm)
                out[k] = v
            return out

        def _reject_json_constant(val: str) -> object:
            raise ValueError(f"Non-standard JSON constant rejected: {val}")

        try:
            buf = getattr(sys.stdin, "buffer", None)
            if buf is not None:
                raw_bytes = buf.read(_MAX_HOOK_STDIN_BYTES + 1)
            else:
                raw_bytes = sys.stdin.read(_MAX_HOOK_STDIN_BYTES + 1).encode("utf-8")
            if len(raw_bytes) > _MAX_HOOK_STDIN_BYTES:
                print(
                    json.dumps(
                        {"decision": "deny", "reason": "Hook payload exceeds 1 MiB size limit."}
                    )
                )
                return 0
            raw_stdin = raw_bytes.decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            print(
                json.dumps(
                    {
                        "decision": "deny",
                        "reason": _safe_hook_reason("Malformed hook stdin", exc),
                    }
                )
            )
            return 0

        if not raw_stdin.strip():
            print(json.dumps({"decision": "deny", "reason": "Empty hook payload on stdin."}))
            return 0
        try:
            payload = json.loads(
                raw_stdin,
                object_pairs_hook=_reject_dup_keys,
                parse_constant=_reject_json_constant,
            )
            json.dumps(payload, ensure_ascii=False).encode("utf-8")
        except (ValueError, RecursionError, UnicodeEncodeError) as exc:
            print(
                json.dumps(
                    {
                        "decision": "deny",
                        "reason": _safe_hook_reason("Malformed JSON payload", exc),
                    }
                )
            )
            return 0
        if not isinstance(payload, dict):
            print(json.dumps({"decision": "deny", "reason": "Hook payload must be a JSON object."}))
            return 0
        try:
            home_dir = Path(args.home_dir) if args.home_dir else None
            state_dir = Path(args.state_dir) if args.state_dir else None
            validated_ws = validate_safe_workspace_root(
                Path(args.workspace),
                home_dir=home_dir,
                state_dir=state_dir,
            )
            decision = evaluate_pre_tool_use(
                payload,
                workspace_root=validated_ws,
                pathway=args.pathway,
                state_dir=state_dir,
                home_dir=home_dir,
            )
        except Exception as exc:  # noqa: BLE001
            print(
                json.dumps(
                    {
                        "decision": "deny",
                        "reason": _safe_hook_reason("Hook guard error", exc),
                    }
                )
            )
            return 0
        print(json.dumps(decision))
        return 0
    if args.command == "runnerd":
        import asyncio

        from mcp_agy_link.config import AppConfig
        from mcp_agy_link.logging_utils import configure_logging
        from mcp_agy_link.runner.daemon import RunnerDaemon

        if _refuse_root_execution("runnerd"):
            return 1
        if not _enforce_startup_non_dumpable("runnerd"):
            return 1
        configure_logging()
        cfg = AppConfig.from_env(
            default_dir=args.default_dir,
            no_yolo=args.no_yolo,
            allow_unattended_yolo=_resolve_cli_unattended_yolo(args),
            logo_url=args.logo_url,
        )
        agy_bin = (args.agy_bin,) if args.agy_bin else ("agy",)
        sock = Path(args.socket_path) if args.socket_path else None
        daemon = RunnerDaemon(cfg, socket_path=sock, agy_bin=agy_bin)
        try:
            asyncio.run(daemon.serve_forever())
        except KeyboardInterrupt:
            return 0
        return 0
    if args.command == "stdio":
        import asyncio

        from mcp_agy_link.config import AppConfig
        from mcp_agy_link.logging_utils import configure_logging
        from mcp_agy_link.mcp_server.server import run_stdio_server

        if _refuse_root_execution("stdio"):
            return 1
        if not _enforce_startup_non_dumpable("stdio"):
            return 1
        configure_logging()
        cfg = AppConfig.from_env(
            default_dir=args.default_dir,
            no_yolo=args.no_yolo,
            allow_unattended_yolo=_resolve_cli_unattended_yolo(args),
            logo_url=args.logo_url,
        )
        agy_bin = (args.agy_bin,) if args.agy_bin else ("agy",)
        sock = Path(args.socket_path) if args.socket_path else None
        try:
            asyncio.run(run_stdio_server(cfg, socket_path=sock, agy_bin=agy_bin))
        except KeyboardInterrupt:
            return 0
        return 0
    if args.command == "up":
        import uvicorn

        from mcp_agy_link.config import AppConfig, _validate_http_url, validate_trusted_proxies
        from mcp_agy_link.logging_utils import build_uvicorn_log_config, configure_logging
        from mcp_agy_link.mcp_server.http_app import create_http_app

        if _refuse_root_execution("up"):
            return 1
        if not _enforce_startup_non_dumpable("up"):
            return 1
        configure_logging()
        cfg = AppConfig.from_env(
            default_dir=args.default_dir,
            no_yolo=args.no_yolo,
            allow_unattended_yolo=_resolve_cli_unattended_yolo(args),
            logo_url=args.logo_url,
        )
        validated_public = (
            _validate_http_url(args.public_url, field_name="public_url")
            if args.public_url is not None
            else None
        )
        effective_public = validated_public or cfg.public_url
        norm_bind = str(args.bind).strip().strip("[]").lower()
        if not effective_public and norm_bind not in _LOOPBACK_BIND_HOSTS:
            raise ValueError(
                "public_url (https://...) is required when binding to a non-loopback address"
            )
        if args.trusted_proxy:
            raw_proxies: list[str] = []
            for item in args.trusted_proxy:
                raw_proxies.extend(p.strip() for p in str(item).split(",") if p.strip())
            trusted_proxies = validate_trusted_proxies(raw_proxies)
        else:
            trusted_proxies = cfg.trusted_proxies
        agy_bin = (args.agy_bin,) if args.agy_bin else ("agy",)
        sock = Path(args.socket_path) if args.socket_path else None
        app = create_http_app(
            cfg,
            public_url=validated_public,
            bind_host=args.bind,
            bind_port=int(args.port),
            trusted_proxies=trusted_proxies,
            agy_bin=agy_bin,
            socket_path=sock,
        )
        uvicorn.run(
            app,
            host=args.bind,
            port=int(args.port),
            log_config=build_uvicorn_log_config(),
            proxy_headers=False,
            forwarded_allow_ips="",
            server_header=False,
            date_header=False,
        )
        return 0
    if args.command == "auth":
        from mcp_agy_link.config import AppConfig
        from mcp_agy_link.store.state_db import StateDB

        if _refuse_root_execution("auth"):
            return 1
        if not _enforce_startup_non_dumpable("auth"):
            return 1
        if args.auth_action is None:
            print("Usage: mcp-agy-link auth {list|revoke}", file=sys.stderr)
            return 2
        cfg = AppConfig.from_env()
        with StateDB(cfg.state_db_path) as sdb:
            if args.auth_action == "list":
                clients = sdb.list_oauth_clients()
                if args.json_output:
                    print(json.dumps(clients, indent=2))
                elif not clients:
                    print("No registered OAuth 2.1 clients.")
                else:
                    for c in clients:
                        print(
                            f"{c['client_id']}  name={c['client_name']!r}  "
                            f"scopes={c['scopes']!r}  "
                            f"access={c['active_access_tokens']}  "
                            f"refresh={c['active_refresh_tokens']}"
                        )
                return 0
            if args.auth_action == "revoke":
                target = "--all" if args.revoke_all else args.client_id
                if not target:
                    print(
                        "Usage: mcp-agy-link auth revoke {<client_id>|--all}",
                        file=sys.stderr,
                    )
                    return 2
                removed = sdb.revoke_oauth_client(str(target))
                if removed == 0 and str(target) not in ("--all", "all"):
                    print(f"Client not found: {target}", file=sys.stderr)
                    return 1
                print(f"Revoked {removed} client registration(s).")
                return 0
    if args.command == "pair":
        from mcp_agy_link.config import AppConfig
        from mcp_agy_link.oauth.pairing import run_pair_wizard

        if _refuse_root_execution("pair"):
            return 1
        if not _enforce_startup_non_dumpable("pair"):
            return 1

        try:
            cfg = AppConfig.from_env(
                default_dir=args.default_dir,
                no_yolo=args.no_yolo,
                allow_unattended_yolo=_resolve_cli_unattended_yolo(args),
                logo_url=args.logo_url,
            )
        except ValueError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
        return run_pair_wizard(
            cfg,
            public_url=args.public_url,
            agy_bin=args.agy_bin,
            dry_run=bool(args.dry_run),
            timeout_seconds=float(args.timeout),
        )
    return 2
