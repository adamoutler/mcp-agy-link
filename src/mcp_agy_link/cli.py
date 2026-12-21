"""Command-line interface dispatcher for mcp-agy-link."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from mcp_agy_link import __version__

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
            if name in ("runnerd", "stdio"):
                sub.add_argument(
                    "--agy-bin",
                    default=None,
                    help="Path or command for the agy CLI binary.",
                )
                sub.add_argument(
                    "--socket-path",
                    type=str,
                    default=None,
                    help="Override path for the 0600 Unix domain socket.",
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
        from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use

        def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
            seen_lower: set[str] = set()
            out: dict[str, object] = {}
            for k, v in pairs:
                k_low = k.lower()
                if k in out or k_low in seen_lower:
                    raise ValueError(f"Duplicate or case-colliding JSON key: {k!r}")
                seen_lower.add(k_low)
                out[k] = v
            return out

        raw_stdin = sys.stdin.read()
        if not raw_stdin.strip():
            print(json.dumps({"decision": "deny", "reason": "Empty hook payload on stdin."}))
            return 0
        try:
            payload = json.loads(raw_stdin, object_pairs_hook=_reject_dup_keys)
        except ValueError as exc:
            print(json.dumps({"decision": "deny", "reason": f"Malformed JSON payload: {exc}"}))
            return 0
        if not isinstance(payload, dict):
            print(json.dumps({"decision": "deny", "reason": "Hook payload must be a JSON object."}))
            return 0
        decision = evaluate_pre_tool_use(
            payload,
            workspace_root=Path(args.workspace),
            pathway=args.pathway,
        )
        print(json.dumps(decision))
        return 0
    if args.command == "runnerd":
        import asyncio

        from mcp_agy_link.config import AppConfig
        from mcp_agy_link.runner.daemon import RunnerDaemon

        cfg = AppConfig.from_env(default_dir=args.default_dir, no_yolo=args.no_yolo)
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
        from mcp_agy_link.mcp_server.server import run_stdio_server

        cfg = AppConfig.from_env(default_dir=args.default_dir, no_yolo=args.no_yolo)
        agy_bin = (args.agy_bin,) if args.agy_bin else ("agy",)
        sock = Path(args.socket_path) if args.socket_path else None
        try:
            asyncio.run(run_stdio_server(cfg, socket_path=sock, agy_bin=agy_bin))
        except KeyboardInterrupt:
            return 0
        return 0
    print(f"{args.command}: not yet implemented", file=sys.stderr)
    return 1
