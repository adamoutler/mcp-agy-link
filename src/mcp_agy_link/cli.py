"""Command-line interface dispatcher for mcp-agy-link."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command is None:
        parser.print_help()
        return 2
    if args.command == "doctor":
        from pathlib import Path

        from mcp_agy_link.agy.doctor import run_doctor

        ws = Path(args.workspace) if args.workspace else None
        report = run_doctor(agy_bin=args.agy_bin, workspace_root=ws)
        print(report.to_json() if args.json_output else report.to_human())
        return 0 if report.healthy else 1
    print(f"{args.command}: not yet implemented", file=sys.stderr)
    return 1
