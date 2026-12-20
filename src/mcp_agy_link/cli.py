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
        subparsers.add_parser(name, help=help_text)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command is None:
        parser.print_help()
        return 2
    print(f"{args.command}: not yet implemented", file=sys.stderr)
    return 1
