#!/usr/bin/env python3
"""Minimal line-delimited JSON-RPC simulator for `agy acp`."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path


def _touch_wal_db(db_path: Path, session_id: str) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY)")
        conn.execute(
            "INSERT OR REPLACE INTO sessions (session_id) VALUES (?)",
            (session_id,),
        )
        conn.commit()
    finally:
        conn.close()


def _run_acp(log_file: str | None) -> int:
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text("fake_agy acp started\n", encoding="utf-8")

    pre_tool_cmd = os.environ.get("PRE_TOOL_USE_CMD")
    if pre_tool_cmd:
        proc = subprocess.run(
            shlex.split(pre_tool_cmd),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr or "PreToolUse hook failed\n")
            return proc.returncode

    db_env = os.environ.get("FAKE_AGY_DB_PATH")
    db_path = (
        Path(db_env)
        if db_env
        else Path.home() / ".gemini" / "antigravity-cli" / "conversation_summaries.db"
    )

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = req.get("id")
        method = req.get("method")
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": 1,
                    "capabilities": {"sessions": True},
                },
            }
        elif method == "session/new":
            session_id = str(uuid.uuid4())
            _touch_wal_db(db_path, session_id)
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"sessionId": session_id},
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


def _run_usage(json_output: bool) -> int:
    sleep_raw = os.environ.get("FAKE_AGY_USAGE_SLEEP_SECONDS")
    if sleep_raw:
        time.sleep(float(sleep_raw))

    mode = os.environ.get("FAKE_AGY_USAGE_MODE", "pro")
    if mode == "free":
        groups = [
            {
                "name": "Free",
                "buckets": [
                    {
                        "id": "weekly",
                        "name": "Weekly",
                        "window": "7d",
                        "remaining_fraction": 0.75,
                        "reset_time": "2026-12-27T00:00:00Z",
                    }
                ],
            }
        ]
    elif mode == "workspace":
        groups = [
            {
                "name": "Google Workspace Team Premium",
                "buckets": [
                    {
                        "id": "team_pro",
                        "name": "Team Pro",
                        "window": "5h",
                        "remaining_fraction": 0.95,
                        "reset_time": "2026-12-21T04:00:00Z",
                    },
                    {
                        "id": "workspace_credits",
                        "name": "AI Credits",
                        "window": "30d",
                        "remaining_fraction": 0.88,
                        "reset_time": "2027-01-01T00:00:00Z",
                    },
                ],
            }
        ]
    elif mode in ("payg", "gemini_api_key"):
        groups = []
    else:
        groups = [
            {
                "name": "Pro",
                "buckets": [
                    {
                        "id": "flash",
                        "name": "Flash",
                        "window": "5h",
                        "remaining_fraction": 1.0,
                    },
                    {
                        "id": "pro",
                        "name": "Pro",
                        "window": "5h",
                        "remaining_fraction": 0.825,
                        "reset_time": "2026-12-21T03:00:00Z",
                    },
                    {
                        "id": "ultra",
                        "name": "Ultra",
                        "window": "7d",
                        "remaining_fraction": 0.5,
                        "reset_time": "2026-12-27T00:00:00Z",
                    },
                    {
                        "id": "credits",
                        "name": "AI Credits",
                        "window": "30d",
                        "remaining_fraction": 0.9,
                        "reset_time": "2027-01-01T00:00:00Z",
                    },
                ],
            }
        ]

    payload = {
        "command": {
            "name": "usage",
            "data": {
                "mode": mode,
                "groups": groups,
            },
        }
    }
    if json_output:
        sys.stdout.write(json.dumps(payload) + "\n")
    else:
        sys.stdout.write(f"Usage mode: {mode}\n")
    sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fake-agy")
    sub = parser.add_subparsers(dest="command")
    acp_p = sub.add_parser("acp")
    acp_p.add_argument("--process-per-session", action="store_true")
    acp_p.add_argument("--log-file", default=None)
    acp_p.add_argument("--cli_dir_name", default=None)
    acp_p.add_argument("--dangerously-skip-permissions", action="store_true")
    usage_p = sub.add_parser("usage")
    usage_p.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "acp":
        return _run_acp(args.log_file)
    if args.command == "usage":
        return _run_usage(args.json)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
