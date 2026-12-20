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
import uuid
from pathlib import Path


def _touch_wal_db(db_path: Path, session_id: str) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY)"
        )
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fake-agy")
    sub = parser.add_subparsers(dest="command")
    acp_p = sub.add_parser("acp")
    acp_p.add_argument("--process-per-session", action="store_true")
    acp_p.add_argument("--log-file", default=None)
    args = parser.parse_args(argv)
    if args.command == "acp":
        return _run_acp(args.log_file)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
