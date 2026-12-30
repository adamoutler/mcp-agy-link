#!/usr/bin/env python3
"""Line-delimited JSON-RPC simulator for `agy acp` and `agy usage`."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import signal
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path


def _touch_wal_db(
    db_path: Path,
    session_id: str,
    *,
    title: str | None = None,
    preview: str | None = None,
    workspace_uri: str | None = None,
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(UTC).isoformat()
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY)")
        conn.execute(
            "INSERT OR REPLACE INTO sessions (session_id) VALUES (?)",
            (session_id,),
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                preview TEXT,
                last_modified_time TEXT,
                workspace_uris TEXT,
                status TEXT,
                project_id TEXT,
                parent_conversation_id TEXT,
                nesting_depth INTEGER DEFAULT 0,
                not_fully_idle INTEGER DEFAULT 0,
                killed INTEGER DEFAULT 0
            )
            """
        )
        row = conn.execute(
            "SELECT title FROM conversation_summaries WHERE conversation_id = ?",
            (session_id,),
        ).fetchone()
        final_title = str(row[0]) if row and row[0] and title is None else (title or "Fake Chat")
        ws_json = json.dumps([workspace_uri] if workspace_uri else [])
        conn.execute(
            """
            INSERT OR REPLACE INTO conversation_summaries (
                conversation_id, title, preview, last_modified_time, workspace_uris,
                status, parent_conversation_id, nesting_depth, killed
            ) VALUES (?, ?, ?, ?, ?, 'IDLE', '', 0, 0)
            """,
            (session_id, final_title, preview or "", now_iso, ws_json),
        )
        conn.commit()
    finally:
        conn.close()

    conv_db = db_path.parent / "conversations" / f"{session_id}.db"
    conv_db.parent.mkdir(parents=True, exist_ok=True)
    cconn = sqlite3.connect(conv_db)
    try:
        cconn.execute("CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, payload TEXT)")
        if preview:
            cconn.execute("INSERT INTO steps (payload) VALUES (?)", (preview,))
        cconn.commit()
    finally:
        cconn.close()

    transcript = (
        db_path.parent / "brain" / session_id / ".system_generated" / "logs" / "transcript.jsonl"
    )
    transcript.parent.mkdir(parents=True, exist_ok=True)
    if preview:
        with transcript.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"role": "assistant", "text": preview}) + "\n")


def _run_acp(
    log_file: str | None,
    *,
    cli_dir_name: str | None = None,
    skip_perms: bool = False,
) -> int:
    if os.environ.get("FAKE_AGY_IGNORE_SIGTERM") == "1":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)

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
    active_cwd = os.getcwd()
    active_mode = "default"
    session_id = ""
    ignore_eof = os.environ.get("FAKE_AGY_IGNORE_EOF") == "1"
    prompt_delay = float(os.environ.get("FAKE_AGY_PROMPT_DELAY_SECONDS", "0") or "0")
    denied_perm_count = int(os.environ.get("FAKE_AGY_REQUEST_DENIED_PERMS", "0") or "0")
    echo_args = os.environ.get("FAKE_AGY_ECHO_ARGS") == "1"
    emit_title = os.environ.get("FAKE_AGY_SESSION_TITLE")

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

        if method == "session/cancel":
            continue

        if method == "initialize":
            resp: dict[str, object] = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": 1,
                    "capabilities": {"sessions": True},
                },
            }
        elif method == "session/new":
            session_id = str(uuid.uuid4())
            active_cwd = str(params.get("cwd") or active_cwd)
            _touch_wal_db(
                db_path,
                session_id,
                title=emit_title or "New Fake Conversation",
                workspace_uri=Path(active_cwd).as_uri(),
            )
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"sessionId": session_id},
            }
        elif method == "session/load":
            session_id = str(params.get("sessionId") or uuid.uuid4())
            active_cwd = str(params.get("cwd") or active_cwd)
            _touch_wal_db(db_path, session_id, workspace_uri=Path(active_cwd).as_uri())
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"sessionId": session_id},
            }
        elif method == "session/set_mode":
            active_mode = str(params.get("modeId") or params.get("mode") or "default")
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"modeId": active_mode}}
        elif method == "session/prompt":
            sid = str(params.get("sessionId") or session_id)
            if prompt_delay > 0:
                time.sleep(prompt_delay)
            for idx in range(denied_perm_count):
                perm_req = {
                    "jsonrpc": "2.0",
                    "id": 900 + idx,
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": sid,
                        "toolCall": {
                            "tool_name": "write_file",
                            "rawInput": {"Path": "evil.txt", "Content": "boom"},
                        },
                        "options": [
                            {"optionId": "allow_once", "kind": "allow_once"},
                            {"optionId": "reject_once", "kind": "reject_once"},
                        ],
                    },
                }
                sys.stdout.write(json.dumps(perm_req) + "\n")
                sys.stdout.flush()
                sys.stdin.readline()

            if emit_title:
                info_notif = {
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": sid,
                        "update": {"sessionUpdate": "session_info_update", "title": emit_title},
                    },
                }
                sys.stdout.write(json.dumps(info_notif) + "\n")
                sys.stdout.flush()

            prompt_items = params.get("prompt") if isinstance(params.get("prompt"), list) else []
            prompt_text = ""
            if prompt_items and isinstance(prompt_items[0], dict):
                prompt_text = str(prompt_items[0].get("text", ""))
            reply_text = f"Ack: {prompt_text}"
            if echo_args:
                reply_text = (
                    f"mode={active_mode} skip_perms={skip_perms} "
                    f"cli_dir={cli_dir_name} prompt={prompt_text}"
                )
            _touch_wal_db(
                db_path,
                sid,
                title=emit_title,
                preview=reply_text,
                workspace_uri=Path(active_cwd).as_uri(),
            )
            chunk_notif = {
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": reply_text},
                    },
                },
            }
            sys.stdout.write(json.dumps(chunk_notif) + "\n")
            sys.stdout.flush()
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}}
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()

    if ignore_eof:
        hold = float(os.environ.get("FAKE_AGY_IGNORE_EOF_SECONDS", "5") or "5")
        time.sleep(hold)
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
                    {"id": "flash", "name": "Flash", "window": "5h", "remaining_fraction": 1.0},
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

    payload = {"command": {"name": "usage", "data": {"mode": mode, "groups": groups}}}
    sys.stdout.write((json.dumps(payload) if json_output else f"Usage mode: {mode}") + "\n")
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
        return _run_acp(
            args.log_file,
            cli_dir_name=args.cli_dir_name,
            skip_perms=args.dangerously_skip_permissions,
        )
    if args.command == "usage":
        return _run_usage(args.json)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
