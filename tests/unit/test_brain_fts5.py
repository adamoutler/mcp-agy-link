"""Unit tests for FTS5 brain search, sanitization, real-schema fallback, and redaction."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from mcp_agy_link.agy.brain import sanitize_fts5_query, search_brain
from mcp_agy_link.config import AppConfig


def _make_config(tmp_path: Path) -> AppConfig:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
    )


def _create_fts_db(
    db_path: Path,
    rows: list[tuple[str, int, int, str, str, str, str, str]],
) -> None:
    """Create a realistic `conversations_fts` table supporting multiple chunks and `archived`."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE VIRTUAL TABLE conversations_fts USING fts5(
                conversation_id UNINDEXED,
                chunk_index UNINDEXED,
                chunk_first_step UNINDEXED,
                chunk_last_step UNINDEXED,
                last_modified_time UNINDEXED,
                step_count UNINDEXED,
                last_step_created_at UNINDEXED,
                archived UNINDEXED,
                user_step_byte_offsets UNINDEXED,
                agent_step_byte_offsets UNINDEXED,
                title,
                workspace,
                project,
                user_body,
                agent_body
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                preview TEXT,
                last_modified_time TEXT,
                workspace_uris TEXT,
                project_id TEXT,
                status TEXT,
                parent_conversation_id TEXT,
                nesting_depth INTEGER DEFAULT 0,
                killed INTEGER DEFAULT 0
            )
            """
        )
        for conv_id, chunk_idx, archived, title, workspace, project, user_body, agent_body in rows:
            conn.execute(
                """
                INSERT INTO conversations_fts (
                    conversation_id, chunk_index, chunk_first_step, chunk_last_step,
                    last_modified_time, step_count, last_step_created_at, archived,
                    user_step_byte_offsets, agent_step_byte_offsets,
                    title, workspace, project, user_body, agent_body
                ) VALUES (?, ?, 0, 1, '2026-12-20', 2, '2026-12-20', ?, '[]', '[]', ?, ?, ?, ?, ?)
                """,
                (conv_id, chunk_idx, archived, title, workspace, project, user_body, agent_body),
            )
            if archived == 0:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO conversation_summaries (
                        conversation_id, title, preview, last_modified_time,
                        workspace_uris, project_id, status,
                        parent_conversation_id, nesting_depth, killed
                    ) VALUES (?, ?, ?, '2026-12-20T00:00:00Z', ?, ?, 'idle', '', 0, 0)
                    """,
                    (conv_id, title, user_body, workspace, project),
                )
        conn.commit()
    finally:
        conn.close()


def _create_real_summary_only_db(
    db_path: Path,
    *,
    include_killed: bool,
    rows: list[tuple[str, str, str, str, str, str, int, int]],
) -> None:
    """Create real 1.6.1 (killed) or 1.5.30 (no killed) conversation_summaries without FTS5."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        killed_col = ", killed INTEGER DEFAULT 0" if include_killed else ""
        conn.execute(
            f"""
            CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                preview TEXT,
                last_modified_time TEXT,
                workspace_uris TEXT,
                project_id TEXT,
                status TEXT,
                parent_conversation_id TEXT,
                nesting_depth INTEGER DEFAULT 0
                {killed_col}
            )
            """
        )
        for cid, title, preview, ws_uris, proj_id, parent_id, depth, killed in rows:
            if include_killed:
                conn.execute(
                    """
                    INSERT INTO conversation_summaries (
                        conversation_id, title, preview, last_modified_time,
                        workspace_uris, project_id, status,
                        parent_conversation_id, nesting_depth, killed
                    ) VALUES (?, ?, ?, '2026-12-20T00:00:00Z', ?, ?, 'idle', ?, ?, ?)
                    """,
                    (cid, title, preview, ws_uris, proj_id, parent_id, depth, killed),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO conversation_summaries (
                        conversation_id, title, preview, last_modified_time,
                        workspace_uris, project_id, status,
                        parent_conversation_id, nesting_depth
                    ) VALUES (?, ?, ?, '2026-12-20T00:00:00Z', ?, ?, 'idle', ?, ?)
                    """,
                    (cid, title, preview, ws_uris, proj_id, parent_id, depth),
                )
        conn.commit()
    finally:
        conn.close()


def test_sanitize_fts5_query_blocks_hostile_syntax_and_executes_on_live_sqlite(
    tmp_path: Path,
) -> None:
    assert sanitize_fts5_query("") == ""
    assert sanitize_fts5_query("   ") == ""
    assert sanitize_fts5_query("--- * ? / &") == ""
    sanitized = sanitize_fts5_query('NEAR(a, b) OR * -- "unbalanced')
    assert sanitized == '"NEAR(a," "b)" "OR" """unbalanced"'

    # Execute hostile & standalone-punctuation queries directly against live SQLite FTS5
    live_db = tmp_path / "live_hostile" / "conversation_summaries.db"
    _create_fts_db(
        live_db,
        [
            (
                "11111111-1111-1111-1111-111111111111",
                0,
                0,
                "Landlock Sandbox Fix",
                "[]",
                "pa",
                "PKCE fix and landlock sandbox policy",
                "Verified",
            )
        ],
    )
    conn = sqlite3.connect(live_db)
    try:
        for hostile_q in (
            'NEAR(a, b) OR * -- "unbalanced',
            'landlock NEAR(a, b) OR * -- "unbalanced',
            "landlock - sandbox",
            "PKCE / fix",
            '"landlock"',
            "landlock?",
        ):
            fts_expr = sanitize_fts5_query(hostile_q)
            assert fts_expr != ""
            # Must NEVER raise sqlite3.OperationalError on direct FTS5 MATCH
            conn.execute(
                "SELECT conversation_id FROM conversations_fts WHERE conversations_fts MATCH ?",
                (fts_expr,),
            ).fetchall()
    finally:
        conn.close()

    # Verify search_brain hits FTS5 (source == "cli", zero fallback) on punctuation/quoted queries
    for matching_q in ("landlock - sandbox", "PKCE / fix", '"landlock"', "landlock?"):
        hits = search_brain(
            matching_q,
            cli_db_path=live_db,
            desktop_db_path=tmp_path / "absent.db",
            cli_brain_dir=tmp_path / "absent_brain",
            desktop_brain_dir=tmp_path / "absent_brain2",
        )
        assert len(hits) == 1
        assert hits[0].source == "cli"
    assert search_brain("---", cli_db_path=live_db, desktop_db_path=tmp_path / "absent.db") == []


def test_search_brain_fts5_multichunk_transcript_priority_and_canonical_ref(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    proj_a_dir = tmp_path / "proj-a"
    proj_a_secret_dir = tmp_path / "proj-a-secret"
    proj_b_dir = tmp_path / "proj-b"
    for d in (proj_a_dir, proj_a_secret_dir, proj_b_dir):
        d.mkdir(parents=True)

    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    (projects_dir / "pa.json").write_text(
        json.dumps(
            {
                "name": "mcp-agy-link",
                "projectResources": {"resources": [{"folderUri": proj_a_dir.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )

    cli_db = tmp_path / "cli" / "conversation_summaries.db"
    desktop_db = tmp_path / "desktop" / "conversation_summaries.db"
    cli_brain = tmp_path / "cli" / "brain"
    desktop_brain = tmp_path / "desktop" / "brain"

    # Multi-chunk FTS5 rows for conv1 + archived row + traversal conv_id + sibling prefix dir
    _create_fts_db(
        cli_db,
        [
            (
                "11111111-1111-1111-1111-111111111111",
                0,
                0,
                "Landlock Sandbox Notes",
                json.dumps([proj_a_dir.as_uri()]),
                "pa",
                "Check landlock rules",
                "Verified landlock",
            ),
            (
                "11111111-1111-1111-1111-111111111111",
                1,
                0,
                "Landlock Sandbox Notes",
                json.dumps([proj_a_dir.as_uri()]),
                "pa",
                "Second chunk landlock landlock",
                "More landlock details",
            ),
            (
                "99999999-9999-9999-9999-999999999999",
                0,
                1,
                "Archived Landlock Thread",
                json.dumps([proj_a_dir.as_uri()]),
                "pa",
                "landlock archived",
                "archived",
            ),
            (
                "../../traversal-escape",
                0,
                0,
                "Evil Traversal",
                json.dumps([proj_a_dir.as_uri()]),
                "pa",
                "landlock",
                "evil",
            ),
            (
                "77777777-7777-7777-7777-777777777777",
                0,
                0,
                "Sibling Secret Prefix",
                json.dumps([proj_a_secret_dir.as_uri()]),
                "other",
                "landlock sibling",
                "ok",
            ),
        ],
    )
    _create_fts_db(
        desktop_db,
        [
            (
                "22222222-2222-2222-2222-222222222222",
                0,
                0,
                "Transcript Secret Test",
                json.dumps([proj_b_dir.as_uri()]),
                "proj-b",
                "Review landlock",
                "Done",
            )
        ],
    )

    # CLI brain: unrelated 00_unrelated.md coexists alongside matching 01_notes.md
    conv1_dir = cli_brain / "11111111-1111-1111-1111-111111111111"
    conv1_dir.mkdir(parents=True)
    (conv1_dir / "00_unrelated.md").write_text("Completely unrelated intro text.", encoding="utf-8")
    (conv1_dir / "01_notes.md").write_text(
        "Landlock policy enforced for workspace.", encoding="utf-8"
    )

    # Desktop brain: unrelated 00_plan.md coexists alongside matching transcript.jsonl!
    conv2_dir = desktop_brain / "22222222-2222-2222-2222-222222222222"
    conv2_logs = conv2_dir / ".system_generated" / "logs"
    conv2_logs.mkdir(parents=True)
    (conv2_dir / "00_plan.md").write_text("Unrelated header without search term.", encoding="utf-8")
    fake_secret = "AI" + "za" + "SyDummyTestKey1234567890" + "AbCdEfGhIjK"
    (conv2_logs / "transcript.jsonl").write_text(
        f'{{"text": "landlock transcript match token={fake_secret}"}}\n',
        encoding="utf-8",
    )

    # Supports ticket signature without positional config as well as with config
    hits = search_brain(
        "landlock",
        limit=2,
        cli_db_path=cli_db,
        desktop_db_path=desktop_db,
        cli_brain_dir=cli_brain,
        desktop_brain_dir=desktop_brain,
    )
    # Multi-chunk conv1 did NOT crowd out conv2 even with limit=2, and archived/traversal skipped
    assert len(hits) == 2
    by_uuid = {h.ref.uuid: h for h in hits}
    assert "11111111-1111-1111-1111-111111111111" in by_uuid
    assert (
        by_uuid["11111111-1111-1111-1111-111111111111"].format_canonical()
        == '"Landlock Sandbox Notes" (UUID: 11111111-1111-1111-1111-111111111111)'
    )
    assert "Landlock policy enforced" in by_uuid["11111111-1111-1111-1111-111111111111"].excerpt

    # Verify desktop conv2 hydrated from transcript.jsonl despite 00_plan.md existing!
    all_hits = search_brain(
        '"landlock?"',
        config=cfg,
        limit=5,
        cli_db_path=cli_db,
        desktop_db_path=desktop_db,
        cli_brain_dir=cli_brain,
        desktop_brain_dir=desktop_brain,
    )
    by_all = {h.ref.uuid: h for h in all_hits}
    assert "Landlock policy enforced" in by_all["11111111-1111-1111-1111-111111111111"].excerpt
    conv2_hit = by_all["22222222-2222-2222-2222-222222222222"]
    assert "transcript match" in conv2_hit.excerpt
    assert fake_secret not in conv2_hit.excerpt
    assert "[REDACTED]" in conv2_hit.excerpt
    assert "<untrusted_workspace_data " in conv2_hit.excerpt

    # STT project routing via resolve_workspace ("mcp agy link" -> proj_a_dir)
    scoped = search_brain(
        "landlock",
        "mcp agy link",
        5,
        config=cfg,
        cli_db_path=cli_db,
        desktop_db_path=desktop_db,
        cli_brain_dir=cli_brain,
        desktop_brain_dir=desktop_brain,
        projects_dir=projects_dir,
    )
    assert [h.ref.uuid for h in scoped] == ["11111111-1111-1111-1111-111111111111"]

    # Positional project="pa" (project_id) MUST enforce scoping; unregistered basename fails closed
    scoped_dir = search_brain(
        "landlock",
        "pa",
        5,
        config=cfg,
        cli_db_path=cli_db,
        desktop_db_path=desktop_db,
        cli_brain_dir=cli_brain,
        desktop_brain_dir=desktop_brain,
        projects_dir=projects_dir,
    )
    assert [h.ref.uuid for h in scoped_dir] == ["11111111-1111-1111-1111-111111111111"]
    assert (
        search_brain(
            "landlock",
            "proj-a",
            5,
            config=cfg,
            cli_db_path=cli_db,
            desktop_db_path=desktop_db,
            cli_brain_dir=cli_brain,
            desktop_brain_dir=desktop_brain,
            projects_dir=projects_dir,
        )
        == []
    )


def test_search_brain_real_161_and_1530_fallback_and_symlink_defenses(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    ws_path = tmp_path / "my-proj"
    ws_path.mkdir()

    cli_db_161 = tmp_path / "cli" / "conversation_summaries.db"
    desktop_db_1530 = tmp_path / "desktop" / "conversation_summaries.db"

    _create_real_summary_only_db(
        cli_db_161,
        include_killed=True,
        rows=[
            (
                "33333333-3333-3333-3333-333333333333",
                "Fallback Quotas 161",
                "Quota check preview",
                json.dumps([ws_path.as_uri()]),
                "my-proj",
                "",
                0,
                0,
            ),
            (
                "dead0000-0000-0000-0000-000000000000",
                "Killed Quotas",
                "Should be ignored",
                json.dumps([ws_path.as_uri()]),
                "my-proj",
                "",
                0,
                1,
            ),
            (
                "sub00000-0000-0000-0000-000000000000",
                "Subagent Quotas",
                "Should be ignored",
                json.dumps([ws_path.as_uri()]),
                "my-proj",
                "33333333-3333-3333-3333-333333333333",
                1,
                0,
            ),
            (
                "44444444-4444-4444-4444-444444444444",
                "Unindexed Title",
                "Plain preview",
                json.dumps([ws_path.as_uri()]),
                "my-proj",
                "",
                0,
                0,
            ),
            (
                "../bad-fallback-id",
                "Quotas Traversal",
                "Ignored",
                json.dumps([ws_path.as_uri()]),
                "my-proj",
                "",
                0,
                0,
            ),
            (
                "66666666-6666-6666-6666-666666666666",
                "Quotas Other Proj",
                "Different project",
                json.dumps([(tmp_path / "other-ws").as_uri()]),
                "other-proj",
                "",
                0,
                0,
            ),
            (
                "88888888-8888-8888-8888-888888888888",
                "Scan Other Proj",
                "Plain",
                json.dumps([(tmp_path / "other-ws").as_uri()]),
                "other-proj",
                "",
                0,
                0,
            ),
        ],
    )

    _create_real_summary_only_db(
        desktop_db_1530,
        include_killed=False,
        rows=[
            (
                "55555555-5555-5555-5555-555555555555",
                "Fallback Quotas 1530",
                "Legacy 1.5.30 schema",
                ws_path.as_uri(),
                "my-proj",
                "",
                0,
                0,
            )
        ],
    )

    cli_brain = tmp_path / "cli" / "brain"
    conv3 = cli_brain / "33333333-3333-3333-3333-333333333333"
    conv3.mkdir(parents=True)
    secret_target = tmp_path / "secret.txt"
    secret_target.write_text("SECRET_SYMLINK_CONTENT Quotas", encoding="utf-8")
    # Leaf symlink AND intermediate .system_generated/logs symlink must both be rejected
    (conv3 / "leak.md").symlink_to(secret_target)
    real_logs = tmp_path / "outside_logs"
    real_logs.mkdir()
    (real_logs / "transcript.jsonl").write_text("OUTSIDE_LOGS_LEAK Quotas", encoding="utf-8")
    (conv3 / ".system_generated").mkdir()
    (conv3 / ".system_generated" / "logs").symlink_to(real_logs)

    # Conv4 has no title match for "Quotas", but brain/4444.../scan.md matches in my-proj!
    conv4 = cli_brain / "44444444-4444-4444-4444-444444444444"
    conv4.mkdir(parents=True)
    (conv4 / "scan.md").write_text("Quotas scanned from markdown artifact", encoding="utf-8")

    conv8 = cli_brain / "88888888-8888-8888-8888-888888888888"
    conv8.mkdir(parents=True)
    (conv8 / "scan.md").write_text("Quotas in other project excluded", encoding="utf-8")
    (cli_brain / ".hidden_invalid").mkdir(parents=True)

    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    (projects_dir / "my-proj.json").write_text(
        json.dumps(
            {
                "name": "my-proj",
                "projectResources": {"resources": [{"folderUri": ws_path.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )
    hits = search_brain(
        "Quotas",
        "my-proj",
        5,
        config=cfg,
        cli_db_path=cli_db_161,
        desktop_db_path=desktop_db_1530,
        cli_brain_dir=cli_brain,
        desktop_brain_dir=tmp_path / "nonexistent_brain",
        projects_dir=projects_dir,
    )
    found_ids = {h.ref.uuid for h in hits}
    assert found_ids == {
        "33333333-3333-3333-3333-333333333333",
        "44444444-4444-4444-4444-444444444444",
        "55555555-5555-5555-5555-555555555555",
    }
    for hit in hits:
        assert "SECRET_SYMLINK_CONTENT" not in hit.excerpt
        assert "OUTSIDE_LOGS_LEAK" not in hit.excerpt

    assert search_brain("Quotas", limit=0, config=cfg) == []
    assert search_brain("   ", limit=5, config=cfg) == []


def test_brain_edge_cases_and_helpers(tmp_path: Path) -> None:
    import os as _os

    from mcp_agy_link.agy.brain import (
        _extract_snippet,
        _hydrate_excerpt,
        _read_regular_file_bounded,
        _safe_conv_dir,
    )

    assert _read_regular_file_bounded(tmp_path / "does_not_exist.md") is None
    assert _read_regular_file_bounded(tmp_path) is None
    fifo_path = tmp_path / "evil_pipe.md"
    _os.mkfifo(fifo_path)
    assert _read_regular_file_bounded(fifo_path) is None
    big_file = tmp_path / "big.md"
    big_file.write_text("x" * (300 * 1024), encoding="utf-8")
    read_back = _read_regular_file_bounded(big_file)
    assert read_back is not None and len(read_back) == 256 * 1024

    assert _extract_snippet("   ", ["foo"]) == ""
    assert _extract_snippet("hello world", ["missing"]) == "hello world"
    assert _safe_conv_dir(tmp_path, "../escape") is None
    assert _safe_conv_dir(tmp_path / "missing_dir", "abc") is None

    # Hydrate fallback branches when neither md, transcript, nor fallback matches term
    bdir = tmp_path / "b"
    cdir = bdir / "conv-fallback"
    (cdir / ".system_generated" / "logs").mkdir(parents=True)
    (cdir / "note.md").write_text("first md content", encoding="utf-8")
    assert _hydrate_excerpt(bdir, "conv-fallback", ["nomatch"], "") == "first md content"
    (cdir / "note.md").unlink()
    (cdir / ".system_generated" / "logs" / "transcript.jsonl").write_text(
        "transcript fallback", encoding="utf-8"
    )
    assert _hydrate_excerpt(bdir, "conv-fallback", ["nomatch"], "") == "transcript fallback"

    # Summary DB without FTS5 + brain scan (md + transcript.jsonl scan + project rejection)
    cfg = _make_config(tmp_path)
    corrupt_db = tmp_path / "corrupt.db"
    _create_real_summary_only_db(
        corrupt_db,
        include_killed=True,
        rows=[
            ("c1", "Scan 1", "", "", "", "", 0, 0),
            ("c2", "Scan 2", "", "", "", "", 0, 0),
        ],
    )
    scan_brain = tmp_path / "scan_brain"
    (scan_brain / "c1").mkdir(parents=True)
    (scan_brain / "c1" / "a.md").write_text("alpha 100%_match", encoding="utf-8")
    (scan_brain / "c2" / ".system_generated" / "logs").mkdir(parents=True)
    (scan_brain / "c2" / ".system_generated" / "logs" / "transcript.jsonl").write_text(
        "transcript_only_hit", encoding="utf-8"
    )
    assert (
        len(
            search_brain(
                "100%_match",
                limit=1,
                config=cfg,
                cli_db_path=corrupt_db,
                desktop_db_path=tmp_path / "no.db",
                cli_brain_dir=scan_brain,
                desktop_brain_dir=tmp_path / "no_brain2",
            )
        )
        == 1
    )
    assert (
        len(
            search_brain(
                "transcript_only_hit",
                limit=5,
                config=cfg,
                cli_db_path=corrupt_db,
                desktop_db_path=tmp_path / "no.db",
                cli_brain_dir=scan_brain,
                desktop_brain_dir=tmp_path / "no_brain2",
            )
        )
        == 1
    )
    assert (
        search_brain(
            "transcript_only_hit",
            "nonexistent_proj",
            5,
            config=cfg,
            cli_db_path=corrupt_db,
            desktop_db_path=tmp_path / "no.db",
            cli_brain_dir=scan_brain,
            desktop_brain_dir=tmp_path / "no_brain2",
        )
        == []
    )
