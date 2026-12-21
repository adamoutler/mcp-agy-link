"""Unit tests for FTS5 brain search, sanitization, fallback, and redaction."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from mcp_agy_link.agy.brain import BrainSearchHit, sanitize_fts5_query, search_brain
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


def _create_fts_db(db_path: Path, rows: list[tuple[str, str, str, str, str, str]]) -> None:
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
        for conv_id, title, workspace, project, user_body, agent_body in rows:
            conn.execute(
                """
                INSERT INTO conversations_fts (
                    conversation_id, chunk_index, chunk_first_step, chunk_last_step,
                    last_modified_time, step_count, last_step_created_at, archived,
                    user_step_byte_offsets, agent_step_byte_offsets,
                    title, workspace, project, user_body, agent_body
                ) VALUES (?, 0, 0, 1, '2026-12-20', 2, '2026-12-20', 0, '[]', '[]', ?, ?, ?, ?, ?)
                """,
                (conv_id, title, workspace, project, user_body, agent_body),
            )
        conn.commit()
    finally:
        conn.close()


def test_sanitize_fts5_query_blocks_hostile_syntax() -> None:
    assert sanitize_fts5_query("") == ""
    assert sanitize_fts5_query("   ") == ""
    sanitized = sanitize_fts5_query('NEAR(a, b) OR * -- "unbalanced')
    assert sanitized == '"NEAR(a," "b)" "OR" "*" "--" """unbalanced"'


def test_search_brain_fts5_hydrates_and_redacts(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cli_db = tmp_path / "cli" / "conversation_summaries.db"
    desktop_db = tmp_path / "desktop" / "conversation_summaries.db"
    cli_brain = tmp_path / "cli" / "brain"
    desktop_brain = tmp_path / "desktop" / "brain"

    _create_fts_db(
        cli_db,
        [
            (
                "11111111-1111-1111-1111-111111111111",
                "Landlock Sandbox Notes",
                "/home/user/proj-a",
                "proj-a",
                "Check landlock rules",
                "Verified landlock",
            )
        ],
    )
    _create_fts_db(
        desktop_db,
        [
            (
                "22222222-2222-2222-2222-222222222222",
                "Transcript Secret Test",
                "/home/user/proj-b",
                "proj-b",
                "Review landlock",
                "Done",
            )
        ],
    )

    # CLI brain markdown
    conv1_dir = cli_brain / "11111111-1111-1111-1111-111111111111"
    conv1_dir.mkdir(parents=True)
    (conv1_dir / "notes.md").write_text("Landlock policy enforced for workspace.", encoding="utf-8")

    # Desktop transcript.jsonl with dynamically constructed synthetic secret (GH013-safe)
    conv2_logs = (
        desktop_brain / "22222222-2222-2222-2222-222222222222" / ".system_generated" / "logs"
    )
    conv2_logs.mkdir(parents=True)
    fake_secret = "AIza" + "SyDummyTestKey1234567890" + "AbCdEfGhIjK"
    (conv2_logs / "transcript.jsonl").write_text(
        f'{{"text": "landlock token={fake_secret}"}}\n',
        encoding="utf-8",
    )

    hits = search_brain(
        "landlock",
        cfg,
        limit=5,
        cli_db_path=cli_db,
        desktop_db_path=desktop_db,
        cli_brain_dir=cli_brain,
        desktop_brain_dir=desktop_brain,
    )
    assert len(hits) == 2
    assert all(isinstance(h, BrainSearchHit) for h in hits)
    assert all("<untrusted_workspace_data " in h.excerpt for h in hits)
    assert all(fake_secret not in h.excerpt for h in hits)

    # Hostile query must not raise OperationalError
    hostile_hits = search_brain(
        'NEAR(a, b) OR * -- "unbalanced',
        cfg,
        cli_db_path=cli_db,
        desktop_db_path=desktop_db,
        cli_brain_dir=cli_brain,
        desktop_brain_dir=desktop_brain,
    )
    assert isinstance(hostile_hits, list)

    # Project scoping
    scoped = search_brain(
        "landlock",
        cfg,
        project="proj-a",
        cli_db_path=cli_db,
        desktop_db_path=desktop_db,
        cli_brain_dir=cli_brain,
        desktop_brain_dir=desktop_brain,
    )
    assert len(scoped) == 1
    assert scoped[0].ref.uuid == "11111111-1111-1111-1111-111111111111"


def test_search_brain_degrades_on_missing_fts_and_skips_symlinks(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cli_db = tmp_path / "cli" / "conversation_summaries.db"
    cli_db.parent.mkdir(parents=True)
    conn = sqlite3.connect(cli_db)
    try:
        conn.execute(
            "CREATE TABLE conversation_summaries (conversation_id TEXT, title TEXT, workspace TEXT)"
        )
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?, ?, ?)",
            ("33333333-3333-3333-3333-333333333333", "Fallback Quotas", "/home/user/ws"),
        )
        conn.commit()
    finally:
        conn.close()

    cli_brain = tmp_path / "cli" / "brain"
    conv3 = cli_brain / "33333333-3333-3333-3333-333333333333"
    conv3.mkdir(parents=True)
    secret_target = tmp_path / "secret.txt"
    secret_target.write_text("SECRET_SYMLINK_CONTENT", encoding="utf-8")
    (conv3 / "leak.md").symlink_to(secret_target)

    conv4 = cli_brain / "44444444-4444-4444-4444-444444444444"
    conv4.mkdir(parents=True)
    (conv4 / "scan.md").write_text("Quotas scanned from markdown", encoding="utf-8")

    hits = search_brain(
        "Quotas",
        cfg,
        limit=5,
        cli_db_path=cli_db,
        desktop_db_path=tmp_path / "nonexistent.db",
        cli_brain_dir=cli_brain,
        desktop_brain_dir=tmp_path / "nonexistent_brain",
    )
    assert len(hits) == 2
    assert all("SECRET_SYMLINK_CONTENT" not in h.excerpt for h in hits)

    # Edge cases: limit<=0, empty query
    assert search_brain("Quotas", cfg, limit=0) == []
    assert search_brain("   ", cfg, limit=5) == []


def test_brain_edge_cases_and_dedup(tmp_path: Path) -> None:
    from mcp_agy_link.agy.brain import _extract_snippet, _read_regular_file_bounded

    assert _read_regular_file_bounded(tmp_path / "does_not_exist.md") is None
    assert _read_regular_file_bounded(tmp_path) is None
    big_file = tmp_path / "big.md"
    big_file.write_text("x" * (300 * 1024), encoding="utf-8")
    read_back = _read_regular_file_bounded(big_file)
    assert read_back is not None and len(read_back) == 256 * 1024

    assert _extract_snippet("   ", ["foo"]) == ""
    assert _extract_snippet("hello world", ["missing"]) == "hello world"

    cfg = _make_config(tmp_path)
    cli_db = tmp_path / "cli" / "conversation_summaries.db"
    desktop_db = tmp_path / "desktop" / "conversation_summaries.db"
    shared_id = "55555555-5555-5555-5555-555555555555"
    _create_fts_db(cli_db, [(shared_id, "Shared", "/ws/alpha", "", "token", "ok")])
    _create_fts_db(desktop_db, [(shared_id, "Shared", "/ws/alpha", "", "token", "ok")])

    hits = search_brain(
        "token",
        cfg,
        project="alpha",
        limit=5,
        cli_db_path=cli_db,
        desktop_db_path=desktop_db,
        cli_brain_dir=tmp_path / "cli_brain",
        desktop_brain_dir=tmp_path / "desktop_brain",
    )
    assert len(hits) == 1

    # Corrupt DB with no tables at all
    corrupt_db = tmp_path / "corrupt.db"
    sqlite3.connect(corrupt_db).close()
    assert (
        search_brain(
            "token",
            cfg,
            project="  ",
            cli_db_path=corrupt_db,
            desktop_db_path=tmp_path / "no.db",
            cli_brain_dir=tmp_path / "no_brain",
            desktop_brain_dir=tmp_path / "no_brain2",
        )
        == []
    )

    # Fallback scan with project filter, stray file, and limit=1
    scan_brain = tmp_path / "scan_brain"
    scan_brain.mkdir()
    (scan_brain / "stray_file.txt").write_text("ignored", encoding="utf-8")
    (scan_brain / "c1").mkdir()
    (scan_brain / "c1" / "a.md").write_text("alpha match", encoding="utf-8")
    (scan_brain / "c2").mkdir()
    (scan_brain / "c2" / "b.md").write_text("alpha match", encoding="utf-8")
    assert (
        search_brain(
            "alpha",
            cfg,
            project="proj",
            limit=1,
            cli_db_path=corrupt_db,
            desktop_db_path=tmp_path / "no.db",
            cli_brain_dir=scan_brain,
            desktop_brain_dir=tmp_path / "no_brain2",
        )
        == []
    )
    assert (
        len(
            search_brain(
                "alpha",
                cfg,
                limit=1,
                cli_db_path=corrupt_db,
                desktop_db_path=tmp_path / "no.db",
                cli_brain_dir=scan_brain,
                desktop_brain_dir=tmp_path / "no_brain2",
            )
        )
        == 1
    )
