"""Unit tests for project discovery, read-only conversation catalog, and target resolution."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from mcp_agy_link.agy.catalog import (
    AmbiguousConversationError,
    AmbiguousProjectError,
    ConversationNotFoundError,
    ExistingConversationTarget,
    NewConversationTarget,
    ProjectConversationMismatchError,
    UnknownProjectError,
    discover_projects,
    list_conversations,
    open_readonly_summary_db,
    resolve_conversation,
    resolve_workspace,
)
from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import JobRecord, JobStatus
from mcp_agy_link.store.state_db import StateDB

_SUMMARY_SCHEMA = """
CREATE TABLE conversation_summaries (
    conversation_id TEXT PRIMARY KEY,
    title TEXT,
    preview TEXT,
    step_count INTEGER,
    last_modified_time TEXT,
    workspace_uris TEXT,
    status TEXT,
    source TEXT,
    project_id TEXT,
    parent_conversation_id TEXT,
    nesting_depth INTEGER,
    not_fully_idle INTEGER,
    killed INTEGER,
    last_user_input_time TEXT
);
"""


def _make_config(tmp_path: Path) -> AppConfig:
    default_dir = tmp_path / "default-ws"
    default_dir.mkdir(parents=True, exist_ok=True)
    state_dir = tmp_path / "state"
    cache_dir = tmp_path / "cache"
    return AppConfig(
        default_dir=default_dir,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
    )


def _create_summary_db(db_path: Path, rows: list[tuple[object, ...]], *, wal: bool = False) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    if wal:
        conn.execute("PRAGMA journal_mode = WAL;")
    conn.executescript(_SUMMARY_SCHEMA)
    conn.executemany(
        """
        INSERT INTO conversation_summaries (
            conversation_id, title, preview, step_count, last_modified_time,
            workspace_uris, status, source, project_id, parent_conversation_id,
            nesting_depth, not_fully_idle, killed, last_user_input_time
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()
    conn.close()


def test_discover_projects_extracts_flat_nested_active_and_skips_symlinks(tmp_path: Path) -> None:
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    default_dir = tmp_path / "default"
    (default_dir / "active-projects" / "voice-notes").mkdir(parents=True)

    ws_alpha = tmp_path / "alpha-repo"
    ws_beta = tmp_path / "beta-repo"
    ws_alpha.mkdir()
    ws_beta.mkdir()
    (default_dir / "active-projects" / "dup-alpha").symlink_to(ws_alpha)

    (projects_dir / "alpha.json").write_text(
        json.dumps(
            {
                "name": "Alpha Repo",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_alpha}"}]},
            }
        ),
        encoding="utf-8",
    )
    (projects_dir / "beta.json").write_text(
        json.dumps(
            {"projectResources": {"resources": [{"gitFolder": {"folderUri": f"file://{ws_beta}"}}]}}
        ),
        encoding="utf-8",
    )
    (projects_dir / "default-cli-project.json").write_text(
        json.dumps({"projectResources": {"resources": []}}),
        encoding="utf-8",
    )

    secret_target = tmp_path / "secret.json"
    secret_target.write_text(
        json.dumps({"projectResources": {"resources": [{"folderUri": f"file://{tmp_path}"}]}}),
        encoding="utf-8",
    )
    (projects_dir / "symlinked.json").symlink_to(secret_target)

    entries = discover_projects(projects_dir, default_dir=default_dir)
    names = {e.name for e in entries}
    assert names == {"Alpha Repo", "beta-repo", "voice-notes"}
    assert all(e.project_id != "symlinked" for e in entries)


def test_resolve_workspace_normalization_fuzzy_and_errors(tmp_path: Path) -> None:
    config = _make_config(tmp_path)
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()

    ws_one = tmp_path / "gemini-agy-link"
    ws_two = tmp_path / "project-alpha"
    ws_three = tmp_path / "project_alpha"
    ws_one.mkdir()
    ws_two.mkdir()
    ws_three.mkdir()

    (projects_dir / "agy.json").write_text(
        json.dumps(
            {
                "name": "gemini-agy-link",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_one}"}]},
            }
        ),
        encoding="utf-8",
    )
    (projects_dir / "p1.json").write_text(
        json.dumps(
            {
                "name": "project-alpha",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_two}"}]},
            }
        ),
        encoding="utf-8",
    )
    (projects_dir / "p2.json").write_text(
        json.dumps(
            {
                "name": "project_alpha",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_three}"}]},
            }
        ),
        encoding="utf-8",
    )

    assert resolve_workspace(None, config, projects_dir=projects_dir) == config.default_dir
    assert resolve_workspace("   ", config, projects_dir=projects_dir) == config.default_dir
    assert (
        resolve_workspace("Gemini Agy Link", config, projects_dir=projects_dir) == ws_one.resolve()
    )
    assert (
        resolve_workspace("gemini agy lnk", config, projects_dir=projects_dir) == ws_one.resolve()
    )

    with pytest.raises(AmbiguousProjectError) as exc_amb:
        resolve_workspace("project alpha", config, projects_dir=projects_dir)
    assert len(exc_amb.value.candidates) == 2

    with pytest.raises(UnknownProjectError):
        resolve_workspace("nonexistent-xyz", config, projects_dir=projects_dir)


def test_open_readonly_summary_db_enforces_pragmas_and_concurrent_wal(tmp_path: Path) -> None:
    db_path = tmp_path / "conversation_summaries.db"
    _create_summary_db(
        db_path,
        [
            (
                "11111111-1111-4111-8111-111111111111",
                "Initial Chat",
                "hello",
                1,
                "2026-12-20T10:00:00Z",
                json.dumps([f"file://{tmp_path}"]),
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                0,
                "2026-12-20T10:00:00Z",
            )
        ],
        wal=True,
    )

    writer = sqlite3.connect(db_path)
    writer.execute("BEGIN IMMEDIATE;")
    writer.execute(
        "UPDATE conversation_summaries SET title = 'Updated In WAL' "
        "WHERE conversation_id = '11111111-1111-4111-8111-111111111111'"
    )

    ro_conn = open_readonly_summary_db(db_path)
    try:
        busy_timeout = ro_conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        query_only = ro_conn.execute("PRAGMA query_only;").fetchone()[0]
        trusted_schema = ro_conn.execute("PRAGMA trusted_schema;").fetchone()[0]
        assert busy_timeout == 3000
        assert query_only == 1
        assert trusted_schema == 0

        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute("DELETE FROM conversation_summaries;")

        row = ro_conn.execute("SELECT title FROM conversation_summaries").fetchone()
        assert row["title"] == "Initial Chat"
    finally:
        ro_conn.close()
        writer.commit()
        writer.close()


def test_list_conversations_dedup_filters_and_state_overlay(tmp_path: Path) -> None:
    config = _make_config(tmp_path)
    cli_db = tmp_path / "cli.db"
    desktop_db = tmp_path / "desktop.db"
    missing_desktop_db = tmp_path / "missing-desktop.db"

    ws_uri = json.dumps([f"file://{config.default_dir}"])
    u1 = "11111111-1111-4111-8111-111111111111"
    u2 = "22222222-2222-4222-8222-222222222222"
    u_child = "33333333-3333-4333-8333-333333333333"
    u_killed = "44444444-4444-4444-8444-444444444444"

    _create_summary_db(
        cli_db,
        [
            (
                u1,
                "Older Title",
                "p",
                1,
                "2026-12-20T09:00:00Z",
                ws_uri,
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                0,
                "",
            ),
            (
                u2,
                "Empty Parent",
                "p",
                1,
                "2026-12-20T11:00:00Z",
                ws_uri,
                "IDLE",
                "cli",
                "p1",
                "",
                0,
                0,
                0,
                "",
            ),
            (
                u_child,
                "Subagent",
                "p",
                1,
                "2026-12-20T12:00:00Z",
                ws_uri,
                "IDLE",
                "cli",
                "p1",
                u1,
                1,
                0,
                0,
                "",
            ),
            (
                u_killed,
                "Killed",
                "p",
                1,
                "2026-12-20T13:00:00Z",
                ws_uri,
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                1,
                "",
            ),
        ],
    )
    _create_summary_db(
        desktop_db,
        [
            (
                u1,
                "Newer Title",
                "p",
                2,
                "2026-12-20T14:00:00Z",
                ws_uri,
                "IDLE",
                "desktop",
                "p1",
                None,
                0,
                0,
                0,
                "",
            ),
        ],
    )

    state_db = StateDB(config.state_db_path)
    state_db.create_job(
        JobRecord(
            job_id="job-1",
            conversation_uuid=u1,
            title="Newer Title",
            pathway="low",
            status=JobStatus.RUNNING,
        )
    )
    try:
        items = list_conversations(
            config,
            cli_db_path=cli_db,
            desktop_db_path=desktop_db,
            state_db=state_db,
        )
        assert [c.conversation_id for c in items] == [u1, u2]
        assert items[0].title == "Newer Title"
        assert items[0].active_job_status == JobStatus.RUNNING.value

        # Missing optional desktop DB should not fail
        cli_only = list_conversations(
            config,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop_db,
        )
        assert len(cli_only) == 2
    finally:
        state_db.close()


def test_resolve_conversation_precedence_ambiguity_and_mismatch(tmp_path: Path) -> None:
    config = _make_config(tmp_path)
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    ws_other = tmp_path / "other-ws"
    ws_other.mkdir()
    (projects_dir / "other.json").write_text(
        json.dumps(
            {
                "name": "other-ws",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_other}"}]},
            }
        ),
        encoding="utf-8",
    )

    cli_db = tmp_path / "cli.db"
    u1 = "aaaaaaaa-1111-4111-8111-111111111111"
    u2 = "aaaaaaaa-2222-4222-8222-222222222222"
    u3 = "aaaaaaaa-3333-4333-8333-333333333333"
    u4 = "bbbbbbbb-4444-4444-8444-444444444444"
    ws_default_uri = json.dumps([f"file://{config.default_dir}"])
    ws_other_uri = json.dumps([f"file://{ws_other}"])

    _create_summary_db(
        cli_db,
        [
            (
                u1,
                "Deploy Auth Service",
                "p",
                1,
                "2026-12-20T10:00:00Z",
                ws_default_uri,
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                0,
                "",
            ),
            (
                u2,
                "Deploy Billing Service",
                "p",
                1,
                "2026-12-20T11:00:00Z",
                ws_default_uri,
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                0,
                "",
            ),
            (
                u3,
                "Deploy Cache Service",
                "p",
                1,
                "2026-12-20T12:00:00Z",
                ws_default_uri,
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                0,
                "",
            ),
            (
                u4,
                "Other Workspace Chat",
                "p",
                1,
                "2026-12-20T13:00:00Z",
                ws_other_uri,
                "IDLE",
                "cli",
                "p2",
                None,
                0,
                0,
                0,
                "",
            ),
        ],
    )

    # default_to_new=True
    for q in (None, "", "  ", "new", "NEW"):
        res = resolve_conversation(
            q, config, default_to_new=True, cli_db_path=cli_db, projects_dir=projects_dir
        )
        assert isinstance(res, NewConversationTarget)
        assert res.workspace_root == config.default_dir

    # "latest"
    latest = resolve_conversation("latest", config, cli_db_path=cli_db, projects_dir=projects_dir)
    assert isinstance(latest, ExistingConversationTarget)
    assert latest.ref.uuid == u4

    # Full UUID & canonical format
    by_uuid = resolve_conversation(u1, config, cli_db_path=cli_db, projects_dir=projects_dir)
    assert isinstance(by_uuid, ExistingConversationTarget)
    assert by_uuid.ref.uuid == u1

    by_canonical = resolve_conversation(
        f'"Deploy Auth Service" (UUID: {u1})',
        config,
        cli_db_path=cli_db,
        projects_dir=projects_dir,
    )
    assert isinstance(by_canonical, ExistingConversationTarget)
    assert by_canonical.ref.uuid == u1

    # 8+ hex prefix ambiguity -> top 3 canonical candidates
    with pytest.raises(AmbiguousConversationError) as exc_prefix:
        resolve_conversation("aaaaaaaa", config, cli_db_path=cli_db, projects_dir=projects_dir)
    assert len(exc_prefix.value.candidates) == 3
    assert all("(UUID:" in c for c in exc_prefix.value.candidates)

    # Exact case-insensitive title match
    by_title = resolve_conversation(
        "deploy billing service", config, cli_db_path=cli_db, projects_dir=projects_dir
    )
    assert isinstance(by_title, ExistingConversationTarget)
    assert by_title.ref.uuid == u2

    # Multi-word all-tokens match
    by_tokens = resolve_conversation(
        "auth deploy", config, cli_db_path=cli_db, projects_dir=projects_dir
    )
    assert isinstance(by_tokens, ExistingConversationTarget)
    assert by_tokens.ref.uuid == u1

    # ProjectConversationMismatchError
    with pytest.raises(ProjectConversationMismatchError):
        resolve_conversation(
            u1, config, project="other-ws", cli_db_path=cli_db, projects_dir=projects_dir
        )

    # ConversationNotFoundError
    with pytest.raises(ConversationNotFoundError):
        resolve_conversation(
            "does-not-exist", config, cli_db_path=cli_db, projects_dir=projects_dir
        )

    # Empty query with default_to_new=False
    with pytest.raises(ConversationNotFoundError):
        resolve_conversation(
            "", config, default_to_new=False, cli_db_path=cli_db, projects_dir=projects_dir
        )

    # 8-hex prefix single match
    by_prefix_single = resolve_conversation(
        "bbbbbbbb", config, cli_db_path=cli_db, projects_dir=projects_dir
    )
    assert isinstance(by_prefix_single, ExistingConversationTarget)
    assert by_prefix_single.ref.uuid == u4

    # Token ambiguity -> top 3 canonical candidates
    with pytest.raises(AmbiguousConversationError) as exc_tok:
        resolve_conversation(
            "deploy service", config, cli_db_path=cli_db, projects_dir=projects_dir
        )
    assert len(exc_tok.value.candidates) == 3

    # Scoped list_conversations by project
    scoped = list_conversations(
        config, project="other-ws", cli_db_path=cli_db, projects_dir=projects_dir
    )
    assert [c.conversation_id for c in scoped] == [u4]

    # "latest" when DB is empty
    empty_db = tmp_path / "empty.db"
    _create_summary_db(empty_db, [])
    with pytest.raises(ConversationNotFoundError):
        resolve_conversation("latest", config, cli_db_path=empty_db, desktop_db_path=empty_db)


def test_discover_projects_edge_cases_and_fuzzy_ambiguity(tmp_path: Path) -> None:
    config = _make_config(tmp_path)
    missing_dir = tmp_path / "missing-projects"
    assert discover_projects(missing_dir) == []
    with pytest.raises(UnknownProjectError):
        resolve_workspace("anything", config, projects_dir=missing_dir)

    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    (projects_dir / "bad.json").write_text("{not-json", encoding="utf-8")
    (projects_dir / "list.json").write_text("[]", encoding="utf-8")

    ws_a = tmp_path / "service-alpha"
    ws_b = tmp_path / "service-alhpa"
    ws_a.mkdir()
    ws_b.mkdir()
    (projects_dir / "a.json").write_text(
        json.dumps(
            {
                "name": "service-alpha",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_a}"}]},
            }
        ),
        encoding="utf-8",
    )
    (projects_dir / "b.json").write_text(
        json.dumps(
            {
                "name": "service-alhpa",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_b}"}]},
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(AmbiguousProjectError):
        resolve_workspace("service-alphx", config, projects_dir=projects_dir)


def test_resolve_conversation_uuid_not_found_and_duplicate_title(tmp_path: Path) -> None:
    config = _make_config(tmp_path)
    cli_db = tmp_path / "cli.db"
    u1 = "cccccccc-1111-4111-8111-111111111111"
    u2 = "dddddddd-2222-4222-8222-222222222222"
    _create_summary_db(
        cli_db,
        [
            (
                u1,
                "Same Title",
                "p",
                1,
                "2026-12-20T10:00:00Z",
                f"file://{config.default_dir}",
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                0,
                "",
            ),
            (
                u2,
                "Same Title",
                "p",
                1,
                "2026-12-20T11:00:00Z",
                None,
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                0,
                "",
            ),
        ],
    )

    with pytest.raises(ConversationNotFoundError):
        resolve_conversation(
            "eeeeeeee-9999-4999-8999-999999999999",
            config,
            cli_db_path=cli_db,
        )

    with pytest.raises(AmbiguousConversationError) as exc_dup:
        resolve_conversation("same title", config, cli_db_path=cli_db)
    assert len(exc_dup.value.candidates) == 2

    # Invalid JSON array in workspace_uris falls back to comma-split
    bad_uri_db = tmp_path / "bad_uri.db"
    _create_summary_db(
        bad_uri_db,
        [
            (
                u1,
                "Bad URI",
                "p",
                1,
                "2026-12-20T10:00:00Z",
                "[not-valid-json",
                "IDLE",
                "cli",
                "p1",
                None,
                0,
                0,
                0,
                "",
            ),
        ],
    )
    items = list_conversations(config, cli_db_path=bad_uri_db, desktop_db_path=bad_uri_db)
    assert items[0].workspace_uris == ("[not-valid-json",)


def test_catalog_helper_branches_for_full_coverage(tmp_path: Path) -> None:
    from mcp_agy_link.agy.catalog import (
        _extract_folder_uris,
        _parse_workspace_uris,
        _uri_to_path,
    )

    assert _uri_to_path("") is None
    assert _uri_to_path(str(tmp_path)) == tmp_path.resolve()
    assert _extract_folder_uris({"projectResources": "bad"}) == []
    assert _extract_folder_uris({"projectResources": {"resources": "bad"}}) == []
    assert _extract_folder_uris({"projectResources": {"resources": ["bad"]}}) == []
    assert _parse_workspace_uris(123) == ()

    # Duplicate path in active-projects (non-symlink) skipped when already seen
    config = _make_config(tmp_path)
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    dup_dir = config.default_dir / "active-projects" / "dup-real"
    dup_dir.mkdir(parents=True)
    (projects_dir / "dup.json").write_text(
        json.dumps(
            {
                "name": "dup-real",
                "projectResources": {"resources": [{"folderUri": f"file://{dup_dir}"}]},
            }
        ),
        encoding="utf-8",
    )
    entries = discover_projects(projects_dir, default_dir=config.default_dir)
    assert len(entries) == 1
    assert entries[0].source == "projects_json"
