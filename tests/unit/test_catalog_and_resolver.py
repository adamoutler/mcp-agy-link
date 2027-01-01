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
    _validate_catalog_workspace_root,
    discover_projects,
    list_conversations,
    open_readonly_summary_db,
    resolve_conversation,
    resolve_workspace,
)
from mcp_agy_link.config import AppConfig, WorkspaceNotFoundError, validate_safe_workspace_root
from mcp_agy_link.models import JobRecord, JobStatus
from mcp_agy_link.store.state_db import StateDB

_SUMMARY_SCHEMA_161 = """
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

_SUMMARY_SCHEMA_1530 = """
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
    conn.executescript(_SUMMARY_SCHEMA_161)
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


def _create_summary_db_1530(db_path: Path, rows: list[tuple[object, ...]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.executescript(_SUMMARY_SCHEMA_1530)
    conn.executemany(
        """
        INSERT INTO conversation_summaries (
            conversation_id, title, preview, step_count, last_modified_time,
            workspace_uris, status, source, project_id, parent_conversation_id,
            nesting_depth, not_fully_idle, last_user_input_time
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()
    conn.close()


def test_discover_projects_extracts_flat_nested_active_and_skips_unsafe(tmp_path: Path) -> None:
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    default_dir = tmp_path / "default"
    (default_dir / "active-projects" / "voice-notes").mkdir(parents=True)
    (default_dir / "active-projects" / "not-a-dir.txt").write_text("hi", encoding="utf-8")

    ws_alpha = tmp_path / "alpha-repo"
    ws_beta = tmp_path / "beta-repo"
    ws_non_dup = tmp_path / "non-dup-symlink-target"
    ws_alpha.mkdir()
    ws_beta.mkdir()
    ws_non_dup.mkdir()

    # Non-duplicate symlink inside active-projects must be skipped
    (default_dir / "active-projects" / "symlink-dir").symlink_to(ws_non_dup)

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
    (projects_dir / "outside-of-project.json").write_text(
        json.dumps({"name": "Outside", "projectResources": {}}),
        encoding="utf-8",
    )
    # Non-file:// and remote file://host/path URIs rejected
    (projects_dir / "remote.json").write_text(
        json.dumps(
            {
                "projectResources": {
                    "resources": [
                        {"folderUri": "https://example.com/repo"},
                        {"folderUri": "file://remote-host/repo"},
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    # Oversized JSON (>256 KiB) skipped
    (projects_dir / "oversized.json").write_text(
        json.dumps(
            {
                "padding": "x" * (260 * 1024),
                "projectResources": {"resources": [{"folderUri": f"file://{tmp_path}"}]},
            }
        ),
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
    with pytest.raises(UnknownProjectError) as exc_typo:
        resolve_workspace("gemini agy lnk", config, projects_dir=projects_dir)
    assert "gemini-agy-link" in exc_typo.value.suggestions

    with pytest.raises(AmbiguousProjectError) as exc_amb:
        resolve_workspace("project alpha", config, projects_dir=projects_dir)
    assert len(exc_amb.value.candidates) == 2

    with pytest.raises(UnknownProjectError):
        resolve_workspace("nonexistent-xyz", config, projects_dir=projects_dir)


def test_open_readonly_summary_db_enforces_pragmas_symlink_rejection_and_wal(
    tmp_path: Path,
) -> None:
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

    symlink_db = tmp_path / "symlink.db"
    symlink_db.symlink_to(db_path)
    with pytest.raises(OSError):
        open_readonly_summary_db(symlink_db)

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

    # Re-read after writer.commit() (proves no immutable=1)
    ro_after = open_readonly_summary_db(db_path)
    try:
        row_after = ro_after.execute("SELECT title FROM conversation_summaries").fetchone()
        assert row_after["title"] == "Updated In WAL"
    finally:
        ro_after.close()


def test_list_conversations_161_and_1530_dedup_filters_and_state_overlay(tmp_path: Path) -> None:
    config = _make_config(tmp_path)
    cli_db = tmp_path / "cli_161.db"
    desktop_db = tmp_path / "desktop_161.db"
    missing_desktop_db = tmp_path / "missing-desktop.db"
    db_1530 = tmp_path / "cli_1530.db"

    ws_uri = json.dumps([f"file://{config.default_dir}"])
    u1 = "11111111-1111-4111-8111-111111111111"
    u2 = "22222222-2222-4222-8222-222222222222"
    u_child_parent = "33333333-3333-4333-8333-333333333333"
    u_child_depth = "44444444-4444-4444-8444-444444444444"
    u_killed = "55555555-5555-4555-8555-555555555555"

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
                u_child_parent,
                "Child Parent",
                "p",
                1,
                "2026-12-20T12:00:00Z",
                ws_uri,
                "IDLE",
                "cli",
                "p1",
                u1,
                0,
                0,
                0,
                "",
            ),
            (
                u_child_depth,
                "Child Depth",
                "p",
                1,
                "2026-12-20T12:30:00Z",
                ws_uri,
                "IDLE",
                "cli",
                "p1",
                None,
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
    _create_summary_db_1530(
        db_1530,
        [
            (
                u1,
                "Legacy 1.5.30 Chat",
                "p",
                1,
                "2026-12-20T10:00:00Z",
                ws_uri,
                "IDLE",
                "cli",
                "p1",
                None,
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

        legacy_items = list_conversations(
            config,
            cli_db_path=db_1530,
            desktop_db_path=missing_desktop_db,
        )
        assert len(legacy_items) == 1
        assert legacy_items[0].title == "Legacy 1.5.30 Chat"
    finally:
        state_db.close()


def test_resolve_conversation_precedence_ambiguity_and_mismatch(tmp_path: Path) -> None:
    config = _make_config(tmp_path)
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    ws_other = tmp_path / "other-ws"
    ws_other.mkdir()
    (projects_dir / "p2.json").write_text(
        json.dumps(
            {
                "name": "other-ws",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_other}"}]},
            }
        ),
        encoding="utf-8",
    )

    cli_db = tmp_path / "cli.db"
    missing_desktop = tmp_path / "missing-desktop.db"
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

    # default_to_new=True with blank/new + whitespace project normalized to None
    for q in (None, "", "  ", "new", "NEW"):
        res = resolve_conversation(
            q,
            config,
            project="  ",
            default_to_new=True,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
            projects_dir=projects_dir,
        )
        assert isinstance(res, NewConversationTarget)
        assert res.workspace_root == config.default_dir
        assert res.project_name is None

    # default_to_new=True with existing queries still resolves ExistingConversationTarget
    for existing_q, expected_uuid in (
        (u1, u1),
        ("aaaaaaaa-1111", u1),
        ("deploy billing service", u2),
        ("auth deploy", u1),
    ):
        res_existing = resolve_conversation(
            existing_q,
            config,
            default_to_new=True,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
            projects_dir=projects_dir,
        )
        assert isinstance(res_existing, ExistingConversationTarget)
        assert res_existing.ref.uuid == expected_uuid

    # "latest"
    latest = resolve_conversation(
        "latest",
        config,
        cli_db_path=cli_db,
        desktop_db_path=missing_desktop,
        projects_dir=projects_dir,
    )
    assert isinstance(latest, ExistingConversationTarget)
    assert latest.ref.uuid == u4

    # Canonical format
    by_canonical = resolve_conversation(
        f'"Deploy Auth Service" (UUID: {u1})',
        config,
        cli_db_path=cli_db,
        desktop_db_path=missing_desktop,
        projects_dir=projects_dir,
    )
    assert isinstance(by_canonical, ExistingConversationTarget)
    assert by_canonical.ref.uuid == u1

    # 8+ hex prefix ambiguity -> top 3 canonical candidates
    with pytest.raises(AmbiguousConversationError) as exc_prefix:
        resolve_conversation(
            "aaaaaaaa",
            config,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
            projects_dir=projects_dir,
        )
    assert len(exc_prefix.value.candidates) == 3
    assert all("(UUID:" in c for c in exc_prefix.value.candidates)

    # ProjectConversationMismatchError
    with pytest.raises(ProjectConversationMismatchError):
        resolve_conversation(
            u1,
            config,
            project="other-ws",
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
            projects_dir=projects_dir,
        )

    # ConversationNotFoundError
    with pytest.raises(ConversationNotFoundError):
        resolve_conversation(
            "does-not-exist",
            config,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
            projects_dir=projects_dir,
        )

    with pytest.raises(ConversationNotFoundError):
        resolve_conversation(
            "",
            config,
            default_to_new=False,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
            projects_dir=projects_dir,
        )

    # Token ambiguity -> top 3 canonical candidates
    with pytest.raises(AmbiguousConversationError) as exc_tok:
        resolve_conversation(
            "deploy service",
            config,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
            projects_dir=projects_dir,
        )
    assert len(exc_tok.value.candidates) == 3

    # Scoped list_conversations by project
    scoped = list_conversations(
        config,
        project="other-ws",
        cli_db_path=cli_db,
        desktop_db_path=missing_desktop,
        projects_dir=projects_dir,
    )
    assert [c.conversation_id for c in scoped] == [u4]

    # "latest" when DB is empty
    empty_db = tmp_path / "empty.db"
    _create_summary_db(empty_db, [])
    with pytest.raises(ConversationNotFoundError):
        resolve_conversation("latest", config, cli_db_path=empty_db, desktop_db_path=empty_db)

    # Missing full UUID
    with pytest.raises(ConversationNotFoundError):
        resolve_conversation(
            "eeeeeeee-9999-4999-8999-999999999999",
            config,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
        )

    # Substring single match ("Billing") and substring ambiguity ("Service")
    sub_single = resolve_conversation(
        "Billing",
        config,
        cli_db_path=cli_db,
        desktop_db_path=missing_desktop,
    )
    assert isinstance(sub_single, ExistingConversationTarget)
    assert sub_single.ref.uuid == u2

    with pytest.raises(AmbiguousConversationError) as exc_sub:
        resolve_conversation(
            "Service",
            config,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
        )
    assert len(exc_sub.value.candidates) == 3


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

    with pytest.raises(UnknownProjectError) as exc_near:
        resolve_workspace("service-alphx", config, projects_dir=projects_dir)
    assert "service-alpha" in exc_near.value.suggestions


def test_catalog_edge_branches_for_coverage(tmp_path: Path) -> None:
    config = _make_config(tmp_path)
    db_path = tmp_path / "edge.db"
    missing_desktop = tmp_path / "missing.db"
    u1 = "cccccccc-1111-4111-8111-111111111111"
    u2 = "dddddddd-2222-4222-8222-222222222222"
    _create_summary_db(
        db_path,
        [
            (
                u1,
                "Dup Title",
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
                "Dup Title",
                "p",
                1,
                "2026-12-20T11:00:00Z",
                "",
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
    with pytest.raises(AmbiguousConversationError):
        resolve_conversation(
            "dup title", config, cli_db_path=db_path, desktop_db_path=missing_desktop
        )
    # Empty workspace_uris with explicit project -> ProjectConversationMismatchError
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir()
    ws_other = tmp_path / "other"
    ws_other.mkdir()
    (projects_dir / "other.json").write_text(
        json.dumps(
            {
                "name": "other",
                "projectResources": {"resources": [{"folderUri": f"file://{ws_other}"}]},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ProjectConversationMismatchError):
        resolve_conversation(
            u2,
            config,
            project="other",
            cli_db_path=db_path,
            desktop_db_path=missing_desktop,
            projects_dir=projects_dir,
        )

    # Verify open_readonly_summary_db closes connection if PRAGMA setup raises
    class _BoomConn:
        row_factory = None
        closed = False

        def execute(self, _sql: str) -> None:
            raise sqlite3.OperationalError("boom")

        def close(self) -> None:
            self.closed = True

    boom = _BoomConn()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(sqlite3, "connect", lambda *_a, **_kw: boom)
        with pytest.raises(sqlite3.OperationalError):
            open_readonly_summary_db(db_path)
    assert boom.closed is True


def test_validate_safe_workspace_root_require_exists_and_security_order(tmp_path: Path) -> None:
    """Safety rules must run before existence checks and reject non-dirs / symlink loops."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    missing_safe = tmp_path / "DegenerativePixels"

    # Safe nonexistent path: allowed only when require_exists=False
    assert (
        validate_safe_workspace_root(missing_safe, home_dir=fake_home, require_exists=False)
        == missing_safe.resolve()
    )
    assert (
        _validate_catalog_workspace_root(missing_safe, home_dir=fake_home, require_exists=False)
        == missing_safe.resolve()
    )
    with pytest.raises(WorkspaceNotFoundError):
        validate_safe_workspace_root(missing_safe, home_dir=fake_home, require_exists=True)
    with pytest.raises(WorkspaceNotFoundError):
        _validate_catalog_workspace_root(missing_safe, home_dir=fake_home, require_exists=True)

    # Unsafe nonexistent paths must raise plain ValueError (never WorkspaceNotFoundError)
    for unsafe_missing in (
        Path("/etc/nonexistent-subdir"),
        fake_home / ".ssh" / "nonexistent-subdir",
        fake_home / ".local" / "share" / "keyrings" / "nonexistent-subdir",
    ):
        for req in (False, True):
            with pytest.raises(ValueError) as exc_info:
                _validate_catalog_workspace_root(
                    unsafe_missing, home_dir=fake_home, require_exists=req
                )
            assert not isinstance(exc_info.value, WorkspaceNotFoundError)

    # Existing regular file and NotADirectoryError child must fail even with require_exists=False
    reg_file = tmp_path / "not_a_dir.txt"
    reg_file.write_text("hi", encoding="utf-8")
    with pytest.raises(ValueError) as exc_file:
        validate_safe_workspace_root(reg_file, home_dir=fake_home, require_exists=False)
    assert not isinstance(exc_file.value, WorkspaceNotFoundError)
    with pytest.raises(ValueError) as exc_notdir:
        validate_safe_workspace_root(reg_file / "child", home_dir=fake_home, require_exists=False)
    assert not isinstance(exc_notdir.value, WorkspaceNotFoundError)

    # Symlink loop must raise ValueError (not unhandled RuntimeError)
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    with pytest.raises(ValueError) as exc_loop:
        validate_safe_workspace_root(loop_a, home_dir=fake_home, require_exists=False)
    assert not isinstance(exc_loop.value, WorkspaceNotFoundError)


def test_unmounted_workspace_conversation_read_vs_exec(tmp_path: Path) -> None:
    """Unmounted host-workspace chats are readable/listable but fail closed on execution."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    default_dir = tmp_path / "MeatloafBot"
    default_dir.mkdir()
    state_dir = tmp_path / "state"
    cache_dir = tmp_path / "cache"
    config = AppConfig(
        default_dir=default_dir,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        home_dir=fake_home,
    )

    unmounted_ws = tmp_path / "DegenerativePixels"
    unsafe_missing_ws = fake_home / ".ssh" / "missing-vault-sub"
    u_mounted = "11111111-1111-1111-1111-111111111111"
    u_unmounted = "c9a23bab-d3ac-424a-9dcd-c7d167878657"
    u_unsafe = "22222222-2222-2222-2222-222222222222"

    cli_db = tmp_path / "cli.db"
    missing_desktop = tmp_path / "missing-desktop.db"
    _create_summary_db(
        cli_db,
        [
            (
                u_mounted,
                "Mounted Chat",
                "preview mounted",
                3,
                "2027-01-01T10:00:00Z",
                json.dumps([f"file://{default_dir}"]),
                "IDLE",
                "cli",
                "proj-mounted",
                None,
                0,
                0,
                0,
                "",
            ),
            (
                u_unmounted,
                "Plan animated video for ActuallyReviewed",
                "preview video",
                57,
                "2027-01-01T16:04:53Z",
                json.dumps([f"file://{unmounted_ws}"]),
                "IDLE",
                "cli",
                "899850b1-9b6b-4243-bbfa-b10dae98dd41",
                None,
                0,
                0,
                0,
                "",
            ),
            (
                u_unsafe,
                "Unsafe Vault Chat",
                "preview unsafe",
                1,
                "2027-01-01T17:00:00Z",
                json.dumps([f"file://{unsafe_missing_ws}"]),
                "IDLE",
                "cli",
                "proj-unsafe",
                None,
                0,
                0,
                0,
                "",
            ),
        ],
    )

    # Read-only listing includes unmounted safe chat, excludes unsafe vault chat
    listed_read = list_conversations(
        config,
        limit=10,
        cli_db_path=cli_db,
        desktop_db_path=missing_desktop,
        require_workspace_exists=False,
    )
    assert [c.conversation_id for c in listed_read] == [u_unmounted, u_mounted]

    # Default (fail-closed) listing includes only mounted chats
    listed_exec = list_conversations(
        config,
        limit=10,
        cli_db_path=cli_db,
        desktop_db_path=missing_desktop,
    )
    assert [c.conversation_id for c in listed_exec] == [u_mounted]

    # Read-only resolution by exact UUID and fuzzy title succeeds for unmounted safe chat
    for q in (u_unmounted, "animated video", "latest"):
        target = resolve_conversation(
            q,
            config,
            default_to_new=False,
            cli_db_path=cli_db,
            desktop_db_path=missing_desktop,
            require_workspace_exists=False,
        )
        assert isinstance(target, ExistingConversationTarget)
        assert target.ref.uuid == u_unmounted
        assert target.workspace_root == unmounted_ws.resolve()

    # Execution-mode resolution fails closed with accurate unmounted error (never "unsafe")
    for q in (u_unmounted, "latest"):
        with pytest.raises(
            ProjectConversationMismatchError,
            match="does not exist or is not mounted",
        ):
            resolve_conversation(
                q,
                config,
                default_to_new=False,
                cli_db_path=cli_db,
                desktop_db_path=missing_desktop,
                require_workspace_exists=True,
            )

    # Unsafe nonexistent vault chat is ALWAYS rejected as "unsafe workspace root"
    for req in (False, True):
        with pytest.raises(ProjectConversationMismatchError, match="unsafe workspace root"):
            resolve_conversation(
                u_unsafe,
                config,
                default_to_new=False,
                cli_db_path=cli_db,
                desktop_db_path=missing_desktop,
                require_workspace_exists=req,
            )
