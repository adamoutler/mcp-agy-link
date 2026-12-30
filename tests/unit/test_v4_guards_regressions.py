"""Regression tests for Round 5B verify-4 guard, Yama, brain ID, and ~/tmp fixes."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from mcp_agy_link import cli
from mcp_agy_link.agy import acp_worker, sandbox
from mcp_agy_link.agy.acp_worker import (
    AcpTurnRequest,
    _build_yolo_spawn_spec,
    _ensure_non_dumpable_for_landlock,
)
from mcp_agy_link.agy.brain import _project_matches, search_brain
from mcp_agy_link.agy.catalog import (
    DEFAULT_CLI_PROJECT_ID,
    OUTSIDE_OF_PROJECT_ID,
    ConversationSummary,
    ProjectEntry,
    _conversation_matches_project,
)
from mcp_agy_link.agy.sandbox import (
    SandboxError,
    apply_yolo_landlock_in_child,
    build_default_sandbox_spec,
    read_linux_yama_ptrace_scope,
)
from mcp_agy_link.config import AppConfig, validate_safe_workspace_root
from mcp_agy_link.security import hook_guard
from mcp_agy_link.security.hook_guard import (
    _chdir_targets,
    _collect_scan_base_dirs,
    _extract_env_split_targets,
    evaluate_pre_tool_use,
)


def _make_cfg(tmp_path: Path) -> AppConfig:
    home = tmp_path / "home"
    ws = tmp_path / "workspace"
    state_dir = home / ".local" / "state" / "mcp-agy-link"
    cache_dir = home / ".cache" / "mcp-agy-link" / "acp-logs"
    for d in (home, ws, state_dir, cache_dir):
        d.mkdir(parents=True, mode=0o700, exist_ok=True)
    return AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        home_dir=home,
    )


# ---------------------------------------------------------------------------
# 1. SEC-SBOXV4-002: Yama ptrace_scope fail-closed on None/0 + cli startup non-dumpable
# ---------------------------------------------------------------------------
def test_sec_sboxv4_002_yama_ptrace_scope_fail_closed_and_shared_helper(
    tmp_path: Path,
) -> None:
    """Both acp_worker and sandbox fail closed unless Yama ptrace_scope is in (1, 2, 3)."""
    assert acp_worker.__dict__["read_linux_yama_ptrace_scope"] is read_linux_yama_ptrace_scope

    scope_file = tmp_path / "yama_scope"
    for valid_val in (1, 2, 3):
        scope_file.write_text(f"{valid_val}\n", encoding="ascii")
        assert read_linux_yama_ptrace_scope(scope_path=scope_file, platform="linux") == valid_val

    assert read_linux_yama_ptrace_scope(scope_path=scope_file, platform="darwin") is None
    assert (
        read_linux_yama_ptrace_scope(scope_path=tmp_path / "missing_scope", platform="linux")
        is None
    )
    bad_file = tmp_path / "bad_scope"
    bad_file.write_text("disabled\n", encoding="ascii")
    assert read_linux_yama_ptrace_scope(scope_path=bad_file, platform="linux") is None

    cfg = _make_cfg(tmp_path)
    req_yolo = AcpTurnRequest(
        job_id="j-v4-002",
        workspace_root=cfg.default_dir,
        message="hello",
        pathway="yolo",
        conversation_uuid=None,
        existing_title=None,
        log_file=cfg.cache_dir / "jv4002.log",
        cache_dir=cfg.cache_dir,
        home_dir=cfg.home_dir,
        state_dir=cfg.state_dir,
    )

    for forbidden_scope in (None, 0, -1, 4):
        with (
            patch("mcp_agy_link.agy.acp_worker.sys.platform", "linux"),
            patch("mcp_agy_link.agy.acp_worker.set_process_non_dumpable", return_value=True),
            patch(
                "mcp_agy_link.agy.acp_worker.read_linux_yama_ptrace_scope",
                return_value=forbidden_scope,
            ),
            pytest.raises(RuntimeError, match=r"ptrace_scope"),
        ):
            _ensure_non_dumpable_for_landlock(check_yama_ptrace=True)

        with (
            patch("mcp_agy_link.agy.acp_worker.sys.platform", "linux"),
            patch("mcp_agy_link.agy.acp_worker.probe_bwrap", return_value=(False, "no bwrap")),
            patch("mcp_agy_link.agy.acp_worker.probe_landlock", return_value=5),
            patch("mcp_agy_link.agy.acp_worker.set_process_non_dumpable", return_value=True),
            patch(
                "mcp_agy_link.agy.acp_worker.read_linux_yama_ptrace_scope",
                return_value=forbidden_scope,
            ),
            pytest.raises(RuntimeError, match=r"ptrace_scope"),
        ):
            _build_yolo_spawn_spec(req_yolo, ["/usr/bin/true", "acp"])

        with (
            patch("mcp_agy_link.agy.sandbox.sys.platform", "linux"),
            patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
            patch(
                "mcp_agy_link.agy.sandbox.read_linux_yama_ptrace_scope",
                return_value=forbidden_scope,
            ),
            pytest.raises(SandboxError, match=r"ptrace_scope"),
        ):
            apply_yolo_landlock_in_child(cfg.state_dir, home_dir=cfg.home_dir)

    fake_libc = MagicMock()
    fake_libc.syscall.side_effect = [999999] + [0] * 5000
    fake_libc.prctl.return_value = 0
    real_close = os.close
    for allowed_scope in (1, 2, 3):
        with (
            patch("mcp_agy_link.agy.acp_worker.sys.platform", "linux"),
            patch("mcp_agy_link.agy.acp_worker.set_process_non_dumpable", return_value=True),
            patch(
                "mcp_agy_link.agy.acp_worker.read_linux_yama_ptrace_scope",
                return_value=allowed_scope,
            ),
        ):
            _ensure_non_dumpable_for_landlock(check_yama_ptrace=True)

        fake_libc.syscall.side_effect = [999999] + [0] * 5000
        with (
            patch("mcp_agy_link.agy.sandbox.sys.platform", "linux"),
            patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
            patch(
                "mcp_agy_link.agy.sandbox.read_linux_yama_ptrace_scope",
                return_value=allowed_scope,
            ),
            patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=fake_libc),
            patch(
                "mcp_agy_link.agy.sandbox.os.close",
                side_effect=lambda fd: None if fd == 999999 else real_close(fd),
            ),
        ):
            apply_yolo_landlock_in_child(cfg.state_dir, home_dir=cfg.home_dir)

    # Non-Linux branch skips Yama gate when check_yama_ptrace=True or in sandbox helper
    with (
        patch("mcp_agy_link.agy.acp_worker.sys.platform", "darwin"),
        patch("mcp_agy_link.agy.acp_worker.set_process_non_dumpable", return_value=True),
    ):
        _ensure_non_dumpable_for_landlock(check_yama_ptrace=True)

    fake_libc.syscall.side_effect = [999999] + [0] * 5000
    with (
        patch("mcp_agy_link.agy.sandbox.sys.platform", "darwin"),
        patch("mcp_agy_link.agy.sandbox.probe_landlock", return_value=5),
        patch("mcp_agy_link.agy.sandbox.ctypes.CDLL", return_value=fake_libc),
        patch(
            "mcp_agy_link.agy.sandbox.os.close",
            side_effect=lambda fd: None if fd == 999999 else real_close(fd),
        ),
    ):
        apply_yolo_landlock_in_child(cfg.state_dir, home_dir=cfg.home_dir)


def test_sec_sboxv4_002_cli_startup_non_dumpable_all_subcommands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """cli.main() enforces set_process_non_dumpable() for runnerd, stdio, up, pair, and auth."""
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    monkeypatch.setenv("XDG_STATE_HOME", str(cfg.home_dir / ".local" / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(cfg.home_dir / ".cache"))
    monkeypatch.setenv("MCP_AGY_DEFAULT_DIR", str(cfg.default_dir))

    subcommand_invocations: list[list[str]] = [
        ["runnerd", "--default-dir", str(cfg.default_dir)],
        ["stdio", "--default-dir", str(cfg.default_dir)],
        ["up", "--default-dir", str(cfg.default_dir)],
        ["pair", "--default-dir", str(cfg.default_dir), "--dry-run"],
        ["auth", "list"],
    ]

    # On Linux, if set_process_non_dumpable() returns False, all 5 subcommands refuse cleanly (1).
    for argv in subcommand_invocations:
        with (
            patch("mcp_agy_link.cli.sys.platform", "linux"),
            patch("mcp_agy_link.cli.set_process_non_dumpable", return_value=False) as mock_nd,
        ):
            rc = cli.main(argv)
            assert rc == 1
            mock_nd.assert_called_once_with()
            err_out = capsys.readouterr().err
            assert "PR_SET_DUMPABLE" in err_out

    # On non-Linux (darwin), set_process_non_dumpable() returning False is allowed to proceed.
    with (
        patch("mcp_agy_link.cli.sys.platform", "darwin"),
        patch("mcp_agy_link.cli.set_process_non_dumpable", return_value=False) as mock_nd_mac,
    ):
        assert cli.main(["auth", "list"]) == 0
        mock_nd_mac.assert_called_once_with()
        capsys.readouterr()


# ---------------------------------------------------------------------------
# 2. SEC-SBOXV4-003 & SEC-SBOXV4-004: hook_guard syntax gaps + mutates_parent_cwd + subshells
# ---------------------------------------------------------------------------
def test_sec_sboxv4_003_all_five_syntax_bypasses_denied(tmp_path: Path) -> None:
    """All five directory-change syntax forms in SEC-SBOXV4-003 add state_parent and deny."""
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    ws = cfg.default_dir
    state_dir = cfg.state_dir
    state_parent = state_dir.parent
    dummy_rc = tmp_path / "rcfile"
    dummy_rc.write_text("", encoding="utf-8")

    exploit_commands = [
        # (1) Unmatched quote fallback with single '&' background separator
        f'cat foo&cd {state_parent};cat mcp-agy-link/state.db "unmatched',
        f"echo x&pushd {state_parent}&cat mcp-agy-link/.hmac_key 'unmatched",
        # (2) env -S / --split-string with two-token -C, --chdir, -iC, -uFOO -C, and chained cmds
        f'env -S "-C {state_parent} cat mcp-agy-link/state.db"',
        f'env -S "--chdir {state_parent} cat mcp-agy-link/state.db"',
        f'env -S "-iC {state_parent} cat mcp-agy-link/state.db"',
        f'env -S "-uFOO -C {state_parent} cat mcp-agy-link/state.db"',
        f'env --split-string="-u FOO --chdir={state_parent} cat mcp-agy-link/state.db"',
        f"env --split-string \"-i -C {ws} sh -c 'cd {state_parent} && cat mcp-agy-link/state.db'\"",
        # (3) GNU env -a / --argv0 / --*-signal / --list-signal-handling / -v / --debug / -f
        f"env -a fake0 -C {state_parent} cat mcp-agy-link/state.db",
        f"env -afake0 -C {state_parent} cat mcp-agy-link/state.db",
        f"env --argv0 fake0 -C {state_parent} cat mcp-agy-link/state.db",
        f"env --argv0=fake0 --ignore-signal --ignore-signal=INT "
        f"-C {state_parent} cat mcp-agy-link/state.db",
        f"env --block-signal --block-signal=TERM --default-signal --default-signal=HUP "
        f"--list-signal-handling -v --debug -f {dummy_rc} --file {dummy_rc} --file={dummy_rc} "
        f"-C {state_parent} cat mcp-agy-link/state.db",
        # (4) Shell flags before -c (+e, +x, +, -, -O/+O, -o/+o, -euo, --rcfile, --init-file, etc.)
        f'bash +e +x -c "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'bash + -c "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'zsh - -c "cd {state_parent} && cat mcp-agy-link/state.db"',
        f"bash -O extglob +O nullglob -o errexit +o noglob "
        f'-c "cd {state_parent} && cat mcp-agy-link/state.db"',
        f"bash -euo pipefail +xO extglob -onoclobber "
        f'-c "cd {state_parent} && cat mcp-agy-link/state.db"',
        f"bash --rcfile {dummy_rc} --init-file {dummy_rc} --norc --noprofile --posix "
        f'--login --restricted --verbose -c "cd {state_parent} && cat mcp-agy-link/state.db"',
        f"bash --rcfile={dummy_rc} --unknown-long-opt "
        f'-c "cd {state_parent} && cat mcp-agy-link/state.db"',
        # (5) Two-token git --config-env and --super-prefix before -C
        f"git --config-env core.pager=ENVVAR -C {state_parent} status mcp-agy-link/state.db",
        f"git --super-prefix sub/ -C {state_parent} status mcp-agy-link/state.db",
    ]

    for cmd in exploit_commands:
        decision = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": cmd}},
            ws,
            "yolo",
            state_dir=state_dir,
            home_dir=cfg.home_dir,
        )
        assert decision["decision"] == "deny", f"Bypass allowed: {cmd}"
        assert "state_dir" in decision["reason"]


def test_sec_sboxv4_004_non_mutating_subcommands_and_subshells_preserve_parent_cwd(
    tmp_path: Path,
) -> None:
    """Non-mutating subcommands (git/env/sh) and (...) subshells preserve outer cwd."""
    cfg = _make_cfg(tmp_path)
    assert cfg.home_dir is not None
    ws = cfg.default_dir
    decoy_dir = tmp_path / "decoy"
    decoy_dir.mkdir(mode=0o700)
    local_ancestor = cfg.home_dir / ".local"

    # Direct _chdir_targets tuple contract checks
    assert _chdir_targets(["cd", "--", str(decoy_dir)], 0) == ([(str(decoy_dir), True)], 3)
    assert _chdir_targets(["pushd", str(decoy_dir)], 0) == ([(str(decoy_dir), True)], 2)
    assert _chdir_targets(["cd", str(decoy_dir)], 0, _depth=1) == ([(str(decoy_dir), False)], 2)
    assert _chdir_targets(["git", "-C", str(decoy_dir), "status"], 0) == (
        [(str(decoy_dir), False)],
        3,
    )
    assert _chdir_targets(["env", "-C", str(decoy_dir), "pwd"], 0) == (
        [(str(decoy_dir), False)],
        4,
    )
    assert _chdir_targets(["env", "--", "cd", str(decoy_dir)], 0) == (
        [(str(decoy_dir), False)],
        4,
    )
    assert _chdir_targets(["sh", "-c", f"cd {decoy_dir}"], 0) == (
        [(str(decoy_dir), False)],
        3,
    )
    assert _chdir_targets(["ls", f"-C{decoy_dir}"], 1) == ([(str(decoy_dir), False)], 2)
    assert _chdir_targets(["ls", f"--chdir={decoy_dir}"], 1) == ([(str(decoy_dir), False)], 2)

    # Edge-case operator-terminated options & recursion bounds for full branch coverage
    assert _extract_env_split_targets("", _depth=0) == []
    assert _extract_env_split_targets(f"cd {decoy_dir}", _depth=4) == []
    assert _chdir_targets(["env", "--chdir", ";"], 0)[0] == []
    assert _chdir_targets(["env", '--chdir=""', "pwd"], 0)[0] == []
    assert _chdir_targets(["env", "-C", ";"], 0)[0] == []
    assert _chdir_targets(["env", '-C""', "pwd"], 0)[0] == []
    assert _chdir_targets(["env", "-a", ";"], 0)[0] == []
    assert _chdir_targets(["env", "-a"], 0)[0] == []
    assert _chdir_targets(["env", "--argv0", ";"], 0)[0] == []
    assert _chdir_targets(["env", "--split-string", ";"], 0)[0] == []
    assert _chdir_targets(["env", "pwd"], 0, _depth=4) == ([], 2)
    assert _chdir_targets(["git", '-C""', "status"], 0)[0] == []
    assert _chdir_targets(["sh", "--rcfile", ";"], 0)[0] == []
    assert _chdir_targets(["sh", "-o", ";"], 0)[0] == []
    assert _chdir_targets(["sh", "-ec", ";"], 0)[0] == []
    assert _chdir_targets(["ls", '-C""'], 1)[0] == []
    assert _chdir_targets(["ls", '--chdir=""'], 1)[0] == []

    bypass_From_ancestor_cmds = [
        f"git -C {decoy_dir} status && cd state && cat mcp-agy-link/state.db",
        f"env -C {decoy_dir} pwd && cd state && cat mcp-agy-link/state.db",
        f'env -S "cd {decoy_dir}" && cd state && cat mcp-agy-link/state.db',
        f"env -- cd {decoy_dir} && cd state && cat mcp-agy-link/state.db",
        f'sh -c "cd {decoy_dir}" && cd state && cat mcp-agy-link/state.db',
        f"(cd {decoy_dir} && pwd) && cd state && cat mcp-agy-link/state.db",
        f"((cd {decoy_dir}));cd state;cat mcp-agy-link/state.db",
        f"(cd {decoy_dir})&&cd state&&cat mcp-agy-link/state.db",
        f") ; (cd {decoy_dir}) ; cd state && cat mcp-agy-link/state.db",
    ]

    for cmd in bypass_From_ancestor_cmds:
        bases = _collect_scan_base_dirs(
            {"command": cmd, "cwd": str(local_ancestor)},
            real_workspace=ws,
            real_home=cfg.home_dir,
            real_state_dir=cfg.state_dir,
        )
        assert decoy_dir.resolve() in bases
        assert (local_ancestor / "state").resolve() in bases, f"Missing state parent: {cmd}"

        decision = evaluate_pre_tool_use(
            {
                "tool_name": "run_command",
                "tool_input": {"command": cmd, "cwd": str(local_ancestor)},
            },
            ws,
            "yolo",
            state_dir=cfg.state_dir,
            home_dir=cfg.home_dir,
        )
        assert decision["decision"] == "deny", f"Allowed SEC-SBOXV4-004 bypass: {cmd}"
        assert "state_dir" in decision["reason"]

    # Also verify sequential cd inside a subshell resolves relative subshell paths properly
    subshell_rel_cmd = f"(cd {local_ancestor} && cd state && cat mcp-agy-link/.hmac_key) && pwd"
    sub_decision = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": subshell_rel_cmd}},
        ws,
        "yolo",
        state_dir=cfg.state_dir,
        home_dir=cfg.home_dir,
    )
    assert sub_decision["decision"] == "deny"


# ---------------------------------------------------------------------------
# 3. SEC-AGYV4-007: brain._project_matches exact canonical ID comparison
# ---------------------------------------------------------------------------
def test_sec_agyv4_007_brain_project_matches_rejects_normalized_id_and_name_collisions(
    tmp_path: Path,
) -> None:
    """brain._project_matches uses exact strip().lower() IDs without '-'/'_' or name collisions."""
    cfg = _make_cfg(tmp_path)
    proj_alpha_ws = tmp_path / "proj_alpha_ws"
    other_ws = tmp_path / "other_ws"
    proj_alpha_ws.mkdir(mode=0o700)
    other_ws.mkdir(mode=0o700)

    # 1. Colliding project_id aliases ('outside_of_project', 'default_cli_project', 'cli-project')
    for colliding_outside in ("outside_of_project", "outside.of.project"):
        assert (
            _project_matches(
                "Outside of Project",
                None,
                OUTSIDE_OF_PROJECT_ID,
                colliding_outside,
                "",
                project_id_only=True,
                home_dir=cfg.home_dir,
            )
            is False
        )

    for colliding_cli in ("default_cli_project", "cli-project", "cli_project"):
        assert (
            _project_matches(
                "CLI Project",
                cfg.default_dir,
                DEFAULT_CLI_PROJECT_ID,
                colliding_cli,
                "",
                project_id_only=True,
                home_dir=cfg.home_dir,
                state_dir=cfg.state_dir,
                cache_dir=cfg.cache_dir,
            )
            is False
        )
        assert (
            _project_matches(
                "CLI Project",
                cfg.default_dir,
                DEFAULT_CLI_PROJECT_ID,
                colliding_cli,
                cfg.default_dir.as_uri(),
                project_id_only=True,
                home_dir=cfg.home_dir,
                state_dir=cfg.state_dir,
                cache_dir=cfg.cache_dir,
            )
            is False
        )

    # 2. Named project display-name collision when workspace_uris is empty
    alpha_entry = ProjectEntry("proj-alpha", "Alpha Service", proj_alpha_ws, "projects_json")
    for colliding_named in ("Alpha Service", "alpha-service", "alpha_service", "proj_alpha"):
        conv = ConversationSummary(
            "11111111-1111-4111-8111-111111111111",
            "Cross-Project Secret Hit",
            "preview",
            "2026-12-30T00:00:00Z",
            (),
            colliding_named,
            "idle",
        )
        assert (
            _conversation_matches_project(
                conv,
                alpha_entry,
                proj_alpha_ws,
                home_dir=cfg.home_dir,
                state_dir=cfg.state_dir,
                cache_dir=cfg.cache_dir,
            )
            is False
        )
        assert (
            _project_matches(
                "Alpha Service",
                proj_alpha_ws,
                "proj-alpha",
                colliding_named,
                "",
                project_id_only=False,
                home_dir=cfg.home_dir,
                state_dir=cfg.state_dir,
                cache_dir=cfg.cache_dir,
            )
            is False
        )

    # Exact canonical project_id match (case-insensitive) succeeds with or without matching uris
    assert (
        _project_matches(
            "Alpha Service",
            proj_alpha_ws,
            "proj-alpha",
            "PROJ-ALPHA",
            "",
            project_id_only=False,
            home_dir=cfg.home_dir,
        )
        is True
    )
    assert (
        _project_matches(
            "Alpha Service",
            proj_alpha_ws,
            "proj-alpha",
            DEFAULT_CLI_PROJECT_ID,
            proj_alpha_ws.as_uri(),
            project_id_only=False,
            home_dir=cfg.home_dir,
        )
        is True
    )

    # 3. End-to-end search_brain() rejects cross-project colliding IDs across FTS5
    ws_out_u = tmp_path / "ws_out_u"
    ws_cli_u = tmp_path / "ws_cli_u"
    ws_out_u.mkdir(mode=0o700)
    ws_cli_u.mkdir(mode=0o700)
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir(mode=0o700)
    for pid, pname, pdir in (
        ("proj-alpha", "Alpha Service", proj_alpha_ws),
        ("outside_of_project", "Underscore Outside", ws_out_u),
        ("default_cli_project", "Underscore CLI", ws_cli_u),
    ):
        (projects_dir / f"{pid}.json").write_text(
            json.dumps(
                {
                    "name": pname,
                    "projectResources": {"resources": [{"folderUri": pdir.as_uri()}]},
                }
            ),
            encoding="utf-8",
        )

    cli_db = tmp_path / "cli_v4_007.db"
    conn = sqlite3.connect(cli_db)
    try:
        conn.execute(
            """
            CREATE VIRTUAL TABLE conversations_fts USING fts5(
                conversation_id UNINDEXED,
                archived UNINDEXED,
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
            CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                preview,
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
        rows = [
            ("aaaa1111-1111-4111-8111-111111111111", "Outside Collision", "", "outside_of_project"),
            ("bbbb2222-2222-4222-8222-222222222222", "CLI Collision", "", "default_cli_project"),
            ("cccc3333-3333-4333-8333-333333333333", "Name Collision", "", "alpha-service"),
            ("eeee5555-5555-4555-8555-555555555555", "Underscore ID Collision", "", "proj_alpha"),
            ("dddd4444-4444-4444-8444-444444444444", "Real Alpha Hit", "", "proj-alpha"),
        ]
        for cid, title, ws_uris, pid in rows:
            conn.execute(
                "INSERT INTO conversations_fts VALUES (?, 0, ?, ?, ?, 'magicword', 'ok')",
                (cid, title, ws_uris, pid),
            )
            conn.execute(
                """
                INSERT INTO conversation_summaries VALUES (
                    ?, ?, 'magicword', '2026-12-30T00:00:00Z', ?, ?, 'idle', '', 0, 0
                )
                """,
                (cid, title, ws_uris, pid),
            )
        conn.commit()
    finally:
        conn.close()

    assert (
        search_brain(
            "magicword",
            project="Outside of Project",
            config=cfg,
            cli_db_path=cli_db,
            desktop_db_path=tmp_path / "absent.db",
            projects_dir=projects_dir,
        )
        == []
    )
    assert (
        search_brain(
            "magicword",
            project="CLI Project",
            config=cfg,
            cli_db_path=cli_db,
            desktop_db_path=tmp_path / "absent.db",
            projects_dir=projects_dir,
        )
        == []
    )
    alpha_hits = search_brain(
        "magicword",
        project="Alpha Service",
        config=cfg,
        cli_db_path=cli_db,
        desktop_db_path=tmp_path / "absent.db",
        projects_dir=projects_dir,
    )
    assert [h.ref.uuid for h in alpha_hits] == ["dddd4444-4444-4444-8444-444444444444"]


# ---------------------------------------------------------------------------
# 4. Functional bug (config.py:L388-L393): ~/tmp/my-workspace acceptance
# ---------------------------------------------------------------------------
def test_config_home_tmp_workspace_accepted_while_cache_tmp_rejected(tmp_path: Path) -> None:
    """Valid workspaces under ~/tmp/* are accepted when cache_dir is ~/.cache."""
    home = tmp_path / "home"
    home_cache = home / ".cache"
    user_tmp_ws = home / "tmp" / "my-workspace"
    for d in (home, home_cache, user_tmp_ws):
        d.mkdir(parents=True, mode=0o700, exist_ok=True)

    resolved_ws = validate_safe_workspace_root(
        user_tmp_ws,
        home_dir=home,
        cache_dir=home_cache,
        env={},
    )
    assert resolved_ws == user_tmp_ws.resolve()

    spec = build_default_sandbox_spec(
        workspace_root=user_tmp_ws,
        home_dir=home,
        cache_dir=None,
    )
    assert spec.workspace_root == user_tmp_ws.resolve()

    cfg = AppConfig.from_env(
        default_dir=user_tmp_ws,
        home_dir=home,
        env={},
    )
    assert cfg.default_dir == user_tmp_ws.resolve()

    # Actual cache acp-logs and private tmp directories under ~/.cache/mcp-agy-link remain rejected
    for forbidden_cache_sub in (
        home_cache / "mcp-agy-link" / "acp-logs",
        home_cache / "mcp-agy-link" / "tmp",
    ):
        forbidden_cache_sub.mkdir(parents=True, mode=0o700, exist_ok=True)
        with pytest.raises(ValueError, match="overlaps cache/tmp"):
            validate_safe_workspace_root(
                forbidden_cache_sub,
                home_dir=home,
                cache_dir=home_cache,
                env={},
            )
        with pytest.raises(SandboxError, match="overlaps workspace_root"):
            build_default_sandbox_spec(
                workspace_root=forbidden_cache_sub,
                home_dir=home,
                cache_dir=home_cache,
            )

    _ = hook_guard
    _ = sandbox
