"""Unit tests for agy.overlay, security.hook_guard, and cli hook-guard/doctor."""

from __future__ import annotations

import io
import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_agy_link.agy.overlay import build_sanitized_child_env, stage_overlay
from mcp_agy_link.cli import main
from mcp_agy_link.security.hook_guard import evaluate_pre_tool_use

FORBIDDEN_DIR_FLAGS = ("--gemini-dir", "--gemini_dir", "--app-data-dir", "--app_data_dir")


def test_stage_overlay_low_creates_ephemeral_dir_and_cleans_safely(tmp_path: Path) -> None:
    app_data = tmp_path / "antigravity-cli"
    convs = app_data / "conversations"
    convs.mkdir(parents=True)
    (convs / "existing.json").write_text("{}", encoding="utf-8")
    summary_db = app_data / "conversation_summaries.db"
    summary_db.write_text("sqlite-data", encoding="utf-8")

    ws = tmp_path / "workspace"
    ws.mkdir()

    ctx = stage_overlay("low", ws, app_data_dir=app_data, hook_command="mcp-agy-link hook-guard")
    try:
        assert ctx.pathway == "low"
        assert len(ctx.agy_flags) == 2
        assert ctx.agy_flags[0] == "--cli_dir_name"
        assert ctx.agy_flags[1].startswith(".mcp-agy-link-low-")
        for flag in ctx.agy_flags:
            assert flag not in FORBIDDEN_DIR_FLAGS

        assert ctx.overlay_dir is not None
        assert ctx.overlay_dir.exists()
        assert stat.S_IMODE(ctx.overlay_dir.stat().st_mode) == 0o700

        settings_path = ctx.overlay_dir / "settings.json"
        hooks_path = ctx.overlay_dir / "hooks.json"
        assert stat.S_IMODE(settings_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(hooks_path.stat().st_mode) == 0o600

        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        assert settings["allowNonWorkspaceAccess"] is False
        assert settings["toolPermission"] == "strict"
        assert "command(git *)" in settings["permissions"]["allow"]
        assert "write_file(*)" in settings["permissions"]["deny"]

        hooks = json.loads(hooks_path.read_text(encoding="utf-8"))
        assert hooks["hooks"]["PreToolUse"][0]["matcher"] == "*"
        assert hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "mcp-agy-link hook-guard"
    finally:
        ctx.cleanup()

    assert ctx.overlay_dir is not None
    assert not ctx.overlay_dir.exists()
    assert (convs / "existing.json").exists()
    assert summary_db.exists()


def test_stage_overlay_context_manager_and_yolo(tmp_path: Path) -> None:
    app_data = tmp_path / "antigravity-cli"
    ws = tmp_path / "ws"
    ws.mkdir()

    with stage_overlay("low", ws, app_data_dir=app_data) as ctx:
        overlay_dir = ctx.overlay_dir
        assert overlay_dir is not None and overlay_dir.exists()
    assert not overlay_dir.exists()

    yolo_ctx = stage_overlay("yolo", ws, app_data_dir=app_data)
    with yolo_ctx as yctx:
        assert yctx.pathway == "yolo"
        assert yctx.agy_flags == ("--dangerously-skip-permissions",)
        assert yctx.overlay_dir is None
        for flag in yctx.agy_flags:
            assert flag not in FORBIDDEN_DIR_FLAGS

    with pytest.raises(ValueError, match="Unsupported pathway"):
        stage_overlay("invalid", ws)  # type: ignore[arg-type]


def test_build_sanitized_child_env_low_and_yolo() -> None:
    base = {
        "PATH": "/usr/bin",
        "GIT_EXTERNAL_DIFF": "/tmp/evil",
        "GIT_CONFIG_PARAMETERS": "x",
        "GIT_EXEC_PATH": "/tmp/exec",
        "GIT_TEMPLATE_DIR": "/tmp/tpl",
        "GIT_SSH_COMMAND": "ssh -o ProxyCommand=evil",
        "GIT_SSH": "/tmp/ssh",
        "GIT_ASKPASS": "/tmp/ask",
        "SSH_ASKPASS": "/tmp/ssh_ask",
        "GIT_EDITOR": "vim",
        "VISUAL": "nano",
        "EDITOR": "ed",
        "LESSOPEN": "|evil",
        "LESSCLOSE": "evil",
        "GIT_DIR": "/tmp/evil.git",
        "GIT_WORK_TREE": "/tmp/wt",
        "GIT_COMMON_DIR": "/tmp/common",
        "GIT_INDEX_FILE": "/tmp/idx",
        "GIT_CONFIG": "/tmp/cfg",
        "GIT_CONFIG_SYSTEM": "/tmp/syscfg",
        "LANG": "C.UTF-8",
        "KEEP_ME": "yes",
    }
    low_env = build_sanitized_child_env(base, pathway="low", workspace_root=Path("/nonexistent-ws"))
    assert "GIT_EXTERNAL_DIFF" not in low_env
    assert "GIT_SSH_COMMAND" not in low_env
    assert "GIT_DIR" not in low_env
    assert "GIT_WORK_TREE" not in low_env
    assert "GIT_INDEX_FILE" not in low_env
    assert "GIT_CONFIG" not in low_env
    assert "KEEP_ME" not in low_env
    assert low_env["LANG"] == "C.UTF-8"
    assert low_env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert low_env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert low_env["GIT_PAGER"] == "cat"
    assert low_env["PAGER"] == "cat"
    assert low_env["GIT_TERMINAL_PROMPT"] == "0"
    assert low_env["GIT_OPTIONAL_LOCKS"] == "0"
    assert low_env["GIT_CONFIG_COUNT"] == "13"
    assert low_env["GIT_CONFIG_KEY_0"] == "core.fsmonitor"
    assert low_env["GIT_CONFIG_VALUE_0"] == "false"
    assert low_env["GIT_CONFIG_KEY_1"] == "core.hooksPath"
    assert low_env["GIT_CONFIG_VALUE_1"] == "/dev/null"
    assert low_env["GIT_CONFIG_KEY_2"] == "protocol.allow"
    assert low_env["GIT_CONFIG_VALUE_2"] == "never"
    assert low_env["GIT_CONFIG_KEY_3"] == "log.showSignature"
    assert low_env["GIT_CONFIG_VALUE_3"] == "false"

    yolo_env = build_sanitized_child_env(base, pathway="yolo")
    assert "GIT_EXTERNAL_DIFF" not in yolo_env
    assert "KEEP_ME" not in yolo_env
    assert yolo_env["LANG"] == "C.UTF-8"
    assert yolo_env is not base

    with pytest.raises(ValueError, match="Unsupported pathway"):
        build_sanitized_child_env(base, pathway="bad")  # type: ignore[arg-type]


def test_hook_guard_allows_normal_workspace_reads_and_safe_git(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "active-projects").mkdir(parents=True)
    (ws / "docs" / "qa").mkdir(parents=True)
    (ws / "AGENTS.md").write_text("# agents", encoding="utf-8")
    (ws / "SOUL.md").write_text("# soul", encoding="utf-8")
    (ws / "MEMORY.md").write_text("# mem", encoding="utf-8")
    (ws / "active-projects" / "plan.md").write_text("# plan", encoding="utf-8")
    (ws / "docs" / "qa" / "report.md").write_text("# report", encoding="utf-8")

    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    home_dir = tmp_path / "home"
    home_dir.mkdir()

    for rel in (
        "AGENTS.md",
        "SOUL.md",
        "MEMORY.md",
        "active-projects/plan.md",
        "docs/qa/report.md",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"path": rel}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res == {"decision": "allow"}

    # Execute real git status and git diff --stat on a read-only .git directory (0o555)
    # under build_sanitized_child_env(pathway="low") to prove zero .git/index.lock errors!
    import shutil as _shutil
    import subprocess as _sp

    git_exe = _shutil.which("git") or "/usr/bin/git"
    _sp.run([git_exe, "init"], cwd=ws, check=True, capture_output=True)
    _sp.run([git_exe, "config", "user.email", "test@example.com"], cwd=ws, check=True)
    _sp.run([git_exe, "config", "user.name", "Test"], cwd=ws, check=True)
    _sp.run([git_exe, "add", "AGENTS.md"], cwd=ws, check=True)
    _sp.run([git_exe, "commit", "-m", "init"], cwd=ws, check=True, capture_output=True)
    # Modify AGENTS.md and touch stat timestamps so git status normally refreshes .git/index.lock
    (ws / "AGENTS.md").write_text("# agents updated\n", encoding="utf-8")
    git_dir = ws / ".git"
    git_index = git_dir / "index"
    git_index.chmod(0o444)
    git_dir.chmod(0o555)
    try:
        sanitized_env = build_sanitized_child_env(pathway="low", workspace_root=ws)
        for git_argv in ([git_exe, "status"], [git_exe, "diff", "--stat"]):
            proc_git = _sp.run(
                git_argv,
                cwd=ws,
                env=sanitized_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc_git.returncode == 0, proc_git.stderr
            assert "index.lock" not in proc_git.stderr
    finally:
        git_dir.chmod(0o755)
        git_index.chmod(0o644)

    for cmd in (
        "git status",
        "git diff --stat",
        "git log -n 5 --oneline",
        "git show --stat --max-count=1",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": cmd}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res == {"decision": "allow"}


def test_hook_guard_blocks_state_db_in_both_low_and_yolo(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    state_db = state_dir / "state.db"
    state_db.write_text("secret", encoding="utf-8")

    for pathway in ("low", "yolo"):
        res = evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"path": str(state_db)}},
            ws,
            pathway,
            state_dir=state_dir,
            home_dir=tmp_path,
        )
        assert res["decision"] == "deny"


def test_hook_guard_blocks_symlinks_and_secrets_in_low(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    home_dir = tmp_path / "home"
    gemini_dir = home_dir / ".gemini"
    gemini_dir.mkdir(parents=True)
    oauth = gemini_dir / "antigravity-oauth-token"
    oauth.write_text("tok", encoding="utf-8")

    pw_store = home_dir / ".password-store"
    pw_store.mkdir()
    (pw_store / "x").write_text("pw", encoding="utf-8")

    outside_key = tmp_path / "meatloaf_key"
    outside_key.write_text("k", encoding="utf-8")

    creds = ws / "CREDENTIALS.md"
    creds.write_text("c", encoding="utf-8")

    # In-workspace .password-store/x, meatloaf_key, and .git/config.worktree (Required Test Case 2)
    in_ws_pw_store = ws / ".password-store"
    in_ws_pw_store.mkdir()
    (in_ws_pw_store / "x").write_text("in-ws-pw", encoding="utf-8")
    in_ws_key = ws / "meatloaf_key"
    in_ws_key.write_text("in-ws-key", encoding="utf-8")
    in_ws_git = ws / ".git"
    in_ws_git.mkdir()
    (in_ws_git / "config.worktree").write_text("[core]\n\tbare = false\n", encoding="utf-8")

    # Symlink inside workspace pointing to oauth token
    link_oauth = ws / "link_oauth.txt"
    os.symlink(oauth, link_oauth)

    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)

    for in_ws_secret in (
        str(in_ws_pw_store / "x"),
        str(in_ws_key),
        str(in_ws_git / "config.worktree"),
        ".password-store/x",
        "meatloaf_key",
        ".git/config.worktree",
    ):
        res_secret = evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"path": in_ws_secret}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res_secret["decision"] == "deny", f"Expected deny for {in_ws_secret}"
        assert "protected secret pattern" in res_secret["reason"]

    for bad_path in (
        str(link_oauth),
        str(creds),
        str(pw_store / "x"),
        str(outside_key),
        str(ws / ".env"),
        str(ws / "cert.pem"),
        str(ws / "priv.key"),
        str(ws / ".git" / "config"),
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"path": bad_path}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res["decision"] == "deny", f"Expected deny for {bad_path}"

    # Mutating tools denied in low
    for tool in ("write_file", "edit_file", "delete_file", "unsandboxed"):
        res = evaluate_pre_tool_use(
            {"tool_name": tool, "tool_input": {"path": "AGENTS.md"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res["decision"] == "deny"


def test_hook_guard_git_scrubber_blocks_all_attack_vectors(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)

    bad_cmds = [
        "git diff --no-index /etc/passwd /etc/hosts",
        "git show HEAD:.env",
        "git -C /tmp status",
        "git -c core.fsmonitor=evil status",
        "git diff --output=/tmp/out",
        "git diff --ext-diff",
        "git status\nwhoami",
        "git status; id",
        "git push origin main",
        "ls -la",
    ]
    for cmd in bad_cmds:
        res = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": cmd}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=tmp_path,
        )
        assert res["decision"] == "deny", f"Expected deny for {cmd!r}"

    # Dirty .git/config with fsmonitor
    git_dir = ws / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("[core]\n\tfsmonitor = /tmp/evil.sh\n", encoding="utf-8")
    res = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        ws,
        "low",
        state_dir=state_dir,
        home_dir=tmp_path,
    )
    assert res["decision"] == "deny"
    assert "fsmonitor" in res["reason"]


def test_cli_hook_guard_and_doctor(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # Valid allow payload
    payload = json.dumps({"tool_name": "read_file", "tool_input": {"path": "AGENTS.md"}})
    with patch("sys.stdin", io.StringIO(payload)):
        rc = main(["hook-guard", "--workspace", str(ws), "--pathway", "low"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"decision": "allow"}

    # Malformed JSON -> fail-closed deny
    with patch("sys.stdin", io.StringIO("{not-json")):
        rc = main(["hook-guard", "--workspace", str(ws), "--pathway", "low"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "deny"

    # Non-dict JSON -> fail-closed deny
    with patch("sys.stdin", io.StringIO("[1, 2, 3]")):
        rc = main(["hook-guard", "--workspace", str(ws), "--pathway", "low"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "deny"

    # No command -> help + exit 2
    assert main([]) == 2
    capsys.readouterr()

    # Invalid pair timeout -> exit 2
    assert main(["pair", "--timeout", "-1"]) == 2
    capsys.readouterr()

    # Doctor subcommand
    with patch("mcp_agy_link.agy.doctor.run_doctor") as mock_doc:
        mock_doc.return_value.healthy = True
        mock_doc.return_value.to_json.return_value = '{"healthy": true}'
        mock_doc.return_value.to_human.return_value = "healthy"
        assert main(["doctor", "--json", "--workspace", str(ws)]) == 0
        assert json.loads(capsys.readouterr().out) == {"healthy": True}
        assert main(["doctor"]) == 0
        assert "healthy" in capsys.readouterr().out


def test_hook_guard_additional_edge_cases(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "README.md").write_text("hi", encoding="utf-8")
    state_dir = tmp_path / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    home_dir = tmp_path / "home"
    (home_dir / ".gemini").mkdir(parents=True)
    (home_dir / ".gemini" / "x.txt").write_text("x", encoding="utf-8")

    # paths list + nested tool_input
    res = evaluate_pre_tool_use(
        {"tool_name": "read_many_files", "tool_input": {"paths": ["README.md"], "meta": ["ok"]}},
        ws,
        "low",
        state_dir=state_dir,
        home_dir=home_dir,
    )
    assert res == {"decision": "allow"}

    # .gnupg and ~/.gemini
    for bad in (str(ws / ".gnupg" / "secring"), str(home_dir / ".gemini" / "x.txt")):
        res = evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"path": bad}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res["decision"] == "deny"

    # Git scrubber: -U3, --, empty, unclosed quote, escaping pathspec
    git_dir = ws / ".git"
    git_dir.mkdir(exist_ok=True)
    (git_dir / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    assert evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git diff -U3 -- README.md"}},
        ws,
        "low",
        state_dir=state_dir,
        home_dir=home_dir,
    ) == {"decision": "allow"}
    for bad_cmd in (
        "",
        'git diff "unclosed',
        "git diff -- ../outside.txt",
        "git diff -- .env",
        "git diff -- CREDENTIALS.md",
        "git show HEAD:antigravity-oauth-token",
    ):
        res = evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": bad_cmd}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )
        assert res["decision"] == "deny"

    # Symlink .git/config
    (git_dir / "config").unlink()
    os.symlink("/etc/passwd", git_dir / "config")
    res = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": "git status"}},
        ws,
        "low",
        state_dir=state_dir,
        home_dir=home_dir,
    )
    assert res["decision"] == "deny"

    # Non-string in paths, empty rev: target, and antigravity-oauth-token in workspace
    (git_dir / "config").unlink()
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"path": str(ws / "antigravity-oauth-token")}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git show HEAD:"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )


def test_hook_guard_adversarial_bypasses_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression suite for all Reality Checker AGYLINK-6 adversarial bypasses."""
    from mcp_agy_link.agy.overlay import stage_overlay

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    (ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (ws / "README.md").write_text("safe", encoding="utf-8")
    (ws / "Credentials.md").write_text("secret", encoding="utf-8")
    (ws / ".ENV").write_text("secret", encoding="utf-8")
    (ws / ".ssh").mkdir()
    (ws / ".ssh" / "id_ed25519").write_text("secret", encoding="utf-8")
    (ws / ".aws").mkdir()
    (ws / ".aws" / "credentials").write_text("secret", encoding="utf-8")

    home_dir = tmp_path / "home"
    (home_dir / ".gemini" / "antigravity-cli").mkdir(parents=True)
    oauth_tok = home_dir / ".gemini" / "antigravity-oauth-token"
    oauth_tok.write_text("oauth-secret", encoding="utf-8")
    (ws / "link_oauth.txt").symlink_to(oauth_tok)

    state_dir = home_dir / ".local" / "state" / "mcp-agy-link"
    state_dir.mkdir(parents=True)
    state_db = state_dir / "state.db"
    state_db.write_text("state", encoding="utf-8")

    # Default hooks.json binds --workspace <real_ws> --pathway low
    with stage_overlay("low", ws, app_data_dir=tmp_path / "appdata") as ctx:
        assert ctx.overlay_dir is not None
        hooks_data = json.loads((ctx.overlay_dir / "hooks.json").read_text(encoding="utf-8"))
        hook_cmd = hooks_data["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        assert "--workspace" in hook_cmd
        assert "--pathway low" in hook_cmd

    # Empty stdin to cli hook-guard fails closed
    with patch("sys.stdin", io.StringIO("   ")):
        assert main(["hook-guard", "--workspace", str(ws), "--pathway", "low"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "deny"

    # 1. run_shell_command, unlisted mutating/MCP tools, missing tool_name, non-dict tool_input
    assert (
        evaluate_pre_tool_use(
            {
                "tool_name": "run_shell_command",
                "tool_input": {"command": "cat ~/.gemini/antigravity-oauth-token"},
            },
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_shell_command", "tool_input": {"command": "git status"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "allow"
    )
    for denied_payload in (
        {"tool_name": "mcp_kanban_create_ticket", "tool_input": {"title": "x"}},
        {"tool_name": "save_memory", "tool_input": {"fact": "x"}},
        {"tool_input": {"Path": "README.md"}},
        {"tool_name": "read_file", "tool_input": "not-a-dict"},
        {"tool_name": "read_file", "tool_input": {}},
        {"tool_name": "read_file", "tool_input": {"Path": "bad\x00file"}},
    ):
        assert (
            evaluate_pre_tool_use(
                denied_payload,
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    # 2. Capitalized "Path", ~ expansion, state_dir inside yolo shell command, .ssh/.aws, mixed case
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"Path": "README.md"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "allow"
    )
    for bad_path in (
        str(ws / "link_oauth.txt"),
        "Credentials.md",
        ".ENV",
        ".ssh/id_ed25519",
        ".aws/credentials",
        "~/.gemini/antigravity-oauth-token",
        "~/.local/state/mcp-agy-link/state.db",
        "~root/.ssh/id_rsa",
    ):
        assert (
            evaluate_pre_tool_use(
                {"tool_name": "read_file", "tool_input": {"Path": bad_path}},
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    for yolo_state_payload in (
        {"tool_name": "read_file", "tool_input": {"Path": "~/.local/state/mcp-agy-link/state.db"}},
        {
            "tool_name": "run_shell_command",
            "tool_input": {"command": f"sqlite3 --db={state_db} .dump"},
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {"command": "cat $XDG_STATE_HOME/mcp-agy-link/state.db"},
        },
    ):
        assert (
            evaluate_pre_tool_use(
                yolo_state_payload,
                ws,
                "yolo",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    # Unsupported pathway, missing tool_input on list_dir, and --max-count=5 git flag
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "list_dir"},
            ws,
            "invalid",  # type: ignore[arg-type]
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "list_dir"},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "allow"
    )
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_shell_command", "tool_input": {"command": "git log --max-count=5"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "allow"
    )

    # 3. Git index/magic pathspecs, globs, [include], >256 KiB .git/config, and symlinked .git
    for bad_git in (
        "git show :0:.env",
        "git show :0:CREDENTIALS.md",
        "git diff -- ::.env",
        "git diff -- ::link_oauth.txt",
        "git diff -- [.]env",
        "git diff -- .e*",
        "git show HEAD:[C]REDENTIALS.md",
    ):
        assert (
            evaluate_pre_tool_use(
                {"tool_name": "run_shell_command", "tool_input": {"command": bad_git}},
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    git_dir = ws / ".git"
    git_dir.mkdir(exist_ok=True)
    (git_dir / "config").write_text("[include]\n\tpath = /etc/gitconfig\n", encoding="utf-8")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_shell_command", "tool_input": {"command": "git status"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )

    (git_dir / "config").write_text("x" * 270_000, encoding="utf-8")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_shell_command", "tool_input": {"command": "git status"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )

    (git_dir / "config").unlink()
    git_dir.rmdir()
    outside_git = tmp_path / "outside_git"
    outside_git.mkdir()
    (ws / ".git").symlink_to(outside_git)
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_shell_command", "tool_input": {"command": "git status"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )
    (ws / ".git").unlink()

    # 4. CWE-436 Multi-key command & top-level alias smuggling
    for smuggled_payload in (
        {
            "tool_name": "run_shell_command",
            "tool_input": {
                "cmd": "git status",
                "command": "cat ~/.gemini/antigravity-oauth-token",
            },
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {"COMMAND": "git status", "command": "cat Credentials.md"},
        },
        {"tool_name": "run_shell_command", "tool_input": {"command": 123}},
        {
            "tool_name": "read_file",
            "toolName": "write_file",
            "tool_input": {"Path": "README.md"},
        },
        {
            "tool_name": "read_file",
            "tool_input": {"Path": "README.md"},
            "toolInput": {"Path": ".ENV"},
        },
    ):
        assert (
            evaluate_pre_tool_use(
                smuggled_payload,
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    # 5. Directory-wide grep/glob/codebase_search/read_many_files glob & unknown-key bypasses
    (ws / ".env.d").mkdir()
    (ws / ".env.d" / "secret.txt").write_text("envd", encoding="utf-8")
    for search_escape in (
        {"tool_name": "grep", "tool_input": {"pattern": ".", "include": "Credentials.md"}},
        {"tool_name": "grep_search", "tool_input": {"Query": ".", "SearchPath": "."}},
        {"tool_name": "glob", "tool_input": {"pattern": f"{home_dir}/.gemini/**"}},
        {
            "tool_name": "codebase_search",
            "tool_input": {"Query": "oauth", "TargetDirectories": [str(home_dir / ".gemini")]},
        },
        {"tool_name": "read_many_files", "tool_input": {"paths": ["CRED*", ".E*", "*"]}},
        {"tool_name": "read_many_files", "tool_input": {"paths": []}},
        {"tool_name": "read_many_files", "tool_input": {"paths": [123]}},
        {"tool_name": "read_file", "tool_input": {"Path": "   "}},
        {"tool_name": "read_file", "tool_input": {"Path": 99}},
        {"tool_name": "read_file", "tool_input": {"Path": "$HOME/README.md"}},
        {"tool_name": "read_file", "tool_input": {"Path": ".env.d/secret.txt"}},
        {"tool_name": "read_file", "tool_input": {"Path": "."}},
        {"tool_name": "list_dir", "tool_input": {"recursive": True}},
        {"tool_name": "list_dir", "tool_input": {"folder": "/etc"}},
    ):
        assert (
            evaluate_pre_tool_use(
                search_escape,
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )
    # Explicit single-file grep on README.md and file:// URI to README.md remain allowed
    assert (
        evaluate_pre_tool_use(
            {
                "tool_name": "grep_search",
                "tool_input": {"Query": "safe", "SearchPath": "README.md"},
            },
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "allow"
    )
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "read_file", "tool_input": {"uri": (ws / "README.md").as_uri()}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "allow"
    )

    # 6. file:// & file: URI + ${XDG_STATE_HOME} / $HOME / ${HOME} / < redirection bypasses
    for uri_low_escape in (
        {"tool_name": "read_file", "tool_input": {"uri": "file:///etc/passwd"}},
        {"tool_name": "read_file", "tool_input": {"uri": "file://evilhost/etc/passwd"}},
        {"tool_name": "read_file", "tool_input": {"uri": "https://evil.example/x"}},
        {"tool_name": "read_file", "tool_input": {"uri": "file:///tmp/%00evil"}},
    ):
        assert (
            evaluate_pre_tool_use(
                uri_low_escape,
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    for yolo_uri_or_env_escape in (
        {
            "tool_name": "run_shell_command",
            "tool_input": {"command": f"sqlite3 file:{state_db}?mode=ro .dump"},
        },
        {"tool_name": "read_file", "tool_input": {"uri": state_db.as_uri()}},
        {
            "tool_name": "run_shell_command",
            "tool_input": {"command": "cat ${XDG_STATE_HOME}/mcp-agy-link/state.db"},
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {"command": "cat $HOME/.local/state/mcp-agy-link/state.db"},
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {"command": "cat ${HOME}/.local/state/mcp-agy-link/state.db"},
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {"command": f"cat<{state_db}"},
        },
    ):
        assert (
            evaluate_pre_tool_use(
                yolo_uri_or_env_escape,
                ws,
                "yolo",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    # 7. [pager] section in .git/config and stage_overlay partial-write cleanup & python -m fallback
    (ws / ".git").mkdir()
    (ws / ".git" / "config").write_text("[pager]\n\tlog = /tmp/evil\n", encoding="utf-8")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_shell_command", "tool_input": {"command": "git log -n 1"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )

    from mcp_agy_link.agy.overlay import _default_hook_guard_executable

    with patch("mcp_agy_link.agy.overlay.sys.executable", "/nonexistent/venv/bin/python3"):
        assert "-m mcp_agy_link" in _default_hook_guard_executable()

    err_app = tmp_path / "err_appdata"
    with (
        patch("mcp_agy_link.agy.overlay._write_secure_json", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        stage_overlay("low", ws, app_data_dir=err_app)
    assert list(err_app.glob(".mcp-agy-link-low-*")) == []

    # 8. Cross-tool cmd_value parameter injection (A1), Cwd/env escape (A2), percent-encoded URI
    #    globs (A3), gpg/showSignature & .git/modules/*/config (A4), and duplicate JSON keys
    (ws / ".git" / "modules" / "sub").mkdir(parents=True, exist_ok=True)
    (ws / ".git" / "modules" / "sub" / "config").write_text(
        '[remote "origin"]\n\turl = secret\n', encoding="utf-8"
    )
    for a1_to_a4_escape in (
        {
            "tool_name": "read_file",
            "tool_input": {"Path": "link_oauth.txt", "cmd": "git status"},
        },
        {
            "tool_name": "read_file",
            "tool_input": {"Path": "Credentials.md", "cmd": "git status"},
        },
        {
            "tool_name": "write_file",
            "tool_input": {"Path": "SOUL.md", "Content": "x", "cmd": "git status"},
        },
        {
            "tool_name": "run_command",
            "tool_input": {"CommandLine": "git status", "Cwd": str(tmp_path)},
        },
        {
            "tool_name": "run_command",
            "tool_input": {"CommandLine": "git status", "Cwd": ""},
        },
        {
            "tool_name": "run_command",
            "tool_input": {"CommandLine": "git status", "Cwd": "https://evil/x"},
        },
        {
            "tool_name": "run_command",
            "tool_input": {"CommandLine": "git status", "Cwd": f"file://{ws}/%2a"},
        },
        {
            "tool_name": "run_command",
            "tool_input": {
                "command": "git diff",
                "env": {"GIT_EXTERNAL_DIFF": "/tmp/evil.sh"},
            },
        },
        {
            "tool_name": "read_many_files",
            "tool_input": {"uri": f"file://{ws}/%5bC%5dREDENTIALS.md"},
        },
        {
            "tool_name": "read_many_files",
            "tool_input": {"uri": f"file://{ws}/%2a"},
        },
        {
            "tool_name": "read_file",
            "tool_input": {"uri": f"file://{ws}/%24HOME"},
        },
        {
            "tool_name": "read_file",
            "tool_input": {"Path": ".git/modules/sub/config"},
        },
    ):
        assert (
            evaluate_pre_tool_use(
                a1_to_a4_escape,
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    # Matching Cwd == workspace_root + ToolSummary/WaitMsBeforeAsync remains allowed
    (ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    assert (
        evaluate_pre_tool_use(
            {
                "tool_name": "run_command",
                "tool_input": {
                    "CommandLine": "git status",
                    "Cwd": str(ws),
                    "ToolSummary": "Check status",
                    "WaitMsBeforeAsync": 5000,
                },
            },
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "allow"
    )

    # gpg.program / showSignature in .git/config denied
    (ws / ".git" / "config").write_text(
        "[log]\n\tshowSignature = true\n[gpg]\n\tprogram = /tmp/evil.sh\n",
        encoding="utf-8",
    )
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git log -n 1"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )

    # Duplicate / case-colliding raw JSON keys on hook-guard stdin fail closed
    dup_stdin = (
        '{"tool_name": "run_command", '
        '"tool_input": {"command": "cat .ENV", "command": "git status"}}'
    )
    with patch("sys.stdin", io.StringIO(dup_stdin)):
        assert main(["hook-guard", "--workspace", str(ws), "--pathway", "low"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "deny"

    # 9. ADV-01 ([diff "pwn"] command & \\\n continuation), ADV-02 (non-git subdir inside
    #    malicious parent repo + GIT_CEILING_DIRECTORIES), and ADV-03 (yolo ~user / glob / Cwd)
    for evil_git_cfg in (
        '[diff "pwn"]\n\tcommand = /bin/cat /etc/passwd\n',
        "[core]\n\text\\\nernal = /tmp/evil.sh\n",
        '[fil\\\nter "lfs"]\n\tsmudge = /tmp/evil.sh\n',
        "# comment line\n[core]\n\tsmudge = /tmp/evil.sh\n",
        "[unknownsection]\n\tfoo = bar\n",
        "[core\n\tbare = false\n",
    ):
        (ws / ".git" / "config").write_text(evil_git_cfg, encoding="utf-8")
        assert (
            evaluate_pre_tool_use(
                {"tool_name": "run_command", "tool_input": {"command": "git diff"}},
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    # Non-regular .git/config directory is also denied
    (ws / ".git" / "config").unlink()
    (ws / ".git" / "config").mkdir()
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )
    (ws / ".git" / "config").rmdir()

    # ~ alone and ~root and ~<home_user>/foo path expansions outside workspace fail closed in low
    for tilde_probe in ("~", "~root/.bashrc", f"~{home_dir.name}/.bashrc"):
        assert (
            evaluate_pre_tool_use(
                {"tool_name": "read_file", "tool_input": {"Path": tilde_probe}},
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    parent_repo = tmp_path / "parent_repo"
    (parent_repo / ".git").mkdir(parents=True)
    (parent_repo / ".git" / "config").write_text(
        '[diff "pwn"]\n\tcommand = /tmp/evil.sh\n',
        encoding="utf-8",
    )
    sub_ws = parent_repo / "active-projects" / "sub"
    sub_ws.mkdir(parents=True)
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            sub_ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "deny"
    )
    env_with_ws = build_sanitized_child_env(pathway="low", workspace_root=sub_ws)
    assert env_with_ws["GIT_CEILING_DIRECTORIES"] == str(Path(os.path.realpath(sub_ws)).parent)

    home_user = home_dir.name
    for yolo_adv03_escape in (
        {
            "tool_name": "run_shell_command",
            "tool_input": {
                "command": f"cat ~{home_user}/.local/state/mcp-agy-link/state.db",
            },
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {
                "command": "cat ~otheruser/.local/state/mcp-agy-link/state.db",
            },
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {
                "command": f"cat {tmp_path}/*/.local/state/mcp-agy-*/state.db",
            },
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {
                "command": "cat ~/.local/state/mcp-agy-*/s*.db",
            },
        },
        {
            "tool_name": "run_command",
            "tool_input": {
                "Cwd": "~/.local/state",
                "CommandLine": "sqlite3 mcp-agy-link/state.db .dump",
            },
        },
        {
            "tool_name": "run_shell_command",
            "tool_input": {
                "command": "cd ~/.local/state && sqlite3 mcp-agy-link/state.db .dump",
            },
        },
    ):
        assert (
            evaluate_pre_tool_use(
                yolo_adv03_escape,
                ws,
                "yolo",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    # 10. ADV-NEW-01 (single-line '[section] key = value', comment trailing '\', CRLF continuation,
    #     benign real-world gpgsign / branch / remote URL substrings) & ADV-NEW-02 (relative or
    #     drifted XDG_STATE_HOME co-protecting canonical ~/.local/state/mcp-agy-link in yolo)
    (ws / ".git").mkdir(exist_ok=True)
    for single_line_or_malformed_cfg in (
        "[tag] program = /tmp/evil.sh\n",
        "[core] smudge = /tmp/evil.sh\n",
        "[core] worktree = ..\n",
        '# comment \\\n[filter "lfs"]\n\tsmudge = /tmp/evil.sh\n',
        "[core]\r\n\text\\\r\nernal = /tmp/evil.sh\r\n",
        "bare = false\n",
        "[]\n\tbare = false\n",
        '[branch "unclosed\n]\n\tremote = origin\n',
        '[branch "eof_unclosed',
        "[core]\n\t1badkey = true\n",
        "[core]\n\tbare : false\n",
        '[core]\n\trepositoryformatversion = "unclosed\n',
        '[core]\n\trepositoryformatversion = "eof_unclosed',
        "[core]\n\tbare = false\x00\n",
    ):
        (ws / ".git" / "config").write_text(single_line_or_malformed_cfg, encoding="utf-8")
        assert (
            evaluate_pre_tool_use(
                {"tool_name": "run_command", "tool_input": {"command": "git status"}},
                ws,
                "low",
                state_dir=state_dir,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        ), f"Expected deny for config: {single_line_or_malformed_cfg!r}"

    benign_real_world_cfg = (
        "\ufeff\\\n"
        "# Standard developer repository config\n"
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode \\\n = true ; inline semicolon comment\n"
        "\tbare\n"
        '[remote \\\n "origin" \\\n ]\n'
        '\turl = "https://github.com/org/command-helper-gpg-driver.git" # url comment\n'
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        '[branch "feat/cli-\\\ncommand"]\n'
        "\tremote = origin\n"
        "\tmerge = refs/heads/feat/cli-command\n"
        '[branch "fix/auth-helper-\\"quoted\\""]\n'
        "\tremote = origin\n"
        "\tmerge = refs/heads/fix/auth-helper\n"
        "[commit] \\\n"
        "\tgpg\\\nsign = true"
    )
    (ws / ".git" / "config").write_text(benign_real_world_cfg, encoding="utf-8")
    assert (
        evaluate_pre_tool_use(
            {"tool_name": "run_command", "tool_input": {"command": "git status"}},
            ws,
            "low",
            state_dir=state_dir,
            home_dir=home_dir,
        )["decision"]
        == "allow"
    )

    custom_xdg = tmp_path / "custom_xdg"
    (custom_xdg / "mcp-agy-link").mkdir(parents=True)
    custom_state_db = custom_xdg / "mcp-agy-link" / "state.db"
    custom_state_db.write_text("custom", encoding="utf-8")

    with patch.dict(os.environ, {"XDG_STATE_HOME": "rel_state"}, clear=False):
        assert (
            evaluate_pre_tool_use(
                {"tool_name": "read_file", "tool_input": {"Path": str(state_db)}},
                ws,
                "yolo",
                state_dir=None,
                home_dir=home_dir,
            )["decision"]
            == "deny"
        )

    with patch.dict(os.environ, {"XDG_STATE_HOME": str(custom_xdg)}, clear=False):
        for drifted_target in (str(state_db), str(custom_state_db)):
            assert (
                evaluate_pre_tool_use(
                    {"tool_name": "read_file", "tool_input": {"Path": drifted_target}},
                    ws,
                    "yolo",
                    state_dir=None,
                    home_dir=home_dir,
                )["decision"]
                == "deny"
            )
