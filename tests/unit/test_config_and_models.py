"""Unit tests for config, models, and CLI entry points."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_agy_link import __version__, cli
from mcp_agy_link.config import AppConfig
from mcp_agy_link.models import (
    ClientAuthContext,
    ConversationRef,
    JobRecord,
    JobStatus,
    RunnerTelemetry,
    provisional_slug,
)


def test_app_config_from_env_defaults_and_clamping(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg = AppConfig.from_env(
        default_dir=ws,
        env={
            "XDG_STATE_HOME": str(tmp_path / "state"),
            "XDG_CACHE_HOME": str(tmp_path / "cache"),
            "MCP_AGY_WAIT_SECONDS": "99",
            "MCP_AGY_TRUSTED_PROXIES": "10.0.0.1, 127.0.0.1",
            "MCP_AGY_NEW_TITLE_PREFIX": "[AGY] ",
            "MCP_AGY_WEBHOOK_URL": "https://example.invalid/hook",
            "MCP_AGY_PUBLIC_URL": "https://agy.example.invalid",
        },
    )
    assert cfg.default_dir == ws.resolve()
    assert cfg.state_dir == tmp_path / "state" / "mcp-agy-link"
    assert cfg.state_db_path == cfg.state_dir / "state.db"
    assert cfg.cache_dir == tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    assert cfg.allow_yolo is True
    assert cfg.wait_seconds == 15
    assert cfg.trusted_proxies == ("10.0.0.1", "127.0.0.1")
    assert cfg.new_title_prefix == "[AGY] "
    assert cfg.webhook_url == "https://example.invalid/hook"
    assert cfg.public_url == "https://agy.example.invalid"


@pytest.mark.parametrize("raw_no_yolo", ["true", "1", "yes", "TRUE"])
def test_app_config_no_yolo_env_and_negative_wait_clamp(tmp_path: Path, raw_no_yolo: str) -> None:
    cfg = AppConfig.from_env(
        default_dir=tmp_path,
        wait_seconds=-5,
        env={"MCP_AGY_NO_YOLO": raw_no_yolo},
    )
    assert cfg.allow_yolo is False
    assert cfg.wait_seconds == 0


def test_app_config_rejects_non_directory_default_dir(tmp_path: Path) -> None:
    file_path = tmp_path / "not_a_dir.txt"
    file_path.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError, match="default_dir"):
        AppConfig.from_env(default_dir=file_path, env={})

    missing = tmp_path / "does_not_exist"
    with pytest.raises(ValueError, match="default_dir"):
        AppConfig.from_env(default_dir=missing, env={})


def test_app_config_rejects_invalid_wait_seconds_env(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="MCP_AGY_WAIT_SECONDS"):
        AppConfig.from_env(default_dir=tmp_path, env={"MCP_AGY_WAIT_SECONDS": "abc"})


def test_models_conversation_ref_and_provisional_slug() -> None:
    ref = ConversationRef(uuid="uuid-1234", title="Fix CI Build")
    assert ref.format_canonical() == '"Fix CI Build" (UUID: uuid-1234)'

    assert provisional_slug("") == "New Antigravity Chat"
    assert provisional_slug("   \n\t  ") == "New Antigravity Chat"
    assert provisional_slug("Untitled") == "New Antigravity Chat"
    assert (
        provisional_slug("Hello, world!\nPlease fix the MCP server right now please.")
        == "Hello world Please fix the MCP"
    )


def test_models_dataclasses() -> None:
    job = JobRecord(
        job_id="job-1",
        conversation_uuid="conv-1",
        title="Test Job",
        pathway="low",
        status=JobStatus.QUEUED,
    )
    auth = ClientAuthContext(client_id="client-1", scopes=frozenset({"mcp:read"}))
    telemetry = RunnerTelemetry(
        active_turns=(ConversationRef(uuid="conv-1", title="Test Job"),),
        queued_count=1,
        active_job_ids=("job-1",),
    )
    assert job.status is JobStatus.QUEUED
    assert auth.supports_elicitation is False
    assert telemetry.queued_count == 1


def test_cli_version_and_subcommand_stubs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("MCP_AGY_DEFAULT_DIR", str(ws))

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert f"mcp-agy-link {__version__}" in captured.out

    assert cli.main([]) == 2
    assert cli.main(["auth", "revoke"]) == 2
    capsys.readouterr()

    # Verify `cli.main(["auth", ...])` and `cli.main(["up", ...])`
    assert cli.main(["auth"]) == 2
    capsys.readouterr()
    assert cli.main(["auth", "list"]) == 0
    assert "No registered" in capsys.readouterr().out
    assert cli.main(["auth", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert cli.main(["auth", "revoke", "missing-id"]) == 1
    capsys.readouterr()
    assert cli.main(["auth", "revoke", "all"]) == 0
    capsys.readouterr()

    up_calls: list[tuple[str, int]] = []
    monkeypatch.setattr(
        "uvicorn.run",
        lambda app, host, port, **_kw: up_calls.append((host, port)),
    )
    assert (
        cli.main(
            [
                "up",
                "--default-dir",
                str(ws),
                "--public-url",
                "https://agy.example.com",
                "--bind",
                "127.0.0.1",
                "--port",
                "8787",
                "--trusted-proxy",
                "127.0.0.1,192.168.1.115",
            ]
        )
        == 0
    )
    assert up_calls == [("127.0.0.1", 8787)]

    # Verify `cli.main(["stdio", ...])` wires run_stdio_server cleanly
    stdio_calls: list[Path | None] = []

    async def _fake_run_stdio(
        cfg: AppConfig, *, socket_path: Path | None = None, agy_bin: tuple[str, ...] = ("agy",)
    ) -> None:
        del cfg, agy_bin
        stdio_calls.append(socket_path)

    monkeypatch.setattr("mcp_agy_link.mcp_server.server.run_stdio_server", _fake_run_stdio)
    assert (
        cli.main(
            [
                "stdio",
                "--default-dir",
                str(ws),
                "--socket-path",
                str(tmp_path / "stdio.sock"),
                "--agy-bin",
                "/bin/true",
            ]
        )
        == 0
    )
    assert stdio_calls == [tmp_path / "stdio.sock"]

    async def _fake_stdio_kb(
        cfg: AppConfig, *, socket_path: Path | None = None, agy_bin: tuple[str, ...] = ("agy",)
    ) -> None:
        del cfg, socket_path, agy_bin
        raise KeyboardInterrupt

    monkeypatch.setattr("mcp_agy_link.mcp_server.server.run_stdio_server", _fake_stdio_kb)
    assert cli.main(["stdio", "--default-dir", str(ws)]) == 0

    # Verify `cli.main(["runnerd", ...])` wires RunnerDaemon.serve_forever cleanly
    from mcp_agy_link.runner.daemon import RunnerDaemon

    called_sock: list[Path] = []

    async def _fake_serve_forever(self: RunnerDaemon) -> None:
        called_sock.append(self.socket_path)
        self.state_db.close()

    monkeypatch.setattr(RunnerDaemon, "serve_forever", _fake_serve_forever)
    sock_path = tmp_path / "runnerd.sock"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    assert (
        cli.main(
            [
                "runnerd",
                "--default-dir",
                str(ws),
                "--socket-path",
                str(sock_path),
                "--agy-bin",
                "/bin/true",
            ]
        )
        == 0
    )
    assert called_sock == [sock_path]

    async def _fake_kb_interrupt(self: RunnerDaemon) -> None:
        self.state_db.close()
        raise KeyboardInterrupt

    monkeypatch.setattr(RunnerDaemon, "serve_forever", _fake_kb_interrupt)
    assert (
        cli.main(
            [
                "runnerd",
                "--default-dir",
                str(ws),
                "--socket-path",
                str(tmp_path / "runnerd2.sock"),
            ]
        )
        == 0
    )


def test_python_module_entrypoint() -> None:
    proc = subprocess.run(
        [sys.executable, "-P", "-s", "-m", "mcp_agy_link", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert f"mcp-agy-link {__version__}" in proc.stdout


def test_python_module_inprocess_entrypoint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import runpy

    monkeypatch.setattr(sys, "argv", ["mcp-agy-link", "--version"])
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("mcp_agy_link", run_name="__main__")
    assert exc_info.value.code == 0
    assert f"mcp-agy-link {__version__}" in capsys.readouterr().out


def test_app_config_xdg_and_prefix_and_bounds(tmp_path: Path) -> None:
    from mcp_agy_link.config import AppConfig

    cfg_default = AppConfig.from_env(env={})
    assert cfg_default.default_dir == Path.cwd().resolve()
    assert cfg_default.wait_seconds == 8
    assert cfg_default.allow_yolo is True

    cfg_rel_xdg = AppConfig.from_env(
        env={
            "MCP_AGY_DEFAULT_DIR": str(tmp_path),
            "XDG_STATE_HOME": "relative/state",
            "XDG_CACHE_HOME": "relative/cache",
            "MCP_AGY_NEW_PREFIX": "[AGY] ",
            "MCP_AGY_NO_YOLO": "false",
        }
    )
    assert cfg_rel_xdg.default_dir == tmp_path.resolve()
    assert cfg_rel_xdg.state_dir == Path.home() / ".local" / "state" / "mcp-agy-link"
    assert cfg_rel_xdg.cache_dir == Path.home() / ".cache" / "mcp-agy-link" / "acp-logs"
    assert cfg_rel_xdg.new_title_prefix == "[AGY] "
    assert cfg_rel_xdg.allow_yolo is True

    for falsy in ("0", "no", "false"):
        cfg_falsy = AppConfig.from_env(env={"MCP_AGY_NO_YOLO": falsy})
        assert cfg_falsy.allow_yolo is True

    cfg_no_yolo = AppConfig.from_env(no_yolo=True, env={})
    assert cfg_no_yolo.allow_yolo is False

    ws_sub = tmp_path / "ws"
    state_sub = tmp_path / "state"
    ws_sub.mkdir(exist_ok=True)
    state_sub.mkdir(exist_ok=True)

    with pytest.raises(ValueError, match="state_dir"):
        AppConfig(
            default_dir=state_sub,
            state_dir=state_sub,
            state_db_path=state_sub / "state.db",
            cache_dir=tmp_path / "cache",
        )

    cfg_hi = AppConfig(
        default_dir=ws_sub,
        state_dir=state_sub,
        state_db_path=state_sub / "state.db",
        cache_dir=tmp_path / "cache",
        wait_seconds=99,
    )
    assert cfg_hi.wait_seconds == 15

    cfg_lo = AppConfig(
        default_dir=ws_sub,
        state_dir=state_sub,
        state_db_path=state_sub / "state.db",
        cache_dir=tmp_path / "cache",
        wait_seconds=-1,
    )
    assert cfg_lo.wait_seconds == 0


def test_provisional_slug_edge_cases_and_scopes() -> None:
    from mcp_agy_link.models import ClientAuthContext, provisional_slug

    assert provisional_slug("---") == "New Antigravity Chat"
    assert provisional_slug("untitled") == "New Antigravity Chat"
    assert provisional_slug("one two three four five") == "one two three four five"
    assert provisional_slug("one two three four five six seven") == "one two three four five six"
    long_msg = " ".join(["supercalifragilisticexpialidocious"] * 6)
    slug = provisional_slug(long_msg)
    assert len(slug) <= 80

    ctx = ClientAuthContext(client_id="c1", scopes=frozenset({"agy:read", "agy:yolo"}))
    assert "agy:read" in ctx.scopes
    assert "agy:yolo" in ctx.scopes


def test_python_module_import_only() -> None:
    import importlib

    mod = importlib.import_module("mcp_agy_link.__main__")
    assert hasattr(mod, "main")


def test_cli_runtime_subparsers_accept_default_dir_and_no_yolo(tmp_path: Path) -> None:
    parser = cli.build_parser()
    for sub in ("runnerd", "stdio", "up", "pair"):
        parsed = parser.parse_args([sub, "--default-dir", str(tmp_path), "--no-yolo"])
        assert parsed.command == sub
        assert parsed.default_dir == str(tmp_path)
        assert parsed.no_yolo is True
        assert parsed.allow_unattended_yolo is None
        assert parsed.require_yolo_elicitation is False
        assert cli._resolve_cli_unattended_yolo(parsed) is None

        parsed_allow = parser.parse_args(
            [sub, "--default-dir", str(tmp_path), "--allow-unattended-yolo"]
        )
        assert cli._resolve_cli_unattended_yolo(parsed_allow) is True

        parsed_req = parser.parse_args(
            [sub, "--default-dir", str(tmp_path), "--require-yolo-elicitation"]
        )
        assert cli._resolve_cli_unattended_yolo(parsed_req) is False


def test_app_config_allow_unattended_yolo_defaults_and_opt_out(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    cfg_default = AppConfig.from_env(default_dir=ws, env={})
    assert cfg_default.allow_yolo is True
    assert cfg_default.allow_unattended_yolo is True

    cfg_env_off = AppConfig.from_env(default_dir=ws, env={"MCP_AGY_ALLOW_UNATTENDED_YOLO": "0"})
    assert cfg_env_off.allow_unattended_yolo is False

    cfg_arg_off = AppConfig.from_env(
        default_dir=ws,
        allow_unattended_yolo=False,
        env={"MCP_AGY_ALLOW_UNATTENDED_YOLO": "1"},
    )
    assert cfg_arg_off.allow_unattended_yolo is False

    cfg_no_yolo = AppConfig.from_env(
        default_dir=ws,
        no_yolo=True,
        allow_unattended_yolo=True,
        env={"MCP_AGY_ALLOW_UNATTENDED_YOLO": "1"},
    )
    assert cfg_no_yolo.allow_yolo is False
    assert cfg_no_yolo.allow_unattended_yolo is False

    with pytest.raises(ValueError, match="Invalid boolean"):
        AppConfig.from_env(default_dir=ws, env={"MCP_AGY_ALLOW_UNATTENDED_YOLO": "invalid"})
