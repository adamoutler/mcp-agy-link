"""Unit tests for config, models, and CLI entry points."""

from __future__ import annotations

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
    cfg = AppConfig.from_env(
        default_dir=tmp_path,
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
    assert cfg.default_dir == tmp_path.resolve()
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
        active_turns=[ConversationRef(uuid="conv-1", title="Test Job")],
        queued_count=1,
        active_job_ids=["job-1"],
    )
    assert job.status is JobStatus.QUEUED
    assert auth.supports_elicitation is False
    assert telemetry.queued_count == 1


def test_cli_version_and_subcommand_stubs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert f"mcp-agy-link {__version__}" in captured.out

    assert cli.main([]) == 2
    for sub in ("doctor", "hook-guard", "runnerd", "stdio", "up", "pair", "auth"):
        rc = cli.main([sub])
        assert rc == 1
        err = capsys.readouterr().err
        assert f"{sub}: not yet implemented" in err


def test_python_module_entrypoint() -> None:
    proc = subprocess.run(
        [sys.executable, "-P", "-s", "-m", "mcp_agy_link", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert f"mcp-agy-link {__version__}" in proc.stdout
