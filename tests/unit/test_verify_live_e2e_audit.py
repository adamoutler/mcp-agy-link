"""Unit tests for scripts/verify_live_e2e.py (positive, secret-leak, and 1.5.30 branches)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from mcp_agy_link.assets import encode_png_rgba
from scripts import verify_live_e2e as vle

_TEST_UUID = "11111111-2222-4333-8444-555555555555"


def _make_valid_png(w: int = 320, h: int = 300) -> bytes:
    return encode_png_rgba(w, h, b"\x1e\x29\x3b\xff" * (w * h))


def _create_fixture(tmp_path: Path, *, with_daemon: bool = True) -> tuple[Path, Path, Path, Path]:
    qa_dir = tmp_path / "qa"
    shots = qa_dir / "screenshots"
    shots.mkdir(parents=True)
    png_bytes = _make_valid_png()
    for name in vle.REQUIRED_SCREENSHOTS:
        (shots / name).write_bytes(png_bytes)

    agy_home = tmp_path / "agy-cli"
    agy_home.mkdir()
    cli_db = agy_home / "conversation_summaries.db"
    conn = sqlite3.connect(cli_db)
    conn.execute(
        """
        CREATE TABLE conversation_summaries (
            conversation_id TEXT PRIMARY KEY,
            title TEXT,
            preview TEXT,
            last_modified_time TEXT,
            workspace_uris TEXT,
            project_id TEXT,
            status TEXT,
            parent_conversation_id TEXT,
            nesting_depth INTEGER,
            killed INTEGER
        )
        """
    )
    conn.execute(
        "INSERT INTO conversation_summaries "
        "(conversation_id, title, parent_conversation_id, nesting_depth, killed) "
        "VALUES (?, 'Live Meatloaf E2E Chat', '', 0, 0)",
        (_TEST_UUID,),
    )
    conn.commit()
    conn.close()

    brain_dir = agy_home / "brain"
    tx = brain_dir / _TEST_UUID / ".system_generated" / "logs" / "transcript.jsonl"
    tx.parent.mkdir(parents=True)
    tx.write_text('{"role":"user","text":"hello from gemini app"}\n', encoding="utf-8")

    daemon_meta = agy_home / "daemon" / "cli-server.json"
    if with_daemon:
        daemon_meta.parent.mkdir(parents=True)
        daemon_meta.write_text('{"pid": 4242, "port": 51234}\n', encoding="utf-8")
        pre_pid = "4242"
        post_pid = "4242"
        rc_body = f'{{"conversations": ["{_TEST_UUID}"]}}'
    else:
        pre_pid = "NONE_1_5_30"
        post_pid = "NONE_1_5_30"
        rc_body = "SKIPPED_1_5_30_NO_CLI_SERVER_JSON"

    doctor_json = json.dumps({"healthy": True, "euid": 1000, "uid_check_ok": True}, indent=2)
    audit_txt = (
        f"PRE_REMOTE_CONTROL_PID={pre_pid}\n"
        f"POST_REMOTE_CONTROL_PID={post_pid}\n"
        "POST_ACP_WORKER_COUNT=0\n"
        f"CREATED_CONVERSATION_UUID={_TEST_UUID}\n"
        "Sample scrubbed trace: https://oauth-redirect.googleusercontent.com/r/1?code=[REDACTED]&exit_code=0\n"
        "Authorization: [REDACTED]\n"
        "Cookie: [REDACTED]\n\n"
        f"=== DOCTOR_JSON ===\n{doctor_json}\n\n"
        f"=== AGY_CONVERSATIONS_LIST ===\n{_TEST_UUID}  Live Meatloaf E2E Chat\n\n"
        f"=== REMOTE_CONTROL_LIST_CONVERSATIONS ===\n{rc_body}\n"
    )
    (qa_dir / "coexistence-and-session-audit.txt").write_text(audit_txt, encoding="utf-8")
    (qa_dir / "git-diff.patch").write_text(
        "diff --git a/README.md b/README.md\n+ok\n", encoding="utf-8"
    )
    h = hashlib.sha256(audit_txt.encode("utf-8")).hexdigest()
    (qa_dir / "changed-files-manifest.txt").write_text(
        f"{h}  docs/qa/AGYLINK-12/coexistence-and-session-audit.txt\n",
        encoding="utf-8",
    )
    return qa_dir, cli_db, brain_dir, daemon_meta


def test_verify_live_e2e_positive_active_daemon_and_1_5_30_fallback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Active daemon (agy 1.6.1+)
    qa_dir, cli_db, brain_dir, daemon_meta = _create_fixture(tmp_path / "v161", with_daemon=True)
    rc = vle.main(
        [
            str(qa_dir),
            "--cli-db-path",
            str(cli_db),
            "--brain-dir",
            str(brain_dir),
            "--daemon-meta-path",
            str(daemon_meta),
        ]
    )
    assert rc == 0
    assert "PASSED" in capsys.readouterr().out

    # 2. agy 1.5.30 host lacking daemon/cli-server.json + .md fallback when transcript.jsonl absent
    qa_1530, db_1530, br_1530, dm_1530 = _create_fixture(tmp_path / "v1530", with_daemon=False)
    tx_path = br_1530 / _TEST_UUID / ".system_generated" / "logs" / "transcript.jsonl"
    tx_path.unlink()
    (br_1530 / _TEST_UUID / "walkthrough.md").write_text("# Notes\n", encoding="utf-8")
    rc_1530 = vle.main(
        [
            str(qa_1530),
            "--cli-db-path",
            str(db_1530),
            "--brain-dir",
            str(br_1530),
            "--daemon-meta-path",
            str(dm_1530),
        ]
    )
    assert rc_1530 == 0


def test_verify_live_e2e_negative_secret_leaks_caught_without_echoing_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ya29_tok = "ya" + "29.a0AfH6SM_live_secret_token_value_12345"
    ghp_tok = "gh" + "p_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
    pem_key = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvAIBADANBg==\n-----END " + "PRIVATE KEY-----"

    secret_payloads = [
        ("bearer", "Authorization: Bearer secret_live_bearer_tok_99999"),
        ("oauth_code", "Location: https://gemini.google.com/cb?code=4/0AeanS0_oauth_code_12345"),
        ("refresh_tok", '{"refresh_token": "agy_rt_live_secret_token_999"}'),
        ("access_tok", "access_token=agy_at_live_secret_token_999"),
        ("csrf_cookie", "__Host-agy_csrf=csrf_nonce_secret_value_1234"),
        ("cookie_hdr", "Cookie: session_id=live_cookie_secret_9876"),
        ("agy_oauth_tok", '{"antigravity-oauth-token": "secret_agy_oauth_val_1234"}'),
        ("ya29", f"token={ya29_tok}"),
        ("pem", pem_key),
    ]
    for idx, (label, payload) in enumerate(secret_payloads):
        qa_dir, cli_db, brain_dir, daemon_meta = _create_fixture(tmp_path / f"sec_{idx}")
        (qa_dir / f"leak-{label}.txt").write_text(payload + "\n", encoding="utf-8")
        rc = vle.main(
            [
                str(qa_dir),
                "--cli-db-path",
                str(cli_db),
                "--brain-dir",
                str(brain_dir),
                "--daemon-meta-path",
                str(daemon_meta),
            ]
        )
        assert rc == 1
        err = capsys.readouterr().err
        assert "FAILED" in err
        assert "secret_live_bearer_tok_99999" not in err
        assert ya29_tok not in err

    # Provider token in git-diff.patch, malformed manifest, .env file, symlink, disguised .png
    qa_dir, cli_db, brain_dir, daemon_meta = _create_fixture(tmp_path / "sec_extra")
    (qa_dir / "git-diff.patch").write_text(f"+tok = '{ghp_tok}'\n", encoding="utf-8")
    (qa_dir / "changed-files-manifest.txt").write_text("not-a-sha256-line\n", encoding="utf-8")
    (qa_dir / ".env.local").write_text("X=1\n", encoding="utf-8")
    (qa_dir / "fake.png").write_bytes(b"not-a-png-file")
    (qa_dir / "bad.txt").write_bytes(b"\xff\xfe\xfd")
    (qa_dir / "sym.txt").symlink_to(qa_dir / "git-diff.patch")
    assert (
        vle.main(
            [
                str(qa_dir),
                "--cli-db-path",
                str(cli_db),
                "--brain-dir",
                str(brain_dir),
                "--daemon-meta-path",
                str(daemon_meta),
            ]
        )
        == 1
    )


def test_verify_live_e2e_png_coexistence_db_and_cli_failure_branches(
    tmp_path: Path,
) -> None:
    # CLI invalid min-width
    assert vle.main(["--min-width", "0"]) == 2
    assert vle.main([str(tmp_path / "nonexistent-qa-dir")]) == 1

    # PNG parser edge errors (truncated, bad IHDR, bad CRC, missing IEND, undersized)
    with pytest.raises(ValueError, match="signature"):
        vle.parse_png_dimensions(b"short")
    valid_png = _make_valid_png(100, 100)
    with pytest.raises(ValueError, match="IHDR"):
        vle.parse_png_dimensions(valid_png[:12] + b"XXXX" + valid_png[16:])
    with pytest.raises(ValueError, match="CRC32"):
        vle.parse_png_dimensions(valid_png[:29] + b"\x00\x00\x00\x00" + valid_png[33:])
    with pytest.raises(ValueError, match="IEND"):
        vle.parse_png_dimensions(valid_png[:-12] + b"\x00" * 12)

    # Undersized screenshot, root-level screenshot fallback, and coexistence failure matrix
    qa_dir, cli_db, brain_dir, daemon_meta = _create_fixture(
        tmp_path / "fail_mat", with_daemon=True
    )
    small_png = _make_valid_png(100, 100)
    (qa_dir / "screenshots" / vle.REQUIRED_SCREENSHOTS[0]).write_bytes(small_png)
    # Move screenshot 1 to root qa_dir to exercise root fallback
    (qa_dir / "screenshots" / vle.REQUIRED_SCREENSHOTS[1]).unlink()
    (qa_dir / vle.REQUIRED_SCREENSHOTS[1]).write_bytes(_make_valid_png())
    # Remove screenshot 2 completely
    (qa_dir / "screenshots" / vle.REQUIRED_SCREENSHOTS[2]).unlink()

    # Corrupt coexistence markers: NONE_1_5_30 with daemon, orphan worker=1, unhealthy doctor,
    # missing UUID in conversations list & remote-control, missing DB row, empty brain/<uuid>/
    (qa_dir / "coexistence-and-session-audit.txt").write_text(
        "PRE_REMOTE_CONTROL_PID=NONE_1_5_30\n"
        "POST_REMOTE_CONTROL_PID=NONE_1_5_30\n"
        "POST_ACP_WORKER_COUNT=1\n"
        "CREATED_CONVERSATION_UUID=99999999-2222-4333-8444-555555555555\n"
        "{malformed-brace\n"
        '{"other": 1}\n'
        '{"healthy": false, "uid_check_ok": false}\n'
        "=== AGY_CONVERSATIONS_LIST ===\nempty\n"
        "=== REMOTE_CONTROL_LIST_CONVERSATIONS ===\nempty\n",
        encoding="utf-8",
    )
    empty_brain = brain_dir / "99999999-2222-4333-8444-555555555555"
    empty_brain.mkdir(parents=True)

    cfg = vle.AuditConfig(
        qa_dir=qa_dir,
        cli_db_path=cli_db,
        brain_dir=brain_dir,
        daemon_meta_path=daemon_meta,
    )
    errs = vle.verify_qa_bundle(cfg)
    assert any("below 300x300" in e for e in errs)
    assert any("NONE_1_5_30 fallback rejected" in e for e in errs)
    assert any("POST_ACP_WORKER_COUNT" in e for e in errs)
    assert any("doctor --json" in e for e in errs)
    assert any("AGY_CONVERSATIONS_LIST" in e for e in errs)
    assert any("REMOTE_CONTROL_LIST_CONVERSATIONS" in e for e in errs)
    assert any("not found in" in e for e in errs)
    assert any("No non-empty transcript.jsonl" in e for e in errs)

    # Additional PID mismatch, non-int PID, bad UUID, missing audit file, missing DB, missing brain
    (qa_dir / "coexistence-and-session-audit.txt").write_text(
        "PRE_REMOTE_CONTROL_PID=100\nPOST_REMOTE_CONTROL_PID=200\n"
        "POST_ACP_WORKER_COUNT=0\nCREATED_CONVERSATION_UUID=bad-uuid\n",
        encoding="utf-8",
    )
    errs2 = vle.validate_coexistence_audit(cfg)
    assert any("unstable" in e for e in errs2)
    assert any("CREATED_CONVERSATION_UUID" in e for e in errs2)

    (qa_dir / "coexistence-and-session-audit.txt").write_text(
        f"PRE_REMOTE_CONTROL_PID=notint\nPOST_REMOTE_CONTROL_PID=notint\n"
        f"POST_ACP_WORKER_COUNT=0\nCREATED_CONVERSATION_UUID={_TEST_UUID}\n",
        encoding="utf-8",
    )
    no_daemon_cfg = vle.AuditConfig(
        qa_dir=qa_dir,
        cli_db_path=tmp_path / "missing.db",
        brain_dir=tmp_path / "missing_brain",
        daemon_meta_path=tmp_path / "missing_cli_server.json",
    )
    errs3 = vle.validate_coexistence_audit(no_daemon_cfg)
    assert any("PID markers invalid" in e for e in errs3)
    assert any("1.5.30 skip marker" in e for e in errs3)
    assert any("conversation_summaries.db check failed" in e for e in errs3)
    assert any("brain/<uuid>/ directory missing" in e for e in errs3)

    (qa_dir / "coexistence-and-session-audit.txt").unlink()
    assert any("No such file" in e for e in vle.validate_coexistence_audit(cfg))
