"""Unit tests for tunnel/detect.py, oauth/pairing.py, cli.py pair, and container contracts."""

from __future__ import annotations

import io
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlparse

import pytest

from mcp_agy_link import cli
from mcp_agy_link.agy.doctor import DoctorReport
from mcp_agy_link.config import AppConfig
from mcp_agy_link.oauth.pairing import generate_pairing_code, run_pair_wizard
from mcp_agy_link.store.state_db import StateDB
from mcp_agy_link.tunnel import detect_ingress
from mcp_agy_link.tunnel.detect import _read_regular_file_bounded, _run_bounded_probe

_FAKE_AGY = Path(__file__).resolve().parents[1] / "fake_agy" / "cli.py"


def _healthy_doctor(*, euid: int = 1000, uid_ok: bool = True, healthy: bool = True) -> DoctorReport:
    return DoctorReport(
        healthy=healthy,
        euid=euid,
        uid_check_ok=uid_ok,
        uid_check_detail="OK" if uid_ok else "split-brain uid mismatch",
        landlock_abi=5,
        bwrap_ok=True,
        bwrap_detail="OK",
        acp_handshake_ok=healthy,
        acp_handshake_detail="session s-1",
        pre_tool_use_ok=healthy,
    )


def test_detect_ingress_explicit_urls_and_trycloudflare_warning() -> None:
    # 1. Persistent custom HTTPS (Nginx Proxy Manager / Caddy)
    rep_https = detect_ingress("https://agy.hackedyour.info")
    assert rep_https.ok is True
    assert rep_https.kind == "explicit_https"
    assert rep_https.persistent is True
    assert rep_https.public_issuer == "https://agy.hackedyour.info"
    assert rep_https.mcp_url == "https://agy.hackedyour.info/mcp"

    # 2. Ephemeral *.trycloudflare.com warns loudly about reboot rotation
    rep_trycf = detect_ingress("https://random-words-123.trycloudflare.com")
    assert rep_trycf.ok is True
    assert rep_trycf.kind == "ephemeral_trycloudflare"
    assert rep_trycf.persistent is False
    assert any("rotates" in w and "Persistent Linking" in w for w in rep_trycf.warnings)

    # 3. Loopback HTTP allowed for local dev with warning
    rep_loop = detect_ingress("http://127.0.0.1:8787")
    assert rep_loop.ok is True
    assert rep_loop.kind == "loopback_http"
    assert rep_loop.persistent is True
    assert rep_loop.mcp_url == "http://127.0.0.1:8787/mcp"

    # 4. Non-loopback cleartext HTTP, userinfo, bad scheme, and invalid port rejected fail-closed
    for bad in (
        "http://192.168.1.133:8787",
        "http://agy.example.com",
        "https://user:secret@agy.example.com",
        "ftp://agy.example.com",
        "https://",
        "https://agy.example.com:99999",
    ):
        rep_bad = detect_ingress(bad)
        assert rep_bad.ok is False
        assert rep_bad.kind == "rejected_cleartext"
        assert rep_bad.public_issuer is None


def test_detect_ingress_tailscale_funnel_and_cloudflared_probes(tmp_path: Path) -> None:
    # 1. Real _run_bounded_probe positive, OSError, and real timeout (zero SIGKILL!)
    rc, out, _ = _run_bounded_probe([sys.executable, "-c", "print('hello-probe')"], 3.0)
    assert rc == 0 and "hello-probe" in out

    rc_miss, _, err_miss = _run_bounded_probe(["/nonexistent/probe-binary-xyz"], 1.0)
    assert rc_miss is None and err_miss

    rc_to, _, err_to = _run_bounded_probe(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        0.15,
    )
    assert rc_to is None and err_to == "probe timed out"

    # 2. _read_regular_file_bounded symlink, missing, oversized, and invalid UTF-8 protection
    reg = tmp_path / "ok.yml"
    reg.write_text("tunnel: t1\n", encoding="utf-8")
    assert _read_regular_file_bounded(reg) == "tunnel: t1\n"
    assert _read_regular_file_bounded(tmp_path / "missing.yml") is None
    sym = tmp_path / "sym.yml"
    sym.symlink_to(reg)
    assert _read_regular_file_bounded(sym) is None
    assert _read_regular_file_bounded(reg, max_bytes=2) is None
    bad_utf = tmp_path / "bad.yml"
    bad_utf.write_bytes(b"\xff\xfe\xfd")
    assert _read_regular_file_bounded(bad_utf) is None

    # 3. Tailscale Funnel JSON positive detection
    def _ts_ok_probe(argv: Sequence[str], _to: float) -> tuple[int | None, str, str]:
        if "--json" in argv:
            return (
                0,
                json.dumps({"AllowFunnel": {"meatloaf.tail1234.ts.net:443": True}}),
                "",
            )
        return 1, "", ""

    rep_ts = detect_ingress(
        None,
        which_fn=lambda name: "/usr/bin/tailscale" if name == "tailscale" else None,
        probe_runner=_ts_ok_probe,
        cloudflared_config_paths=(),
    )
    assert rep_ts.ok is True
    assert rep_ts.kind == "tailscale_funnel"
    assert rep_ts.mcp_url == "https://meatloaf.tail1234.ts.net/mcp"

    # 4. Tailscale Funnel missing ACLs (`nodeAttrs` / `Funnel not available`) + text fallback
    def _ts_acl_missing(argv: Sequence[str], _to: float) -> tuple[int | None, str, str]:
        del argv
        return 1, "", "Funnel not available; nodeAttrs funnel ACL required"

    rep_no_acl = detect_ingress(
        None,
        which_fn=lambda name: "/usr/bin/tailscale" if name == "tailscale" else None,
        probe_runner=_ts_acl_missing,
        cloudflared_config_paths=(),
    )
    assert rep_no_acl.ok is False
    assert any("Funnel ACL" in w for w in rep_no_acl.warnings)

    def _ts_empty_json_then_text(argv: Sequence[str], _to: float) -> tuple[int | None, str, str]:
        if "--json" in argv:
            return 1, "not-json", ""
        return 0, "https://box.tail99.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:8787", ""

    rep_ts_txt = detect_ingress(
        None,
        which_fn=lambda name: "/usr/bin/tailscale" if name == "tailscale" else None,
        probe_runner=_ts_empty_json_then_text,
        cloudflared_config_paths=(),
    )
    assert rep_ts_txt.ok is True
    assert rep_ts_txt.mcp_url == "https://box.tail99.ts.net/mcp"

    def _ts_inactive_json_and_txt_acl(
        argv: Sequence[str], _to: float
    ) -> tuple[int | None, str, str]:
        if "--json" in argv:
            return 0, json.dumps({"AllowFunnel": {}}), ""
        return 0, "", ""

    rep_ts_inactive = detect_ingress(
        None,
        which_fn=lambda name: "/usr/bin/tailscale" if name == "tailscale" else None,
        probe_runner=_ts_inactive_json_and_txt_acl,
        cloudflared_config_paths=(),
    )
    assert rep_ts_inactive.ok is False

    def _ts_txt_acl_err(argv: Sequence[str], _to: float) -> tuple[int | None, str, str]:
        if "--json" in argv:
            return 1, "", ""
        return 1, "HTTPS must be enabled in admin console", ""

    rep_ts_txt_acl = detect_ingress(
        None,
        which_fn=lambda name: "/usr/bin/tailscale" if name == "tailscale" else None,
        probe_runner=_ts_txt_acl_err,
        cloudflared_config_paths=(),
    )
    assert rep_ts_txt_acl.ok is False
    assert any("HTTPS certs" in w for w in rep_ts_txt_acl.warnings)

    def _ts_bad_json_and_non_ts_allow(
        argv: Sequence[str], _to: float
    ) -> tuple[int | None, str, str]:
        if "--json" in argv:
            return (
                0,
                json.dumps(
                    {
                        "AllowFunnel": {
                            "disabled.ts.net:443": False,
                            "custom.example.com:443": True,
                            "active.tail42.ts.net:443": True,
                        }
                    }
                ),
                "",
            )
        return 1, "", ""

    assert (
        detect_ingress(
            None,
            which_fn=lambda n: "/usr/bin/tailscale" if n == "tailscale" else None,
            probe_runner=_ts_bad_json_and_non_ts_allow,
            cloudflared_config_paths=(),
        ).mcp_url
        == "https://active.tail42.ts.net/mcp"
    )

    def _ts_rc0_invalid_json_and_funnel_on_no_domain(
        argv: Sequence[str], _to: float
    ) -> tuple[int | None, str, str]:
        if "--json" in argv:
            return 0, "{not-json", ""
        return 0, "Funnel on without ts domain", ""

    assert (
        detect_ingress(
            None,
            which_fn=lambda n: "/usr/bin/tailscale" if n == "tailscale" else None,
            probe_runner=_ts_rc0_invalid_json_and_funnel_on_no_domain,
            cloudflared_config_paths=(),
        ).ok
        is False
    )

    # 5. Cloudflared Named Tunnel config (with and without httpHostHeader, plus trycloudflare skip)
    cf_empty = tmp_path / "cf_empty.yml"
    cf_empty.write_text('ingress:\n  - service: http_status:404\nhostname: ""\n', encoding="utf-8")
    cf_try = tmp_path / "cf_try.yml"
    cf_try.write_text(
        "# comment\ntunnel: quick\nhostname: demo.trycloudflare.com\n", encoding="utf-8"
    )
    cf_no_hdr = tmp_path / "cf_no_hdr.yml"
    cf_no_hdr.write_text(
        "tunnel: named-1\n- hostname: agy.example.org\n- hostname: second.example.org\n",
        encoding="utf-8",
    )
    rep_cf_warn = detect_ingress(
        None,
        which_fn=lambda _: None,
        cloudflared_config_paths=(cf_empty, cf_try, cf_no_hdr),
    )
    assert rep_cf_warn.ok is True
    assert rep_cf_warn.kind == "cloudflare_named"
    assert rep_cf_warn.mcp_url == "https://agy.example.org/mcp"
    assert any(
        "ephemeral" in w
        and any(
            urlparse(f"https://{tok.lstrip('*.')}").hostname == "trycloudflare.com"
            for tok in re.findall(r"[A-Za-z0-9*.-]+\.[A-Za-z]{2,}", w)
        )
        for w in rep_cf_warn.warnings
    )
    assert any("httpHostHeader" in w for w in rep_cf_warn.warnings)

    cf_with_hdr = tmp_path / "cf_hdr.yml"
    cf_with_hdr.write_text(
        "tunnel: named-2\nhostname: agy2.example.org\nhttpHostHeader: agy2.example.org\n",
        encoding="utf-8",
    )
    rep_cf_clean = detect_ingress(
        None,
        which_fn=lambda _: None,
        cloudflared_config_paths=(cf_with_hdr,),
    )
    assert rep_cf_clean.ok is True
    assert rep_cf_clean.warnings == ()

    # Cloudflared tunnel list fallback when no local config has hostname
    def _cf_list_probe(argv: Sequence[str], _to: float) -> tuple[int | None, str, str]:
        assert "tunnel" in argv
        return 0, json.dumps([{"name": "meatloaf-prod", "deleted_at": None}]), ""

    rep_cf_list = detect_ingress(
        None,
        which_fn=lambda name: "/usr/bin/cloudflared" if name == "cloudflared" else None,
        probe_runner=_cf_list_probe,
        cloudflared_config_paths=(tmp_path / "absent.yml",),
    )
    assert rep_cf_list.ok is False
    assert any("meatloaf-prod" in w for w in rep_cf_list.warnings)
    assert "mcp-agy-link stdio" in rep_cf_list.local_stdio_hint

    for bad_cf_out in ("{bad", json.dumps([{"name": "old", "deleted_at": "2026-01-01"}])):
        assert (
            detect_ingress(
                None,
                which_fn=lambda n: "/usr/bin/cloudflared" if n == "cloudflared" else None,
                probe_runner=lambda _a, _t, _o=bad_cf_out: (0, _o, ""),  # type: ignore[misc]
                cloudflared_config_paths=(),
            ).ok
            is False
        )

    # Completely unconfigured host (no tailscale, no cloudflared)
    rep_none = detect_ingress(
        None,
        which_fn=lambda _: None,
        cloudflared_config_paths=(),
    )
    assert rep_none.ok is False
    assert rep_none.kind == "unconfigured"
    assert len(rep_none.remediation) == 3


def test_pair_wizard_preflight_single_active_window_sigint_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "MeatloafBot"
    ws.mkdir()
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    proj_target = tmp_path / "other-proj"
    proj_target.mkdir()
    (proj_dir / "p1.json").write_text(
        json.dumps(
            {
                "name": "other-proj",
                "projectResources": {"resources": [{"folderUri": proj_target.as_uri()}]},
            }
        ),
        encoding="utf-8",
    )
    state_dir = tmp_path / "state" / "mcp-agy-link"
    cache_dir = tmp_path / "cache" / "mcp-agy-link" / "acp-logs"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))

    cfg = AppConfig(
        default_dir=ws,
        state_dir=state_dir,
        state_db_path=state_dir / "state.db",
        cache_dir=cache_dir,
        allow_yolo=True,
        public_url="https://agy.hackedyour.info",
    )

    # 1. Code format check (XXXX-XXXX unambiguous Crockford alphabet)
    for _ in range(20):
        c = generate_pairing_code()
        assert re.fullmatch(
            r"[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}", c
        )

    # 2. Invalid timeout <= 0 (exit 2); root / split-brain / unconfigured ingress fail closed
    out_buf, err_buf = io.StringIO(), io.StringIO()
    assert run_pair_wizard(cfg, timeout_seconds=0, out=out_buf, err=err_buf) == 2

    assert (
        run_pair_wizard(
            cfg,
            doctor_fn=lambda **_k: _healthy_doctor(euid=0, uid_ok=False, healthy=False),
            out=out_buf,
            err=err_buf,
        )
        == 1
    )
    assert not cfg.state_db_path.exists()

    assert (
        run_pair_wizard(
            cfg,
            public_url="http://192.168.1.50:8787",
            doctor_fn=lambda **_k: _healthy_doctor(),
            projects_dir=proj_dir,
            out=out_buf,
            err=err_buf,
        )
        == 1
    )

    # 3. --dry-run displays MeatloafBot default_dir & projects without opening pairing window
    dry_out, dry_err = io.StringIO(), io.StringIO()
    rc_dry = run_pair_wizard(
        cfg,
        dry_run=True,
        projects_dir=proj_dir,
        doctor_fn=lambda **_k: _healthy_doctor(),
        out=dry_out,
        err=dry_err,
    )
    assert rc_dry == 0
    assert "MeatloafBot" in dry_out.getvalue()
    assert "other-proj" in dry_out.getvalue()
    assert "https://agy.hackedyour.info/mcp" in dry_out.getvalue()
    assert "no pairing window opened" in dry_out.getvalue()
    assert not cfg.state_db_path.exists()

    # 4. Concurrent/prior active session invalidated (at most 1 active pairing code at any instant!)
    #    and consumed pairing code (including hyphenless paste!) finishes wizard with rc = 0
    with StateDB(cfg.state_db_path) as sdb:
        sdb.create_pairing_session(
            session_id="stale-active-1",
            code_digest="d-stale",
            expires_at="2099-01-01T00:00:00+00:00",
        )
        assert sdb.has_active_pairing_session() is True

    live_out, live_err = io.StringIO(), io.StringIO()

    def _consume_on_first_sleep(_dt: float) -> None:
        text = live_out.getvalue()
        m = re.search(r"One-Time Pair Code:\s+([A-Z0-9]{4}-[A-Z0-9]{4})", text)
        assert m is not None
        minted_code = m.group(1)
        with StateDB(cfg.state_db_path) as check_db:
            # Stale session was invalidated before new window opened!
            stale_row = check_db.get_pairing_session("stale-active-1")
            assert stale_row is not None and stale_row["consumed"] == 1
            # Hyphenless lowercase paste also verifies & consumes cleanly!
            compact_lower = minted_code.replace("-", "").lower()
            assert check_db.verify_and_consume_any_pairing_code(compact_lower) is True

    rc_ok = run_pair_wizard(
        cfg,
        projects_dir=proj_dir,
        doctor_fn=lambda **_k: _healthy_doctor(),
        sleep_fn=_consume_on_first_sleep,
        out=live_out,
        err=live_err,
    )
    assert rc_ok == 0
    assert "Invalidated 1 prior active pairing session" in live_out.getvalue()
    assert "Pairing complete!" in live_out.getvalue()
    with StateDB(cfg.state_db_path) as sdb:
        assert sdb.has_active_pairing_session() is False

    # 5. SIGINT (KeyboardInterrupt) closes active pairing window cleanly in finally: and returns 130
    sig_out, sig_err = io.StringIO(), io.StringIO()

    def _raise_sigint(_dt: float) -> None:
        with StateDB(cfg.state_db_path) as active_db:
            assert active_db.has_active_pairing_session() is True
        raise KeyboardInterrupt

    rc_sig = run_pair_wizard(
        cfg,
        projects_dir=proj_dir,
        doctor_fn=lambda **_k: _healthy_doctor(),
        sleep_fn=_raise_sigint,
        out=sig_out,
        err=sig_err,
    )
    assert rc_sig == 130
    with StateDB(cfg.state_db_path) as sdb:
        assert sdb.has_active_pairing_session() is False

    # 6. Timeout expires and invalidates pairing window (returns 1)
    ticks = iter([0.0, 0.2, 5.0])
    to_out, to_err = io.StringIO(), io.StringIO()
    rc_to = run_pair_wizard(
        cfg,
        timeout_seconds=1.0,
        projects_dir=proj_dir,
        doctor_fn=lambda **_k: _healthy_doctor(),
        monotonic_fn=lambda: next(ticks),
        sleep_fn=lambda _dt: None,
        out=to_out,
        err=to_err,
    )
    assert rc_to == 1
    assert "timed out" in to_err.getvalue()
    with StateDB(cfg.state_db_path) as sdb:
        assert sdb.has_active_pairing_session() is False

    # 7. Full CLI `mcp-agy-link pair --dry-run` with real fake_agy subprocess + invalid default-dir
    from mcp_agy_link.agy import doctor as doctor_mod

    fake_agy_cmd = f"{sys.executable} {_FAKE_AGY}"
    home = tmp_path / "home"
    (home / ".gemini" / "antigravity-cli").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    fake_db_dir = tmp_path / "fake_db"
    fake_db_dir.mkdir()
    fake_db_path = fake_db_dir / "conversation_summaries.db"
    orig_handshake = doctor_mod._run_acp_handshake
    monkeypatch.setattr(
        doctor_mod,
        "_run_acp_handshake",
        lambda *a, **kw: orig_handshake(
            *a,
            **{
                **kw,
                "extra_read_paths": (_FAKE_AGY,),
                "extra_write_paths": (fake_db_dir,),
                "probe_env_overrides": {"FAKE_AGY_DB_PATH": str(fake_db_path)},
            },
        ),
    )

    rc_cli_dry = cli.main(
        [
            "pair",
            "--default-dir",
            str(ws),
            "--public-url",
            "https://agy.hackedyour.info",
            "--agy-bin",
            fake_agy_cmd,
            "--dry-run",
        ]
    )
    assert rc_cli_dry == 0
    cli_stdout = capsys.readouterr().out
    assert "https://agy.hackedyour.info/mcp" in cli_stdout

    rc_cli_bad_dir = cli.main(["pair", "--default-dir", str(tmp_path / "does-not-exist")])
    assert rc_cli_bad_dir == 2
    _ = capsys.readouterr()


def test_dockerfile_and_release_workflow_security_contracts() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in dockerfile
    assert "USER 1000:1000" in dockerfile
    assert "PYTHONSAFEPATH=1" in dockerfile
    assert "--only-binary=:all:" in dockerfile
    assert "--require-hashes" in dockerfile
    assert "--no-deps" in dockerfile
    assert 'ENTRYPOINT ["mcp-agy-link"]' in dockerfile

    release_yml = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert '"v*"' in release_yml
    assert "id-token: write" in release_yml
    assert re.search(r"pypa/gh-action-pypi-publish@[0-9a-f]{40}\s+#\s*release/v1", release_yml)
    assert "uv build --wheel" in release_yml
    assert "py3-none-any.whl" in release_yml
    assert "platforms: linux/amd64,linux/arm64" in release_yml
    assert "PYPI_API_TOKEN" not in release_yml
    assert "TWINE_PASSWORD" not in release_yml

    compose_yml = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "restart: unless-stopped" in compose_yml
    assert "stop_grace_period: 35s" in compose_yml
    assert "init: true" in compose_yml
    assert "cap_drop:" in compose_yml
    assert "pids_limit: 512" in compose_yml
    assert "mem_limit: 16g" in compose_yml
    assert "memswap_limit: 18g" in compose_yml
    assert 'max-size: "10m"' in compose_yml
    assert "/.local/bin/agy:" in compose_yml
    assert "/.gemini:" in compose_yml
    assert "network_mode: host" not in compose_yml
    assert "${MCP_AGY_PUBLISH_HOST:-127.0.0.1}:${MCP_AGY_PORT:-8787}:8787" in compose_yml
    assert "agylink.hackedyour.info" not in compose_yml
    assert "192.168.1.0/24" not in compose_yml
    assert "192.168.1.107" not in compose_yml
    assert "127.0.0.1,::1" in compose_yml
    assert "bubblewrap" in dockerfile
    assert 'CMD ["up", "--bind", "127.0.0.1", "--port", "8787"]' in dockerfile

    jenkinsfile = (repo_root / "Jenkinsfile").read_text(encoding="utf-8")
    assert "hlab-a25 || 192.168.1.133" in jenkinsfile
    assert "docker compose up -d --build --force-recreate --remove-orphans" in jenkinsfile
    assert "docker exec mcp-agy-link mcp-agy-link doctor --json" in jenkinsfile
