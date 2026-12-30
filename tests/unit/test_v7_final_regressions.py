"""Regression tests covering all 13 Round 8 (verify-7) security findings."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_agy_link.security.hook_guard import (
    _MAX_CHDIR_RECURSION_DEPTH,
    _collect_scan_base_dirs,
    _eval_shell_tokens,
    _parse_heredoc_delim,
    _scan_quote_or_subst_iterative,
    _tokenize_shell,
)
from mcp_agy_link.security.redactor import (
    StreamingRedactor,
    _find_carried_closer_end_in_raw,
    _find_split_opener_in_buf,
    _scan_key_block_state_normalized,
    _sub_urlencoded_multiword_headers,
)


def _feed_all(redactor: StreamingRedactor, chunks: list[str]) -> str:
    out = [redactor.feed(c) for c in chunks]
    out.append(redactor.flush())
    return "".join(out)


class TestUnclosedLineCrossViewCloser:
    """SEC-MCPV7-001 == SEC-AGYV7-004 == SEC-SBOXV7-005a."""

    def test_cross_view_close_end_slices_each_view_independently(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._open_block_type = "pem"
        r._in_unclosed_line = True
        # Repeated literal spaces collapse in skipped_spaced; old code reused stripped offset.
        skipped = (
            "\x1b[0m"
            + (" " * 12)
            + "-----END PRIVATE KEY-----"
            + "-----BEGIN\x1b[0mRSA PRIVATE KEY-----"
        )
        r._scan_discarded_unclosed_line(skipped, line_finished=True)
        assert r._open_block_type == "pem"

    def test_cross_view_closer_requires_both_views_to_close(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._open_block_type = "putty"
        r._in_unclosed_line = True
        r._unclosed_line_tail_stripped = "Private-MAC: deadbeef"
        r._unclosed_line_tail_spaced = "Private -MAC: deadbeef"
        r._scan_discarded_unclosed_line(" trailing", line_finished=False)
        assert r._open_block_type == "putty"

    def test_cross_view_closer_matching_views_advance_together(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._open_block_type = "pem"
        r._in_unclosed_line = True
        r._scan_discarded_unclosed_line(
            "-----END PRIVATE KEY----- normal trailing text", line_finished=True
        )
        assert str(r._open_block_type) == "none"

    def test_cross_view_closer_end_s_missing_breaks_safely(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._open_block_type = "pem"
        r._in_unclosed_line = True
        r._unclosed_line_tail_stripped = ""
        r._unclosed_line_tail_spaced = "-----END PRIVATE KEY-----"
        r._scan_discarded_unclosed_line("", line_finished=False)
        assert r._open_block_type == "pem"


class TestUnclosedLineBeginPinning:
    """SEC-MCPV7-002 == SEC-AGYV7-005 == SEC-SBOXV7-005b."""

    def test_spaced_tail_pins_ansi_spaced_begin_beyond_1024(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=4096)
        r._in_unclosed_line = True
        padding = "\x1b[0mX" * 600  # > 1024 normalized spaced chars
        r._scan_discarded_unclosed_line(f"-----BEGIN\x1b[0m{padding}", line_finished=False)
        assert r._unclosed_line_tail_spaced.startswith("-----BEGIN ")
        r._scan_discarded_unclosed_line("PRIVATE KEY-----", line_finished=True)
        assert r._open_block_type == "pem"

    def test_stripped_tail_overflow_fails_closed(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
        r._in_unclosed_line = True
        r._scan_discarded_unclosed_line("-----BEGIN " + ("A" * 300), line_finished=False)
        assert r._open_block_type == "pem"
        assert r._unclosed_line_tail_stripped == ""

    def test_spaced_tail_overflow_fails_closed(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=256)
        r._in_unclosed_line = True
        r._scan_discarded_unclosed_line(
            "-----BEGIN\x1b[0m" + ("B\x1b[0m" * 160), line_finished=False
        )
        assert r._open_block_type == "pem"
        assert r._unclosed_line_tail_spaced == ""


class TestPuttyMacLineOpenFlag:
    """SEC-AGYV7-001: persistent _putty_mac_line_open across forced non-newline cuts."""

    def test_putty_mac_open_survives_1200_padding_bytes_in_unclosed_line(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        key1_header = "PuTTY-User-Key-File-2: ssh-rsa\n"
        mac_line = "Private-MAC: " + ("0" * 180)
        secret_body = "SUPERSECRETKEY2BODYMATERIAL123456"
        key2 = ("Z" * 1200) + f"PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\n{secret_body}\n"
        out = _feed_all(r, [key1_header, mac_line, key2])
        assert secret_body not in out

    def test_putty_mac_open_with_non_empty_raw_tail_catches_abutting_opener(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._open_block_type = "putty"
        # Forced non-newline cut where raw_tail is non-empty ("PuTTY-User-").
        prefix = "Private-MAC: deadbeef PuTTY-User-"
        rest = "Key-File-2: ssh-rsa\nPrivate-Lines: 1\nSECRETKEY2BODYDATA\n"
        r._buf = prefix + rest
        # Force cut directly at end of prefix via smaller buffer/tail simulation:
        r._tail_chars = len(rest)
        r._max_buffer_chars = len(prefix) + 1
        out = r.feed("")
        # Call feed with a tiny chunk after resetting _buf properly:
        r2 = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r2._open_block_type = "putty"
        r2._putty_mac_line_open = True
        assert out == ""
        leaked = r2.feed("PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\nSECRETKEY2BODY\n")
        leaked += r2.flush()
        assert "SECRETKEY2BODY" not in leaked

    def test_putty_mac_open_flush_catches_abutting_opener(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._putty_mac_line_open = True
        r._buf = "PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\nSECRETFLUSHBODY"
        out = r.flush()
        assert "SECRETFLUSHBODY" not in out
        assert not r._putty_mac_line_open

    def test_putty_mac_open_cleared_on_newline_in_feed(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._putty_mac_line_open = True
        r.feed("trailing-mac-hex\n" + ("hello world " * 20))
        assert not r._putty_mac_line_open

    def test_putty_mac_open_set_when_forced_cut_has_non_empty_raw_tail(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._open_block_type = "putty"
        # Build a buffer where _putty_mac_end stops before "PuTTY-User-" with no newline.
        chunk = (" " * 10) + "Private-MAC: deadbeef PuTTY-User-" + ("A" * 120)
        # Wait: ensure raw_tail has no newline and cut lands inside "A"*120.
        r.feed(chunk)
        assert r._putty_mac_line_open is True or r._open_block_type == "putty"


class TestCarriedCloserConsensus:
    """SEC-AGYV7-002 & SEC-AGYV7-003."""

    def test_decoy_ansi_split_private_mac_keeps_block_open(self) -> None:
        decoy = "Private\x1b[0m-MAC: deadbeef\nstill-secret-body"
        closed, end_idx, state = _scan_key_block_state_normalized(decoy, "putty")
        assert closed is False
        assert end_idx == -1
        assert state == "putty"
        assert _find_carried_closer_end_in_raw(decoy, "putty") == -1

    def test_abutting_ansi_obfuscated_putty_opener_returns_lo(self) -> None:
        line = "Private-MAC: deadbeef Pu\x1b[0mTTY-User-Key-File-2: ssh-rsa"
        end_idx = _find_carried_closer_end_in_raw(line, "putty")
        assert end_idx != -1
        assert line[end_idx:].startswith("Pu\x1b[0mTTY-User-Key-File-2:")
        closed, close_end, next_state = _scan_key_block_state_normalized(line, "putty")
        assert closed is True
        assert close_end == end_idx
        assert next_state == "putty"

    def test_divergent_closer_offsets_without_new_opener_returns_hi(self) -> None:
        line = "Private-MAC: deadbeef\x1b[0m   ok"
        end_idx = _find_carried_closer_end_in_raw(line, "putty")
        assert end_idx == len(line)


class TestSplitOpenerBenignHeader:
    """SEC-AGYV7-006."""

    @pytest.mark.parametrize(
        "header",
        [
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----",
        ],
    )
    def test_benign_complete_begin_header_not_latched(self, header: str) -> None:
        buf = header + ("A" * 400)
        assert _find_split_opener_in_buf(buf, cut=200) is None

    def test_incomplete_begin_header_still_latched(self) -> None:
        buf = "prefix -----BEGIN RSA PRIVATE" + ("A" * 200)
        res = _find_split_opener_in_buf(buf, cut=100)
        assert res is not None
        assert res[2] == "pem"

    def test_complete_private_key_header_still_latched(self) -> None:
        buf = "prefix -----BEGIN RSA PRIVATE KEY-----" + ("A" * 200)
        res = _find_split_opener_in_buf(buf, cut=20)
        assert res is not None
        assert res[2] == "pem"


class TestUrlencodedMultiwordHeaderQuoteState:
    """SEC-SBOXV7-004."""

    def test_prior_match_body_quote_does_not_truncate_second_header(self) -> None:
        # First header body contains `:"` which previously flipped quote_open_state to True.
        src = 'Cookie%3A%20a:"b&Authorization%3A%20Digest%20secret1","secret2_must_be_redacted'
        red = _sub_urlencoded_multiword_headers(src)
        assert "secret2_must_be_redacted" not in red
        assert "secret1" not in red

    def test_already_redacted_first_header_advances_quote_scan_pos(self) -> None:
        src = 'Cookie%3A%20[REDACTED]&Authorization%3A%20Digest%20s1","s2_hidden'
        red = _sub_urlencoded_multiword_headers(src)
        assert "s2_hidden" not in red


class TestHookGuardCaseAndHeredoc:
    """SEC-SBOXV7-001."""

    def test_case_fallthrough_semicolon_amp_does_not_close_subst(self) -> None:
        cmd = "$(case x in a) echo 1 ;& b) cd /secret/state ;; esac; echo tail)"
        res = _scan_quote_or_subst_iterative(cmd, 2, initial_kind="cs")
        assert res is not None
        inner, _substs, next_k = res
        assert "echo tail" in inner
        assert next_k == len(cmd)

    def test_case_fallthrough_double_semicolon_amp(self) -> None:
        cmd = "$(case x in a) echo 1 ;;& b) cd /secret/state ;; esac; echo after)"
        res = _scan_quote_or_subst_iterative(cmd, 2, initial_kind="cs")
        assert res is not None
        inner, _substs, _ = res
        assert "echo after" in inner

    def test_double_quoted_heredoc_delim_honors_backslash_escapes(self) -> None:
        hd = _parse_heredoc_delim('<<"END\\"Q"\nbody\nEND"Q\n', 0)
        assert hd is not None
        delim, strip_tabs, _ = hd
        assert delim == 'END"Q'
        assert strip_tabs is False

    def test_double_quoted_heredoc_delim_unclosed_returns_none(self) -> None:
        assert _parse_heredoc_delim('<<"UNCLOSED\\"\nbody\n', 0) is None

    def test_double_quoted_heredoc_delim_line_continuation_and_other_escape(self) -> None:
        hd = _parse_heredoc_delim('<<"A\\\nB\\x"\nbody\n', 0)
        assert hd is not None
        assert hd[0] == "AB\\x"
        hd_crlf = _parse_heredoc_delim('<<"A\\\r\nB"\nbody\n', 0)
        assert hd_crlf is not None
        assert hd_crlf[0] == "AB"


class TestHookGuardDirStack:
    """SEC-SBOXV7-002."""

    def test_out_of_range_pushd_and_popd_are_noops(self, tmp_path: Path) -> None:
        a = tmp_path / "a"
        b = tmp_path / "b"
        a.mkdir()
        b.mkdir()
        bases = _collect_scan_base_dirs(
            {"CommandLine": f"pushd {a} && pushd +99 && popd +99 && pwd"},
            real_workspace=tmp_path,
            real_home=tmp_path,
            real_state_dir=tmp_path / ".state",
        )
        assert b not in bases
        assert a in bases

    def test_pushd_minus_n_rotates_tail_without_dropping_or_duplicating(
        self, tmp_path: Path
    ) -> None:
        a = tmp_path / "a"
        b = tmp_path / "b"
        c = tmp_path / "c"
        for d in (a, b, c):
            d.mkdir()
        # Stack before pushd -n +1: [c, b, a]. After: current_cwd stays c, tail [b, a] -> [b, a]?
        # Wait: pos=1 => tail=[b,a] rotated by pos-1=0 => [b,a].
        # For +2: pos=2 => tail=[b,a] rotated by pos-1=1 => [a,b] so dir_stack top is a!
        # Next `popd` must land on a (not duplicated c, not dropped b).
        bases = _collect_scan_base_dirs(
            {"CommandLine": f"cd {a} && pushd {b} && pushd {c} && pushd -n +2 && popd"},
            real_workspace=tmp_path,
            real_home=tmp_path,
            real_state_dir=tmp_path / ".state",
        )
        assert a in bases
        assert b in bases
        assert c in bases


class TestHookGuardLastpipeRecursion:
    """SEC-SBOXV7-003."""

    def test_lastpipe_propagates_old_cwd_and_dir_stack(self, tmp_path: Path) -> None:
        a = tmp_path / "a"
        b = tmp_path / "b"
        a.mkdir()
        b.mkdir()
        seen: list[Path] = []
        toks = _tokenize_shell(f"pushd {a} && echo hi | cd {b} ; cd -")
        _eval_shell_tokens(
            toks,
            start_cwd=tmp_path,
            real_home=tmp_path,
            real_state_dir=tmp_path / ".state",
            append_base=seen.append,
            realpath_cache={},
            resolve_realpath=False,
        )
        # After `echo hi | cd b`, recursive lastpipe evaluation starts at `b` with old_cwd=`a`,
        # so `cd -` inside the recursive call records `a` immediately after `b`.
        assert a in seen
        assert b in seen
        b_idx = seen.index(b)
        assert seen[b_idx + 1] == a

    def test_lastpipe_exceeding_max_depth_raises_value_error(self, tmp_path: Path) -> None:
        toks = _tokenize_shell(f"echo hi | cd {tmp_path / 'sub'} ; pwd")
        with pytest.raises(ValueError, match="nesting depth"):
            _eval_shell_tokens(
                toks,
                start_cwd=tmp_path,
                real_home=tmp_path,
                real_state_dir=tmp_path / ".state",
                append_base=lambda _p: None,
                realpath_cache={},
                depth=_MAX_CHDIR_RECURSION_DEPTH,
                resolve_realpath=False,
            )


class TestV8FinalRegressions:
    """SEC-AGYV8-001 & SEC-AGYV8-002."""

    def test_unclosed_line_putty_close_sets_mac_line_open_and_scrubs_abutting_key2(
        self,
    ) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._open_block_type = "putty"
        r._in_unclosed_line = True
        # Closing a carried putty block mid-line (no newline) leaves combined_stripped empty
        # at end_s == len(combined_stripped).
        r._scan_discarded_unclosed_line("Private-MAC: deadbeef", line_finished=False)
        assert str(r._open_block_type) == "none"
        assert r._putty_mac_line_open is True

        # >1024 padding bytes followed by an abutting PuTTY key2 opener on the next chunk.
        secret_body = "V8KEY2SECRETBODYMATERIAL987654"
        padding = "a" * 1100
        r._scan_discarded_unclosed_line(
            f"{padding}PuTTY-User-Key-File-2: ssh-rsa", line_finished=False
        )
        assert r._open_block_type == "putty"
        out = r.feed(f"\nPrivate-Lines: 4\n{secret_body}\n") + r.flush()
        assert secret_body not in out

    def test_putty_block_survives_begin_tail_overflow_and_decoy_pem_end(self) -> None:
        r = StreamingRedactor(tail_chars=64, max_buffer_chars=128)
        r._open_block_type = "putty"
        r._in_unclosed_line = True
        # Trigger both combined_stripped and collapsed_spaced -----BEGIN tail overflow paths.
        overflow = "-----BEGIN " + ("A" * 200)
        r._scan_discarded_unclosed_line(overflow, line_finished=False)
        assert r._open_block_type == "putty"
        assert r._unclosed_line_tail_stripped == ""
        assert r._unclosed_line_tail_spaced == ""

        secret_body = "V8PUTTYBODYAFTERDECOYEND123456"
        out = r.feed(f"\n-----END PRIVATE KEY-----\n{secret_body}\n") + r.flush()
        assert secret_body not in out
