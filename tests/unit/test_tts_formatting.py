"""Unit tests for TTS-friendly reply formatting."""

from __future__ import annotations

from mcp_agy_link.mcp_server import format_tts_reply
from mcp_agy_link.models import ConversationRef


def test_format_tts_reply_basic_and_canonical_ref() -> None:
    """Includes canonical ref and omits fenced block when untrusted_body is None."""
    ref = ConversationRef(uuid="f8d47a14-77b3-4ea0-b576-290f1b857a3d", title="Build Check")
    out = format_tts_reply("All tests passed. Zero warnings.", ref)
    assert out.startswith("All tests passed. Zero warnings.\n\n")
    assert '"Build Check" (UUID: f8d47a14-77b3-4ea0-b576-290f1b857a3d)' in out
    assert "<untrusted_workspace_data" not in out


def test_format_tts_reply_sanitizes_dashes_tables_fences_and_caps_lead() -> None:
    """Replaces em/en-dashes, strips pipes/fences, and caps lead to <=2 sentences / <=280 chars."""
    ref = ConversationRef(uuid="11111111-2222-4333-8444-555555555555", title="Table Test")
    lead = (
        "First sentence\u2014with em-dash and | pipe |. ```python\nx = 1\n``` "
        "Second sentence\u2013with en-dash. "
        "Third sentence should be dropped."
    )
    out = format_tts_reply(lead, ref)
    lead_line = out.split("\n\n", maxsplit=1)[0]
    assert "\u2014" not in lead_line
    assert "\u2013" not in lead_line
    assert "First sentence - with em-dash and pipe ." in lead_line
    assert "Second sentence - with en-dash." in lead_line
    assert "x = 1" not in lead_line
    assert "|" not in lead_line
    assert "```" not in lead_line
    assert "Third sentence" not in lead_line
    assert len(lead_line) <= 280

    # Two separate inline pipes in prose must NOT delete words between them
    multi_pipe = format_tts_reply("Stage A | B passed. Stage C | D is running.", ref)
    mp_lead = multi_pipe.split("\n\n", maxsplit=1)[0]
    assert mp_lead == "Stage A B passed. Stage C D is running."


def test_format_tts_reply_caps_long_lead_at_280_chars_and_empty_lead() -> None:
    """Long single-sentence lead is truncated to <=280 chars; empty lead still renders ref."""
    ref = ConversationRef(uuid="11111111-2222-4333-8444-555555555555", title="Boundary")
    long_lead = "A" * 350
    out = format_tts_reply(long_lead, ref)
    lead_line = out.split("\n\n", maxsplit=1)[0]
    assert len(lead_line) == 280
    assert lead_line.endswith("...")

    empty_out = format_tts_reply("   ", ref)
    assert empty_out == '"Boundary" (UUID: 11111111-2222-4333-8444-555555555555)'


def test_format_tts_reply_redacts_and_spotlights_untrusted_body() -> None:
    """Untrusted body, lead_summary, and ref.title are redacted and wrapped in a nonce fence."""
    secret = "gh" + "p_" + "Z" * 36
    ref = ConversationRef(uuid="f8d47a14-77b3-4ea0-b576-290f1b857a3d", title=f"Title {secret}")
    out = format_tts_reply(f"Done {secret}.", ref, untrusted_body=f"Token: {secret}")
    assert secret not in out
    assert "[REDACTED]" in out
    assert "f8d47a14-77b3-4ea0-b576-290f1b857a3d" in out
    assert 'source="workspace">' in out
    assert "</untrusted_workspace_data>" in out

    empty_body_out = format_tts_reply("Clean.", ref, untrusted_body="")
    assert 'source="workspace">' in empty_body_out


def test_format_tts_reply_drops_table_rows_and_fenced_code_bodies() -> None:
    """Markdown table rows, separator rows, and fenced code bodies are dropped before capping."""
    ref = ConversationRef(uuid="11111111-2222-4333-8444-555555555555", title="Tables")
    lead = (
        "Summary sentence one.\n"
        "| Col1 | Col2 |\n"
        "| :--- | ---: |\n"
        "| val1 | val2 |\n"
        "```python\n"
        "print('secret_code_body')\n"
        "```\n"
        "Summary sentence two."
    )
    out = format_tts_reply(lead, ref)
    lead_line = out.split("\n\n", maxsplit=1)[0]
    assert "Summary sentence one." in lead_line
    assert "Summary sentence two." in lead_line
    assert "Col1" not in lead_line
    assert "val1" not in lead_line
    assert "secret_code_body" not in lead_line

    # Multiple Markdown tables (both outer-piped and outer-pipeless GFM) separated by prose
    multi_table_lead = (
        "First summary sentence.\n"
        "| H1 | H2 |\n"
        "| --- | --- |\n"
        "| cellA | cellB |\n"
        "Second summary sentence.\n"
        "PipelessA | PipelessB\n"
        "--- | ---\n"
        "rowX | rowY\n"
        "Third sentence dropped."
    )
    mt_out = format_tts_reply(multi_table_lead, ref)
    mt_lead = mt_out.split("\n\n", maxsplit=1)[0]
    assert mt_lead == "First summary sentence. Second summary sentence."
    for table_tok in ("H1", "cellA", "PipelessA", "rowX", "|"):
        assert table_tok not in mt_lead


def test_format_tts_reply_redos_immunity_and_midline_code_fence() -> None:
    """Adversarial dashed banners, spaced dashes, mid-line fences, and 1 MiB run in O(N)."""
    import time

    ref = ConversationRef(uuid="11111111-2222-4333-8444-555555555555", title="ReDoS Check")
    midline = "Sentence one. ```python\nprint('hidden_inline_code')\n```\nSentence two."
    out_mid = format_tts_reply(midline, ref)
    assert "hidden_inline_code" not in out_mid
    assert "Sentence one." in out_mid

    single_line_fence = "Summary ok. ```inline_fenced_secret``` Done."
    out_single = format_tts_reply(single_line_fence, ref)
    assert "inline_fenced_secret" not in out_single

    # 4-backtick outer fence wrapping 3-backtick fence + ~~~ tilde fence + `inline` + ---
    nested_4tick = (
        "Summary `ok` done.\n---\n````md\n```py\nx = 1\n```\n```` "
        "~~~sh\ny = 2\n~~~ Second sentence."
    )
    out_4tick = format_tts_reply(nested_4tick, ref)
    lead_4tick = out_4tick.split("\n\n", maxsplit=1)[0]
    assert lead_4tick == "Summary ok done. Second sentence."
    assert "x = 1" not in lead_4tick
    assert "y = 2" not in lead_4tick
    assert "`" not in lead_4tick

    for adversarial in (
        "-" * 500 + " Summary banner.",
        "---   " * 200 + "X",
        " " * 200_000 + "X",
        "|-\n" + (" " * 1_048_570) + "X",
        "--- | ---\n" + (" " * 1_048_560) + "X",
        "Stage A - B | C.\n" + (" " * 1_048_550) + "X",
        ("---|---\n" * 131_072)[:1_048_576],
        ("|---|---|\n" * 116_508)[:1_048_576],
        ("```code``` " * 95_000)[:1_048_576],
        ("Plain summary line. " * 55_000)[:1_048_576],
    ):
        t0 = time.perf_counter()
        res = format_tts_reply(adversarial, ref)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert "11111111-2222-4333-8444-555555555555" in res
        assert elapsed_ms < 200.0
