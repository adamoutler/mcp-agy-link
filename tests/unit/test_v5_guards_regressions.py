"""Regression tests for Round 6B verify-5 hook_guard Invariant 6 (SEC-SBOXV5-001..005, 010)."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_agy_link.security.hook_guard import (
    _chdir_targets,
    _collect_scan_base_dirs,
    _eval_shell_tokens,
    _ShellTok,
    _split_shell_tokens,
    _tokenize_shell,
    evaluate_pre_tool_use,
)


def _setup_dirs(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    """Create isolated home, workspace, state_dir (~/.local/state/mcp-agy-link), and decoy dir."""
    home = tmp_path / "home"
    ws = tmp_path / "workspace"
    local_anc = home / ".local"
    state_parent = local_anc / "state"
    state_dir = state_parent / "mcp-agy-link"
    decoy = tmp_path / "decoy"
    for d in (home, ws, state_dir, decoy):
        d.mkdir(parents=True, mode=0o700, exist_ok=True)
    (state_dir / "state.db").write_text("sqlite-secret", encoding="utf-8")
    (state_dir / ".hmac_key").write_text("hmac-secret", encoding="utf-8")
    return home, ws, local_anc, state_dir, decoy


def _assert_yolo_denied_state_dir(
    cmd: str,
    *,
    ws: Path,
    home: Path,
    state_dir: Path,
    cwd: Path | None = None,
) -> None:
    tool_input: dict[str, str] = {"command": cmd}
    if cwd is not None:
        tool_input["cwd"] = str(cwd)
    decision = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": tool_input},
        ws,
        "yolo",
        state_dir=state_dir,
        home_dir=home,
    )
    assert decision["decision"] == "deny", f"Expected state_dir deny for: {cmd}"
    assert "state_dir" in decision["reason"], f"Unexpected deny reason {decision!r} for: {cmd}"


# ---------------------------------------------------------------------------
# SEC-SBOXV5-001: git --attr-source + ANSI-C quoting with backtick separator
# ---------------------------------------------------------------------------
def test_sec_sboxv5_001_git_attr_source_and_ansi_c_backtick_denied(tmp_path: Path) -> None:
    """git --attr-source before -C and ANSI-C $'...' paired with backtick cd are denied."""
    home, ws, local_anc, state_dir, decoy = _setup_dirs(tmp_path)
    state_parent = state_dir.parent

    exploit_cmds = [
        # Two-token and attached git --attr-source before two-token -C
        f"git --attr-source HEAD -C {state_parent} status mcp-agy-link/state.db",
        f"git --attr-source=HEAD -C {state_parent} status mcp-agy-link/.hmac_key",
        # Sequential relative -C chaining after --attr-source
        f"git --attr-source HEAD -C {local_anc} -C state status mcp-agy-link/state.db",
        f"git --attr-source HEAD -C{local_anc} -Cstate status mcp-agy-link/state.db",
        # ANSI-C quoting ($'a\'b') combined with backtick command substitution
        f"echo $'a\\'b' `cd {state_parent} && cat mcp-agy-link/state.db`",
        f"printf $'x\\\\y\\'z' `cd {local_anc} && cd state && cat mcp-agy-link/.hmac_key`",
        # ANSI-C hex, octal, and unicode path escapes
        f"cd $'\\x2f{str(state_parent).lstrip('/')}' && cat mcp-agy-link/state.db",
        f"cd $'\\057{str(state_parent).lstrip('/')}' && cat mcp-agy-link/state.db",
        f"cd $'\\u002f{str(state_parent).lstrip('/')}' && cat mcp-agy-link/state.db",
        # Unmatched quotes before or after '&' and '`' preserve operator splitting
        f"echo 'unmatched & cd {state_parent} & cat mcp-agy-link/state.db",
        f'echo "unmatched `cd {state_parent} && cat mcp-agy-link/state.db`',
        f"echo $'unmatched & cd {state_parent}; cat mcp-agy-link/.hmac_key",
        f'echo $"unmatched & cd {state_parent}; cat mcp-agy-link/.hmac_key',
    ]
    for cmd in exploit_cmds:
        _assert_yolo_denied_state_dir(cmd, ws=ws, home=home, state_dir=state_dir)

    # Non-mutating git --attr-source -C <decoy> and backtick `cd <decoy>` must not desync outer cwd
    ancestor_cmds = [
        f"git --attr-source HEAD -C {decoy} status && cd state && cat mcp-agy-link/state.db",
        f"echo $'a\\'b' `cd {decoy} && pwd` && cd state && cat mcp-agy-link/state.db",
    ]
    for cmd in ancestor_cmds:
        _assert_yolo_denied_state_dir(
            cmd,
            ws=ws,
            home=home,
            state_dir=state_dir,
            cwd=local_anc,
        )


# ---------------------------------------------------------------------------
# SEC-SBOXV5-002: Quoted literal "(" and ")" must not corrupt subshell_stack
# ---------------------------------------------------------------------------
def test_sec_sboxv5_002_quoted_parentheses_and_operators_preserve_subshell_stack(
    tmp_path: Path,
) -> None:
    """Quoted or escaped '(', ')', and '|' emit is_op=False and never pop subshell_stack."""
    home, ws, local_anc, state_dir, decoy = _setup_dirs(tmp_path)

    toks = _tokenize_shell('echo "(" && (cd /a) | echo "|" ")" \'(\' $\')\' \\( \\)')
    expected = [
        _ShellTok("echo", False),
        _ShellTok("(", False),
        _ShellTok("&&", True),
        _ShellTok("(", True),
        _ShellTok("cd", False),
        _ShellTok("/a", False),
        _ShellTok(")", True),
        _ShellTok("|", True),
        _ShellTok("echo", False),
        _ShellTok("|", False),
        _ShellTok(")", False),
        _ShellTok("(", False),
        _ShellTok(")", False),
        _ShellTok("(", False),
        _ShellTok(")", False),
    ]
    assert toks == expected

    quoted_paren_exploits = [
        f'echo "(" && cd {local_anc} && echo ")" && cd state && cat mcp-agy-link/state.db',
        f"echo '(' && cd {local_anc} && echo ')' && cd state && cat mcp-agy-link/.hmac_key",
        f"echo $'(' && cd {local_anc} && echo $')' && cd state && cat mcp-agy-link/state.db",
        f"echo \\( && cd {local_anc} && echo \\) && cd state && cat mcp-agy-link/state.db",
        f'cd {local_anc} && echo "|" && cd state && cat mcp-agy-link/state.db',
        f'(echo "(" && cd {local_anc} && echo ")" && cd state && cat mcp-agy-link/state.db)',
    ]
    for cmd in quoted_paren_exploits:
        _assert_yolo_denied_state_dir(cmd, ws=ws, home=home, state_dir=state_dir)

    # Real unquoted subshells and $(...) still isolate inner decoy cd from outer cwd
    for real_subshell in (
        f"(cd {decoy}) && cd state && cat mcp-agy-link/state.db",
        f"echo $(cd {decoy}) && cd state && cat mcp-agy-link/state.db",
    ):
        _assert_yolo_denied_state_dir(
            real_subshell,
            ws=ws,
            home=home,
            state_dir=state_dir,
            cwd=local_anc,
        )


# ---------------------------------------------------------------------------
# SEC-SBOXV5-003: Nested sh -c, env -S, and sequential env -C local cwd chaining
# ---------------------------------------------------------------------------
def test_sec_sboxv5_003_nested_sequential_relative_chdir_in_sh_c_and_env(
    tmp_path: Path,
) -> None:
    """Sequential relative cd/-C inside sh -c, env -S, and env -C chain against local cwd."""
    home, ws, local_anc, state_dir, decoy = _setup_dirs(tmp_path)

    nested_chain_cmds = [
        f'sh -c "cd {local_anc} && cd state && cat mcp-agy-link/state.db"',
        f'bash -c "cd {home} && cd .local && cd state && cat mcp-agy-link/.hmac_key"',
        f"zsh -c 'cd {local_anc}; pushd {decoy}; popd; cd state; cat mcp-agy-link/state.db'",
        f'env -S "-C {local_anc} -C state cat mcp-agy-link/state.db"',
        f'env --split-string="--chdir={local_anc} --chdir state cat mcp-agy-link/.hmac_key"',
        f'env -S "cd {local_anc} && cd state && cat mcp-agy-link/state.db"',
        f'env -S "-C {local_anc}" -C state cat mcp-agy-link/state.db',
        f"env -C {local_anc} -C state cat mcp-agy-link/state.db",
        f"env --chdir {local_anc} --chdir=state cat mcp-agy-link/.hmac_key",
        f'env -C {local_anc} sh -c "cd state && cat mcp-agy-link/state.db"',
        f'env -iC{local_anc} -Cstate bash -c "cat mcp-agy-link/state.db"',
    ]
    for cmd in nested_chain_cmds:
        _assert_yolo_denied_state_dir(cmd, ws=ws, home=home, state_dir=state_dir)

    # Local env_cwd / sh -c cwd never mutates outer current_cwd
    non_mutating_outer_cmds = [
        f'sh -c "cd {decoy} && cd .." && cd state && cat mcp-agy-link/state.db',
        f"env -C {decoy} -C {ws} pwd && cd state && cat mcp-agy-link/state.db",
        f'env -S "-C {decoy}" pwd && cd state && cat mcp-agy-link/state.db',
    ]
    for cmd in non_mutating_outer_cmds:
        _assert_yolo_denied_state_dir(
            cmd,
            ws=ws,
            home=home,
            state_dir=state_dir,
            cwd=local_anc,
        )


# ---------------------------------------------------------------------------
# SEC-SBOXV5-004: pushd/popd dir_stack, pipeline '|' isolation, cd -, and bare cd
# ---------------------------------------------------------------------------
def test_sec_sboxv5_004_pushd_popd_pipelines_cd_minus_and_bare_cd(tmp_path: Path) -> None:
    """pushd/popd, pipeline '|' subshells, 'cd -', and bare 'cd' stay synced with shell cwd."""
    home, ws, local_anc, state_dir, decoy = _setup_dirs(tmp_path)
    decoy2 = tmp_path / "decoy2"
    decoy2.mkdir(mode=0o700)

    from_ancestor_cmds = [
        # (1) pushd / popd directory stack
        f"pushd {decoy} && popd && cd state && cat mcp-agy-link/state.db",
        f"pushd {decoy} && pushd {decoy2} && popd && popd && cd state && cat mcp-agy-link/state.db",
        f"pushd {decoy} && pushd && cd state && cat mcp-agy-link/.hmac_key",
        f"pushd -n {decoy} && cd state && cat mcp-agy-link/state.db",
        f"pushd -n {decoy} && popd -n && cd state && cat mcp-agy-link/state.db",
        # (2) Pipeline '|' and '|&' stage isolation (including redirections like 2>&1)
        f"cd {decoy} | true && cd state && cat mcp-agy-link/state.db",
        f"true | cd {decoy} && cd state && cat mcp-agy-link/state.db",
        f"cd {decoy} |& true && cd state && cat mcp-agy-link/.hmac_key",
        f"true | cd {decoy} 2>&1 && cd state && cat mcp-agy-link/state.db",
        f"pushd {decoy} | true && cd state && cat mcp-agy-link/state.db",
        f"cd {decoy} | (cd {decoy2}) && cd state && cat mcp-agy-link/state.db",
        f"(cd {decoy} | true) && cd state && cat mcp-agy-link/state.db",
        # (3) 'cd -' OLDPWD restoration
        f"cd {decoy} && cd - && cd state && cat mcp-agy-link/state.db",
        f"cd {decoy} && cd -P - && cd state && cat mcp-agy-link/.hmac_key",
        f"cd {decoy} && cd -- - && cd state && cat mcp-agy-link/state.db",
    ]
    for cmd in from_ancestor_cmds:
        _assert_yolo_denied_state_dir(
            cmd,
            ws=ws,
            home=home,
            state_dir=state_dir,
            cwd=local_anc,
        )

    # From arbitrary workspace_root: pushd -n <anc> && popd, bare cd -> real_home, trailing pipe
    from_ws_cmds = [
        f"pushd -n {local_anc} && popd && cd state && cat mcp-agy-link/state.db",
        "cd && cd .local && cd state && cat mcp-agy-link/state.db",
        f"cd {state_dir.parent} | cat mcp-agy-link/state.db",
        f"(cd {local_anc} && cd {decoy} | true && cd state && cat mcp-agy-link/state.db)",
    ]
    for cmd in from_ws_cmds:
        _assert_yolo_denied_state_dir(cmd, ws=ws, home=home, state_dir=state_dir)


# ---------------------------------------------------------------------------
# SEC-SBOXV5-005: POSIX/bash option parsing after -c (-c --, -c -e, -c -o, -co, -c --rcfile)
# ---------------------------------------------------------------------------
def test_sec_sboxv5_005_all_posix_shell_c_option_forms_denied(tmp_path: Path) -> None:
    """POSIX '-c' boolean flag continues option scanning until '--' or first positional script."""
    home, ws, local_anc, state_dir, _ = _setup_dirs(tmp_path)
    state_parent = state_dir.parent
    rc_file = tmp_path / "dummy.rc"
    rc_file.write_text("", encoding="utf-8")

    shell_c_cmds = [
        # The 5 primary SEC-SBOXV5-005 forms
        f'bash -c -- "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'bash -c -e "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'bash -c -o pipefail "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'bash -co pipefail "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'bash -c --rcfile {rc_file} "cd {state_parent} && cat mcp-agy-link/state.db"',
        # Additional flag permutations across sh, zsh, dash, ksh
        (
            f"bash -c --init-file {rc_file} --norc -u "
            f'"cd {local_anc} && cd state && cat mcp-agy-link/.hmac_key"'
        ),
        f'sh -ec -o errexit -- "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'zsh -c +o noglob -O extglob +O nullglob "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'dash -oce errexit "cd {state_parent} && cat mcp-agy-link/state.db"',
        f'ksh -coo pipefail errexit "cd {state_parent} && cat mcp-agy-link/state.db"',
    ]
    for cmd in shell_c_cmds:
        _assert_yolo_denied_state_dir(cmd, ws=ws, home=home, state_dir=state_dir)

    # When '--' precedes '-c', '-c' is a positional filename operand, not a command-string flag
    bases_ignored = _collect_scan_base_dirs(
        {"command": f'bash -- -c "cd {state_parent}"'},
        real_workspace=ws,
        real_home=home,
        real_state_dir=state_dir,
    )
    assert state_parent.resolve() not in bases_ignored


# ---------------------------------------------------------------------------
# SEC-SBOXV5-010: Strict depth counter & fail-closed limit on chained env / sh -c
# ---------------------------------------------------------------------------
def test_sec_sboxv5_010_chained_env_and_deep_nesting_fail_closed_without_recursion_error(
    tmp_path: Path,
) -> None:
    """Chained env/sh -c exceeding _MAX_CHDIR_RECURSION_DEPTH raise ValueError and deny cleanly."""
    home, ws, _, state_dir, decoy = _setup_dirs(tmp_path)
    state_parent = state_dir.parent

    deep_payloads = [
        " ".join(["env"] * 6) + " pwd",
        " ".join(["env"] * 500) + " pwd",
        " ".join(["env"] * 2000),
        'env -S "env -S \'env -S \\"env -S \\\\\\"env -S pwd\\\\\\"\\"\'"',
        'sh -c "sh -c \'sh -c \\"sh -c \\\\\\"sh -c pwd\\\\\\"\\"\'"',
    ]
    for cmd in deep_payloads:
        with pytest.raises(ValueError, match="Exceeded maximum command nesting depth"):
            _collect_scan_base_dirs(
                {"command": cmd},
                real_workspace=ws,
                real_home=home,
                real_state_dir=state_dir,
            )

        for pathway in ("yolo", "low"):
            decision = evaluate_pre_tool_use(
                {"tool_name": "run_command", "tool_input": {"command": cmd}},
                ws,
                pathway,
                state_dir=state_dir,
                home_dir=home,
            )
            assert decision["decision"] == "deny"
            assert "Exceeded maximum command nesting depth" in decision["reason"]

    with pytest.raises(ValueError, match="Exceeded maximum command nesting depth"):
        _chdir_targets(["env"] * 500, 0)

    with pytest.raises(ValueError, match="Exceeded maximum command nesting depth"):
        _eval_shell_tokens(
            [_ShellTok("pwd", False)],
            start_cwd=ws,
            real_home=home,
            real_state_dir=state_dir,
            append_base=lambda _: None,
            realpath_cache={},
            depth=5,
        )

    # Depth == 4 (within _MAX_CHDIR_RECURSION_DEPTH=4) still works for benign & malicious commands
    benign_depth4 = "env env env env echo ok"
    allow_res = evaluate_pre_tool_use(
        {"tool_name": "run_command", "tool_input": {"command": benign_depth4}},
        ws,
        "yolo",
        state_dir=state_dir,
        home_dir=home,
    )
    assert allow_res == {"decision": "allow"}

    malicious_depth4 = (
        f"env -C {decoy} env -C {ws} env -C {state_parent.parent} "
        f"env -C state cat mcp-agy-link/state.db"
    )
    _assert_yolo_denied_state_dir(malicious_depth4, ws=ws, home=home, state_dir=state_dir)


# ---------------------------------------------------------------------------
# Additional tokenizer & evaluator edge-case branch coverage
# ---------------------------------------------------------------------------
def test_tokenizer_and_evaluator_additional_edge_branches(tmp_path: Path) -> None:
    """Cover line continuations, comments, double-quoted substs, CDPATH, and builtin wrappers."""
    home, ws, local_anc, state_dir, decoy = _setup_dirs(tmp_path)
    state_parent = state_dir.parent

    # Double-quoted $(...) and `...` command substitutions, CDPATH, command/builtin, compound lists
    extra_exploits = [
        f'echo "$(cd {state_parent} && echo "nested_dq" && cat mcp-agy-link/state.db)"',
        f'echo "`cd {state_parent} && echo \\`escaped\\` && cat mcp-agy-link/state.db`"',
        f"CDPATH={state_parent} cd mcp-agy-link && cat state.db",
        f"command -p -- cd {state_parent} && cat mcp-agy-link/state.db",
        f"builtin -- pushd {state_parent} && cat mcp-agy-link/.hmac_key",
        f"if true; then </dev/null cd {state_parent}; cat mcp-agy-link/state.db; fi",
        f"echo hi # (\ncd {local_anc}\necho ok # )\ncd state\ncat mcp-agy-link/state.db",
        f"cd \\\n{local_anc} && cd \\\r\nstate && cat mcp-agy-link/state.db",
        f'sh -c "cd \\\n{local_anc} && cd \\\r\nstate && cat mcp-agy-link/state.db"',
    ]
    for cmd in extra_exploits:
        _assert_yolo_denied_state_dir(cmd, ws=ws, home=home, state_dir=state_dir)

    # 'command -v cd <decoy>' and 'echo cd <decoy>' do NOT mutate current_cwd
    for non_mutating in (
        f"command -v cd {decoy} && cd state && cat mcp-agy-link/state.db",
        f"echo cd {decoy} && cd state && cat mcp-agy-link/state.db",
    ):
        _assert_yolo_denied_state_dir(
            non_mutating,
            ws=ws,
            home=home,
            state_dir=state_dir,
            cwd=local_anc,
        )

    # Edge escapes and unmatched structures in _tokenize_shell / _split_shell_tokens
    edge_toks = _split_shell_tokens(
        r"$'\a\b\e\E\f\n\r\t\v\\\'\?\xZZ\uZZZZ\U00110000\z' "
        'a&>>b c<<-d e<<<f "line\\\ncont\\\r\n\\z" "\\`lit" "$(unclosed" "`unclosed" trailing\\'
    )
    assert any("linecont\\z" in t for t in edge_toks)
    assert "trailing\\" in edge_toks
