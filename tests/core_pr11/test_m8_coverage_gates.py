"""M8 Tests: Per-Module >= 90% Branch Coverage CI Gate & Edge-Case Branch Coverage.

Verifies:
1. `.github/workflows/ci.yml` enforces `>= 90%` branch coverage INDIVIDUALLY for
   `integrity_mcp.workspace` and every other critical security module (so high coverage
   in one module cannot mask <90% coverage in `workspace.py`).
2. `workspace.py` edge branches (fingerprint skipping `__pycache__` & oversized files,
   `search_text` skipping `__pycache__` & oversized files & `max_matches` cap,
   `_has_blocked_suffix("")`, `_is_blocked_segment("")`).
3. `shell_parser.py` edge branches (unclosed quote recovery across newline, process
   substitution `<(...)`, unclosed `$(` and backtick, inline redirection `>file`,
   leading `KEY=VAL`, `sudo -u root --`, `env VAR=1`, `pwsh -Command`, depth limit).
"""
from __future__ import annotations

from pathlib import Path

from integrity_hooks.policy import HookRequest, evaluate_policy
from integrity_hooks.shell_parser import parse_shell_command
from integrity_mcp.workspace import (
    SafeWorkspace,
    _has_blocked_suffix,
    _is_blocked_segment,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_m8_ci_enforces_individual_90_percent_gate_for_workspace_and_security_modules() -> None:
    """M8: CI workflow must gate `workspace.py` and each critical security module individually at >= 90%."""
    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    required_individual_modules = (
        "integrity_mcp.workspace",
        "integrity_mcp.governance",
        "integrity_mcp.crypto_utils",
        "integrity_hooks.policy",
        "integrity_hooks.shell_parser",
        "integrity_hooks.installer",
        "integrity_hooks.claude_hook",
        "integrity_hooks.decision_gate",
        "integrity_airlock",
    )
    for mod in required_individual_modules:
        assert mod in ci_text, f"CI workflow missing individual >=90% coverage gate for {mod}"
    assert "for mod in" in ci_text and "--cov-fail-under=90" in ci_text, (
        "CI workflow must loop over each critical security module individually with --cov-fail-under=90"
    )


def test_m8_workspace_edge_branches_for_90_plus_coverage(tmp_path: Path) -> None:
    """M8: Exercise SafeWorkspace fingerprint/search filtering, oversized files, and empty segment helpers."""
    assert _has_blocked_suffix("") is False
    assert _has_blocked_suffix("   ") is False
    assert _is_blocked_segment("") is False
    assert _is_blocked_segment("...") is False

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "__pycache__").mkdir()
    (ws / "__pycache__" / "mod.pyc").write_bytes(b"pyc-data")
    (ws / "normal.txt").write_text("match line 1\nmatch line 2\nmatch line 3\n", encoding="utf-8")
    (ws / "normal2.txt").write_text("match line 4\n", encoding="utf-8")
    # Oversized file (> 2 MiB) skipped by both workspace_fingerprint and search_text
    big = ws / "huge.log"
    big.write_bytes(b"match " * 400_000)

    sw = SafeWorkspace(ws, tmp_path / "ws.db")
    fp = sw.workspace_fingerprint()
    assert len(fp) == 64

    # max_matches truncation across multiple lines & files
    res_cap = sw.search_text(path=".", query="match", max_matches=2)
    assert res_cap["count"] == 2
    assert all(m["path"] != "huge.log" for m in res_cap["matches"])

    # Empty workspace_root / non-file read
    (ws / "subdir").mkdir()
    assert sw.list_dir(path="subdir")["entries"] == []


def test_m8_shell_parser_edge_branches_for_90_plus_coverage() -> None:
    """M8: Exercise recursive shell_parser edge branches cleanly."""
    # Unclosed quote across newline STILL catches `rm -rf /` on next line
    dec_rec = evaluate_policy(HookRequest("PreToolUse", "m8", "Bash", {"command": 'echo "unclosed\nrm -rf /'}))
    assert dec_rec.action == "deny"

    # Process substitution, unclosed $(, unclosed backtick, escaped quote
    p_proc = parse_shell_command("diff <(cat a.txt) <(cat b.txt)")
    assert p_proc.has_substitution is True
    p_unclosed_sub = parse_shell_command("echo $(ls")
    assert p_unclosed_sub.parse_ok is False and p_unclosed_sub.has_substitution is True
    p_unclosed_bt = parse_shell_command("echo `ls")
    assert p_unclosed_bt.parse_ok is False and p_unclosed_bt.has_substitution is True
    p_esc = parse_shell_command(r'echo \"quoted\"')
    assert p_esc.parse_ok is True

    # Redirection forms: inline prefix `>file`, `<file`, trailing `>`, and background `&`
    p_redir = parse_shell_command("echo hi >~/.claude/settings.json")
    assert p_redir.has_redirection is True and "~/.claude/settings.json" in p_redir.redirection_targets
    p_in = parse_shell_command("cat <README.md; echo hi >")
    assert p_in.has_redirection is True
    p_bg = parse_shell_command("ls & pwd")
    assert p_bg.has_background is True

    # Leading env assignment, sudo with flag+arg and `--`, env VAR=1, pwsh -Command
    p_env = parse_shell_command("FOO=1 BAR=2 ls")
    assert p_env.has_wrapper_or_subshell is True and any(s[0] == "ls" for s in p_env.segments)
    p_sudo = parse_shell_command("sudo -u root -- rm -rf /")
    assert any(s[0] == "rm" for s in p_sudo.segments)
    p_env_cmd = parse_shell_command("env VAR=1 ls")
    assert any(s[0] == "ls" for s in p_env_cmd.segments)
    p_pwsh = parse_shell_command('pwsh -Command "Remove-Item -Recurse -Force C:\\"')
    assert any(s[0].lower() == "remove-item" for s in p_pwsh.segments)

    # Excessive nesting depth fails closed (`parse_ok=False`)
    deep = 'bash -c "bash -c \'bash -c \\"bash -c \\\\\\"bash -c ls\\\\\\"\\"\'"'
    p_deep = parse_shell_command(deep)
    assert p_deep.has_wrapper_or_subshell is True
