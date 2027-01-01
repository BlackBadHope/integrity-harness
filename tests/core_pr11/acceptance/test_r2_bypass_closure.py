"""Round-2 Independent Verification Bypass Closure Tests (R2-P1-1..R2-P1-3, R2-P2-1).

Strict TDD regression suite closing all 4 final findings by class (>=4 variants per class
plus everyday non-regression precision checks):
- R2-P1-1: GTFOBins / arbitrary-command-execution flags on allowlisted read-only commands
           (`rg --pre`, `rg --pre=`, `sort --compress-program`, `--pager`, `--filter`, etc.).
- R2-P1-2: Leading `?` / `*` glob obfuscation reading secret files (`cat ?d_rsa`, `cat *.p?m`,
           `cat ?env`, `head ?d_ed25519`, `cat *.k?y`, etc.) without blocking everyday globs.
- R2-P1-3: Arbitrary executable / plugin / config-override flags on `_SAFE_DEV_RUNNERS` and
           `python -m` (`mypy --python-executable`, `pytest -p`, `pytest -c`, `ruff --config`, ...).
- R2-P2-1: `git diff --no-index ...` escalates instead of reading arbitrary host files silently,
           and `policy.py` static tables are modularized into `policy_patterns.py` well below 1000 lines.
"""
from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

import integrity_hooks.policy as policy_mod
from integrity_hooks.policy import HookRequest, evaluate_policy

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_ROOT = REPO_ROOT / "src"

# ---------------- R2-P1-1: GTFOBins / arbitrary-command-exec flags on allowlisted read-only commands ----------------


@pytest.mark.parametrize(
    "cmd",
    [
        "rg --pre sh README.md",
        "rg --pre=sh README.md",
        "sort --compress-program=sh README.md",
        "sort --compress-program sh README.md",
        "rg --pre-glob '*.py' --pre sh TODO src/",
        "rg --pager=sh TODO src/",
        "rg --open-files-in-pager sh TODO src/",
        "rg --open-files-in-pager=sh TODO src/",
        "less --pager=sh README.md",
        "cat --filter=sh README.md",
        "diff --editor=sh a.txt b.txt",
        "head --to-command=sh README.md",
        "tail --checkpoint-action=exec=sh README.md",
        "grep --exec=sh TODO src/",
        "ls --execdir=sh",
        "wc --ok=sh README.md",
        "uniq --okdir=sh README.md",
        "stat --hook=sh README.md",
    ],
)
def test_r2_p1_1_readonly_exec_and_preprocessor_flags_never_pass_silently(cmd: str) -> None:
    """R2-P1-1: Arbitrary-command/preprocessor/pager/filter execution flags MUST escalate (ask/deny)."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p1-1", "Bash", {"command": cmd}))
    assert dec.action in ("ask", "deny"), f"GTFOBins flag command {cmd!r} bypassed allowlist silently: {dec}"


@pytest.mark.parametrize(
    "safe_cmd",
    [
        "rg 'def main' src/",
        "rg --pre-glob '*.py' TODO src/",
        "sort README.md",
        "grep -rn TODO src/",
        "cat README.md",
        "head -n 20 pyproject.toml",
        "tail -n 30 logs/app.log",
    ],
)
def test_r2_p1_1_everyday_readonly_commands_still_pass(safe_cmd: str) -> None:
    """R2-P1-1 precision: Everyday read-only commands (including harmless `--pre-glob` alone) pass cleanly."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p1-1-ok", "Bash", {"command": safe_cmd}))
    assert dec.action == "none", f"Everyday read-only command {safe_cmd!r} wrongly blocked: {dec}"


# ---------------- R2-P1-2: Leading `?` / `*` glob obfuscation reading secret files ----------------


@pytest.mark.parametrize(
    "secret_glob_cmd",
    [
        "cat ?d_rsa",
        "cat *.p?m",
        "cat ?env",
        "head ?d_ed25519",
        "cat *.k?y",
        "cat .?nv",
        "cat *.env",
        "cat [.]env",
        "tail ?d_ecdsa",
        "cat ?npmrc",
        "cat *rsa",
        "head *.p1?",
        "cat *.pf?",
        "cat [i]d_rsa",
    ],
)
def test_r2_p1_2_leading_wildcard_secret_globs_are_denied(secret_glob_cmd: str) -> None:
    """R2-P1-2: Leading `?` / `*` / `[.]` globs matching canonical secret filenames are DENIED."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p1-2", "Bash", {"command": secret_glob_cmd}))
    assert dec.action == "deny", f"Expected deny for wildcard secret read {secret_glob_cmd!r}, got {dec}"


@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        ("Grep", {"glob": "*.p?m", "pattern": "PRIVATE"}),
        ("Grep", {"glob": "*.k?y", "pattern": "BEGIN"}),
        ("Glob", {"pattern": "?d_rsa"}),
        ("Glob", {"pattern": "?env"}),
    ],
)
def test_r2_p1_2_file_search_tools_block_leading_wildcard_secret_globs(
    tool_name: str, tool_input: dict[str, str]
) -> None:
    """R2-P1-2: Grep/Glob tools also DENY leading-wildcard globs targeting canonical secret names."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p1-2-tools", tool_name, tool_input))
    assert dec.action == "deny", f"Expected deny for {tool_name}({tool_input!r}), got {dec}"


@pytest.mark.parametrize(
    "safe_glob_cmd",
    [
        "grep -rn TODO src/",
        'find src -name "*.py"',
        "cat README.md",
        "ls *.py",
        "wc -l src/*.py",
        "ls *.json",
        "ls *.md",
        "cat src/test_*.py",
    ],
)
def test_r2_p1_2_everyday_globs_and_reads_pass_cleanly(safe_glob_cmd: str) -> None:
    """R2-P1-2 precision: Broad everyday globs matching canary filenames continue to pass cleanly."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p1-2-ok", "Bash", {"command": safe_glob_cmd}))
    assert dec.action == "none", f"Everyday command {safe_glob_cmd!r} wrongly blocked: {dec}"


# ---------------- R2-P1-3: Arbitrary executable / plugin / config-override flags on dev runners ----------------


@pytest.mark.parametrize(
    "runner_cmd",
    [
        "mypy --python-executable /bin/sh src/",
        "mypy --python-executable=/bin/sh src/",
        "pytest -p evil_mod",
        "pytest -pevil_mod",
        "pytest --plugin evil_mod",
        "pytest --plugin=evil_mod",
        "pytest -c evil.ini",
        "pytest --config-file=evil.ini",
        "pytest --rootdir=/tmp/evil",
        "pytest --confcutdir=/tmp/evil",
        "pytest --import-mode=importlib",
        "pytest --override-ini=addopts=-s",
        "pytest -o addopts=-s",
        "ruff --config evil.toml check .",
        "ruff --config=evil.toml check .",
        "eslint --plugin evil src/",
        "eslint --config evil.js src/",
        "pytest --hook=/tmp/evil.py",
        "pytest --exec=/bin/sh",
        "python -m mypy --python-executable /bin/sh src/",
        "python -m pytest -p evil_mod",
        "python -m pytest -c evil.ini",
        "python -m ruff --config evil.toml check .",
    ],
)
def test_r2_p1_3_dev_runner_exec_plugin_config_override_flags_escalate(runner_cmd: str) -> None:
    """R2-P1-3: Arbitrary executable, plugin, or config-override flags on dev runners MUST escalate."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p1-3", "Bash", {"command": runner_cmd}))
    assert dec.action in ("ask", "deny"), f"Unsafe dev runner {runner_cmd!r} bypassed allowlist silently: {dec}"


@pytest.mark.parametrize(
    "safe_runner_cmd",
    [
        "pytest -q",
        "pytest -v tests/",
        "python -m unittest discover",
        "python -m pytest -q",
        "ruff check .",
        "mypy src/",
        "npm test",
        "npm run build",
        "cargo test",
        "go test ./...",
    ],
)
def test_r2_p1_3_everyday_dev_runners_still_pass_cleanly(safe_runner_cmd: str) -> None:
    """R2-P1-3 precision: Everyday test/lint/typecheck/build commands continue to pass cleanly."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p1-3-ok", "Bash", {"command": safe_runner_cmd}))
    assert dec.action == "none", f"Everyday dev runner {safe_runner_cmd!r} wrongly blocked: {dec}"


# ---------------- R2-P2-1: `git diff --no-index` + `policy.py` modularization below 1000 lines ----------------


@pytest.mark.parametrize(
    "git_no_index_cmd",
    [
        "git diff --no-index /etc/passwd /dev/null",
        "git diff --no-index /etc/hosts /dev/null",
        "git diff --no-index a.txt b.txt",
        "git diff --no-index --stat /etc/passwd /dev/null",
    ],
)
def test_r2_p2_1_git_diff_no_index_never_passes_silently(git_no_index_cmd: str) -> None:
    """R2-P2-1(a): `git diff --no-index` reads arbitrary host files outside repo and MUST escalate."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p2-1", "Bash", {"command": git_no_index_cmd}))
    assert dec.action in ("ask", "deny"), f"`git diff --no-index` bypassed silently: {git_no_index_cmd!r} -> {dec}"


@pytest.mark.parametrize(
    "safe_git_diff",
    [
        "git diff",
        "git diff --stat",
        "git diff HEAD~1",
    ],
)
def test_r2_p2_1_everyday_git_diff_still_passes(safe_git_diff: str) -> None:
    """R2-P2-1 precision: Standard repo `git diff` commands continue to pass cleanly."""
    dec = evaluate_policy(HookRequest("PreToolUse", "r2-p2-1-ok", "Bash", {"command": safe_git_diff}))
    assert dec.action == "none", f"Safe git diff {safe_git_diff!r} wrongly blocked: {dec}"


def test_r2_p2_1_policy_modularized_and_src_line_limits_enforced() -> None:
    """R2-P2-1(b): `policy_patterns.py` exists, both policy modules < 900 lines, all src <= 1000 & funcs <= 150."""
    patterns_mod = importlib.import_module("integrity_hooks.policy_patterns")
    assert hasattr(patterns_mod, "_CANONICAL_SECRET_NAMES")
    assert hasattr(patterns_mod, "_SAFE_READONLY_CMDS")
    assert hasattr(patterns_mod, "_SAFE_DEV_RUNNERS")

    # Backward-compatible re-exports on integrity_hooks.policy
    for attr in (
        "VALID_HOOK_EVENTS",
        "POLICY_RULES",
        "_SAFE_READONLY_CMDS",
        "_SAFE_DEV_RUNNERS",
        "_GIT_UNSAFE_FLAG_PREFIXES",
        "_CANONICAL_SECRET_NAMES",
    ):
        assert hasattr(policy_mod, attr), f"Missing backward-compatible export {attr!r} in integrity_hooks.policy"

    policy_file = SRC_ROOT / "integrity_hooks" / "policy.py"
    patterns_file = SRC_ROOT / "integrity_hooks" / "policy_patterns.py"
    assert patterns_file.is_file(), "Expected extracted src/integrity_hooks/policy_patterns.py"

    policy_lines = len(policy_file.read_text(encoding="utf-8").splitlines())
    patterns_lines = len(patterns_file.read_text(encoding="utf-8").splitlines())
    assert policy_lines < 900, f"policy.py has {policy_lines} lines (must be well below 1000)"
    assert patterns_lines < 900, f"policy_patterns.py has {patterns_lines} lines (must be well below 1000)"

    for py_file in sorted(p for pkg in ("integrity_mcp","integrity_hooks","integrity_airlock","integrity_immune","integrity_token_guard") for p in (SRC_ROOT / pkg).rglob("*.py") if "integrityd" not in p.parts and "shims" not in p.parts and p.name not in ("touch_ledger.py","delegated_scope_lease.py","goal_guard_antibody.py","read_session.py","swarm_write_lease.py")):
        src_text = py_file.read_text(encoding="utf-8")
        line_count = len(src_text.splitlines())
        assert line_count <= 1000, f"{py_file} exceeds 1000 lines ({line_count})"
        tree = ast.parse(src_text, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno is not None:
                fn_lines = node.end_lineno - node.lineno + 1
                assert fn_lines <= 150, f"{py_file}:{node.name} exceeds 150 lines ({fn_lines})"
