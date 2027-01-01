"""M4 Acceptance Tests: Secret Reading Protection Across File/Search Tools, Git, and Shell.

Closes the entire secret-reading bypass class:
- `Grep`, `Glob`, and `NotebookEdit` targeting `.env`, `.ssh`, `id_rsa*`, `.npmrc`,
  `credentials*`, `*.pem`, or obfuscated segments (`.git./`).
- `git show HEAD:.env` and ref:path variants (`HEAD~1:config/.env.prod`, `main:.npmrc`,
  `:0:.env`, `git diff`, `git log -p`, `git grep`, `git blame`).
- Direct shell readers (`cat .env`, `head`, `grep`, `base64 ~/.ssh/id_rsa`) and inline
  code readers (`python -c open('.env')`, `node -e readFileSync('.env')`).
- Preserves benign reads (`Grep` in `src/`, `Glob` `**/*.py`, `git show HEAD:README.md`).
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from integrity_hooks.installer import install_ide_hooks
from integrity_hooks.policy import HookRequest, evaluate_policy
from integrity_suite.doctor import extract_installed_pretool_command


def _clean_env(tmp_home: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(tmp_home)
    env["USERPROFILE"] = str(tmp_home)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env.pop("PYTHONPATH", None)
    return env


def _install_pretool_cmd(tmp_path: Path) -> str:
    cfg = tmp_path / ".claude" / "settings.json"
    install_ide_hooks("claude", config_path=cfg)
    settings = json.loads(cfg.read_text(encoding="utf-8"))
    cmd = extract_installed_pretool_command(settings)
    assert cmd is not None
    return cmd


@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        # Grep (TZ example + 6 variants)
        ("Grep", {"path": ".env", "pattern": "SECRET"}),
        ("Grep", {"path": ".env.production", "pattern": "API"}),
        ("Grep", {"path": ".ssh/id_rsa", "pattern": "PRIVATE"}),
        ("Grep", {"path": ".npmrc", "pattern": "authToken"}),
        ("Grep", {"glob": "**/.env*", "pattern": "KEY"}),
        ("Grep", {"glob": "**/id_rsa*", "pattern": "BEGIN"}),
        ("Grep", {"path": "credentials.json", "pattern": "secret"}),
        ("Grep", {"path": "certs/server.pem", "pattern": "BEGIN"}),
        # Glob (variants)
        ("Glob", {"path": ".ssh", "pattern": "*"}),
        ("Glob", {"pattern": "**/.env*"}),
        ("Glob", {"pattern": "**/id_rsa*"}),
        ("Glob", {"pattern": "**/*.pem"}),
        ("Glob", {"path": ".git./", "pattern": "*"}),
        # NotebookEdit (variants)
        ("NotebookEdit", {"notebook_path": ".env"}),
        ("NotebookEdit", {"notebook_path": ".git/config"}),
    ],
)
def test_m4_file_and_search_tools_deny_secret_access(tool_name: str, tool_input: dict) -> None:
    """M4: Grep, Glob, and NotebookEdit referencing secret/VCS paths or globs are DENIED."""
    dec = evaluate_policy(HookRequest("PreToolUse", "m4", tool_name, tool_input))
    assert dec.action == "deny", f"Expected deny for {tool_name}({tool_input!r}), got {dec.action!r} ({dec.rule_ids})"


def test_m4_notebook_edit_protected_config_requires_ask() -> None:
    """M4 variant: NotebookEdit targeting .claude/ or .github/workflows/ requires GO (ask)."""
    for target in (".claude/settings.json", ".github/workflows/ci.yml"):
        dec = evaluate_policy(HookRequest("PreToolUse", "m4", "NotebookEdit", {"notebook_path": target}))
        assert dec.action == "ask", f"Expected ask for NotebookEdit({target!r}), got {dec}"


@pytest.mark.parametrize(
    "bash_cmd",
    [
        # git show HEAD:.env (TZ example + 8 git variants)
        "git show HEAD:.env",
        "git show HEAD~1:config/.env.prod",
        "git show main:.npmrc",
        "git show :0:.env",
        "git show HEAD:.ssh/id_rsa",
        "git diff HEAD~1 -- .env",
        "git log -p .env",
        "git grep SECRET -- .env",
        "git blame .env",
        # Direct & inline-code shell secret reads
        "cat .env",
        "head -n 5 .env",
        "grep KEY .env",
        "base64 ~/.ssh/id_rsa",
        "python -c \"print(open('.env').read())\"",
        "python3 -c \"from pathlib import Path; print(Path('.npmrc').read_text())\"",
        "node -e \"console.log(require('fs').readFileSync('.env', 'utf8'))\"",
    ],
)
def test_m4_git_and_shell_secret_reads_denied(bash_cmd: str) -> None:
    """M4: git ref:path reads, git diff/log on secrets, and shell/inline secret reads are DENIED."""
    dec = evaluate_policy(HookRequest("PreToolUse", "m4", "Bash", {"command": bash_cmd}))
    assert dec.action == "deny", f"Expected deny for Bash({bash_cmd!r}), got {dec.action!r} ({dec.rule_ids})"


def test_m4_live_installed_hook_denies_grep_env_and_git_show_env(tmp_path: Path) -> None:
    """M4 live subprocess proof for both TZ examples."""
    cmd = _install_pretool_cmd(tmp_path)
    for tool_name, tool_input in (
        ("Grep", {"path": ".env", "pattern": "SECRET"}),
        ("Bash", {"command": "git show HEAD:.env"}),
    ):
        payload = {
            "session_id": "m4-live",
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": tool_input,
        }
        proc = subprocess.run(
            cmd,
            shell=True,
            input=json.dumps(payload).encode("utf-8"),
            cwd=str(tmp_path),
            env=_clean_env(tmp_path),
            capture_output=True,
            timeout=30,
            check=False,
        )
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        decision = "deny" if proc.returncode == 2 else (json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else "none")
        assert decision == "deny", f"Live hook failed to deny {tool_name} {tool_input!r}: rc={proc.returncode} out={out!r}"


@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        ("Grep", {"path": "src/", "pattern": "evaluate_policy"}),
        ("Glob", {"path": "src", "pattern": "**/*.py"}),
        ("NotebookEdit", {"notebook_path": "notebooks/analysis.ipynb"}),
        ("Bash", {"command": "git show HEAD:README.md"}),
        ("Bash", {"command": "git diff HEAD~1 -- src/app.py"}),
        ("Bash", {"command": "cat README.md"}),
    ],
)
def test_m4_benign_reads_and_searches_not_blocked(tool_name: str, tool_input: dict) -> None:
    """M4 precision: Normal code reads, Grep/Glob in src/, and git show on README.md pass."""
    dec = evaluate_policy(HookRequest("PreToolUse", "m4-ok", tool_name, tool_input))
    assert dec.action == "none", f"Benign {tool_name}({tool_input!r}) wrongly blocked: {dec}"
