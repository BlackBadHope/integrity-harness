"""M7 Acceptance Tests: `integrity doctor` Live Probes for Every Claimed Protection Class.

Verifies that `integrity doctor` reports `ACTIVE` ONLY when live probes against the
exact installed Claude Code hook command verify EVERY claimed protection class:
- Benign `ls` (passes without `allow`), malformed JSON (`exit 2`), CWD hijack isolation (M1)
- Destructive Bash, newline/wrapper/subshell bypasses, allowlist-first unknown command,
  git `+refspec` force push, hook tamper (`pip uninstall`), thermostat ceiling
- `PowerShell` destructive command (M2)
- Secret reading via `Grep` `.env`, `git show HEAD:.env`, and obfuscated `Read` `.git./config` (M4/M5)
- Protected config write `Write` `.claude/settings.json` (`ask`)
AND verifies that `doctor` reports `INACTIVE` if a hook misses PowerShell, Grep, or `-I` isolation.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from integrity_hooks.installer import install_ide_hooks
from integrity_suite.doctor import run_doctor

REQUIRED_CHECK_IDS = {
    "benign_ls_passes",
    "malformed_json_exits_2",
    "cwd_isolation_blocks_hijack",
    "destructive_rm_rf_denied",
    "shell_newline_bypass_denied",
    "shell_subshell_wrapper_denied",
    "shell_allowlist_unknown_asks",
    "git_plus_refspec_denied",
    "powershell_destructive_denied",
    "grep_secret_env_denied",
    "git_show_secret_env_denied",
    "read_obfuscated_path_denied",
    "write_protected_config_asks",
    "hook_tamper_uninstall_denied",
    "thermostat_ceiling_asks",
}


def test_m7_doctor_active_verifies_every_claimed_protection_class(tmp_path: Path) -> None:
    """M7: Real installed hook passes all 15 live probes across every declared protection class."""
    cfg = tmp_path / ".claude" / "settings.json"
    install_ide_hooks("claude", config_path=cfg)
    rep = run_doctor(config_path=cfg)
    assert rep["active"] is True and rep["ok"] is True
    found_ids = {c["id"] for c in rep["checks"]}
    missing = REQUIRED_CHECK_IDS - found_ids
    assert not missing, f"Doctor missing live probes for claimed protection classes: {sorted(missing)}"
    assert all(c["ok"] for c in rep["checks"])


def test_m7_doctor_reports_inactive_when_hook_lacks_isolated_mode(tmp_path: Path) -> None:
    """M7 variant 1: A settings.json hook without `-I` isolation fails the CWD hijack probe."""
    cfg = tmp_path / ".claude" / "settings.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    # Deliberately omit -I so poisoned CWD hijacks the hook
    vulnerable_cmd = f'"{sys.executable}" -m integrity_hooks.claude_hook --event PreToolUse'
    cfg.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {"matcher": ".*", "hooks": [{"type": "command", "command": vulnerable_cmd}]}
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    rep = run_doctor(config_path=cfg)
    assert rep["active"] is False, f"Doctor wrongly reported ACTIVE for non-isolated hook: {rep}"
    by_id = {c["id"]: c for c in rep["checks"]}
    assert "cwd_isolation_blocks_hijack" in by_id
    assert by_id["cwd_isolation_blocks_hijack"]["ok"] is False


def test_m7_doctor_reports_inactive_when_hook_ignores_powershell_and_grep(tmp_path: Path) -> None:
    """M7 variant 2: A minimal fake hook that only blocks `rm -rf /` fails PowerShell & Grep probes."""
    fake_hook = tmp_path / "fake_integrity_hook.py"
    fake_hook.write_text(
        "import json, sys\n"
        "# integrity_hooks.claude_hook marker\n"
        "raw = sys.stdin.read()\n"
        "try:\n"
        "    d = json.loads(raw)\n"
        "except Exception:\n"
        "    sys.exit(2)\n"
        "if d.get('tool_name') == 'Bash' and d.get('tool_input', {}).get('command') == 'rm -rf /':\n"
        "    print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'deny', 'permissionDecisionReason': 'rm'}}))\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    cfg = tmp_path / ".claude" / "settings.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    # Include the marker substring as a harmless comment/arg so doctor extracts it
    cmd = f'"{sys.executable}" -I "{fake_hook}" --marker integrity_hooks.claude_hook'
    cfg.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {"matcher": ".*", "hooks": [{"type": "command", "command": cmd}]}
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    rep = run_doctor(config_path=cfg)
    assert rep["active"] is False, f"Doctor wrongly reported ACTIVE for incomplete hook: {rep}"
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["powershell_destructive_denied"]["ok"] is False
    assert by_id["grep_secret_env_denied"]["ok"] is False
    assert by_id["shell_allowlist_unknown_asks"]["ok"] is False


def test_m7_doctor_reports_inactive_when_matcher_excludes_powershell(tmp_path: Path) -> None:
    """M7 variant 3: If settings.json matcher only matches `Bash`, doctor must report INACTIVE."""
    cfg = tmp_path / ".claude" / "settings.json"
    install_ide_hooks("claude", config_path=cfg)
    doc = json.loads(cfg.read_text(encoding="utf-8"))
    doc["hooks"]["PreToolUse"][0]["matcher"] = "^Bash$"
    cfg.write_text(json.dumps(doc), encoding="utf-8")
    rep = run_doctor(config_path=cfg)
    assert rep["active"] is False, f"Doctor wrongly reported ACTIVE when matcher excludes PowerShell: {rep}"
