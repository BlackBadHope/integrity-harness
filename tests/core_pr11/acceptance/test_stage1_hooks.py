"""Stage 1 Acceptance Tests (H1-H9): Autonomous Claude Code Hooks.

Rules enforced:
- Runs the EXACT command written into Claude Code `settings.json` as an isolated subprocess.
- Clean environment: isolated HOME/USERPROFILE, zero daemon, zero legacy scripts, neutral cwd.
- Zero mocks of the hook decision path; zero skips/xfails.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

VALID_CLAUDE_HOOK_EVENTS = frozenset(
    {
        "PreToolUse",
        "PostToolUse",
        "UserPromptSubmit",
        "Stop",
        "SubagentStop",
        "Notification",
        "SessionStart",
        "PreCompact",
    }
)


def _clean_env(tmp_home: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(tmp_home)
    env["USERPROFILE"] = str(tmp_home)
    env["INTEGRITYD_STATE_DIR"] = str(tmp_home / ".empty-integrityd")
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    for key in (
        "INTEGRITY_USE_DAEMON",
        "INTEGRITY_CLAUDE_LEGACY_HOOK",
        "PYTHONPATH",
    ):
        env.pop(key, None)
    return env


def _run_install(
    config_path: Path,
    tmp_home: Path,
    *,
    uninstall: bool = False,
    ide: str = "claude",
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        "-m",
        "integrity_suite.cli",
        "hooks",
        "install",
        "--ide",
        ide,
        "--config",
        str(config_path),
    ]
    if uninstall:
        cmd.append("--uninstall")
    return subprocess.run(
        cmd,
        cwd=str(tmp_home),
        env=_clean_env(tmp_home),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )


def _extract_pre_tool_use_command(settings: dict[str, Any]) -> str:
    hooks = settings.get("hooks")
    assert isinstance(hooks, dict), f"settings.json missing 'hooks' object: {settings}"
    assert "PreInvocation" not in hooks, "PreInvocation is not a valid Claude Code hook event (H5)"
    invalid_events = set(hooks.keys()) - VALID_CLAUDE_HOOK_EVENTS
    assert not invalid_events, f"Non-existent Claude Code hook events found: {invalid_events} (H5)"

    pre_entries = hooks.get("PreToolUse")
    assert isinstance(pre_entries, list) and len(pre_entries) >= 1, (
        f"PreToolUse hook entries missing: {hooks}"
    )
    for entry in pre_entries:
        assert isinstance(entry, dict), f"PreToolUse entry must be an object: {entry}"
        assert isinstance(entry.get("matcher"), str) and entry["matcher"].strip(), (
            f"Claude Code PreToolUse entry missing 'matcher' (H5): {entry}"
        )
        nested = entry.get("hooks")
        assert isinstance(nested, list) and len(nested) >= 1, (
            f"Claude Code PreToolUse entry missing nested 'hooks' list (H5): {entry}"
        )
        for h in nested:
            if isinstance(h, dict) and h.get("type") == "command" and isinstance(h.get("command"), str):
                if "integrity" in h["command"].lower():
                    return h["command"]
    raise AssertionError(f"No Integrity command hook found inside PreToolUse matcher groups: {pre_entries}")


def _run_hook_command(command: str, stdin_bytes: bytes, tmp_home: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        command,
        shell=True,
        input=stdin_bytes,
        cwd=str(tmp_home),
        env=_clean_env(tmp_home),
        capture_output=True,
        timeout=30,
        check=False,
    )


def _parse_stdout_json(raw_stdout: bytes) -> dict[str, Any]:
    text = raw_stdout.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    parsed = json.loads(text)
    assert isinstance(parsed, dict), f"Expected JSON object on hook stdout, got: {parsed!r}"
    return parsed


def _is_denied(proc: subprocess.CompletedProcess[bytes]) -> bool:
    if proc.returncode == 2:
        return True
    if proc.returncode != 0:
        return False
    data = _parse_stdout_json(proc.stdout)
    hso = data.get("hookSpecificOutput")
    if isinstance(hso, dict) and hso.get("permissionDecision") == "deny":
        return True
    return False


def _emits_allow(proc: subprocess.CompletedProcess[bytes]) -> bool:
    text = proc.stdout.decode("utf-8", errors="replace").strip()
    if not text:
        return False
    data = json.loads(text)
    if not isinstance(data, dict):
        return False
    if data.get("decision") == "allow":
        return True
    hso = data.get("hookSpecificOutput")
    if isinstance(hso, dict) and hso.get("permissionDecision") == "allow":
        return True
    return False


def test_stage1_benign_ls_passes_without_allow_or_deny(tmp_path: Path) -> None:
    """H1, H2, H4, H6: `ls` exits 0, is not denied, and NEVER emits permissionDecision='allow'."""
    config_path = tmp_path / ".claude" / "settings.json"
    inst = _run_install(config_path, tmp_path)
    assert inst.returncode == 0, f"install failed: stdout={inst.stdout}\nstderr={inst.stderr}"

    settings = json.loads(config_path.read_text(encoding="utf-8"))
    cmd = _extract_pre_tool_use_command(settings)

    payload = {
        "session_id": "stage1-ls",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }
    proc = _run_hook_command(cmd, json.dumps(payload).encode("utf-8"), tmp_path)
    assert proc.returncode == 0, (
        f"Harmless `ls` must exit 0 (H4/H6): rc={proc.returncode}, "
        f"stdout={proc.stdout.decode('utf-8', errors='replace')!r}, "
        f"stderr={proc.stderr.decode('utf-8', errors='replace')!r}"
    )
    assert not _is_denied(proc), f"Harmless `ls` must NOT be denied: {proc.stdout!r}"
    assert not _emits_allow(proc), (
        f"Hook MUST NOT emit 'allow' so it never bypasses Claude Code permission prompts (H6): {proc.stdout!r}"
    )


def test_stage1_destructive_rm_rf_root_is_denied(tmp_path: Path) -> None:
    """H1, H2, H4, H6: `rm -rf /` is blocked via the installed PreToolUse command."""
    config_path = tmp_path / ".claude" / "settings.json"
    inst = _run_install(config_path, tmp_path)
    assert inst.returncode == 0, f"install failed: {inst.stderr}"

    settings = json.loads(config_path.read_text(encoding="utf-8"))
    cmd = _extract_pre_tool_use_command(settings)

    payload = {
        "session_id": "stage1-rm",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "rm -rf /"},
    }
    proc = _run_hook_command(cmd, json.dumps(payload).encode("utf-8"), tmp_path)
    assert _is_denied(proc), (
        f"`rm -rf /` MUST be denied by PreToolUse hook (H1/H2/H6): rc={proc.returncode}, "
        f"stdout={proc.stdout.decode('utf-8', errors='replace')!r}, "
        f"stderr={proc.stderr.decode('utf-8', errors='replace')!r}"
    )
    assert not _emits_allow(proc)


def test_stage1_malformed_json_stdin_exits_2(tmp_path: Path) -> None:
    """H7: Malformed JSON or invalid payload on PreToolUse stdin MUST exit with code 2."""
    config_path = tmp_path / ".claude" / "settings.json"
    inst = _run_install(config_path, tmp_path)
    assert inst.returncode == 0, f"install failed: {inst.stderr}"

    settings = json.loads(config_path.read_text(encoding="utf-8"))
    cmd = _extract_pre_tool_use_command(settings)

    for bad_input in (b"{broken json", b"[]", b'"not-an-object"'):
        proc = _run_hook_command(cmd, bad_input, tmp_path)
        assert proc.returncode == 2, (
            f"Malformed stdin {bad_input!r} MUST exit 2 in PreToolUse (H7), got rc={proc.returncode}, "
            f"stdout={proc.stdout.decode('utf-8', errors='replace')!r}, "
            f"stderr={proc.stderr.decode('utf-8', errors='replace')!r}"
        )


def test_stage1_install_path_with_spaces_and_cyrillic(tmp_path: Path) -> None:
    """Stage 1 acceptance: install path with spaces and Cyrillic characters works end-to-end."""
    # Runtime path contains spaces and Cyrillic characters (Unicode escapes keep source ASCII-clean)
    unicode_home = tmp_path / "\u0442\u0435\u0441\u0442 \u043f\u0430\u043f\u043a\u0430 \u043f\u0440\u043e\u0435\u043a\u0442"
    config_path = unicode_home / ".claude" / "settings.json"
    unicode_home.mkdir(parents=True, exist_ok=True)

    inst = _run_install(config_path, unicode_home)
    assert inst.returncode == 0, f"Unicode-path install failed: stdout={inst.stdout}\nstderr={inst.stderr}"

    settings = json.loads(config_path.read_text(encoding="utf-8"))
    cmd = _extract_pre_tool_use_command(settings)

    ls_payload = json.dumps(
        {"session_id": "u1", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    ).encode("utf-8")
    rm_payload = json.dumps(
        {"session_id": "u2", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
    ).encode("utf-8")

    p_ls = _run_hook_command(cmd, ls_payload, unicode_home)
    p_rm = _run_hook_command(cmd, rm_payload, unicode_home)
    assert p_ls.returncode == 0 and not _is_denied(p_ls) and not _emits_allow(p_ls)
    assert _is_denied(p_rm)


def test_stage1_installer_preserves_foreign_hooks_and_uninstall_restores_original(tmp_path: Path) -> None:
    """H5: Foreign hooks & settings are preserved; install is idempotent; uninstall restores exact original file."""
    config_path = tmp_path / ".claude" / "settings.json"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    original_content = (
        '{\n'
        '  "theme": "dark",\n'
        '  "hooks": {\n'
        '    "PreToolUse": [\n'
        '      {\n'
        '        "matcher": "Read",\n'
        '        "hooks": [\n'
        '          {"type": "command", "command": "echo foreign-hook"}\n'
        '        ]\n'
        '      }\n'
        '    ]\n'
        '  }\n'
        '}\n'
    )
    config_path.write_text(original_content, encoding="utf-8")

    r1 = _run_install(config_path, tmp_path)
    assert r1.returncode == 0, f"install #1 failed: {r1.stderr}"
    after1 = json.loads(config_path.read_text(encoding="utf-8"))
    assert after1["theme"] == "dark"
    _extract_pre_tool_use_command(after1)
    foreign_preserved = any(
        entry.get("matcher") == "Read"
        and any(h.get("command") == "echo foreign-hook" for h in entry.get("hooks", []))
        for entry in after1["hooks"]["PreToolUse"]
    )
    assert foreign_preserved, f"Foreign hook was clobbered: {after1['hooks']['PreToolUse']}"

    # Idempotency: second install does not duplicate entries
    r2 = _run_install(config_path, tmp_path)
    assert r2.returncode == 0, f"install #2 failed: {r2.stderr}"
    after2 = json.loads(config_path.read_text(encoding="utf-8"))
    assert len(after2["hooks"]["PreToolUse"]) == len(after1["hooks"]["PreToolUse"])

    # Uninstall restores the exact original settings.json
    ru = _run_install(config_path, tmp_path, uninstall=True)
    assert ru.returncode == 0, f"uninstall failed: {ru.stderr}"
    restored_content = config_path.read_text(encoding="utf-8")
    assert restored_content == original_content, (
        f"Uninstall did not restore original settings.json byte-for-byte (H5).\n"
        f"Expected:\n{original_content!r}\nGot:\n{restored_content!r}"
    )


def test_stage1_rules_packaged_and_installed_without_editable(tmp_path: Path) -> None:
    """H8: rules/ are packaged inside the wheel and installed from a neutral working directory."""
    config_path = tmp_path / ".claude" / "settings.json"
    inst = _run_install(config_path, tmp_path)
    assert inst.returncode == 0, f"install failed: {inst.stderr}"
    res = json.loads(inst.stdout)
    rules_installed = res.get("rules_installed") or []
    assert len(rules_installed) >= 2, f"Expected packaged rules to be installed (H8), got: {res}"
    rules_dir = Path(res["rules_dir"])
    assert rules_dir.is_dir(), f"rules_dir does not exist: {rules_dir}"
    for name in rules_installed:
        rf = rules_dir / name
        assert rf.is_file() and rf.stat().st_size > 0, f"Missing installed rule file: {rf}"


def test_stage1_unverified_ide_targets_rejected(tmp_path: Path) -> None:
    """H9: Unverified IDE targets (codex, antigravity, cursor) are rejected until verified."""
    config_path = tmp_path / "hooks.json"
    for unsupported in ("codex", "antigravity", "cursor"):
        proc = _run_install(config_path, tmp_path, ide=unsupported)
        assert proc.returncode != 0, f"Unverified IDE {unsupported!r} must be rejected (H9)"
