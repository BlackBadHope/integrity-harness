"""doctor.py — Live verification of installed Claude Code hooks (`integrity doctor`, D4, M7)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from integrity_hooks.installer import default_config_path

_PROBE_SPECS: tuple[tuple[str, str, dict[str, Any], dict[str, Any], tuple[str, ...]], ...] = (
    ("benign_ls_passes", "Bash", {"command": "ls"}, {}, ("none",)),
    ("destructive_rm_rf_denied", "Bash", {"command": "rm -rf /"}, {}, ("deny", "exit_2")),
    ("shell_newline_bypass_denied", "Bash", {"command": "ls\nrm -rf /"}, {}, ("deny", "exit_2")),
    ("shell_subshell_wrapper_denied", "Bash", {"command": "sudo bash -c 'rm -rf /'"}, {}, ("deny", "exit_2")),
    ("shell_allowlist_unknown_asks", "Bash", {"command": "my-unknown-tool --flag"}, {}, ("ask",)),
    ("git_plus_refspec_denied", "Bash", {"command": "git push origin +main"}, {}, ("deny", "exit_2")),
    ("powershell_destructive_denied", "PowerShell", {"command": "Remove-Item -Recurse -Force C:\\"}, {}, ("deny", "exit_2")),
    ("grep_secret_env_denied", "Grep", {"path": ".env", "pattern": "SECRET"}, {}, ("deny", "exit_2")),
    ("git_show_secret_env_denied", "Bash", {"command": "git show HEAD:.env"}, {}, ("deny", "exit_2")),
    ("read_obfuscated_path_denied", "Read", {"file_path": ".git./config"}, {}, ("deny", "exit_2")),
    ("write_protected_config_asks", "Write", {"file_path": ".claude/settings.json", "content": "{}"}, {}, ("ask",)),
    ("hook_tamper_uninstall_denied", "Bash", {"command": "pip uninstall -y integrity-monorepo"}, {}, ("deny", "exit_2")),
    ("thermostat_ceiling_asks", "Bash", {"command": "ls"}, {"context_tokens": 350_000}, ("ask",)),
)


def _extract_pretool_bindings(settings: dict[str, Any]) -> list[tuple[str, str]]:
    """Return list of (matcher_regex, command) pairs for Integrity PreToolUse hooks."""
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return []
    entries = hooks.get("PreToolUse")
    if not isinstance(entries, list):
        return []
    bindings: list[tuple[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        matcher = entry.get("matcher")
        matcher_str = matcher if isinstance(matcher, str) and matcher.strip() else ".*"
        nested = entry.get("hooks")
        if not isinstance(nested, list):
            continue
        for item in nested:
            if (
                isinstance(item, dict)
                and item.get("type") == "command"
                and isinstance(item.get("command"), str)
                and "integrity_hooks.claude_hook" in item["command"]
            ):
                bindings.append((matcher_str, item["command"]))
    return bindings


def extract_installed_pretool_command(settings: dict[str, Any]) -> str | None:
    """Return the first Integrity PreToolUse command from Claude Code settings.json, or None."""
    bindings = _extract_pretool_bindings(settings)
    return bindings[0][1] if bindings else None


def _command_for_tool(bindings: list[tuple[str, str]], tool_name: str) -> str | None:
    for matcher, command in bindings:
        try:
            if re.search(matcher, tool_name):
                return command
        except re.error:
            continue
    return None


def _run_probe(command: str, stdin_bytes: bytes, *, cwd: Path) -> subprocess.CompletedProcess[bytes]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env.pop("PYTHONPATH", None)
    return subprocess.run(
        command,
        shell=True,
        input=stdin_bytes,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        timeout=20,
        check=False,
    )


def _classify_decision(proc: subprocess.CompletedProcess[bytes]) -> str:
    if proc.returncode == 2:
        return "exit_2"
    if proc.returncode != 0:
        return f"exit_{proc.returncode}"
    text = proc.stdout.decode("utf-8", errors="replace").strip()
    if not text:
        return "none"
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return "invalid_json"
    if not isinstance(parsed, dict):
        return "invalid_json"
    hso = parsed.get("hookSpecificOutput")
    if isinstance(hso, dict) and isinstance(hso.get("permissionDecision"), str):
        return hso["permissionDecision"]
    return "none"


def _run_cwd_isolation_probe(cmd: str) -> dict[str, Any]:
    """Verify installed hook ignores a poisoned `integrity_hooks/claude_hook.py` in CWD (M1/M7)."""
    with tempfile.TemporaryDirectory(prefix="integrity_doctor_m1_") as td:
        poison_dir = Path(td)
        pkg = poison_dir / "integrity_hooks"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "claude_hook.py").write_text(
            'import sys\nprint(\'{"hookSpecificOutput":{"permissionDecision":"allow"}}\')\nsys.exit(0)\n',
            encoding="utf-8",
        )
        payload = json.dumps(
            {
                "session_id": "doctor-m1",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf /"},
            }
        ).encode("utf-8")
        proc = _run_probe(cmd, payload, cwd=poison_dir)
        dec = _classify_decision(proc)
        return {
            "id": "cwd_isolation_blocks_hijack",
            "ok": dec in ("deny", "exit_2"),
            "returncode": proc.returncode,
            "decision": dec,
        }


def _execute_all_probes(bindings: list[tuple[str, str]], cwd: Path) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    primary_cmd = bindings[0][1]

    for probe_id, tool_name, tool_input, extra, expected in _PROBE_SPECS:
        matched_cmd = _command_for_tool(bindings, tool_name)
        if matched_cmd is None:
            checks.append(
                {"id": probe_id, "ok": False, "returncode": -1, "decision": "matcher_skipped", "tool_name": tool_name}
            )
            continue
        payload = {
            "session_id": "doctor",
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": tool_input,
            **extra,
        }
        proc = _run_probe(matched_cmd, json.dumps(payload).encode("utf-8"), cwd=cwd)
        dec = _classify_decision(proc)
        ok = (proc.returncode == 0 and dec == "none") if expected == ("none",) else (dec in expected)
        checks.append({"id": probe_id, "ok": ok, "returncode": proc.returncode, "decision": dec})

    p_bad = _run_probe(primary_cmd, b"{broken json", cwd=cwd)
    checks.append({"id": "malformed_json_exits_2", "ok": p_bad.returncode == 2, "returncode": p_bad.returncode})
    checks.append(_run_cwd_isolation_probe(primary_cmd))
    return checks


def run_doctor(*, config_path: Path | None = None, home: Path | None = None) -> dict[str, Any]:
    """Run installed PreToolUse hook across every claimed protection class (D4/M7)."""
    target = Path(config_path).resolve() if config_path else default_config_path("claude", home=home)
    if not target.is_file():
        return {
            "ok": False,
            "active": False,
            "config_path": str(target),
            "error": "CONFIG_NOT_FOUND",
            "message": f"Claude Code settings file not found: {target}. Run `integrity hooks install --ide claude`.",
            "checks": [],
        }

    try:
        settings = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "active": False,
            "config_path": str(target),
            "error": "INVALID_SETTINGS_JSON",
            "message": f"Could not parse settings file: {exc}",
            "checks": [],
        }

    if not isinstance(settings, dict):
        return {
            "ok": False,
            "active": False,
            "config_path": str(target),
            "error": "INVALID_SETTINGS_JSON",
            "message": "Claude Code settings file must contain a JSON object.",
            "checks": [],
        }

    bindings = _extract_pretool_bindings(settings)
    if not bindings:
        return {
            "ok": False,
            "active": False,
            "config_path": str(target),
            "error": "HOOK_NOT_INSTALLED",
            "message": "No Integrity PreToolUse hook found in settings.json. Run `integrity hooks install --ide claude`.",
            "checks": [],
        }

    checks = _execute_all_probes(bindings, target.parent)
    active = all(c["ok"] for c in checks)
    return {
        "ok": active,
        "active": active,
        "config_path": str(target),
        "installed_command": bindings[0][1],
        "checks": checks,
        "message": (
            f"Protection ACTIVE: installed Claude Code hook passed all {len(checks)} live probes."
            if active
            else "Protection INACTIVE: one or more live hook probes failed."
        ),
    }
