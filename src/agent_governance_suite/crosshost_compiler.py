"""Cross-host governance contract compiler, anti-drift verifier, and preimage deployer.

Compiles a single common governance contract + per-host capability profiles
(Windows PowerShell 7 ``pwsh 7`` and POSIX Linux/macOS) into deterministic,
SHA-256 pinned artifacts with strict OS-boundary checks and atomic rollback.

Stdlib-only. Zero network calls.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_EVENTS: dict[str, tuple[str, int]] = {
    "SessionStart": ("Governance capability and snapshot admission", 45),
    "UserPromptSubmit": ("Governance prompt admission", 45),
    "PreToolUse": ("Governance mutation gate", 10),
    "PostToolUse": ("Governance outcome witness", 60),
    "Stop": ("Governance turn closure check", 60),
}

SUPPORTED_OS_FAMILIES = frozenset({"windows-pwsh7", "linux-posix", "macos-posix"})
PLACEHOLDER_RE = re.compile(r"\{\{([a-z][a-z0-9_]*)\}\}")
UNSAFE_PATH_CHARS = frozenset("&|<>^()%!\r\n\x00")
WINDOWS_DRIVE_RE = re.compile(r"(?i)(^|[\s\"'=])[a-z]:\\")

DEFAULT_AGENTS_TEMPLATE = """# Agent Operating Contract — {{host_label}}

## Host & Capability Boundary

- Active host id: `{{host_id}}`
- OS family: `{{os_family}}`
- Shell runtime: `{{shell_runtime}}`
- Project root: `{{project_root}}`
- Governance hook profile: `{{hook_profile}}`

## Critical Rules

{{critical_rules}}

## Managed Source Policy

Generated deterministically by `crosshost_compiler`. Do not edit deployed
outputs directly; update the common contract or host profile, recompile,
verify SHA-256 manifest parity, and deploy with preimage & rollback checks.
"""

PWSH7_SESSION_CHECK_TEMPLATE = """#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
Write-Host "== Cross-Host Governance Check ({{host_id}} / pwsh 7) =="
if ($PSVersionTable.PSVersion.Major -lt 7) {
    throw "PowerShell 7+ (pwsh) is required on {{host_id}}; Windows PowerShell 5.1 is unsupported."
}
$root = '{{project_root}}'
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    throw "Project root missing: $root"
}
[ordered]@{
    ok = $true
    host_id = '{{host_id}}'
    os_family = '{{os_family}}'
    pwsh_version = $PSVersionTable.PSVersion.ToString()
    project_root = $root
} | ConvertTo-Json -Compress
"""

POSIX_SESSION_CHECK_TEMPLATE = """#!/bin/sh
set -eu
ROOT='{{project_root}}'
if [ ! -d "$ROOT" ]; then
  echo "Project root missing: $ROOT" >&2
  exit 2
fi
printf '{"ok":true,"host_id":"%s","os_family":"%s","project_root":"%s"}\n' '{{host_id}}' '{{os_family}}' "$ROOT"
"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def substitute_template(template: str, values: dict[str, str]) -> str:
    required = set(PLACEHOLDER_RE.findall(template))
    missing = sorted(required - values.keys())
    if missing:
        raise ValueError("missing template values: " + ", ".join(missing))
    rendered = PLACEHOLDER_RE.sub(lambda match: values[match.group(1)], template)
    if PLACEHOLDER_RE.search(rendered):
        raise ValueError("unresolved template placeholder")
    return rendered


def validate_profile(profile: dict[str, Any]) -> dict[str, Any]:
    """Validate a host profile against OS-boundary and path-safety invariants."""
    required_keys = {"host_id", "host_label", "os_family", "project_root", "hook_script", "critical_rules"}
    missing = sorted(required_keys - set(profile.keys()))
    if missing:
        raise ValueError(f"profile missing required keys: {', '.join(missing)}")
    host_id = str(profile["host_id"]).strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,48}", host_id):
        raise ValueError(f"invalid host_id: {host_id!r}")
    os_family = str(profile["os_family"]).strip()
    if os_family not in SUPPORTED_OS_FAMILIES:
        raise ValueError(f"unsupported os_family: {os_family!r}")
    project_root = str(profile["project_root"]).strip()
    hook_script = str(profile["hook_script"]).strip()
    for field_name, path_val in (("project_root", project_root), ("hook_script", hook_script)):
        if not path_val or any(ch in UNSAFE_PATH_CHARS for ch in path_val):
            raise ValueError(f"{host_id}: unsafe {field_name}")
        if ".." in re.split(r"[/\\]", path_val):
            raise ValueError(f"{host_id}: parent traversal in {field_name}")
        if os_family == "windows-pwsh7":
            if not re.match(r"^[A-Za-z]:\\", path_val) and not path_val.startswith("$env:"):
                raise ValueError(f"{host_id}: Windows pwsh7 profile requires Windows path for {field_name}")
        else:
            if WINDOWS_DRIVE_RE.search(path_val) or "\\" in path_val:
                raise ValueError(f"{host_id}: POSIX profile cannot contain Windows paths in {field_name}")
            if not path_val.startswith(("/", "$HOME/")):
                raise ValueError(f"{host_id}: POSIX profile requires absolute or $HOME path for {field_name}")
    rules = profile["critical_rules"]
    if not isinstance(rules, list) or not all(isinstance(item, str) and item.strip() for item in rules):
        raise ValueError(f"{host_id}: critical_rules must be a non-empty list of strings")
    return profile


def render_hooks_document(profile: dict[str, Any], events: dict[str, tuple[str, int]] | None = None) -> dict[str, Any]:
    """Render managed hooks.json ensuring exactly one governance producer per event."""
    validate_profile(profile)
    event_map = events or DEFAULT_EVENTS
    host_id = str(profile["host_id"])
    os_family = str(profile["os_family"])
    hook_script = str(profile["hook_script"])
    hooks: dict[str, list[dict[str, Any]]] = {}

    for event_name, (message, timeout) in event_map.items():
        if os_family == "windows-pwsh7":
            hook_entry: dict[str, Any] = {
                "type": "command",
                "command": f"/bin/sh -c 'echo Governance hook for {host_id} is Windows pwsh 7 only >&2; exit 2'",
                "commandWindows": (
                    "$pwsh=(Get-Command pwsh.exe -CommandType Application -ErrorAction Stop | "
                    "Select-Object -First 1).Source; & $pwsh -NoLogo -NoProfile -NonInteractive "
                    f"-File \"{hook_script}\" -Event {event_name}"
                ),
                "timeout": int(timeout),
                "statusMessage": str(message),
            }
        else:
            hook_entry = {
                "type": "command",
                "command": f'/bin/sh "{hook_script}" {event_name}',
                "timeout": int(timeout),
                "statusMessage": str(message),
            }
        hooks[event_name] = [{"hooks": [hook_entry]}]

    return {
        "schema": "agent-governance.hooks.v1",
        "host_id": host_id,
        "os_family": os_family,
        "description": f"Managed governance hooks for {host_id}: exactly one registration per lifecycle event.",
        "hooks": hooks,
    }


def validate_hooks_document(
    doc: dict[str, Any],
    expected_os_family: str,
    events: dict[str, tuple[str, int]] | None = None,
) -> None:
    """Fail-closed validation of compiled hooks.json."""
    event_map = events or DEFAULT_EVENTS
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        raise ValueError("hooks document missing hooks object")
    if set(hooks.keys()) != set(event_map.keys()):
        raise ValueError("hooks event set mismatch")
    for event_name in event_map:
        groups = hooks[event_name]
        if not isinstance(groups, list) or len(groups) != 1:
            count = len(groups) if isinstance(groups, list) else "invalid"
            raise ValueError(f"event {event_name}: expected exactly 1 hook group, got {count}")
        items = groups[0].get("hooks") if isinstance(groups[0], dict) else None
        if not isinstance(items, list) or len(items) != 1:
            raise ValueError(f"event {event_name}: expected exactly 1 hook entry")
        entry = items[0]
        if expected_os_family == "windows-pwsh7":
            cmd_win = str(entry.get("commandWindows") or "")
            if "pwsh.exe" not in cmd_win or "-NoProfile" not in cmd_win or f"-Event {event_name}" not in cmd_win:
                raise ValueError(f"event {event_name}: invalid Windows pwsh7 hook command")
        else:
            if "commandWindows" in entry:
                raise ValueError(f"event {event_name}: POSIX host must not define commandWindows")
            cmd_posix = str(entry.get("command") or "")
            if WINDOWS_DRIVE_RE.search(cmd_posix) or not cmd_posix.startswith("/bin/sh "):
                raise ValueError(f"event {event_name}: invalid POSIX hook command")


def compile_contracts(
    profiles: list[dict[str, Any]],
    output_dir: str | os.PathLike[str],
    common_contract_text: str = "",
    agents_template: str | None = None,
    events: dict[str, tuple[str, int]] | None = None,
) -> dict[str, Any]:
    """Compile host profiles into deterministic SHA-256 pinned outputs + manifest.json."""
    out_root = Path(output_dir)
    template = agents_template or DEFAULT_AGENTS_TEMPLATE
    compiled_files: dict[str, bytes] = {}
    seen_hosts: set[str] = set()

    for raw_profile in profiles:
        profile = validate_profile(raw_profile)
        host_id = str(profile["host_id"])
        if host_id in seen_hosts:
            raise ValueError(f"duplicate host_id: {host_id}")
        seen_hosts.add(host_id)
        os_family = str(profile["os_family"])
        shell_runtime = "pwsh >= 7 (PowerShell 5.1 unsupported)" if os_family == "windows-pwsh7" else "/bin/sh (POSIX)"
        values = {
            "host_id": host_id,
            "host_label": str(profile["host_label"]),
            "os_family": os_family,
            "shell_runtime": shell_runtime,
            "project_root": str(profile["project_root"]),
            "hook_profile": str(profile.get("hook_profile") or host_id),
            "critical_rules": "\n".join(f"- {rule.strip()}" for rule in profile["critical_rules"]),
        }
        agents_md = substitute_template(template, values).rstrip() + "\n"
        if common_contract_text.strip():
            agents_md = agents_md + "\n" + common_contract_text.replace("\r\n", "\n").strip() + "\n"
        hooks_doc = render_hooks_document(profile, events=events)
        validate_hooks_document(hooks_doc, os_family, events=events)
        hooks_json = json.dumps(hooks_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"

        compiled_files[f"{host_id}/AGENTS.md"] = agents_md.encode("utf-8")
        compiled_files[f"{host_id}/hooks.json"] = hooks_json.encode("utf-8")
        if os_family == "windows-pwsh7":
            session_script = substitute_template(PWSH7_SESSION_CHECK_TEMPLATE, values)
            compiled_files[f"{host_id}/session-check.ps1"] = session_script.encode("utf-8")
        else:
            session_script = substitute_template(POSIX_SESSION_CHECK_TEMPLATE, values)
            compiled_files[f"{host_id}/session-check.sh"] = session_script.encode("utf-8")

    manifest_entries: dict[str, dict[str, Any]] = {}
    for rel_path in sorted(compiled_files):
        payload = compiled_files[rel_path]
        atomic_write(out_root / rel_path, payload)
        manifest_entries[rel_path] = {
            "sha256": sha256_bytes(payload),
            "bytes": len(payload),
        }

    manifest = {
        "schema": "agent-governance.manifest.v1",
        "hosts": sorted(seen_hosts),
        "files": manifest_entries,
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write(out_root / "manifest.json", manifest_bytes)
    return manifest


def verify_manifest(output_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """Verify every compiled artifact matches manifest.json with zero drift."""
    out_root = Path(output_dir)
    manifest_path = out_root / "manifest.json"
    if not manifest_path.is_file():
        return {"ok": False, "drifts": ["manifest.json missing"]}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "agent-governance.manifest.v1":
        return {"ok": False, "drifts": ["invalid manifest schema"]}
    drifts: list[str] = []
    files = manifest.get("files") or {}
    for rel_path, meta in sorted(files.items()):
        target = out_root / rel_path
        if target.is_symlink():
            drifts.append(f"{rel_path}: symlink denied")
            continue
        if not target.is_file():
            drifts.append(f"{rel_path}: missing")
            continue
        observed = sha256_file(target)
        if observed != meta.get("sha256"):
            drifts.append(f"{rel_path}: sha256 drift (expected {meta.get('sha256')}, got {observed})")
    return {"ok": not drifts, "checked": len(files), "drifts": drifts}


def plan_deploy(
    compiled_dir: str | os.PathLike[str],
    target_map: dict[str, str | os.PathLike[str]],
    preimage_baseline: dict[str, str],
) -> dict[str, Any]:
    """Verify exact preimage SHA-256 hashes before touching any target file."""
    compiled_root = Path(compiled_dir)
    records: list[dict[str, Any]] = []
    for rel_name, dest_raw in sorted(target_map.items()):
        source = compiled_root / rel_name
        dest = Path(dest_raw)
        if not source.is_file():
            raise FileNotFoundError(f"compiled artifact missing: {source}")
        if dest.is_symlink():
            raise RuntimeError(f"refusing symlink target: {dest}")
        expected_preimage = preimage_baseline.get(rel_name)
        observed_preimage = sha256_file(dest) if dest.is_file() else "ABSENT"
        matches = observed_preimage == expected_preimage
        candidate_bytes = source.read_bytes()
        records.append(
            {
                "artifact": rel_name,
                "target": str(dest),
                "expected_preimage": expected_preimage,
                "observed_preimage": observed_preimage,
                "preimage_matches": matches,
                "candidate_sha256": sha256_bytes(candidate_bytes),
                "candidate_bytes": len(candidate_bytes),
            }
        )
    return {"ok": all(item["preimage_matches"] for item in records), "files": records}


def deploy_with_rollback(
    compiled_dir: str | os.PathLike[str],
    target_map: dict[str, str | os.PathLike[str]],
    preimage_baseline: dict[str, str],
    rollback_dir: str | os.PathLike[str],
    deployment_id: str,
) -> dict[str, Any]:
    """Atomically deploy verified artifacts with preimage backups and automatic rollback."""
    plan = plan_deploy(compiled_dir, target_map, preimage_baseline)
    if not plan["ok"]:
        raise RuntimeError("preimage mismatch; refusing deployment")
    compiled_root = Path(compiled_dir)
    rb_root = Path(rollback_dir) / deployment_id
    rb_root.mkdir(parents=True, exist_ok=False)

    changed: list[tuple[Path, Path | None]] = []
    receipt_files: list[dict[str, Any]] = []
    try:
        for rel_name, dest_raw in sorted(target_map.items()):
            source = compiled_root / rel_name
            dest = Path(dest_raw)
            backup_path: Path | None = None
            before_sha = "ABSENT"
            if dest.is_file():
                before_sha = sha256_file(dest)
                backup_path = rb_root / rel_name.replace("/", "__")
                backup_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dest, backup_path)
                if sha256_file(backup_path) != before_sha:
                    raise RuntimeError(f"rollback backup verification failed for {dest}")
            payload = source.read_bytes()
            atomic_write(dest, payload)
            changed.append((dest, backup_path))
            after_sha = sha256_file(dest)
            expected_sha = sha256_bytes(payload)
            if after_sha != expected_sha:
                raise RuntimeError(f"post-deploy digest mismatch for {dest}")
            receipt_files.append(
                {
                    "artifact": rel_name,
                    "target": str(dest),
                    "before_sha256": before_sha,
                    "after_sha256": after_sha,
                    "backup": str(backup_path) if backup_path else None,
                }
            )
    except Exception:
        for dest, backup_path in reversed(changed):
            if backup_path is not None and backup_path.is_file():
                atomic_write(dest, backup_path.read_bytes())
            else:
                dest.unlink(missing_ok=True)
        raise

    receipt = {
        "schema": "agent-governance.deploy-receipt.v1",
        "ok": True,
        "deployment_id": deployment_id,
        "rollback_dir": str(rb_root),
        "files": receipt_files,
    }
    atomic_write(rb_root / "receipt.json", (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return receipt
