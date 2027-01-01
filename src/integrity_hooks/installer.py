"""Idempotent, Atomic, Reversible Claude Code Hook Installer (H5, H8, H9).

Writes official Claude Code `settings.json` hook entries (`matcher` + nested `hooks` array
with `type: "command"`), preserves all foreign hooks and user settings, installs packaged
`rules/*.md` via `importlib.resources` (works with non-editable `pip install .`), and
restores the exact original `settings.json` on `--uninstall`.
"""
from __future__ import annotations

import importlib.resources
import json
import shutil
import site
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUPPORTED_IDES = ("claude",)
MANAGED_MARKER = "integrity_hooks.claude_hook"
CLAUDE_EVENTS = ("PreToolUse", "PostToolUse", "Stop", "UserPromptSubmit")


def default_config_path(ide: str, *, home: Path | None = None) -> Path:
    h = Path(home).resolve() if home else Path.home()
    name = str(ide).strip().lower()
    if name == "claude":
        return h / ".claude" / "settings.json"
    raise ValueError(f"Unsupported IDE: {ide!r}. Supported: {SUPPORTED_IDES}")


def _quote_exe(exe: str) -> str:
    escaped = exe.replace('"', '\\"')
    return f'"{escaped}"'


def _py_single_quote(value: str) -> str:
    """Return a single-quoted Python string literal safe inside double-quoted shell args."""
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _detect_user_site_dir(python_exe: str | None) -> str | None:
    """Return user site-packages directory only when this package is installed there."""
    if python_exe is not None:
        try:
            if Path(python_exe).resolve() != Path(sys.executable).resolve():
                return None
        except OSError:
            return None
    user_site = site.getusersitepackages()
    if not user_site:
        return None
    try:
        pkg_file = Path(__file__).resolve()
        user_site_path = Path(user_site).resolve()
        pkg_file.relative_to(user_site_path)
    except (OSError, ValueError):
        return None
    return str(user_site_path)


def _build_hook_command(py_quoted: str, event: str, *, user_site: str | None = None) -> str:
    """Build an isolated (`-I`) Python hook invocation immune to CWD/PYTHONPATH hijacking (M1)."""
    if user_site:
        site_lit = _py_single_quote(user_site)
        snippet = (
            f"import sys; sys.path.append({site_lit}); "
            f"from {MANAGED_MARKER} import main; raise SystemExit(main())"
        )
        return f'{py_quoted} -I -c "{snippet}" --event {event}'
    return f"{py_quoted} -I -m {MANAGED_MARKER} --event {event}"


def build_hook_entries(
    ide: str,
    *,
    python_exe: str | None = None,
    user_site: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    name = str(ide).strip().lower()
    if name not in SUPPORTED_IDES:
        raise ValueError(f"Unsupported IDE: {ide!r}. Supported: {SUPPORTED_IDES}")
    py = _quote_exe(python_exe or sys.executable)
    resolved_user_site = user_site if user_site is not None else _detect_user_site_dir(python_exe)
    return {
        "PreToolUse": [
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": _build_hook_command(py, "PreToolUse", user_site=resolved_user_site),
                    }
                ],
            }
        ],
        "PostToolUse": [
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": _build_hook_command(py, "PostToolUse", user_site=resolved_user_site),
                    }
                ],
            }
        ],
        "Stop": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": _build_hook_command(py, "Stop", user_site=resolved_user_site),
                    }
                ],
            }
        ],
        "UserPromptSubmit": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": _build_hook_command(py, "UserPromptSubmit", user_site=resolved_user_site),
                    }
                ],
            }
        ],
    }


def _is_managed_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    if entry.get("managed_by") == "integrity-monorepo":
        return True
    nested = entry.get("hooks")
    if isinstance(nested, list) and nested:
        return all(
            isinstance(h, dict) and MANAGED_MARKER in str(h.get("command", ""))
            for h in nested
        )
    return False


def _strip_managed_from_hooks(hooks_section: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    changed = False
    cleaned: dict[str, Any] = {}
    for event_name, entries in hooks_section.items():
        if not isinstance(entries, list):
            cleaned[event_name] = entries
            continue
        preserved = [item for item in entries if not _is_managed_entry(item)]
        if len(preserved) != len(entries):
            changed = True
        if preserved:
            cleaned[event_name] = preserved
    return cleaned, changed


def _snapshot_path(target: Path) -> Path:
    return target.with_name(f".{target.name}.integrity-preinstall")


def _install_packaged_rules(rules_dir: Path, *, dry_run: bool) -> list[str]:
    installed: list[str] = []
    pkg_rules = importlib.resources.files("integrity_hooks").joinpath("rules")
    if not pkg_rules.is_dir():
        return installed
    rule_files = sorted(
        (item for item in pkg_rules.iterdir() if item.name.endswith(".md") and item.is_file()),
        key=lambda item: item.name,
    )
    if not dry_run:
        rules_dir.mkdir(parents=True, exist_ok=True)
    for item in rule_files:
        if not dry_run:
            (rules_dir / item.name).write_bytes(item.read_bytes())
        installed.append(item.name)
    return installed


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp")
    tmp.write_bytes(data)
    tmp.replace(target)


def install_ide_hooks(
    ide: str,
    *,
    config_path: Path | None = None,
    home: Path | None = None,
    dry_run: bool = False,
    uninstall: bool = False,
    python_exe: str | None = None,
) -> dict[str, Any]:
    name = str(ide).strip().lower()
    if name not in SUPPORTED_IDES:
        raise ValueError(f"Unsupported IDE: {ide!r}. Supported: {SUPPORTED_IDES}")

    target = Path(config_path).resolve() if config_path else default_config_path(name, home=home)
    snap = _snapshot_path(target)
    rules_dir = target.parent / "integrity-rules"

    existing: dict[str, Any] = {}
    original_bytes: bytes | None = None
    if target.is_file():
        original_bytes = target.read_bytes()
        raw = original_bytes.decode("utf-8").strip()
        if raw:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError(f"Existing config must be a JSON object: {target}")
            existing = parsed

    if uninstall:
        return _do_uninstall(name, target, snap, rules_dir, existing, dry_run=dry_run)

    hooks_raw = existing.get("hooks")
    hooks_section: dict[str, Any] = dict(hooks_raw) if isinstance(hooks_raw, dict) else {}
    cleaned, had_managed = _strip_managed_from_hooks(hooks_section)
    desired = build_hook_entries(name, python_exe=python_exe)

    updated_hooks = dict(cleaned)
    for event_name, entries in desired.items():
        cur_list = updated_hooks.get(event_name)
        preserved = list(cur_list) if isinstance(cur_list, list) else []
        updated_hooks[event_name] = preserved + entries

    new_doc = dict(existing)
    new_doc["hooks"] = updated_hooks
    changed = new_doc != existing

    backup_path = ""
    if not dry_run:
        target.parent.mkdir(parents=True, exist_ok=True)
        if original_bytes is not None:
            if not had_managed and not snap.is_file():
                _atomic_write_bytes(snap, original_bytes)
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            bak = target.with_name(f"{target.name}.bak-{ts}")
            shutil.copy2(target, bak)
            backup_path = str(bak)
        serialized = (json.dumps(new_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        _atomic_write_bytes(target, serialized)

    rules_installed = _install_packaged_rules(rules_dir, dry_run=dry_run)
    return {
        "ok": True,
        "ide": name,
        "action": "install",
        "dry_run": bool(dry_run),
        "config_path": str(target),
        "backup_path": backup_path,
        "rules_dir": str(rules_dir),
        "rules_installed": rules_installed,
        "changed": changed,
        "events_configured": sorted(desired.keys()),
    }


def _do_uninstall(
    name: str,
    target: Path,
    snap: Path,
    rules_dir: Path,
    existing: dict[str, Any],
    *,
    dry_run: bool,
) -> dict[str, Any]:
    hooks_raw = existing.get("hooks")
    hooks_section: dict[str, Any] = dict(hooks_raw) if isinstance(hooks_raw, dict) else {}
    cleaned, changed = _strip_managed_from_hooks(hooks_section)

    new_doc = dict(existing)
    if cleaned:
        new_doc["hooks"] = cleaned
    else:
        new_doc.pop("hooks", None)

    if not dry_run:
        if snap.is_file():
            snap_bytes = snap.read_bytes()
            snap_parsed = json.loads(snap_bytes.decode("utf-8")) if snap_bytes.strip() else {}
            if snap_parsed == new_doc:
                _atomic_write_bytes(target, snap_bytes)
                changed = True
            else:
                _atomic_write_bytes(
                    target,
                    (json.dumps(new_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                )
            snap.unlink(missing_ok=True)
        elif target.is_file():
            _atomic_write_bytes(
                target,
                (json.dumps(new_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            )
        if rules_dir.is_dir():
            shutil.rmtree(rules_dir, ignore_errors=True)

    return {
        "ok": True,
        "ide": name,
        "action": "uninstall",
        "dry_run": bool(dry_run),
        "config_path": str(target),
        "backup_path": "",
        "rules_dir": str(rules_dir),
        "rules_installed": [],
        "changed": changed,
        "events_configured": sorted(CLAUDE_EVENTS),
    }
