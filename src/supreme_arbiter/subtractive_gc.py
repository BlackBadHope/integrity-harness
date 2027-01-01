"""Strictly Read-Only Subtractive GC Scanner for Project FRIDAY (EV #22581).

Zero mutations, zero deletions, zero service stops: detects redundant/zombie candidates,
checks live callers & watcher references (e.g., arbiter-event-sentinel/sources.json),
and produces reversible quarantine plans requiring explicit Owner GO.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

from models import DEFAULT_STATE_DIR, REPO_ROOT, parse_utc, scrub_secrets, utc_iso

SENTINEL_SOURCES_PATH = REPO_ROOT / "operator-tools" / "arbiter-event-sentinel" / "sources.json"
OPERATOR_TOOLS_DIR = REPO_ROOT / "operator-tools"
WIN_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
_SELF_SKIP_NAMES = frozenset({"subtractive_gc.py", "test_friday_phase2.py"})


def _read_sentinel_sources() -> list[dict[str, Any]]:
    if not SENTINEL_SOURCES_PATH.is_file():
        return []
    try:
        parsed = json.loads(SENTINEL_SOURCES_PATH.read_text(encoding="utf-8", errors="replace"))
        srcs = parsed.get("sources") if isinstance(parsed, dict) else []
        return [s for s in srcs if isinstance(s, dict)]
    except Exception:
        return []


def _find_watcher_refs(needle_tokens: tuple[str, ...], sources: list[dict[str, Any]]) -> list[str]:
    refs: list[str] = []
    low_tokens = tuple(t.lower() for t in needle_tokens if t)
    for src in sources:
        blob = json.dumps(src, ensure_ascii=False).lower()
        if any(tok in blob for tok in low_tokens):
            sid = str(src.get("source_id") or src.get("component") or "unknown")
            refs.append(f"arbiter-event-sentinel/sources.json:{sid}")
    return sorted(set(refs))


def _scan_static_callers_batch(
    groups: dict[str, tuple[str, ...]],
    *,
    max_hits: int = 12,
) -> dict[str, list[str]]:
    """Single-pass bounded read-only scan of operator-tools/*.py for all GC candidates."""
    hits: dict[str, list[str]] = {k: [] for k in groups}
    if not OPERATOR_TOOLS_DIR.is_dir():
        return hits
    low_groups = {k: tuple(t.lower() for t in toks if t) for k, toks in groups.items()}
    pending = set(low_groups.keys())
    for fp in OPERATOR_TOOLS_DIR.rglob("*.py"):
        if not pending:
            break
        if fp.name in _SELF_SKIP_NAMES or fp.name.startswith("test_"):
            continue
        rel = str(fp.relative_to(REPO_ROOT)).replace("\\", "/")
        low_rel = rel.lower()
        if "/tests/" in low_rel or "/archive" in low_rel or "/rollback" in low_rel or "/diff_base/" in low_rel or "/.venv/" in low_rel or "/__pycache__/" in low_rel:
            continue
        try:
            st = fp.stat()
            if st.st_size > 512_000:
                continue
            txt = fp.read_text(encoding="utf-8", errors="replace").lower()
        except OSError:
            continue
        for k in list(pending):
            if any(tok in txt for tok in low_groups[k]):
                hits[k].append(rel)
                if len(hits[k]) >= max_hits:
                    pending.discard(k)
    return {k: sorted(v) for k, v in hits.items()}


def _scan_static_callers(needle_tokens: tuple[str, ...], *, max_hits: int = 12) -> list[str]:
    """Bounded read-only scan of operator-tools/*.py for live references (excludes self/tests/backups)."""
    return _scan_static_callers_batch({"single": needle_tokens}, max_hits=max_hits)["single"]


def _query_scheduled_task_state(task_name: str) -> dict[str, Any]:
    """Read-only Windows Scheduled Task state probe via schtasks.exe (no mutations)."""
    if os.name != "nt":
        return {"exists": False, "state": "non_windows", "raw": ""}
    try:
        res = subprocess.run(
            ["schtasks", "/Query", "/TN", task_name, "/FO", "LIST"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=WIN_NO_WINDOW,
        )
        if res.returncode != 0:
            return {"exists": False, "state": "not_found", "raw": ""}
        status_val = "unknown"
        for line in res.stdout.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() in ("status", "term"):
                    status_val = v.strip()
                    break
        return {"exists": True, "state": scrub_secrets(status_val, 40), "raw": scrub_secrets(res.stdout[:240], 240)}
    except Exception as exc:
        return {"exists": False, "state": f"probe_err:{type(exc).__name__}", "raw": ""}


def _scan_stale_arbiter_artifacts(state_dir: Path, graph: Any | None = None, *, stale_days: float = 7.0) -> dict[str, Any]:
    """Read-only count of stale packs/triage_runs and old SUPPRESSED rows in supreme-arbiter."""
    now_ts = time.time()
    cutoff = now_ts - max(1.0, float(stale_days)) * 86400.0
    stale_packs = 0
    stale_pack_bytes = 0
    stale_triage = 0
    for sub_name in ("packs", "triage_runs"):
        sdir = Path(state_dir) / sub_name
        if not sdir.is_dir():
            continue
        try:
            for child in sdir.iterdir():
                try:
                    mtime = child.stat().st_mtime
                except OSError:
                    continue
                if mtime < cutoff:
                    if sub_name == "packs":
                        stale_packs += 1
                        if child.is_dir():
                            for f in child.rglob("*"):
                                if f.is_file():
                                    try:
                                        stale_pack_bytes += f.stat().st_size
                                    except OSError:
                                        pass
                    else:
                        stale_triage += 1
        except OSError:
            continue
    old_suppressed = 0
    if graph is not None and hasattr(graph, "list_items"):
        try:
            for it in graph.list_items(statuses=("SUPPRESSED",), limit=500):
                uts = parse_utc(str(it.get("updated_utc") or ""))
                if uts > 0 and uts < cutoff:
                    old_suppressed += 1
        except Exception:
            pass
    return {
        "stale_packs": stale_packs,
        "stale_pack_bytes": stale_pack_bytes,
        "stale_triage_dirs": stale_triage,
        "old_suppressed_items": old_suppressed,
        "stale_days_threshold": stale_days,
    }


def run_gc_scan(
    graph: Any | None = None,
    *,
    state_dir: Path | None = None,
    probe_tasks: bool = True,
) -> dict[str, Any]:
    """Run strictly read-only Subtractive GC scan and return structured Owner-GO quarantine candidates."""
    sdir = Path(state_dir or DEFAULT_STATE_DIR)
    sources = _read_sentinel_sources()
    candidates: list[dict[str, Any]] = []
    caller_map = _scan_static_callers_batch({
        "v5": ("integritydaemonv5",),
        "icd": ("integrity-core-d",),
        "mv2": ("integrity-arbiterv2-workerdaemon",),
        "stub": ("integrity-memory/touch_ledger.sqlite3", "integrity-memory\\touch_ledger.sqlite3"),
    })

    # Candidate 1: IntegrityDaemonV5 (Windows legacy v5 daemon)
    task_v5 = _query_scheduled_task_state("IntegrityDaemonV5") if probe_tasks else {"exists": False, "state": "skipped"}
    v5_watchers = _find_watcher_refs(("integritydaemonv5", "integrity_daemon_v5", "daemonv5"), sources)
    v5_callers = caller_map["v5"]
    v5_proof = (
        task_v5.get("state", "").lower() in ("disabled", "not_found", "term")
        and len(v5_watchers) == 0
        and len(v5_callers) == 0
    )
    candidates.append({
        "candidate_id": "gc:workstation:IntegrityDaemonV5",
        "kind": "scheduled_task",
        "target": "Windows Scheduled Task: IntegrityDaemonV5",
        "evidence": [
            f"task_exists={task_v5.get('exists')} state={task_v5.get('state')}",
            f"static_refs_in_operator_tools={len(v5_callers)}",
            f"sentinel_watcher_refs={len(v5_watchers)}",
        ],
        "live_callers_found": v5_callers,
        "watchers_to_update": v5_watchers,
        "zero_caller_proof_complete": bool(v5_proof),
        "quarantine_plan": [
            "1. Update any listed watchers before task export/removal.",
            "2. Export XML backup: schtasks /Query /TN IntegrityDaemonV5 /XML > artifacts/quarantine/IntegrityDaemonV5.xml",
            "3. Keep disabled for 14-day soak; remove task only with explicit Owner GO.",
        ],
        "rollback_cmd": "schtasks /Create /TN IntegrityDaemonV5 /XML artifacts/quarantine/IntegrityDaemonV5.xml && schtasks /Change /TN IntegrityDaemonV5 /ENABLE",
        "requires_owner_go": True,
    })

    # Candidate 2: Linux legacy integrity-core-d (EV #22585 — remote live check required, fail-closed proof=False locally)
    icd_watchers = _find_watcher_refs(("integrity-core-d", "integrity_core_d"), sources)
    icd_callers = caller_map["icd"]
    candidates.append({
        "candidate_id": "gc:linux:integrity-core-d",
        "kind": "legacy_daemon",
        "target": "Linux systemd unit: integrity-core-d (EV #22585)",
        "evidence": [
            "Local Workstation static scan only (remote SSH live socket/process proof required before quarantine).",
            f"static_refs_in_operator_tools={len(icd_callers)}",
            f"sentinel_watcher_refs={len(icd_watchers)}",
        ],
        "live_callers_found": icd_callers,
        "watchers_to_update": icd_watchers,
        "zero_caller_proof_complete": False,
        "quarantine_plan": [
            "1. Run RO SSH verify on Linux host: systemctl status integrity-core-d + ss -tlnp + active client count == 0.",
            "2. Update listed Sentinel/drift watchers first.",
            "3. Tarball unit + data dir into dated quarantine archive, then systemctl disable --now integrity-core-d with Owner GO.",
        ],
        "rollback_cmd": "sudo systemctl enable --now integrity-core-d",
        "requires_owner_go": True,
    })

    # Candidate 3: Disabled Arbiter V2 WorkerDaemon task
    task_mv2 = _query_scheduled_task_state("Integrity-ArbiterV2-WorkerDaemon") if probe_tasks else {"exists": False, "state": "skipped"}
    mv2_watchers = _find_watcher_refs(("arbiterv2", "workerdaemon"), sources)
    mv2_callers = caller_map["mv2"]
    mv2_proof = (
        task_mv2.get("exists") is True
        and task_mv2.get("state", "").lower() in ("disabled", "term")
        and len(mv2_watchers) == 0
        and len(mv2_callers) == 0
    )
    candidates.append({
        "candidate_id": "gc:workstation:Integrity-ArbiterV2-WorkerDaemon",
        "kind": "scheduled_task",
        "target": "Windows Scheduled Task: Integrity-ArbiterV2-WorkerDaemon",
        "evidence": [
            f"task_exists={task_mv2.get('exists')} state={task_mv2.get('state')}",
            f"static_refs_in_operator_tools={len(mv2_callers)}",
            f"sentinel_watcher_refs={len(mv2_watchers)}",
        ],
        "live_callers_found": mv2_callers,
        "watchers_to_update": mv2_watchers,
        "zero_caller_proof_complete": bool(mv2_proof),
        "quarantine_plan": [
            "1. Export XML backup: schtasks /Query /TN Integrity-ArbiterV2-WorkerDaemon /XML > artifacts/quarantine/ArbiterV2WorkerDaemon.xml",
            "2. Delete disabled legacy scheduled task after Owner GO.",
        ],
        "rollback_cmd": "schtasks /Create /TN Integrity-ArbiterV2-WorkerDaemon /XML artifacts/quarantine/ArbiterV2WorkerDaemon.xml",
        "requires_owner_go": True,
    })

    # Candidate 4: Zero-byte legacy touch_ledger stub in user home (metadata-only stat, never reads secrets)
    stub_path = Path.home() / ".gemini" / "integrity-memory" / "touch_ledger.sqlite3"
    stub_exists = False
    stub_size = -1
    try:
        if stub_path.exists() and not stub_path.is_symlink():
            stub_exists = True
            stub_size = stub_path.stat().st_size
    except OSError:
        pass
    stub_callers = caller_map["stub"]
    candidates.append({
        "candidate_id": "gc:workstation:zero_byte_touch_ledger_stub",
        "kind": "zero_byte_stub",
        "target": "Legacy zero-byte touch_ledger.sqlite3 stub (user profile integrity-memory dir)",
        "evidence": [
            f"exists={stub_exists} bytes={stub_size}",
            f"static_refs_in_operator_tools={len(stub_callers)}",
        ],
        "live_callers_found": stub_callers,
        "watchers_to_update": [],
        "zero_caller_proof_complete": bool(stub_exists and stub_size == 0 and len(stub_callers) == 0),
        "quarantine_plan": [
            "1. Confirm file size is still 0 bytes and no open handle holds it.",
            "2. Move to dated quarantine folder under artifacts/quarantine/ with Owner GO (never rm -rf).",
        ],
        "rollback_cmd": "Move-Item artifacts/quarantine/touch_ledger.sqlite3.bak <original_path>",
        "requires_owner_go": True,
    })

    # Candidate 5: Stale supreme-arbiter packs / triage_runs / old SUPPRESSED rows
    stale_info = _scan_stale_arbiter_artifacts(sdir, graph=graph, stale_days=7.0)
    has_stale = (
        stale_info["stale_packs"] > 0
        or stale_info["stale_triage_dirs"] > 0
        or stale_info["old_suppressed_items"] > 0
    )
    candidates.append({
        "candidate_id": "gc:arbiter:stale_packs_and_suppressed",
        "kind": "stale_artifact_group",
        "target": str(sdir),
        "evidence": [
            f"stale_packs_gt7d={stale_info['stale_packs']} ({stale_info['stale_pack_bytes']} bytes)",
            f"stale_triage_dirs_gt7d={stale_info['stale_triage_dirs']}",
            f"suppressed_items_gt7d={stale_info['old_suppressed_items']}",
        ],
        "live_callers_found": [],
        "watchers_to_update": [],
        "zero_caller_proof_complete": bool(has_stale),
        "quarantine_plan": [
            "1. Archive packs/triage_runs older than 7d to artifacts/supreme-arbiter/quarantine/<date>.zip.",
            "2. Keep arbiter_decisions hash-chain 100% immutable (never delete ledger rows).",
        ],
        "rollback_cmd": "Expand-Archive artifacts/supreme-arbiter/quarantine/<date>.zip -DestinationPath artifacts/supreme-arbiter/",
        "requires_owner_go": True,
    })

    ready_proof_count = sum(1 for c in candidates if c.get("zero_caller_proof_complete"))
    return {
        "ok": True,
        "read_only": True,
        "scanned_utc": utc_iso(),
        "candidates_total": len(candidates),
        "zero_caller_proof_ready": ready_proof_count,
        "requires_owner_go_all": True,
        "candidates": candidates,
    }
