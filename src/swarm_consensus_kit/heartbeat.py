"""Zero-LLM Multi-Agent Swarm Heartbeat Sensor (`model_calls = 0`).

Scans multi-agent JSONL board directories strictly READ-ONLY against an atomic local
watermark and decides whether a review/QA agent actually needs to wake up:
  - global_done >= n_global (default 6)
  - swarm_done >= n_swarm (default 4)
  - wave_complete (observed working -> 0 working with >= 2 new done tasks)
  - pre-go (fresh VERIFIED PASS / READY FOR GO / RELEASE CANDIDATE / REVIEW_*.md header)
  - urgent (fresh URGENT P0 / P0 REGRESSION / CRITICAL FAILURE / ROLLBACK REQUIRED / [blocked] / VERIFIED FAIL)
  - stale_flush (>= 1 unverified done task idle >= stale_flush_sec)

Anti-storm protections:
  - Cooldown (default 600s; bypassed ONLY on pre-go or urgent)
  - In-flight lock TTL (default 900s; prevents duplicate concurrent review waves)
  - Alert deduplication in alerts.log
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from swarm_consensus_kit.isolation import split_isolated_packets

SENSOR_VERSION = "1.1"
SCHEMA_PULSE = "swarm-consensus-kit.pulse.v1"
SCHEMA_TRIGGER = "swarm-consensus-kit.trigger.v1"
SCHEMA_WATERMARK = "swarm-consensus-kit.watermark.v1"

EXPLICIT_DONE_RE = re.compile(
    r"(\[done\b|\[wave\d+-done\b|\[review-[a-z0-9_-]+-pass\b|\[w\d+-fix-done\b|"
    r"\[wave\d+-shipped\b|DONE @coordinator|LIVE DEPLOYED|LIVE DEPLOY COMPLETE|"
    r"LIVE VERIFIED PASS)",
    re.IGNORECASE,
)
DONE_RE = re.compile(
    r"(\[done\b|\[wave\d+-done\b|\[review-[a-z0-9_-]+-pass\b|\[w\d+-fix-done\b|"
    r"VERIFIED PASS|DONE @coordinator|\[wave\d+-shipped\b|LIVE DEPLOY COMPLETE|"
    r"LIVE DEPLOYED|LIVE VERIFIED PASS)",
    re.IGNORECASE,
)
URGENT_RE = re.compile(
    r"(URGENT\s+P0|P0\s+REGRESSION(?!\s+fix\b)|REGRESSION\s+CAUGHT|"
    r"FIX\s+IMMEDIATELY|CRITICAL\s+FAILURE|ROLLBACK\s+REQUIRED|"
    r"\[blocked\b|\[rejected\b|VERIFIED\s+FAIL)",
    re.IGNORECASE,
)
PRE_GO_RE = re.compile(
    r"(VERIFIED PASS|STAGING VERIFIED PASS|LIVE DEPLOY COMPLETE|LIVE DEPLOYED|"
    r"LIVE VERIFIED PASS|READY FOR GO|RELEASE CANDIDATE|REVIEW_[A-Z0-9_]+\.md|qa_gate_v\d+)",
    re.IGNORECASE,
)
IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
SKIP_WALK_DIRS = frozenset({"__pycache__", ".git", "node_modules", "backups", ".venv", "venv"})


def utc_iso(ts: float | None = None) -> str:
    val = time.time() if ts is None else float(ts)
    return datetime.fromtimestamp(val, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_json_safe(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.is_file():
        return dict(default)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return dict(default)
    return data if isinstance(data, dict) else dict(default)


def _extract_msg_meta(raw_line: str) -> tuple[int, str, str, str]:
    try:
        obj = json.loads(raw_line)
    except (json.JSONDecodeError, TypeError, ValueError):
        return 0, "", "", raw_line
    if not isinstance(obj, dict):
        return 0, "", "", raw_line
    try:
        seq = int(obj.get("seq") or 0)
    except (TypeError, ValueError):
        seq = 0
    sender = str(obj.get("agent") or obj.get("from") or obj.get("sender") or "").strip()
    msg_time = str(obj.get("time") or obj.get("ts") or "").strip()
    text = str(obj.get("text") or obj.get("body") or obj.get("message") or "")
    return seq, sender, msg_time, text


def classify_message(text: str) -> dict[str, Any]:
    """Classify a board message using its header (first 3 non-empty lines) to avoid quoted false positives."""
    non_empty = [ln.strip() for ln in text.splitlines() if ln.strip()]
    first_line = non_empty[0][:160] if non_empty else ""
    header = "\n".join(non_empty[:3])

    first_explicit_done = bool(EXPLICIT_DONE_RE.search(first_line))
    first_urgent = bool(URGENT_RE.search(first_line))
    if first_urgent and not first_explicit_done:
        is_urgent = True
    else:
        is_urgent = bool(URGENT_RE.search(header)) and not bool(EXPLICIT_DONE_RE.search(header))
    is_done = (not is_urgent) and bool(DONE_RE.search(header))
    is_pre_go = (not is_urgent) and bool(PRE_GO_RE.search(header))
    return {
        "first_line": first_line,
        "is_done": is_done,
        "is_urgent": is_urgent,
        "is_pre_go": is_pre_go,
    }


def _resolve_swarm_dir(entry: Path) -> Path | None:
    """Support both flat `<root>/<id>/board.jsonl` and nested `<root>/<id>/.system_generated/swarm/`."""
    nested = entry / ".system_generated" / "swarm"
    if (nested / "members.json").is_file() or (nested / "board.jsonl").is_file():
        return nested
    if (entry / "members.json").is_file() or (entry / "board.jsonl").is_file():
        return entry
    return None


def _collect_fresh_images(root_dir: Path, shot_cutoff: float, *, max_depth: int = 2, limit: int = 16) -> list[str]:
    found: list[tuple[float, str]] = []
    if not root_dir.is_dir():
        return []
    base_depth = len(root_dir.parts)
    for cur_root, dirs, files in os.walk(root_dir):
        cur_path = Path(cur_root)
        depth = len(cur_path.parts) - base_depth
        dirs[:] = [
            d
            for d in dirs
            if d not in SKIP_WALK_DIRS and not d.startswith(".system_generated") and depth < max_depth
        ]
        for fname in files:
            if os.path.splitext(fname)[1].lower() not in IMAGE_EXTS:
                continue
            fpath = cur_path / fname
            try:
                mtime = fpath.stat().st_mtime
            except OSError:
                continue
            if mtime > shot_cutoff:
                found.append((mtime, str(fpath)))
    found.sort(key=lambda item: (-item[0], item[1]))
    return [p for _, p in found[:limit]]


def scan_swarms(
    swarms_root: Path,
    watermark: dict[str, Any],
    *,
    now: float,
    max_age_hours: float = 48.0,
) -> dict[str, Any]:
    """Read-only scan of all recent swarm directories against a watermark."""
    prev_swarms: dict[str, Any] = watermark.get("swarms", {})
    cutoff_ts = now - max_age_hours * 3600.0
    last_review_ts = float(watermark.get("last_review_ts") or 0.0)

    swarms_out: list[dict[str, Any]] = []
    new_watermark_swarms: dict[str, Any] = dict(prev_swarms)

    delta_done_global = 0
    max_delta_swarm = 0
    wave_completed_swarms: list[str] = []
    pre_go_swarms: list[str] = []
    urgent_swarms: list[str] = []
    hygiene_warnings: list[str] = []
    total_new_screenshots: list[str] = []

    if not swarms_root.is_dir():
        return {
            "scanned_at": utc_iso(now),
            "swarms_scanned": 0,
            "delta_done_global": 0,
            "max_delta_swarm": 0,
            "wave_completed_swarms": [],
            "pre_go_swarms": [],
            "urgent_swarms": [],
            "hygiene_warnings": [f"swarms_root_not_found: {swarms_root}"],
            "new_screenshots": [],
            "swarms": [],
            "next_watermark_swarms": new_watermark_swarms,
        }

    for entry in sorted(swarms_root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir():
            continue
        swarm_dir = _resolve_swarm_dir(entry)
        if swarm_dir is None:
            continue

        members_path = swarm_dir / "members.json"
        board_path = swarm_dir / "board.jsonl"
        plan_path = swarm_dir / "plan.json"
        try:
            m_mtime = members_path.stat().st_mtime if members_path.is_file() else 0.0
            b_mtime = board_path.stat().st_mtime if board_path.is_file() else 0.0
            mtime = max(m_mtime, b_mtime)
        except OSError:
            continue
        if mtime < cutoff_ts and entry.name not in prev_swarms:
            continue

        sid = entry.name
        m_data = load_json_safe(members_path, {})
        title = str(m_data.get("title") or sid)
        members = m_data.get("members") if isinstance(m_data.get("members"), dict) else {}

        alive_workers: list[str] = []
        working_workers: list[str] = []
        for mname, mval in members.items():
            if not isinstance(mval, dict) or mval.get("killed"):
                continue
            if mname != "coordinator":
                alive_workers.append(mname)
                if str(mval.get("wake_mode") or mval.get("status") or "") == "working":
                    working_workers.append(mname)

        plan_mtime = 0.0
        plan_tasks: dict[str, str] = {}
        if plan_path.is_file():
            try:
                plan_mtime = plan_path.stat().st_mtime
            except OSError:
                plan_mtime = 0.0
            p_data = load_json_safe(plan_path, {})
            raw_tasks = p_data.get("tasks")
            if isinstance(raw_tasks, dict):
                plan_tasks = {str(k): str(v) for k, v in raw_tasks.items()}

        prev = prev_swarms.get(sid, {})
        prev_seq = int(prev.get("last_seq") or 0)
        prev_working_cnt = int(prev.get("working_workers_count") or 0)
        prev_saw_working = bool(prev.get("saw_working") or prev_working_cnt > 0)

        lines: list[str] = []
        if board_path.is_file():
            try:
                lines = [
                    ln
                    for ln in board_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if ln.strip()
                ]
            except OSError:
                lines = []

        max_seq = prev_seq
        new_msgs = 0
        new_done = 0
        has_pre_go = False
        done_snippets: list[str] = []
        urgent_alerts: list[str] = []

        for idx, raw in enumerate(lines, start=1):
            seq, sender, _, text = _extract_msg_meta(raw)
            eff_seq = seq if seq > 0 else idx
            if eff_seq > max_seq:
                max_seq = eff_seq
            if eff_seq <= prev_seq:
                continue
            new_msgs += 1
            cls = classify_message(text)
            snippet = f"seq={eff_seq} [{sender or 'unknown'}]: {cls['first_line']}"
            if cls["is_urgent"]:
                urgent_alerts.append(snippet)
            if cls["is_done"]:
                new_done += 1
                done_snippets.append(snippet)
            if cls["is_pre_go"]:
                has_pre_go = True

        has_urgent = len(urgent_alerts) > 0
        shot_cutoff = max(last_review_ts, cutoff_ts)
        fresh_shots = _collect_fresh_images(entry, shot_cutoff)
        wave_done = prev_saw_working and len(working_workers) == 0 and new_done >= 2

        if len(alive_workers) >= 3 and len(working_workers) == 0 and new_done >= 2:
            hygiene_warnings.append(
                f"{title} ({sid[:8]}): {len(alive_workers)} idle workers still alive in members.json"
            )
        if not plan_path.is_file() and len(alive_workers) >= 1 and new_msgs >= 1:
            hygiene_warnings.append(f"{title} ({sid[:8]}): plan.json missing in swarm dir")
        elif plan_path.is_file() and b_mtime > 0 and new_done >= 2 and (b_mtime - plan_mtime) > 1800.0:
            hygiene_warnings.append(
                f"{title} ({sid[:8]}): plan.json may be stale (>30m older than latest board.jsonl)"
            )

        delta_done_global += new_done
        max_delta_swarm = max(max_delta_swarm, new_done)
        if wave_done:
            wave_completed_swarms.append(f"{title} ({sid[:8]})")
        if has_pre_go:
            pre_go_swarms.append(f"{title} ({sid[:8]})")
        if has_urgent:
            urgent_swarms.append(f"{title} ({sid[:8]})")
        for sh in fresh_shots:
            if sh not in total_new_screenshots and len(total_new_screenshots) < 32:
                total_new_screenshots.append(sh)

        swarms_out.append(
            {
                "swarm_id": sid,
                "title": title,
                "swarm_dir": str(swarm_dir),
                "prev_seq": prev_seq,
                "max_seq": max_seq,
                "new_msgs": new_msgs,
                "new_done": new_done,
                "alive_workers": len(alive_workers),
                "working_workers": working_workers,
                "wave_completed": wave_done,
                "has_pre_go": has_pre_go,
                "has_urgent": has_urgent,
                "urgent_alerts": urgent_alerts[:12],
                "done_snippets": done_snippets[:24],
                "plan_tasks": plan_tasks,
                "fresh_screenshots": fresh_shots,
            }
        )
        new_watermark_swarms[sid] = {
            "title": title,
            "last_seq": max_seq,
            "working_workers_count": len(working_workers),
            "saw_working": len(working_workers) > 0,
            "updated_at": utc_iso(now),
        }

    return {
        "scanned_at": utc_iso(now),
        "swarms_scanned": len(swarms_out),
        "delta_done_global": delta_done_global,
        "max_delta_swarm": max_delta_swarm,
        "wave_completed_swarms": wave_completed_swarms,
        "pre_go_swarms": pre_go_swarms,
        "urgent_swarms": urgent_swarms,
        "hygiene_warnings": hygiene_warnings,
        "new_screenshots": total_new_screenshots,
        "swarms": swarms_out,
        "next_watermark_swarms": new_watermark_swarms,
    }


def evaluate_trigger(
    scan: dict[str, Any],
    watermark: dict[str, Any],
    *,
    now: float,
    n_global: int = 6,
    n_swarm: int = 4,
    cooldown_sec: int = 600,
    stale_flush_sec: int = 1800,
    lock_ttl_sec: int = 900,
) -> tuple[bool, str, bool]:
    """Return `(should_trigger, reason, is_priority)`."""
    delta_global = int(scan.get("delta_done_global") or 0)
    max_swarm = int(scan.get("max_delta_swarm") or 0)
    wave_done = list(scan.get("wave_completed_swarms") or [])
    pre_go = list(scan.get("pre_go_swarms") or [])
    urgent = list(scan.get("urgent_swarms") or [])
    last_review_ts = float(watermark.get("last_review_ts") or 0.0)
    in_flight_ts = float(watermark.get("in_flight_ts") or 0.0)
    first_unverified_ts = float(watermark.get("first_unverified_ts") or 0.0)

    if delta_global == 0 and not pre_go and not urgent:
        return False, "idle-zero-delta", False

    if in_flight_ts > 0 and (now - in_flight_ts) < lock_ttl_sec:
        return False, f"in-flight-lock({int(now - in_flight_ts)}s<{lock_ttl_sec}s)", False

    is_priority = bool(pre_go or urgent)
    since_last = (now - last_review_ts) if last_review_ts > 0 else 1e9
    if since_last < cooldown_sec and not is_priority:
        return False, f"cooldown({int(since_last)}s<{cooldown_sec}s)", False

    reasons: list[str] = []
    if urgent:
        reasons.append(f"urgent({len(urgent)})")
    if pre_go:
        reasons.append(f"pre-go({len(pre_go)})")
    if delta_global >= n_global:
        reasons.append(f"global_done={delta_global}>={n_global}")
    if max_swarm >= n_swarm:
        reasons.append(f"swarm_done={max_swarm}>={n_swarm}")
    if wave_done:
        reasons.append(f"wave_complete({len(wave_done)})")
    if not reasons and delta_global >= 1 and first_unverified_ts > 0:
        idle_s = now - first_unverified_ts
        if idle_s >= stale_flush_sec:
            reasons.append(f"stale_flush({delta_global} done idle {int(idle_s)}s)")

    if reasons:
        return True, "+".join(reasons), is_priority
    return False, f"below-threshold(global={delta_global}/{n_global},swarm={max_swarm}/{n_swarm})", False


def _sync_intermediate_working(watermark: dict[str, Any], scan: dict[str, Any], ts: float) -> bool:
    swarms_wm = watermark.setdefault("swarms", {})
    dirty = False
    for s in scan.get("swarms", []):
        sid = s["swarm_id"]
        cur_working = len(s.get("working_workers") or [])
        entry = swarms_wm.get(sid)
        if entry is None:
            if cur_working > 0:
                swarms_wm[sid] = {
                    "title": s["title"],
                    "last_seq": 0,
                    "working_workers_count": cur_working,
                    "saw_working": True,
                    "updated_at": utc_iso(ts),
                }
                dirty = True
            continue
        prev_saw = bool(entry.get("saw_working") or int(entry.get("working_workers_count") or 0) > 0)
        if cur_working > 0 and (not prev_saw or int(entry.get("working_workers_count") or 0) != cur_working):
            entry["saw_working"] = True
            entry["working_workers_count"] = cur_working
            entry["updated_at"] = utc_iso(ts)
            dirty = True
    return dirty


def _append_alert(state_dir: Path, line: str, ts: float) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    with (state_dir / "alerts.log").open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{utc_iso(ts)} {line}\n")


def run_tick(
    *,
    swarms_root: Path,
    state_dir: Path,
    now: float | None = None,
    n_global: int = 6,
    n_swarm: int = 4,
    cooldown_sec: int = 600,
    stale_flush_sec: int = 1800,
    lock_ttl_sec: int = 900,
    max_age_hours: float = 48.0,
    init_watermark: bool = False,
    advance_on_trigger: bool = False,
    dry_run: bool = False,
    isolate_swarms: bool = False,
) -> dict[str, Any]:
    """Execute one zero-LLM heartbeat tick (`model_calls = 0`) and emit atomic pulse/packet."""
    t0 = time.perf_counter()
    ts = time.time() if now is None else float(now)
    wm_path = state_dir / "watermark.json"
    pulse_path = state_dir / "pulse.json"
    packet_path = state_dir / "trigger_packet.json"

    watermark = load_json_safe(
        wm_path,
        {
            "schema": SCHEMA_WATERMARK,
            "last_review_ts": 0.0,
            "in_flight_ts": 0.0,
            "first_unverified_ts": 0.0,
            "last_alert_sig": "",
            "last_alert_ts": 0.0,
            "swarms": {},
        },
    )
    scan = scan_swarms(swarms_root, watermark, now=ts, max_age_hours=max_age_hours)
    wm_dirty = False

    if init_watermark:
        watermark["last_review_ts"] = ts
        watermark["in_flight_ts"] = 0.0
        watermark["first_unverified_ts"] = 0.0
        watermark["last_alert_sig"] = ""
        watermark["last_alert_ts"] = 0.0
        watermark["swarms"] = scan["next_watermark_swarms"]
        watermark["updated_at"] = utc_iso(ts)
        wm_dirty = True
        should_trigger, reason, is_priority = False, "watermark-initialized", False
    else:
        if scan["delta_done_global"] > 0 and not watermark.get("first_unverified_ts"):
            watermark["first_unverified_ts"] = ts
            wm_dirty = True
        elif scan["delta_done_global"] == 0 and watermark.get("first_unverified_ts"):
            watermark["first_unverified_ts"] = 0.0
            wm_dirty = True

        if _sync_intermediate_working(watermark, scan, ts):
            wm_dirty = True

        should_trigger, reason, is_priority = evaluate_trigger(
            scan,
            watermark,
            now=ts,
            n_global=n_global,
            n_swarm=n_swarm,
            cooldown_sec=cooldown_sec,
            stale_flush_sec=stale_flush_sec,
            lock_ttl_sec=lock_ttl_sec,
        )

    packet: dict[str, Any] | None = None
    isolated_packets: list[dict[str, Any]] = []
    if should_trigger:
        packet = {
            "schema": SCHEMA_TRIGGER,
            "sensor_version": SENSOR_VERSION,
            "triggered_at": utc_iso(ts),
            "reason": reason,
            "is_priority": is_priority,
            "delta_done_global": scan["delta_done_global"],
            "max_delta_swarm": scan["max_delta_swarm"],
            "wave_completed_swarms": scan["wave_completed_swarms"],
            "pre_go_swarms": scan["pre_go_swarms"],
            "urgent_swarms": scan["urgent_swarms"],
            "hygiene_warnings": scan["hygiene_warnings"],
            "new_screenshots": scan["new_screenshots"],
            "swarms": [
                s
                for s in scan["swarms"]
                if s["new_msgs"] > 0 or s["has_pre_go"] or s["has_urgent"] or s["fresh_screenshots"]
            ],
        }
        isolated_packets = split_isolated_packets(packet)
        if not dry_run:
            write_json_atomic(packet_path, packet)
            if isolate_swarms:
                iso_dir = state_dir / "isolated"
                for iso_pkt in isolated_packets:
                    safe_sid = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(iso_pkt.get("swarm_id") or "swarm"))[:64]
                    write_json_atomic(iso_dir / f"{safe_sid}.json", iso_pkt)
            alert_sig = f"{reason}|{scan['delta_done_global']}|{scan['max_delta_swarm']}|{len(scan['urgent_swarms'])}"
            if alert_sig != str(watermark.get("last_alert_sig") or "") or (
                ts - float(watermark.get("last_alert_ts") or 0.0)
            ) >= float(cooldown_sec):
                _append_alert(
                    state_dir,
                    f"TRIGGER reason={reason} delta_global={scan['delta_done_global']} "
                    f"max_swarm={scan['max_delta_swarm']} urgent={len(scan['urgent_swarms'])}",
                    ts,
                )
                watermark["last_alert_sig"] = alert_sig
                watermark["last_alert_ts"] = ts
                wm_dirty = True
            if advance_on_trigger:
                watermark["last_review_ts"] = ts
                watermark["in_flight_ts"] = ts
                watermark["first_unverified_ts"] = 0.0
                watermark["swarms"] = scan["next_watermark_swarms"]
                watermark["updated_at"] = utc_iso(ts)
                wm_dirty = True

    if wm_dirty and not dry_run:
        write_json_atomic(wm_path, watermark)

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    pulse = {
        "schema": SCHEMA_PULSE,
        "sensor_version": SENSOR_VERSION,
        "state": "ok",
        "ts": round(ts, 3),
        "ts_utc": utc_iso(ts),
        "ttl_sec": 180,
        "model_calls": 0,
        "duration_ms": duration_ms,
        "swarms_scanned": scan["swarms_scanned"],
        "delta_done_global": scan["delta_done_global"],
        "max_delta_swarm": scan["max_delta_swarm"],
        "urgent_alerts_count": len(scan["urgent_swarms"]),
        "hygiene_warnings_count": len(scan["hygiene_warnings"]),
        "should_trigger": should_trigger,
        "is_priority": is_priority,
        "reason": reason,
        "trigger_packet_path": str(packet_path) if (packet is not None and not dry_run) else None,
    }
    if not dry_run:
        write_json_atomic(pulse_path, pulse)

    return {
        "pulse": pulse,
        "should_trigger": should_trigger,
        "is_priority": is_priority,
        "reason": reason,
        "packet": packet,
        "isolated_packets": isolated_packets,
        "scan": scan,
    }
