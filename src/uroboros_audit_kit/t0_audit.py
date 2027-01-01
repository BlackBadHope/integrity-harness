"""T0 Drift & Anti-Glass-Cage Automation Corridor Auditor.

Protects automated ops/agent workflows against twin long-horizon failures:
  1. Boiling-frog silent drift: stores a SHA-256 signed T0 baseline snapshot and computes
     cumulative diff(now, T0), detecting tampering or silent regression.
  2. Class-3 Ossification ("Glass Cage"): evaluates automation route_share against a
     HEALTHY CORRIDOR (70%-85%), NOT 100%, alerting if route_share > 92% while novelty
     collapses below 5%.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any

PROTOCOL = "uroboros-t0-audit/v1"
CORRIDOR_LOW_PCT = 70.0
CORRIDOR_HIGH_PCT = 85.0
OSSIFICATION_SHARE_PCT = 92.0
MIN_NOVELTY_PCT = 5.0


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scan_routes_catalog(routes_dir: Path) -> dict[str, int]:
    total_files = active_routes = active_read = active_write = retired = conflicts = 0
    seen_ids: set[str] = set()
    if routes_dir.is_dir():
        for f in sorted(routes_dir.glob("*.json")):
            if f.name.startswith("."):
                continue
            total_files += 1
            try:
                doc = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, dict) or not doc.get("route_id"):
                continue
            if isinstance(doc.get("retired"), dict):
                retired += 1
                continue
            rid = str(doc["route_id"])
            if rid in seen_ids:
                conflicts += 1
            seen_ids.add(rid)
            active_routes += 1
            if str(doc.get("safety") or "read").lower() == "read":
                active_read += 1
            else:
                active_write += 1
    return {
        "total_files": total_files,
        "active_routes": active_routes,
        "active_read": active_read,
        "active_write": active_write,
        "retired_routes": retired,
        "duplicate_conflicts": conflicts,
    }


def _recent_metrics(metrics_dir: Path, days: int, *, now: dt.datetime | None = None) -> dict[str, Any]:
    prod = route = raw = bypass = new_failures = 0
    ref = now or dt.datetime.now(dt.timezone.utc)
    if metrics_dir.is_dir():
        for offset in range(max(1, days)):
            day = (ref - dt.timedelta(days=offset)).strftime("%Y-%m-%d")
            p = metrics_dir / f"{day}.jsonl"
            if not p.is_file():
                continue
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict):
                    continue
                kind = str(row.get("kind") or "").lower()
                if kind == "route":
                    prod += 1
                    route += 1
                elif kind == "raw":
                    prod += 1
                    raw += 1
                elif kind == "bypass":
                    prod += 1
                    bypass += 1
                if row.get("selfmatch_fail") is True:
                    new_failures += 1
    share_pct = round((route / prod) * 100.0, 2) if prod else None
    novelty_pct = round(((raw + bypass) / prod) * 100.0, 2) if prod else None
    return {
        "window_days": days,
        "prod_calls": prod,
        "via_route": route,
        "raw_calls": raw,
        "bypass_calls": bypass,
        "share_pct": share_pct,
        "novelty_pct": novelty_pct,
        "new_failures": new_failures,
    }


def collect_state(
    routes_dir: Path,
    metrics_dir: Path,
    *,
    days: int = 7,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    catalog = _scan_routes_catalog(routes_dir)
    metrics = _recent_metrics(metrics_dir, days, now=now)
    body: dict[str, Any] = {
        "protocol": PROTOCOL,
        "captured_utc": utc_now(),
        "catalog": catalog,
        "metrics": metrics,
        "corridor_policy": {
            "healthy_share_low_pct": CORRIDOR_LOW_PCT,
            "healthy_share_high_pct": CORRIDOR_HIGH_PCT,
            "ossification_share_pct": OSSIFICATION_SHARE_PCT,
            "min_novelty_pct": MIN_NOVELTY_PCT,
        },
    }
    body["sha256"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return body


def write_snapshot(t0_path: Path, snapshot: dict[str, Any]) -> None:
    t0_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = t0_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, t0_path)


def evaluate(current: dict[str, Any], t0: dict[str, Any] | None) -> dict[str, Any]:
    alerts: list[str] = []
    verdict = "HEALTHY_CLASS2_CORRIDOR"
    m = current["metrics"]
    share = m["share_pct"]
    novelty = m["novelty_pct"]

    if m.get("new_failures", 0) > 0:
        alerts.append(f"SELFMATCH_REGRESSION: {m['new_failures']} new failure(s)")
        verdict = "DRIFT_ALERT"
    if current["catalog"].get("duplicate_conflicts", 0) > 0:
        alerts.append(f"ROUTE_CONFLICT: {current['catalog']['duplicate_conflicts']} duplicate route_id(s)")
        verdict = "DRIFT_ALERT"

    if share is not None and m["prod_calls"] >= 10:
        if share > OSSIFICATION_SHARE_PCT and (novelty is None or novelty < MIN_NOVELTY_PCT):
            alerts.append(
                f"OSSIFICATION_WARNING_CLASS3: route_share={share}% (> {OSSIFICATION_SHARE_PCT}%), "
                f"novelty={novelty}% (< {MIN_NOVELTY_PCT}%). Schedule manual GameDay!"
            )
            if verdict == "HEALTHY_CLASS2_CORRIDOR":
                verdict = "OSSIFICATION_WARNING_CLASS3"
        elif share < CORRIDOR_LOW_PCT:
            alerts.append(f"UNDER_ROUTED: route_share={share}% (< {CORRIDOR_LOW_PCT}%).")
            if verdict == "HEALTHY_CLASS2_CORRIDOR":
                verdict = "UNDER_ROUTED"

    diff = None
    if isinstance(t0, dict):
        t0_copy = {k: v for k, v in t0.items() if k != "sha256"}
        expected_sha = hashlib.sha256(
            json.dumps(t0_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        t0_intact = t0.get("sha256") == expected_sha
        if not t0_intact:
            alerts.append("T0_BASELINE_TAMPERED_OR_MODIFIED")
            verdict = "DRIFT_ALERT"
        t0_share = (t0.get("metrics") or {}).get("share_pct")
        diff = {
            "t0_captured_utc": t0.get("captured_utc"),
            "t0_intact": t0_intact,
            "delta_active_routes": current["catalog"]["active_routes"]
            - (t0.get("catalog") or {}).get("active_routes", 0),
            "delta_share_pct": round(share - t0_share, 2)
            if (share is not None and t0_share is not None)
            else None,
        }

    if current["catalog"].get("total_files", 0) == 0 and m.get("prod_calls", 0) == 0 and not alerts:
        verdict = "NO_DATA"

    return {"verdict": verdict, "alerts": alerts, "diff_vs_t0": diff, "current": current}
