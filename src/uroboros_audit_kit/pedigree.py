"""Step Pedigree & Cascading Quarantine Engine for compiled ops runbooks.

Indexes JSON runbooks as a dependency & provenance graph (hosts, systemd units,
filesystem paths, scripts, authors, and explicit dependency/inheritance edges),
computes millisecond transitive blast-radius queries, and records atomic SHA-256
signed cascading quarantine/unquarantine entries without mutating immutable routes.
"""

from __future__ import annotations

import collections
import datetime as dt
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

PROTOCOL = "uroboros-pedigree/v1"
QUARANTINE_PROTOCOL = "uroboros-quarantine/v1"

UNIT_RE = re.compile(r"\b([a-z][a-z0-9@._-]{2,60}\.(?:service|timer))\b", re.I)
SYSTEMCTL_RE = re.compile(
    r"\bsystemctl\s+(?:show|status|is-active|cat|restart|reload)\s+(?:--\S+\s+)*([a-z][a-z0-9@._-]{2,60})\b",
    re.I,
)
PATH_RE = re.compile(
    r"(/(?:opt|etc|var/lib|var/log|usr/local/s?bin|srv|app)/[A-Za-z0-9._/@-]{2,120}|~/[A-Za-z0-9._/@-]{2,120})"
)
SCRIPT_RE = re.compile(r"\b([a-z0-9_-]{3,48}\.(?:py|sh|pl|ps1|rb))\b", re.I)
SSH_HOST_RE = re.compile(r"\bssh\s+(?:-\S+\s+)*([a-z][a-z0-9._-]{1,48})\b", re.I)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_route_deps(route: dict[str, Any]) -> dict[str, Any]:
    rid = str(route.get("route_id") or "")
    safety = str(route.get("safety") or "read").lower()
    steps = [
        s
        for s in (route.get("preconditions") or []) + (route.get("steps") or []) + (route.get("postchecks") or [])
        if isinstance(s, dict)
    ]

    all_cmd = " ".join(" ".join(str(a) for a in (s.get("argv") or [])) for s in steps)
    hosts: set[str] = set()
    raw_host = route.get("host") or route.get("target_host")
    if isinstance(raw_host, str) and raw_host.strip():
        hosts.add(raw_host.strip().lower())
    for raw_h in SSH_HOST_RE.findall(all_cmd):
        h = raw_h.split("@", 1)[1] if "@" in raw_h else raw_h
        hosts.add(h.lower())
    if not hosts:
        hosts.add("local")

    units = {u.lower() for u in UNIT_RE.findall(all_cmd)}
    for u in SYSTEMCTL_RE.findall(all_cmd):
        ul = u.lower()
        units.add(ul if ul.endswith((".service", ".timer")) else f"{ul}.service")

    paths = {raw_p.rstrip(".,;:'\")") for raw_p in PATH_RE.findall(all_cmd) if raw_p.rstrip(".,;:'\")")}
    scripts = {s.lower() for s in SCRIPT_RE.findall(all_cmd)}

    inherited_routes: set[str] = set()
    authors: set[str] = set()
    prov = route.get("provenance")
    if isinstance(prov, dict):
        if prov.get("authored_by"):
            authors.add(f"author:{prov['authored_by']}")
        if prov.get("generator"):
            authors.add(f"generator:{prov['generator']}")
        for edge in prov.get("dependency_edges") or []:
            if isinstance(edge, str) and edge.strip():
                inherited_routes.add(edge.strip())
    elif isinstance(prov, str) and prov.strip():
        authors.add(f"author:{prov.strip()[:64]}")

    for s in steps:
        sp = s.get("step_provenance")
        if isinstance(sp, dict):
            for k in ("authored_by", "compiled_by"):
                if sp.get(k):
                    authors.add(f"author:{sp[k]}")
            inh = sp.get("inherited_from_step")
            if isinstance(inh, str) and inh.strip():
                inherited_routes.add(inh.split("#", 1)[0])

    edges: set[str] = set()
    for h in hosts:
        edges.add(f"host:{h}")
    for u in units:
        edges.add(f"unit:{u}")
    for p in paths:
        edges.add(f"path:{p}")
    for sc in scripts:
        edges.add(f"script:{sc}")
    for a in authors:
        edges.add(a)
    for ir in inherited_routes:
        edges.add(ir if ":" in ir else f"route:{ir}")

    return {
        "route_id": rid,
        "safety": safety,
        "hosts": sorted(hosts),
        "units": sorted(units),
        "paths": sorted(paths),
        "scripts": sorted(scripts),
        "authors": sorted(authors),
        "edges": sorted(edges),
    }


def build_index(routes_dir: Path, state_dir: Path | None = None) -> dict[str, Any]:
    routes: dict[str, dict[str, Any]] = {}
    reverse: dict[str, list[str]] = collections.defaultdict(list)
    retired_count = 0

    if routes_dir.is_dir():
        for f in sorted(routes_dir.glob("*.json")):
            if f.name.startswith("."):
                continue
            try:
                doc = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, dict) or not doc.get("route_id"):
                continue
            if isinstance(doc.get("retired"), dict):
                retired_count += 1
                continue
            info = extract_route_deps(doc)
            rid = info["route_id"]
            routes[rid] = info
            for edge in info["edges"]:
                reverse[edge].append(rid)

    rev_sorted = {k: sorted(set(v)) for k, v in sorted(reverse.items())}
    top_hubs = sorted(
        ((k, len(v)) for k, v in rev_sorted.items() if not k.startswith("host:")),
        key=lambda x: (-x[1], x[0]),
    )[:20]

    index = {
        "protocol": PROTOCOL,
        "built_utc": utc_now(),
        "active_routes": len(routes),
        "retired_routes": retired_count,
        "unique_edges": len(rev_sorted),
        "top_shared_dependencies": [{"edge": k, "dependent_routes": n} for k, n in top_hubs],
        "routes": routes,
        "reverse": rev_sorted,
    }
    if state_dir is not None:
        state_dir.mkdir(parents=True, exist_ok=True)
        out_path = state_dir / "pedigree-index.json"
        tmp = out_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(index, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, out_path)
    return index


def blast_radius(query: str, index: dict[str, Any]) -> dict[str, Any]:
    q = (query or "").strip()
    if not q:
        return {
            "query": q,
            "matched_edges": [],
            "affected_routes": [],
            "count": 0,
            "by_safety": {"read": 0, "write": 0},
        }
    rev = index.get("reverse") or {}
    ql = q.lower()

    matched_edges: list[str] = []
    if q in rev:
        matched_edges = [q]
    elif ql in rev:
        matched_edges = [ql]
    else:
        for edge in rev:
            if ql == edge.lower() or ql == edge.split(":", 1)[-1].lower() or (len(ql) >= 4 and ql in edge.lower()):
                matched_edges.append(edge)

    affected: set[str] = set()
    queue: list[str] = []
    if q in (index.get("routes") or {}):
        affected.add(q)
        queue.append(q)
    for edge in matched_edges:
        for rid in rev.get(edge, []):
            if rid not in affected:
                affected.add(rid)
                queue.append(rid)

    while queue:
        cur = queue.pop(0)
        for dep_rid in rev.get(f"route:{cur}", []):
            if dep_rid not in affected:
                affected.add(dep_rid)
                queue.append(dep_rid)

    sorted_aff = sorted(affected)
    by_safety = {"read": 0, "write": 0}
    routes_map = index.get("routes") or {}
    for rid in sorted_aff:
        s = (routes_map.get(rid) or {}).get("safety", "read")
        by_safety["write" if s != "read" else "read"] += 1

    return {
        "query": q,
        "matched_edges": sorted(set(matched_edges))[:30],
        "affected_routes": sorted_aff,
        "count": len(sorted_aff),
        "by_safety": by_safety,
    }


def load_quarantine(state_dir: Path) -> dict[str, Any]:
    p = state_dir / "quarantine.json"
    if not p.is_file():
        return {"protocol": QUARANTINE_PROTOCOL, "entries": [], "quarantined_routes": {}}
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("quarantined_routes"), dict):
            return doc
    except (OSError, ValueError):
        pass
    return {"protocol": QUARANTINE_PROTOCOL, "entries": [], "quarantined_routes": {}}


def quarantined_route_ids(state_dir: Path) -> dict[str, str]:
    doc = load_quarantine(state_dir)
    out: dict[str, str] = {}
    for rid, info in (doc.get("quarantined_routes") or {}).items():
        if isinstance(info, dict):
            out[rid] = str(info.get("reason") or "quarantined")
        elif isinstance(info, str):
            out[rid] = info
    return out


def _save_quarantine(doc: dict[str, Any], state_dir: Path) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    body = {k: v for k, v in doc.items() if k != "sha256"}
    body["updated_utc"] = utc_now()
    body["sha256"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    p = state_dir / "quarantine.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(body, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def quarantine_cascade(
    query: str,
    reason: str,
    *,
    routes_dir: Path,
    state_dir: Path,
    actor: str = "operator",
) -> dict[str, Any]:
    idx = build_index(routes_dir, state_dir)
    br = blast_radius(query, idx)
    qdoc = load_quarantine(state_dir)
    now = utc_now()
    qdoc.setdefault("entries", []).append(
        {
            "ts_utc": now,
            "action": "quarantine",
            "query": query,
            "reason": reason,
            "actor": actor,
            "matched_edges": br["matched_edges"],
            "affected_count": br["count"],
        }
    )
    qmap = qdoc.setdefault("quarantined_routes", {})
    for rid in br["affected_routes"]:
        qmap[rid] = {"reason": reason, "source_query": query, "since_utc": now, "actor": actor}
    _save_quarantine(qdoc, state_dir)
    return {**br, "reason": reason, "total_quarantined_now": len(qmap)}


def unquarantine_cascade(
    query: str,
    *,
    routes_dir: Path,
    state_dir: Path,
    actor: str = "operator",
) -> dict[str, Any]:
    idx = build_index(routes_dir, state_dir)
    br = blast_radius(query, idx)
    qdoc = load_quarantine(state_dir)
    qmap = qdoc.setdefault("quarantined_routes", {})
    removed: list[str] = []
    targets = set(br["affected_routes"]) | {query}
    for rid in list(qmap.keys()):
        if rid in targets or (isinstance(qmap[rid], dict) and qmap[rid].get("source_query") == query):
            qmap.pop(rid, None)
            removed.append(rid)
    qdoc.setdefault("entries", []).append(
        {
            "ts_utc": utc_now(),
            "action": "unquarantine",
            "query": query,
            "actor": actor,
            "removed_count": len(removed),
        }
    )
    _save_quarantine(qdoc, state_dir)
    return {
        "query": query,
        "removed_routes": sorted(removed),
        "removed_count": len(removed),
        "total_quarantined_now": len(qmap),
    }
