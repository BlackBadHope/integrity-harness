"""Per-swarm isolation and JSON-aware bounded packet compression with P0 defect reservation.

Two hard production invariants ported from live multi-agent orchestration:
1. Per-swarm isolation:
   - Never mix foreign deltas, open defects, screenshots, or hygiene warnings across swarms.
   - Partition/route QA remarks strictly to their owning ``swarm_id``; quarantine foreign
     UUIDs, foreign defect IDs (``DEF-xxxxxxxx``), foreign 8-char swarm prefixes, and
     unattributed global infrastructure remarks to ``"global"`` instead of broadcasting.
2. JSON-aware bounded packet compression:
   - Never slice raw JSON mid-object (which corrupts downstream parsers/LLMs).
   - Apply progressive structured pruning while reserving P0/critical/fail defect visibility
     (stubs or prioritized ``open_defect_ids``) even under tight byte budgets (e.g. 512B/2048B).
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_MAX_EVIDENCE_BYTES = 12_000
SCHEMA_TRIGGER_FALLBACK = "swarm-consensus-kit.trigger.v1"

UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
DEFECT_ID_RE = re.compile(r"\bDEF-[0-9a-f]{6,16}\b", re.IGNORECASE)

_UNTRUSTED_OPEN_RE = re.compile(r"<\s*UNTRUSTED_SWARM_EVIDENCE\s*>", re.IGNORECASE)
_UNTRUSTED_CLOSE_RE = re.compile(r"</\s*UNTRUSTED_SWARM_EVIDENCE\s*>", re.IGNORECASE)

GLOBAL_INFRA_REMARK_MARKERS: tuple[str, ...] = (
    "evidence.trigger_packet",
    "evidence.swarms",
    "trigger_packet.json",
    "global ledger",
    "arbiter ledger",
    "heartbeat sensor",
)


def fence_untrusted_evidence(text: str) -> str:
    """Wrap untrusted swarm evidence in data-only tags and neutralize embedded spoofing."""
    raw = "" if text is None else str(text)
    escaped = _UNTRUSTED_CLOSE_RE.sub("[/UNTRUSTED_SWARM_EVIDENCE]", raw)
    escaped = _UNTRUSTED_OPEN_RE.sub("[UNTRUSTED_SWARM_EVIDENCE]", escaped)
    return f"<UNTRUSTED_SWARM_EVIDENCE>\n{escaped}\n</UNTRUSTED_SWARM_EVIDENCE>"


def _truncate_str(val: Any, max_chars: int) -> Any:
    if not isinstance(val, str) or len(val) <= max_chars:
        return val
    if max_chars <= 3:
        return val[:max_chars]
    return val[: max_chars - 1] + "\u2026"


def _compact_defect_item(item: Any, *, max_text: int) -> Any:
    if not isinstance(item, dict):
        return _truncate_str(item, max_text)
    keep_keys = (
        "id",
        "defect_id",
        "swarm_id",
        "severity",
        "level",
        "status",
        "title",
        "file",
        "line",
        "summary",
        "detail",
        "message",
        "remarks",
    )
    out: dict[str, Any] = {}
    for key in keep_keys:
        if key in item and item[key] not in (None, "", []):
            val = item[key]
            if isinstance(val, str):
                out[key] = _truncate_str(val, max_text)
            elif isinstance(val, list):
                out[key] = [_truncate_str(x, max_text) for x in val[:3]]
            else:
                out[key] = val
    if not out:
        for key, val in list(item.items())[:4]:
            out[key] = _truncate_str(val, max_text) if isinstance(val, str) else val
    return out


def defect_priority_key(item: Any, active_swarm_ids: set[str]) -> tuple[int, int]:
    """Rank defects: active swarm first, then P0/critical/fail -> P1/major/high -> other."""
    if not isinstance(item, dict):
        return (2, 2)
    sid = str(item.get("swarm_id") or "")
    sev = str(item.get("severity") or item.get("level") or "").lower()
    in_active = 0 if sid in active_swarm_ids else 1
    if any(tok in sev for tok in ("p0", "critical", "fail")):
        sev_rank = 0
    elif any(tok in sev for tok in ("p1", "major", "high")):
        sev_rank = 1
    else:
        sev_rank = 2
    return (in_active, sev_rank)


def build_single_swarm_packet(
    scan: dict[str, Any],
    swarm_entry: dict[str, Any],
    *,
    reason: str,
    is_priority: bool,
    triggered_at: str,
    schema: str = SCHEMA_TRIGGER_FALLBACK,
    sensor_version: str = "1.1",
) -> dict[str, Any]:
    """Build a strictly isolated single-swarm trigger packet with zero cross-swarm bleed."""
    sid = str(swarm_entry.get("swarm_id") or "").strip()
    sid_short = sid[:8] if sid else ""

    own_defects: list[dict[str, Any]] = []
    seen_def_keys: set[str] = set()
    for src in (swarm_entry.get("open_defects") or [], scan.get("open_defects") or []):
        for item in src:
            if not isinstance(item, dict):
                continue
            if str(item.get("swarm_id") or "").strip() != sid:
                continue
            dedup_key = str(item.get("id") or item.get("defect_id") or json.dumps(item, sort_keys=True))
            if dedup_key not in seen_def_keys:
                seen_def_keys.add(dedup_key)
                own_defects.append(dict(item))

    own_shots: list[str] = []
    for shot in swarm_entry.get("fresh_screenshots") or []:
        if shot and shot not in own_shots and len(own_shots) < 32:
            own_shots.append(str(shot))

    own_hygiene = [
        str(w)
        for w in (scan.get("hygiene_warnings") or [])
        if sid and (sid in str(w) or (sid_short and sid_short in str(w)))
    ]

    clean_swarm = dict(swarm_entry)
    clean_swarm["open_defects"] = own_defects
    clean_swarm["fresh_screenshots"] = own_shots
    new_done = int(swarm_entry.get("new_done") or 0)
    return {
        "schema": schema,
        "sensor_version": sensor_version,
        "triggered_at": triggered_at,
        "swarm_id": sid,
        "isolated": True,
        "reason": reason,
        "is_pre_go": bool(swarm_entry.get("has_pre_go")),
        "is_priority": is_priority,
        "delta_done_global": new_done,
        "max_delta_swarm": new_done,
        "wave_completed_swarms": [sid] if sid and sid in (scan.get("wave_completed_swarms") or []) else [],
        "pre_go_swarms": [sid] if sid and sid in (scan.get("pre_go_swarms") or []) else [],
        "urgent_swarms": [sid] if sid and sid in (scan.get("urgent_swarms") or []) else [],
        "hygiene_warnings": own_hygiene,
        "new_screenshots": own_shots,
        "open_defects": own_defects,
        "swarms": [clean_swarm],
    }


def split_isolated_packets(packet: dict[str, Any]) -> list[dict[str, Any]]:
    """Split a multi-swarm trigger packet into strictly isolated single-swarm packets."""
    swarms = packet.get("swarms") if isinstance(packet.get("swarms"), list) else []
    out: list[dict[str, Any]] = []
    for entry in swarms:
        if not isinstance(entry, dict) or not str(entry.get("swarm_id") or "").strip():
            continue
        out.append(
            build_single_swarm_packet(
                packet,
                entry,
                reason=str(packet.get("reason") or "isolated"),
                is_priority=bool(packet.get("is_priority")),
                triggered_at=str(packet.get("triggered_at") or ""),
                schema=str(packet.get("schema") or SCHEMA_TRIGGER_FALLBACK),
                sensor_version=str(packet.get("sensor_version") or "1.1"),
            )
        )
    return out


def filter_remarks_for_swarm(
    remarks: list[str],
    recipient_swarm_id: str,
    *,
    defect_owners: dict[str, str] | None = None,
    known_swarm_ids: set[str] | list[str] | None = None,
    target_tokens: list[str] | None = None,
    global_infra_markers: tuple[str, ...] = GLOBAL_INFRA_REMARK_MARKERS,
) -> tuple[list[str], list[str]]:
    """Partition ``remarks`` into ``(scoped_for_swarm, quarantined_foreign_or_global)``.

    Quarantines remarks that:
      1. Cite ``DEF-xxxxxx`` IDs owned exclusively by foreign swarms.
      2. Mention a foreign full UUID without naming the recipient swarm or its tokens.
      3. Mention a known foreign 8-char swarm prefix without naming the recipient.
      4. Describe global heartbeat infrastructure rather than the recipient swarm.
    """
    rid = str(recipient_swarm_id or "").strip().lower()
    rid8 = rid[:8] if len(rid) >= 8 else rid

    owners_norm = {str(k).strip().lower(): str(v).strip().lower() for k, v in (defect_owners or {}).items() if k and v}
    known_sids = {str(s).strip().lower() for s in (known_swarm_ids or []) if str(s).strip()}
    known_sids.update(owners_norm.values())
    foreign_prefixes = {s[:8] for s in known_sids if s != rid and len(s) >= 8 and s[:8] != rid8}
    own_toks = [t.strip().lower() for t in (target_tokens or []) if t and len(t.strip()) >= 5]

    scoped: list[str] = []
    quarantined: list[str] = []
    for rem in remarks or []:
        text = str(rem or "").strip()
        if not text:
            continue
        low = text.lower()

        mentions_target = bool(
            (rid and rid in low)
            or (rid8 and re.search(rf"\b{re.escape(rid8)}\b", low))
            or any(tok in low for tok in own_toks)
        )

        cited_defs = [d.lower() for d in DEFECT_ID_RE.findall(low)]
        known_cited_owners = {owners_norm[d] for d in cited_defs if d in owners_norm}
        if known_cited_owners:
            if rid not in known_cited_owners:
                quarantined.append(text)
            else:
                scoped.append(text)
            continue

        found_uuids = {u.lower() for u in UUID_RE.findall(low)}
        foreign_uuids = {u for u in found_uuids if u != rid}
        if foreign_uuids and not mentions_target:
            quarantined.append(text)
            continue

        if (
            foreign_prefixes
            and not mentions_target
            and any(re.search(rf"\b{re.escape(pref)}\b", low) for pref in foreign_prefixes)
        ):
            quarantined.append(text)
            continue

        if not mentions_target and any(marker in low for marker in global_infra_markers):
            quarantined.append(text)
            continue

        scoped.append(text)
    return scoped, quarantined


def attribute_remarks_to_swarms(
    remarks: list[str],
    packet_swarms: list[Any],
    *,
    defect_owners: dict[str, str] | None = None,
    known_swarm_ids: set[str] | list[str] | None = None,
) -> dict[str, list[str]]:
    """Attribute remarks strictly to their owning ``swarm_id`` without cross-swarm broadcast."""
    valid_swarms = [
        s for s in (packet_swarms or []) if isinstance(s, dict) and str(s.get("swarm_id") or "").strip()
    ]
    if not valid_swarms:
        return {"global": [str(r) for r in remarks if str(r).strip()]} if remarks else {}

    all_known = {str(s).strip().lower() for s in (known_swarm_ids or []) if str(s).strip()}
    inferred_owners = dict(defect_owners or {})
    tokens_by_sid: dict[str, list[str]] = {}

    for swarm in valid_swarms:
        sid = str(swarm["swarm_id"]).strip()
        all_known.add(sid.lower())
        toks: list[str] = [sid.lower()]
        if len(sid) >= 8:
            toks.append(sid[:8].lower())
        title = str(swarm.get("title") or "").strip().lower()
        if len(title) >= 8:
            toks.append(title)
        for shot in swarm.get("fresh_screenshots") or []:
            bname = Path(str(shot)).name.lower()
            if len(bname) >= 5:
                toks.append(bname)
        for adir in swarm.get("artifact_dirs_mentioned") or []:
            ad_str = str(adir).strip().lower()
            if len(ad_str) >= 6:
                toks.append(ad_str)
        for item in swarm.get("open_defects") or []:
            if isinstance(item, dict):
                did = str(item.get("id") or item.get("defect_id") or "").strip().lower()
                if len(did) >= 6:
                    toks.append(did)
                    inferred_owners.setdefault(did, sid.lower())
        tokens_by_sid[sid] = list(dict.fromkeys(toks))

    if len(valid_swarms) == 1:
        sid = str(valid_swarms[0]["swarm_id"]).strip()
        scoped, quarantined = filter_remarks_for_swarm(
            remarks,
            sid,
            defect_owners=inferred_owners,
            known_swarm_ids=all_known,
            target_tokens=tokens_by_sid.get(sid, []),
        )
        routed_single: dict[str, list[str]] = {}
        if scoped:
            routed_single[sid] = scoped
        if quarantined:
            routed_single["global"] = quarantined
        return routed_single

    routed: dict[str, list[str]] = {}
    for rem in remarks:
        text = str(rem or "").strip()
        if not text:
            continue
        low = text.lower()
        matched = [sid for sid, toks in tokens_by_sid.items() if any(tok in low for tok in toks)]
        if len(matched) == 1:
            cand_sid = matched[0]
            scoped_one, _ = filter_remarks_for_swarm(
                [text],
                cand_sid,
                defect_owners=inferred_owners,
                known_swarm_ids=all_known,
                target_tokens=tokens_by_sid.get(cand_sid, []),
            )
            dest = cand_sid if scoped_one else "global"
        else:
            dest = "global"
        routed.setdefault(dest, []).append(text)
    return routed


def _minimal_defect_stub(item: Any, *, max_summary: int = 72) -> dict[str, Any]:
    if not isinstance(item, dict):
        return {"summary": _truncate_str(str(item), max_summary)}
    stub: dict[str, Any] = {}
    did = str(item.get("id") or item.get("defect_id") or "").strip()
    if did:
        stub["id"] = did[:24]
    sev = str(item.get("severity") or item.get("level") or "").strip()
    if sev:
        stub["sev"] = sev[:16]
    sid = str(item.get("swarm_id") or "").strip()
    if sid:
        stub["swarm_id"] = sid[:12]
    summary = ""
    for fk in ("title", "summary", "detail", "message"):
        val = item.get(fk)
        if isinstance(val, str) and val.strip():
            summary = val.strip()
            break
    if not summary and isinstance(item.get("remarks"), list):
        for rem in item["remarks"]:
            if isinstance(rem, str) and rem.strip():
                summary = rem.strip()
                break
    if summary:
        stub["summary"] = _truncate_str(summary, max_summary)
    return stub


def compact_packet_evidence(
    packet: dict[str, Any],
    *,
    max_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES,
    fenced: bool = True,
) -> str:
    """Serialize a trigger packet within ``max_bytes`` as guaranteed-valid JSON.

    NEVER performs raw string slicing mid-JSON. Uses progressive structured pruning
    and explicitly reserves space for top P0/critical/fail defect IDs even under tight
    byte budgets (e.g. 512B or 2048B).
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be > 0")

    def _render(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        return fence_untrusted_evidence(raw) if fenced else raw

    def _fits(obj: dict[str, Any]) -> str | None:
        rendered = _render(obj)
        return rendered if len(rendered.encode("utf-8")) <= max_bytes else None

    fast = _fits(packet)
    if fast is not None:
        return fast

    work: dict[str, Any] = copy.deepcopy(packet) if isinstance(packet, dict) else {"data": packet}
    pruned: list[str] = []

    def _mark_and_check(tag: str) -> str | None:
        if tag not in pruned:
            pruned.append(tag)
        work["_evidence_compacted"] = {"compacted": True, "pruned": list(pruned)}
        return _fits(work)

    swarms = work.get("swarms") if isinstance(work.get("swarms"), list) else []
    active_sids = {str(s.get("swarm_id") or "") for s in swarms if isinstance(s, dict) and s.get("swarm_id")}
    orig_defects_raw = work.get("open_defects") if isinstance(work.get("open_defects"), list) else []
    orig_defects_sorted = sorted(orig_defects_raw, key=lambda d: defect_priority_key(d, active_sids))

    # Stage 1: Deduplicate per-swarm open_defects & compact top-level open_defects
    deduped = False
    for s in swarms:
        if isinstance(s, dict) and isinstance(s.get("open_defects"), list) and s["open_defects"]:
            ids = [
                str(d.get("id") or d.get("defect_id") or "")
                for d in s["open_defects"]
                if isinstance(d, dict) and (d.get("id") or d.get("defect_id"))
            ]
            s.pop("open_defects", None)
            if ids:
                s["open_defect_ids"] = ids
            deduped = True
    if deduped:
        hit = _mark_and_check("dedup_swarm_open_defects")
        if hit is not None:
            return hit

    if isinstance(work.get("open_defects"), list) and work["open_defects"]:
        orig_defects = work["open_defects"]
        sorted_defects = sorted(orig_defects, key=lambda d: defect_priority_key(d, active_sids))
        for max_txt in (220, 120):
            work["open_defects"] = [_compact_defect_item(d, max_text=max_txt) for d in sorted_defects]
            hit = _mark_and_check(f"compact_open_defects_{max_txt}")
            if hit is not None:
                return hit
        for limit in (8, 4, 2):
            if len(work["open_defects"]) > limit:
                work["open_defects_omitted"] = len(orig_defects) - limit
                work["open_defects"] = work["open_defects"][:limit]
                hit = _mark_and_check(f"cap_open_defects_{limit}")
                if hit is not None:
                    return hit

    # Stage 2: Compact verbose per-swarm fields while keeping wave structure intact
    if swarms:
        members_compacted = False
        for s in swarms:
            if isinstance(s, dict) and isinstance(s.get("members"), dict):
                s["members"] = {
                    str(k): (str(v.get("wake_mode") or "unknown") + ("(killed)" if v.get("killed") else ""))
                    if isinstance(v, dict)
                    else _truncate_str(str(v), 40)
                    for k, v in s["members"].items()
                }
                members_compacted = True
        if members_compacted:
            hit = _mark_and_check("compact_members")
            if hit is not None:
                return hit

        for s in swarms:
            if isinstance(s, dict):
                s.pop("done_snippets", None)
                if isinstance(s.get("fresh_screenshots"), list) and len(s["fresh_screenshots"]) > 4:
                    s["fresh_screenshots"] = s["fresh_screenshots"][:4]
                if isinstance(s.get("artifact_dirs_mentioned"), list) and len(s["artifact_dirs_mentioned"]) > 4:
                    s["artifact_dirs_mentioned"] = s["artifact_dirs_mentioned"][:4]
        if isinstance(work.get("new_screenshots"), list) and len(work["new_screenshots"]) > 6:
            work["new_screenshots"] = work["new_screenshots"][:6]
        hit = _mark_and_check("trim_snippets_and_paths")
        if hit is not None:
            return hit

        for msg_chars, item_chars in ((320, 140), (160, 100), (90, 72)):
            for s in swarms:
                if not isinstance(s, dict):
                    continue
                if isinstance(s.get("new_board_messages"), list):
                    for msg in s["new_board_messages"]:
                        if isinstance(msg, dict) and isinstance(msg.get("text"), str):
                            msg["text"] = _truncate_str(msg["text"], msg_chars)
                if isinstance(s.get("urgent_alerts"), list):
                    s["urgent_alerts"] = [_truncate_str(a, item_chars) for a in s["urgent_alerts"][:6]]
                if isinstance(s.get("plan_tasks"), list):
                    compacted_tasks = []
                    for pt in s["plan_tasks"][:12]:
                        if isinstance(pt, dict):
                            compacted_tasks.append(
                                {k: (_truncate_str(v, item_chars) if isinstance(v, str) else v) for k, v in pt.items()}
                            )
                        else:
                            compacted_tasks.append(_truncate_str(pt, item_chars))
                    s["plan_tasks"] = compacted_tasks
            hit = _mark_and_check(f"trim_wave_texts_{msg_chars}")
            if hit is not None:
                return hit

        for max_msgs in (6, 3, 1):
            changed = False
            for s in swarms:
                if isinstance(s, dict) and isinstance(s.get("new_board_messages"), list):
                    cur_len = len(s["new_board_messages"])
                    if cur_len > max_msgs:
                        prev_omit = int(s.get("new_board_messages_omitted") or 0)
                        s["new_board_messages_omitted"] = prev_omit + (cur_len - max_msgs)
                        s["new_board_messages"] = s["new_board_messages"][-max_msgs:]
                        changed = True
            if changed:
                hit = _mark_and_check(f"cap_board_messages_{max_msgs}")
                if hit is not None:
                    return hit

    if isinstance(work.get("open_defects"), list) and work["open_defects"]:
        work["open_defects_count"] = len(work["open_defects"]) + int(work.get("open_defects_omitted") or 0)
        work["open_defect_ids"] = [
            str(d.get("id") or d.get("defect_id") or "")
            for d in work["open_defects"]
            if isinstance(d, dict) and (d.get("id") or d.get("defect_id"))
        ][:10]
        work.pop("open_defects", None)
        work.pop("open_defects_omitted", None)
        hit = _mark_and_check("summarize_open_defects")
        if hit is not None:
            return hit

    for opt_key in ("hygiene_warnings", "ui_hygiene_warnings", "new_screenshots", "open_defect_ids"):
        if opt_key in work:
            work.pop(opt_key, None)
            hit = _mark_and_check(f"drop_{opt_key}")
            if hit is not None:
                return hit

    if swarms:
        for s in swarms:
            if not isinstance(s, dict):
                continue
            for aux in ("fresh_screenshots", "artifact_dirs_mentioned", "members", "open_defect_ids"):
                s.pop(aux, None)
            if isinstance(s.get("plan_tasks"), list) and len(s["plan_tasks"]) > 3:
                s["plan_tasks_omitted"] = len(s["plan_tasks"]) - 3
                s["plan_tasks"] = s["plan_tasks"][:3]
        hit = _mark_and_check("trim_swarm_aux_fields")
        if hit is not None:
            return hit

    # Stage 3: Tight-budget structured summary with P0/fail defect ID reservation
    minimal_swarms: list[dict[str, Any]] = []
    for s in swarms:
        if not isinstance(s, dict):
            continue
        ms: dict[str, Any] = {
            "swarm_id": str(s.get("swarm_id") or "")[:16],
            "title": _truncate_str(str(s.get("title") or ""), 48),
            "seq": f"{s.get('prev_seq', 0)}->{s.get('max_seq', 0)}",
            "new_done": int(s.get("new_done") or 0),
        }
        if s.get("has_urgent"):
            ms["urgent"] = len(s.get("urgent_alerts") or [])
        if s.get("plan_tasks"):
            ms["plan_tasks"] = len(s.get("plan_tasks") or [])
        if s.get("new_board_messages"):
            ms["msgs"] = len(s.get("new_board_messages") or [])
        minimal_swarms.append(ms)

    minimal: dict[str, Any] = {
        "schema": work.get("schema", SCHEMA_TRIGGER_FALLBACK),
        "reason": _truncate_str(str(work.get("reason") or ""), 64),
        "delta_done_global": work.get("delta_done_global", 0),
        "compacted": True,
        "swarms": minimal_swarms,
    }

    total_swarms = len(minimal_swarms)
    total_defects = len(orig_defects_sorted)
    if total_defects:
        p0_fail_count = sum(1 for d in orig_defects_sorted if defect_priority_key(d, active_sids)[1] == 0)
        minimal["open_defects_count"] = total_defects
        minimal["p0_fail_count"] = p0_fail_count
        prioritized_ids: list[str] = [
            did
            for d in orig_defects_sorted
            if isinstance(d, dict)
            for did in (str(d.get("id") or d.get("defect_id") or "").strip()[:24],)
            if did
        ]

        if _fits(minimal) is None:
            minimal["reason"] = _truncate_str(str(work.get("reason") or ""), 24)
            for ms in minimal_swarms:
                ms["title"] = _truncate_str(str(ms.get("title") or ""), 20)
                ms.pop("plan_tasks", None)
                ms.pop("msgs", None)

        base_hit = _fits(minimal)
        kept_stubs: list[dict[str, Any]] = []
        if base_hit is not None:
            for d in orig_defects_sorted:
                stub = _minimal_defect_stub(d, max_summary=72)
                cand_stubs = [*kept_stubs, stub]
                minimal["open_defects"] = cand_stubs
                rem = total_defects - len(cand_stubs)
                if rem > 0:
                    minimal["open_defects_omitted"] = rem
                else:
                    minimal.pop("open_defects_omitted", None)
                hit = _fits(minimal)
                if hit is not None:
                    kept_stubs = cand_stubs
                    base_hit = hit
                else:
                    if kept_stubs:
                        minimal["open_defects"] = kept_stubs
                        minimal["open_defects_omitted"] = total_defects - len(kept_stubs)
                    else:
                        minimal.pop("open_defects", None)
                        minimal.pop("open_defects_omitted", None)
                    break
            if kept_stubs:
                return base_hit

        if prioritized_ids:
            if base_hit is not None:
                kept_ids: list[str] = []
                for did in prioritized_ids:
                    cand_ids = [*kept_ids, did]
                    minimal["open_defect_ids"] = cand_ids
                    hit = _fits(minimal)
                    if hit is not None:
                        kept_ids = cand_ids
                        base_hit = hit
                    else:
                        if kept_ids:
                            minimal["open_defect_ids"] = kept_ids
                        else:
                            minimal.pop("open_defect_ids", None)
                        break
                if kept_ids:
                    return base_hit

            trimmed_reason = _truncate_str(str(work.get("reason") or ""), 16)
            reserve_ids: list[str] = []
            for k in (min(3, len(prioritized_ids)), 2, 1):
                if k <= 0:
                    break
                probe = dict(minimal)
                probe["reason"] = trimmed_reason
                probe["swarms"] = []
                if total_swarms:
                    probe["swarms_total"] = total_swarms
                    probe["swarms_omitted"] = total_swarms
                probe["open_defect_ids"] = prioritized_ids[:k]
                if _fits(probe) is not None:
                    reserve_ids = prioritized_ids[:k]
                    break

            if reserve_ids:
                minimal["open_defect_ids"] = list(reserve_ids)
                minimal["reason"] = _truncate_str(str(work.get("reason") or ""), 24)
                for ms in minimal_swarms:
                    ms["title"] = _truncate_str(str(ms.get("title") or ""), 20)
                    ms.pop("plan_tasks", None)
                    ms.pop("msgs", None)
                hit = _fits(minimal)

                if hit is None:
                    minimal["reason"] = trimmed_reason
                    for ms in minimal_swarms:
                        ms["swarm_id"] = str(ms.get("swarm_id") or "")[:8]
                        ms["title"] = _truncate_str(str(ms.get("title") or ""), 12)
                        ms.pop("urgent", None)
                    hit = _fits(minimal)

                if hit is None and minimal_swarms:
                    omitted_for_defects = 0
                    minimal["swarms_total"] = total_swarms
                    while minimal_swarms:
                        minimal_swarms.pop()
                        omitted_for_defects += 1
                        minimal["swarms_omitted"] = omitted_for_defects
                        hit = _fits(minimal)
                        if hit is not None:
                            break

                if hit is not None:
                    kept_ids = list(reserve_ids)
                    base_hit = hit
                    for did in prioritized_ids[len(reserve_ids) :]:
                        cand_ids = [*kept_ids, did]
                        minimal["open_defect_ids"] = cand_ids
                        more_hit = _fits(minimal)
                        if more_hit is not None:
                            kept_ids = cand_ids
                            base_hit = more_hit
                        else:
                            minimal["open_defect_ids"] = kept_ids
                            break
                    return base_hit
                minimal.pop("open_defect_ids", None)

        if base_hit is not None:
            return base_hit
    else:
        hit = _fits(minimal)
        if hit is not None:
            return hit

    for dk in ("open_defects", "open_defects_omitted", "open_defect_ids", "p0_fail_count", "open_defects_count"):
        if dk in minimal:
            minimal.pop(dk, None)
            hit = _fits(minimal)
            if hit is not None:
                return hit

    omitted = 0
    while minimal_swarms:
        minimal_swarms.pop()
        omitted += 1
        minimal["swarms_omitted"] = omitted
        hit = _fits(minimal)
        if hit is not None:
            return hit

    for key in ("swarms", "delta_done_global", "reason", "schema", "swarms_omitted"):
        minimal.pop(key, None)
        hit = _fits(minimal)
        if hit is not None:
            return hit

    for floor in ({"compacted": True}, {}):
        hit = _fits(floor)
        if hit is not None:
            return hit
    return _render({})
