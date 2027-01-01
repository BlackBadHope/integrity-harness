"""5-transition zero-LLM FSM Tick Loop for Arbiter Supreme Arbiter."""
from __future__ import annotations
import datetime
import json
import logging
from pathlib import Path
from typing import Any
import adapters
import friday_driver
from formatter import build_status_card
from fsm_policy import choose_transition, is_kill_switch_active, wake_lock_waits
from lock_arbitrator import evaluate_lock, pick_next_ready_item
from models import (ALLOW_AUTO_CLASSES, DEFAULT_FRIDAY_MAX_CONCURRENT, DEFAULT_FRIDAY_MAX_HOPS_PER_HOUR, DEFAULT_FRIDAY_MAX_LINEAGE_HOPS_PER_HOUR, DEFAULT_FRIDAY_MAX_SPAWNS_PER_HOUR, DEFAULT_FRIDAY_MODEL, DEFAULT_STATE_DIR, FRIDAY_MAX_CONCURRENT_UPPER, FRIDAY_MAX_HOPS_UPPER, FRIDAY_MAX_SPAWNS_UPPER, HARD_WALL_CLASSES, TRUSTED_ZONE, UNTRUSTED_ZONES, canonical_json, normalize_rel_path, normalize_scope, parse_bool_strict, parse_finite_float, parse_int_safe, parse_taint_zone, parse_utc, scrub_secrets, sha256_hex, utc_iso,)
from work_graph import ArbiterWorkGraph, _SEVERITY_TIER
_TRANSIENT_HOLD_REASONS = frozenset({"mcp_fleet_degraded", "tier2_hourly_cap", "arbiter_inflight_cap", "pulse_unavailable", "dispatch_fallback", "dispatch_duplicate", "concurrent_state_or_kill", "live_dispatch_failed", "live_dispatch_timeout", "agy_rotation_lock_held",})
def _reap_stale_states(graph: ArbiterWorkGraph, *, now: str, mode: str, mcp_fleet_ok: bool, items_by_id: dict[str, dict[str, Any]], stale_queued_s: float = 7200.0, stale_hold_s: float = 86400.0, diag_hold_s: float = 21600.0, requeue_cooldown_s: float = 180.0,) -> dict[str, Any]:
  summary = {"queued_reaped": 0, "hold_done_completed": 0, "hold_expired": 0, "hold_requeued": 0, "rsi_suppressed": 0, "state_changed": False}
  if mode != "selective":
    return summary
  now_ts = parse_utc(now)
  if now_ts <= 0:
    return summary
  defer_map: dict[str, str] = {}
  try:
    raw_df = graph.get_meta("deferred_items_until", "{}")
    parsed_df = json.loads(raw_df) if raw_df else {}
    if isinstance(parsed_df, dict):
      defer_map = {str(k): str(v) for k, v in parsed_df.items()}
  except Exception:
    defer_map = {}
  if hasattr(graph, "list_dispatches_by_status"):
    stale_cands = [(r, "expired_dry_queued") for r in graph.list_dispatches_by_status("queued", limit=50) if str(r.get("target_plane") or "") in ("worker_pool", "pantheon_kahn", "local_agy", "arbiter_scoped_rw")] + [(r, "expired_local_agy_running") for r in graph.list_dispatches_by_status("running", limit=50) if str(r.get("target_plane") or "") == "local_agy"]
    for drow, reap_err in stale_cands:
      cts = parse_utc(str(drow.get("created_utc") or "")) or parse_utc(str(drow.get("updated_utc") or ""))
      if cts <= 0:
        continue
      age_s = max(0.0, now_ts - cts)
      if age_s < stale_queued_s:
        continue
      iid = str(drow.get("item_id") or "")
      it = items_by_id.get(iid) or graph.get_item(iid)
      if it:
        ac_chk = str(it.get("action_class") or "").strip().lower()
        tz_chk = parse_taint_zone(it.get("taint_zone"))
        if (ac_chk not in ALLOW_AUTO_CLASSES
          or ac_chk in HARD_WALL_CLASSES
          or tz_chk != TRUSTED_ZONE
          or parse_bool_strict(it.get("owner_required"), True)
          or str(it.get("severity") or "").upper() == "P0"):
          continue
      graph.update_dispatch_status(str(drow["dispatch_id"]), status="cancelled", external_ref=str(drow.get("external_ref") or ""), error_code=reap_err,)
      if it and it.get("status") == "IN_PROGRESS":
        tz = parse_taint_zone(it.get("taint_zone"))
        before_sha = str(it.get("state_hash") or "")
        target_st = "SUPPRESSED" if age_s >= stale_hold_s else "READY"
        upd, ok = graph.upsert_item({"item_id": iid, "status": target_st, "taint_zone": tz}, expected_state_hash=before_sha)
        if ok:
          items_by_id[iid] = upd
          graph.append_decision(item_id=iid, transition="NOOP_IDLE", mode=mode, reason_code="stale_queued_dry_reaped", reason_text=f"Cancelled stale dry queued dispatch {drow['dispatch_id']} (age_h={round(age_s/3600.0,1)}) -> {target_st}", state_hash_before=before_sha, state_hash_after=str(upd.get("state_hash") or ""), taint_zone=tz,)
          summary["state_changed"] = True
      summary["queued_reaped"] += 1
  hold_items = [it for it in items_by_id.values() if it.get("status") == "HOLD"]
  if not hold_items:
    return summary
  conn = getattr(graph, "_conn", None)
  lock = getattr(graph, "_lock", None)
  for it in hold_items:
    iid = str(it.get("item_id") or "")
    lane = str(it.get("lane") or "")
    ac = str(it.get("action_class") or "").strip().lower()
    tz = parse_taint_zone(it.get("taint_zone"))
    sev = str(it.get("severity") or "P2").upper()
    if not iid or ac not in ALLOW_AUTO_CLASSES or ac in HARD_WALL_CLASSES or tz != TRUSTED_ZONE or parse_bool_strict(it.get("owner_required"), True) or sev == "P0":
      continue
    if parse_utc(defer_map.get(iid, "")) > now_ts:
      continue
    upd_ts = parse_utc(str(it.get("updated_utc") or ""))
    age_s = max(0.0, now_ts - upd_ts) if upd_ts > 0 else 0.0
    before_sha = str(it.get("state_hash") or "")
    last_disp_status = ""
    last_dec_reason = ""
    last_dec_text=""
    if conn is not None and lock is not None:
      with lock:
        dr = conn.execute("SELECT status FROM arbiter_dispatches WHERE item_id=? ORDER BY created_utc DESC LIMIT 1", (iid,)).fetchone()
        if dr:
          last_disp_status = str(dr[0] or "").lower()
        decr=conn.execute("SELECT reason_code, reason_text FROM arbiter_decisions WHERE item_id=? ORDER BY seq DESC LIMIT 1",(iid,)).fetchone()
        if decr:
          last_dec_reason = str(decr[0] or "").lower()
          last_dec_text=str(decr[1] or "").lower()
    is_already_dispatched_hold=(last_dec_reason in ("already_dispatched","duplicate_dispatch","dispatch_duplicate") or (last_dec_reason=="dispatch_fallback" and last_dec_text.strip().startswith(("already_dispatched","skip:already_dispatched","blocked:already_dispatched"))))
    if lane == "rsi_followup" and ac == "read_only":
      if age_s >= diag_hold_s:
        upd, ok = graph.upsert_item({"item_id": iid, "status": "SUPPRESSED", "taint_zone": tz}, expected_state_hash=before_sha)
        if ok:
          items_by_id[iid] = upd
          graph.append_decision(item_id=iid, transition="NOOP_IDLE", mode=mode, reason_code="rsi_hold_stale_suppressed", reason_text=f"Archived stale RSI HOLD diagnostic cert (age_h={round(age_s/3600.0,1)})", state_hash_before=before_sha, state_hash_after=str(upd.get("state_hash") or ""), taint_zone=tz,)
          summary["rsi_suppressed"] += 1
          summary["state_changed"] = True
      elif last_dec_reason in _TRANSIENT_HOLD_REASONS and not is_already_dispatched_hold and age_s>=requeue_cooldown_s and mcp_fleet_ok:
        upd, ok = graph.upsert_item({"item_id": iid, "status": "READY", "taint_zone": tz}, expected_state_hash=before_sha)
        if ok:
          items_by_id[iid] = upd
          graph.append_decision(item_id=iid, transition="NOOP_IDLE", mode=mode, reason_code="hold_transient_requeued", reason_text=f"Requeued transient RSI HOLD ({last_dec_reason}) after cooldown ({int(age_s)}s)", state_hash_before=before_sha, state_hash_after=str(upd.get("state_hash") or ""), taint_zone=tz,)
          summary["hold_requeued"] += 1
          summary["state_changed"] = True
      continue
    if last_disp_status == "completed" and last_dec_reason in _TRANSIENT_HOLD_REASONS:
      had_hold_verdict = False
      if conn is not None and lock is not None:
        with lock:
          hv = conn.execute("SELECT 1 FROM arbiter_decisions WHERE item_id=? AND reason_code IN ('sentinel_ro_diagnostic_hold','live_dispatch_verified_biba_hold') LIMIT 1", (iid,),).fetchone()
          had_hold_verdict = hv is not None
      if not had_hold_verdict:
        upd, ok = graph.upsert_item({"item_id": iid, "status": "DONE", "taint_zone": tz}, expected_state_hash=before_sha)
        if ok:
          items_by_id[iid] = upd
          graph.append_decision(item_id=iid, transition="NOOP_IDLE", mode=mode, reason_code="hold_already_completed_reaped", reason_text=f"Closed HOLD item whose live dispatch completed cleanly (bounce={last_dec_reason})", state_hash_before=before_sha, state_hash_after=str(upd.get("state_hash") or ""), taint_zone=tz,)
          summary["hold_done_completed"] += 1
          summary["state_changed"] = True
        continue
    eff_stale_limit = diag_hold_s if (lane == "sentinel_ro" and ac in ("read_only", "worker_pool_ro")) else stale_hold_s
    if age_s >= eff_stale_limit:
      upd, ok = graph.upsert_item({"item_id": iid, "status": "SUPPRESSED", "taint_zone": tz}, expected_state_hash=before_sha)
      if ok:
        items_by_id[iid] = upd
        graph.append_decision(item_id=iid, transition="NOOP_IDLE", mode=mode, reason_code="hold_stale_expired", reason_text=f"Suppressed expired stale HOLD diagnostic item (age_h={round(age_s/3600.0,1)})", state_hash_before=before_sha, state_hash_after=str(upd.get("state_hash") or ""), taint_zone=tz,)
        summary["hold_expired"] += 1
        summary["state_changed"] = True
      continue
    if last_dec_reason in _TRANSIENT_HOLD_REASONS and not is_already_dispatched_hold and age_s>=requeue_cooldown_s:
      if ac in ("read_only", "worker_pool_ro") and not mcp_fleet_ok:
        continue
      upd, ok = graph.upsert_item({"item_id": iid, "status": "READY", "taint_zone": tz}, expected_state_hash=before_sha)
      if ok:
        items_by_id[iid] = upd
        graph.append_decision(item_id=iid, transition="NOOP_IDLE", mode=mode, reason_code="hold_transient_requeued", reason_text=f"Requeued transient HOLD ({last_dec_reason}) after cooldown ({int(age_s)}s)", state_hash_before=before_sha, state_hash_after=str(upd.get("state_hash") or ""), taint_zone=tz,)
        summary["hold_requeued"] += 1
        summary["state_changed"] = True
  return summary
def _friday_paths_overlap(pa: set[str], pb: set[str]) -> list[str]:
  hits: list[str] = []
  for a in pa:
    for b in pb:
      if a == b or a in ("*", ".") or b in ("*", ".") or a.startswith(b + "/") or b.startswith(a + "/"):
        hits.append(a if len(a) >= len(b) else b)
  return sorted(set(hits))


def _friday_chats_to_peers(active_chats: list[dict[str, Any]]) -> list[dict[str, Any]]:
  peers: list[dict[str, Any]] = []
  for it in active_chats:
    tps = [str(p).strip() for p in (it.get("target_paths") if isinstance(it.get("target_paths"), list) else []) if str(p).strip()]
    scope = normalize_scope(str(it.get("scope_key") or "global"))
    ac = str(it.get("action_class") or "read_only").strip().lower()
    if ac in ("read_only", "worker_pool_ro"):
      if not tps and scope == "global":
        continue
      peers.append({
        "root_cid": str(it.get("active_cid") or it.get("item_id") or ""),
        "scope_key": scope,
        "files": list(tps),
        "mode": "read",
        "turn_status": "open",
        "age_s": 0.0,
      })
      continue
    peers.append({
      "root_cid": str(it.get("active_cid") or it.get("item_id") or ""),
      "scope_key": scope,
      "files": list(tps) if tps else ["*"],
      "mode": "write",
      "turn_status": "open",
      "age_s": 0.0,
    })
  return peers


def run_tick(graph: ArbiterWorkGraph, *, state_dir: Path | None = None, kill_path: Path | None = None, ingest_live: bool = True, execute_dry_packs: bool = False, execute_live_ro: bool = False, auto_renew_ro_only: bool = False, agy_quota_pct: float = 100.0, pulse_override: dict[str, Any] | None = None, ls_env: dict[str, str] | None = None, cognitive_slot_status: dict[str, Any] | None = None,) -> dict[str, Any]:
  """Run one bounded zero-LLM Supreme Arbiter tick and commit audit ledger entries."""
  sdir = Path(state_dir or DEFAULT_STATE_DIR)
  sdir.mkdir(parents=True, exist_ok=True)
  now = utc_iso()
  mode = graph.get_mode()
  kill_active, kill_reason = is_kill_switch_active(kill_path)
  if kill_active or mode == "off":
    reason = kill_reason if kill_active else "mode_off"
    entry = graph.append_decision(item_id="system:tick", transition="NOOP_IDLE", mode=mode, reason_code="kill_switch_active" if kill_active else "mode_off", reason_text=reason, state_hash_before="", state_hash_after="", taint_zone=TRUSTED_ZONE,)
    graph.set_meta("last_tick_utc", now)
    graph.set_meta("kill_switch_reason", kill_reason)
    items = graph.list_items(limit=200)
    chain = graph.verify_ledger_chain()
    _k_ok = bool(chain.get("ok", False))
    _k_sla = [] if _k_ok else ["LEDGER_BROKEN"]
    snap = {"ok": _k_ok, "mode": mode, "driver_mode": graph.get_driver_mode() if hasattr(graph, "get_driver_mode") else "plan_only", "kill_switch": kill_active, "kill_reason": kill_reason, "last_tick_utc": now, "online_workers": 0, "active_peers": 0, "sla_alerts": _k_sla, "decisions_total": chain["count"], "chain_ok": _k_ok, "items": items, "tick_decisions": [entry], "state_changed": False}
    snap["cards"] = build_status_card(snap)
    return snap
  pulse = pulse_override if pulse_override is not None else adapters.fetch_arbiter_pulse()
  agy_deck = adapters.fetch_agy_deck_health() if (pulse_override is None and ingest_live) else None
  mcp_health = adapters.fetch_mcp_health() if (execute_live_ro or (pulse_override is None and ingest_live)) else None
  sla_alerts: list[str] = []
  mcp_fleet_ok = isinstance(mcp_health, dict)
  if execute_live_ro and not isinstance(mcp_health, dict):
    sla_alerts.append("MCP_FLEET_UNCHECKED")
  chain_pre = graph.verify_ledger_chain()
  if not chain_pre.get("ok", False):
    sla_alerts.append("LEDGER_BROKEN")
    kc_lb = friday_driver.evaluate_kill_criteria(
      graph, now=now, chain_ok=False, sla_alerts=sla_alerts,
      cognitive_slot_status=cognitive_slot_status, mcp_health=mcp_health, auto_demote=(mode == "selective"),
    )
    items_lb = graph.list_items(limit=200)
    snap_lb = {"ok": False, "error": "ledger_chain_broken", "mode": mode, "driver_mode": graph.get_driver_mode() if hasattr(graph, "get_driver_mode") else "plan_only", "kill_criteria": kc_lb, "kill_switch": False, "kill_reason": "", "pulse_ok": False, "online_workers": 0, "active_peers": 0, "sla_alerts": sla_alerts, "mcp_health": mcp_health, "decisions_total": chain_pre.get("count", 0), "chain_ok": False, "last_tick_utc": graph.get_meta("last_tick_utc", ""), "items": items_lb, "tick_decisions": [], "state_changed": False}
    snap_lb["cards"] = build_status_card(snap_lb)
    return snap_lb
  if isinstance(mcp_health, dict):
    mcp_fleet_ok = bool(mcp_health.get("ok") is True and str(mcp_health.get("mode") or "") == "rw_gated" and mcp_health.get("killswitch_ok") is True and parse_int_safe(mcp_health.get("spinning_online"), 0) > 0)
    if not mcp_fleet_ok:
      sla_alerts.append("MCP_FLEET_DEGRADED")
    if mcp_health.get("ok") is True:
      hw_n = parse_int_safe(mcp_health.get("handoff_waiting"), 0)
      if hw_n > 0:
        since_raw = graph.get_meta("handoff_waiting_since_utc", "")
        since_ts = parse_utc(since_raw)
        if since_ts <= 0:
          graph.set_meta("handoff_waiting_since_utc", now)
        elif (parse_utc(now) - since_ts) >= 300.0:
          sla_alerts.append(f"HANDOFF_STUCK:{hw_n}")
          # Halt live dispatch when spinning pool is nearly exhausted (<2) OR stuck handoffs >= spinning workers.
          spin_n = max(0, parse_int_safe(mcp_health.get("spinning_online"), 0))
          if spin_n < 2 or hw_n >= max(1, spin_n):
            mcp_fleet_ok = False
      elif graph.get_meta("handoff_waiting_since_utc", ""):
        graph.set_meta("handoff_waiting_since_utc", "")
  active_peers = pulse.get("active_peers") if isinstance(pulse.get("active_peers"), list) else []
  pulse_ok = pulse.get("ok") is True
  online_workers = max(0, parse_int_safe(pulse.get("online_workers"), 0))
  state_changed = False
  ingest_summary: dict[str, Any] = {}
  if ingest_live:
    sent_run, sent_items = adapters.read_sentinel_items(use_job23=False)
    rsi_items = adapters.read_rsi_open_items(limit=10, max_age_s=172800.0)
    mem_items = adapters.read_memory_work_queue_items(limit=25) if hasattr(adapters, "read_memory_work_queue_items") else []
    rot_items = adapters.read_rotations_items(limit=10)
    disp_items = adapters.read_robot_dispatch_tail(limit=10)
    for cand in sent_items + rsi_items + mem_items:
      existing = graph.get_item(cand["item_id"])
      ct = parse_taint_zone(cand.get("taint_zone"))
      et = parse_taint_zone(existing.get("taint_zone")) if existing else TRUSTED_ZONE
      t_esc = ct in UNTRUSTED_ZONES and et == TRUSTED_ZONE
      o_esc = bool(existing) and parse_bool_strict(cand.get("owner_required"), False) and not parse_bool_strict(existing.get("owner_required"), False)
      ca = str(cand.get("action_class") or "").strip().lower()
      ea = str(existing.get("action_class") or "").strip().lower() if existing else ""
      a_esc = bool(existing) and ca in HARD_WALL_CLASSES and ea not in HARD_WALL_CLASSES
      s_esc = bool(existing) and _SEVERITY_TIER.get(str(cand.get("severity") or "").upper(), 0) > _SEVERITY_TIER.get(str(existing.get("severity") or "").upper(), 0)
      if (existing is not None and not t_esc and not o_esc and not a_esc and not s_esc and existing.get("status") in ("IN_PROGRESS", "WAITING_OWNER", "WAITING_FOR_LOCK", "HOLD", "DONE", "SUPPRESSED") and str(existing.get("source_ref") or "") == str(cand.get("source_ref") or "")):
        continue
      _, changed = graph.upsert_item(cand)
      state_changed = state_changed or changed
    max_rot_hop = max((parse_int_safe(r.get("hop"), 0) for r in rot_items if isinstance(r, dict)), default=0)
    high_hop_roots = [str(r.get("root_cid") or "")[:12] for r in rot_items if isinstance(r, dict) and parse_int_safe(r.get("hop"), 0) >= 5][:5]
    disp_statuses = sorted({str(d.get("status") or "") for d in disp_items if isinstance(d, dict) and d.get("status")})
    now_ts = parse_utc(now)
    stalled_dispatches = 0
    for d in disp_items:
      if not isinstance(d, dict):
        continue
      dst = str(d.get("status") or "").lower()
      if dst in ("stalled", "failed", "error"):
        stalled_dispatches += 1
      elif dst == "pending":
        d_ts = parse_utc(str(d.get("ts_utc") or ""))
        if d_ts <= 0:
          d_ts = parse_utc(str(d.get("created_utc") or ""))
        if d_ts <= 0 or (now_ts - d_ts) >= 600.0:
          stalled_dispatches += 1
    if high_hop_roots:
      sla_alerts.append(f"HIGH_ROTATION_HOP:{len(high_hop_roots)}")
    if stalled_dispatches > 0:
      sla_alerts.append(f"STALLED_ROBOT_DISPATCH:{stalled_dispatches}")
    ingest_summary = {"sentinel_run": sent_run, "sentinel_items": len(sent_items), "rsi_items": len(rsi_items), "memory_queue_items": len(mem_items), "rotations_seen": len(rot_items), "max_rotation_hop": max_rot_hop, "high_hop_roots": high_hop_roots, "robot_dispatches_seen": len(disp_items), "robot_dispatch_statuses": disp_statuses, "stalled_dispatches": stalled_dispatches,}
  ks_mid, ks_mid_reason = is_kill_switch_active(kill_path)
  mode_mid = graph.get_mode()
  if ks_mid or mode_mid == "off":
    r_mid = ks_mid_reason if ks_mid else "mode_off"
    e_mid = graph.append_decision(item_id="system:tick", transition="NOOP_IDLE", mode=mode_mid, reason_code="kill_switch_active" if ks_mid else "mode_off", reason_text=r_mid, state_hash_before="", state_hash_after="", taint_zone=TRUSTED_ZONE)
    graph.set_meta("last_tick_utc", now)
    graph.set_meta("kill_switch_reason", ks_mid_reason)
    items_m = graph.list_items(limit=200)
    chain_m = graph.verify_ledger_chain()
    _m_ok = bool(chain_m.get("ok", False))
    _m_sla = list(sla_alerts)
    if not _m_ok and "LEDGER_BROKEN" not in _m_sla:
      _m_sla.append("LEDGER_BROKEN")
    snap_m = {"ok": _m_ok, "mode": mode_mid, "kill_switch": ks_mid, "kill_reason": ks_mid_reason, "last_tick_utc": now, "online_workers": online_workers, "active_peers": len(active_peers), "sla_alerts": _m_sla, "decisions_total": chain_m["count"], "chain_ok": _m_ok, "items": items_m, "tick_decisions": [e_mid], "state_changed": state_changed}
    snap_m["cards"] = build_status_card(snap_m)
    return snap_m
  mode = mode_mid
  def _sel_live(iid: str, before_sha: str, exp_taint: str) -> dict[str, Any] | None:
    if is_kill_switch_active(kill_path)[0] or graph.get_mode() != "selective":
      return None
    fr = graph.get_item(iid)
    if not fr or fr["status"] != "READY" or parse_taint_zone(fr.get("taint_zone")) != exp_taint or fr.get("state_hash") != before_sha:
      return None
    return fr
  def _enrich_waits() -> list[dict[str, Any]]:
    rw = graph.list_active_lock_waits()
    for w in rw:
      wiid = str(w.get("item_id") or "")
      if wiid and wiid not in items_by_id:
        fetched = graph.get_item(wiid)
        if fetched:
          items_by_id[wiid] = fetched
    return [{**w, "owner_cid": str(w.get("owner_cid") or (items_by_id.get(str(w.get("item_id") or "")) or {}).get("lease_owner") or "")} for w in rw]
  all_items = graph.list_items(limit=200)
  items_by_id = {i["item_id"]: i for i in all_items}
  # Close completed live_dispatched RO runs via deterministic verifier (Biba: never auto-clear RED/P0/owner_required).
  verified_live: list[dict[str, Any]] = []
  if hasattr(graph, "list_dispatches_by_status") and hasattr(adapters, "verify_live_dispatch_result"):
    for drow in graph.list_dispatches_by_status("live_dispatched", limit=20):
      if str(drow.get("target_plane") or "") in ("local_agy_live", "friday_verify"):
        continue
      d_item = items_by_id.get(str(drow.get("item_id") or "")) or graph.get_item(str(drow.get("item_id") or ""))
      vres = adapters.verify_live_dispatch_result(drow, d_item)
      if vres.get("state") == "verified":
        graph.update_dispatch_status(
          str(drow["dispatch_id"]),
          status="completed",
          external_ref=str(drow.get("external_ref") or ""),
          result_sha256=str(vres.get("result_sha256") or ""),
        )
        if d_item and d_item.get("status") == "IN_PROGRESS":
          sv_v = vres.get("structured_verdict") if isinstance(vres.get("structured_verdict"), dict) else {}
          sv_verdict = str(vres.get("verdict") or sv_v.get("verdict") or "").strip().upper()
          sv_open_p0 = max(0, parse_int_safe(vres.get("open_p0"), 0), parse_int_safe(sv_v.get("open_p0"), 0),)
          sv_owner_req = bool(parse_bool_strict(vres.get("owner_required"), False)
            or parse_bool_strict(sv_v.get("owner_required"), False))
          item_ac = str(d_item.get("action_class") or "").strip().lower()
          item_tz = parse_taint_zone(d_item.get("taint_zone"))
          item_sev = str(d_item.get("severity") or "P2").upper()
          item_owner_req = bool(parse_bool_strict(d_item.get("owner_required"), True))
          is_routine_sentinel_ro = (str(d_item.get("lane") or "") == "sentinel_ro"
            and item_ac in ("read_only", "worker_pool_ro")
            and str(d_item.get("blast_radius") or "") == "local_ro"
            and item_tz == TRUSTED_ZONE
            and not item_owner_req
            and item_sev != "P0")
          hard_escalate = (item_owner_req
            or item_tz != TRUSTED_ZONE
            or item_sev == "P0"
            or item_ac in HARD_WALL_CLASSES
            or sv_open_p0 > 0
            or sv_owner_req
            or sv_verdict in ("RED", "NO_GO", "NO GO", "CRITICAL", "FAIL", "FAILED"))
          if vres.get("biba_hold") or hard_escalate:
            if is_routine_sentinel_ro and not hard_escalate:
              target_st = "HOLD"
              keep_own = False
              eff_tk = ""
            else:
              target_st = "WAITING_OWNER"
              keep_own = True
              eff_tk = str(d_item.get("tray_kind") or ("PROD_GO" if sv_open_p0 > 0 else "AMBIGUITY_BLOCKER"))
          else:
            target_st = "DONE"
            keep_own = item_owner_req
            eff_tk = str(d_item.get("tray_kind") or "")
          upd_v, ok_v = graph.upsert_item(
            {
              "item_id": d_item["item_id"],
              "status": target_st,
              "owner_required": keep_own,
              "tray_kind": eff_tk,
              "taint_zone": item_tz,
            },
            expected_state_hash=d_item.get("state_hash"),
          )
          if ok_v:
            items_by_id[d_item["item_id"]] = upd_v
            state_changed = True
            if target_st == "HOLD" and is_routine_sentinel_ro:
              graph.append_decision(item_id=d_item["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="sentinel_ro_diagnostic_hold", reason_text=scrub_secrets(f"Routine RO Sentinel audit held out of ActionTray ({vres.get('reason','')})", 200),
                state_hash_before=str(d_item.get("state_hash") or ""), state_hash_after=str(upd_v.get("state_hash") or ""), taint_zone=item_tz,)
            if target_st=="DONE" or (target_st=="HOLD" and (is_routine_sentinel_ro or bool(vres.get("biba_hold")))):
             _fe,_fo="",False
             try:
              fb_db=adapters.resolve_feedback_ledger_path(getattr(graph,"db_path",None))
              fb_c=adapters.resolve_pantheon_card_id(d_item,drow)
              if fb_db is not None and fb_c:
               r1=adapters.record_pantheon_verified_feedback(run_tag=f"arbiter_live:{str(d_item['item_id'])[:48]}",card_id=fb_c,outcome="verified_done" if target_st=="DONE" else "verified_hold",dispatch_id=f"live:{str(drow.get('dispatch_id') or '')}",verified_verdict=True,is_transport_error=False,db_path=fb_db,async_dispatch=True)
               if isinstance(r1,dict) and r1.get("ok"):_fo=True
               else:_fe=scrub_secrets(f"feedback_not_queued:{(r1 or {}).get('reason','unknown') if isinstance(r1,dict) else 'invalid_res'}",160)
             except Exception as ex1:_fe=scrub_secrets(f"{type(ex1).__name__}:{ex1}",160)
             if _fe:logging.getLogger("arbiter.arbiter").warning("pantheon feedback live dispatch error: %s",_fe)
             if (_fe or _fo) and hasattr(graph,"set_meta"):
              try:
               if _fe or not hasattr(graph,"get_meta") or graph.get_meta("pantheon_feedback_last_error",""):
                graph.set_meta("pantheon_feedback_last_error",_fe)
              except Exception as exm:logging.getLogger("arbiter.arbiter").warning("pantheon feedback meta error: %s",scrub_secrets(f"{type(exm).__name__}:{exm}",120))
            # Clear retry counter on verified completion (only when CAS succeeded).
            raw_rc_ok = graph.get_meta("live_retry_counts", "{}")
            try:
              rc_ok_map = json.loads(raw_rc_ok) if raw_rc_ok else {}
              if not isinstance(rc_ok_map, dict):
                graph.set_meta("live_retry_counts_corrupt_last", str(raw_rc_ok)[:400])
                graph.set_meta("live_retry_counts", "{}")
              elif d_item["item_id"] in rc_ok_map:
                rc_ok_map.pop(d_item["item_id"], None)
                graph.set_meta("live_retry_counts", json.dumps(rc_ok_map, sort_keys=False))
            except Exception:
              graph.set_meta("live_retry_counts_corrupt_last", str(raw_rc_ok)[:400])
              graph.set_meta("live_retry_counts", "{}")
          else:
            if "CAS_CONFLICT_VERIFIED_LIVE" not in sla_alerts:
              sla_alerts.append("CAS_CONFLICT_VERIFIED_LIVE")
        verified_live.append({"dispatch_id": drow["dispatch_id"], "item_id": drow["item_id"], "outcome": scrub_secrets(str(vres.get("reason") or ""), 80), "biba_hold": bool(vres.get("biba_hold"))})
      elif vres.get("state") == "pending" and parse_utc(str(drow.get("created_utc") or "")) > 0 and (parse_utc(now) - parse_utc(str(drow.get("created_utc") or ""))) > 1800.0:
        graph.update_dispatch_status(
          str(drow["dispatch_id"]),
          status="live_failed",
          external_ref=str(drow.get("external_ref") or ""),
          error_code="live_dispatch_timeout",
        )
        if d_item and d_item.get("status") == "IN_PROGRESS":
          raw_rc_t = graph.get_meta("live_retry_counts", "{}")
          rc_t_corrupt = False
          try:
            rc_t_map = json.loads(raw_rc_t) if raw_rc_t else {}
            if not isinstance(rc_t_map, dict):
              rc_t_map = {}
              rc_t_corrupt = True
          except Exception:
            rc_t_map = {}
            rc_t_corrupt = True
          t_attempts = 2 if rc_t_corrupt else (max(0, parse_int_safe(rc_t_map.pop(d_item["item_id"], 0), 0)) + 1)
          next_t_st = "WAITING_OWNER" if t_attempts >= 2 else "HOLD"
          keep_t_owner = bool(parse_bool_strict(d_item.get("owner_required"), False) or next_t_st == "WAITING_OWNER")
          upd_t, ok_t = graph.upsert_item(
            {"item_id": d_item["item_id"], "status": next_t_st, "owner_required": keep_t_owner, "tray_kind": "IRREVERSIBLE_FAILURE" if next_t_st == "WAITING_OWNER" else str(d_item.get("tray_kind") or ""), "taint_zone": parse_taint_zone(d_item.get("taint_zone"))},
            expected_state_hash=d_item.get("state_hash"),
          )
          if ok_t:
            if rc_t_corrupt:
              graph.set_meta("live_retry_counts_corrupt_last", str(raw_rc_t)[:400])
              graph.set_meta("live_retry_counts", json.dumps({d_item["item_id"]: 2}, sort_keys=False))
            else:
              rc_t_map[d_item["item_id"]] = t_attempts
              if len(rc_t_map) > 400:
                for k_old in list(rc_t_map.keys())[:-400]:
                  rc_t_map.pop(k_old, None)
              graph.set_meta("live_retry_counts", json.dumps(rc_t_map, sort_keys=False))
            items_by_id[d_item["item_id"]] = upd_t
            state_changed = True
            graph.append_decision(item_id=d_item["item_id"], transition="HOLD_ANTI_LOOP" if next_t_st == "HOLD" else "ESCALATE_ACTION_TRAY", mode=mode, reason_code="live_dispatch_timeout",
              reason_text=f"Live RO dispatch timed out after >1800s (attempt {t_attempts}/2) -> {next_t_st}", state_hash_before=str(d_item.get("state_hash") or ""), state_hash_after=str(upd_t.get("state_hash") or ""),
              taint_zone=parse_taint_zone(d_item.get("taint_zone")),)
          elif "CAS_CONFLICT_TIMEOUT_LIVE" not in sla_alerts:
            sla_alerts.append("CAS_CONFLICT_TIMEOUT_LIVE")
        verified_live.append({"dispatch_id": drow["dispatch_id"], "item_id": drow["item_id"], "outcome": "live_dispatch_timeout", "biba_hold": False})
      elif vres.get("state") == "failed":
        fail_reason = scrub_secrets(str(vres.get("reason") or "verify_failed"), 80)
        graph.update_dispatch_status(
          str(drow["dispatch_id"]),
          status="live_failed",
          external_ref=str(drow.get("external_ref") or ""),
          error_code=fail_reason,
        )
        if d_item and d_item.get("status") == "IN_PROGRESS":
          # Bounded auto-retry counter (up to 2 attempts with STRATEGY_SHIFT marker, then WAITING_OWNER).
          raw_rc = graph.get_meta("live_retry_counts", "{}")
          rc_corrupt = False
          try:
            rc_map = json.loads(raw_rc) if raw_rc else {}
            if not isinstance(rc_map, dict):
              rc_map = {}
              rc_corrupt = True
          except Exception:
            rc_map = {}
            rc_corrupt = True
          attempts = 2 if rc_corrupt else (max(0, parse_int_safe(rc_map.pop(d_item["item_id"], 0), 0)) + 1)
          next_fail_st = "WAITING_OWNER" if (fail_reason == "auth_or_captcha" or attempts >= 2) else "HOLD"
          keep_owner_req = bool(parse_bool_strict(d_item.get("owner_required"), False) or next_fail_st == "WAITING_OWNER")
          upd_f, ok_f = graph.upsert_item(
            {"item_id": d_item["item_id"], "status": next_fail_st, "owner_required": keep_owner_req, "tray_kind": "AUTH_CAPTCHA" if fail_reason == "auth_or_captcha" else ("IRREVERSIBLE_FAILURE" if next_fail_st == "WAITING_OWNER" else str(d_item.get("tray_kind") or "")), "taint_zone": parse_taint_zone(d_item.get("taint_zone"))},
            expected_state_hash=d_item.get("state_hash"),
          )
          if ok_f:
            if rc_corrupt:
              graph.set_meta("live_retry_counts_corrupt_last", str(raw_rc)[:400])
              graph.set_meta("live_retry_counts", json.dumps({d_item["item_id"]: 2}, sort_keys=False))
            else:
              rc_map[d_item["item_id"]] = attempts
              if len(rc_map) > 400:
                for k_old in list(rc_map.keys())[:-400]:
                  rc_map.pop(k_old, None)
              graph.set_meta("live_retry_counts", json.dumps(rc_map, sort_keys=False))
            items_by_id[d_item["item_id"]] = upd_f
            state_changed = True
            graph.append_decision(item_id=d_item["item_id"], transition="HOLD_ANTI_LOOP" if next_fail_st == "HOLD" else "ESCALATE_ACTION_TRAY", mode=mode, reason_code="live_dispatch_failed",
              reason_text=scrub_secrets(f"Live RO dispatch failed ({fail_reason}, attempt {attempts}/2) -> {next_fail_st}", 200), state_hash_before=str(d_item.get("state_hash") or ""), state_hash_after=str(upd_f.get("state_hash") or ""),
              taint_zone=parse_taint_zone(d_item.get("taint_zone")),)
          elif "CAS_CONFLICT_FAILED_LIVE" not in sla_alerts:
            sla_alerts.append("CAS_CONFLICT_FAILED_LIVE")
        verified_live.append({"dispatch_id": drow["dispatch_id"], "item_id": drow["item_id"], "outcome": fail_reason, "biba_hold": False})
  reaped_leases = graph.reap_expired_leases() if (mode == "selective" and hasattr(graph, "reap_expired_leases")) else {"reaped_count": 0, "reaped_ids": []}
  if reaped_leases.get("reaped_count", 0) > 0:
    state_changed = True
  active_leases_data = graph.list_delegated_leases(active_only=True, limit=100) if hasattr(graph, "list_delegated_leases") else {"leases": []}
  active_leases = list(active_leases_data.get("leases") or [])
  active_waits = _enrich_waits()
  friday_reconcile = friday_driver.reconcile_friday_chats(
    graph,
    now=now,
    mode=mode,
    state_dir=sdir,
    ls_env=ls_env,
    active_peers=active_peers,
    active_waits=active_waits,
    active_leases=active_leases,
    items_by_id=items_by_id,
    mcp_fleet_ok=mcp_fleet_ok,
    execute_live_ro=execute_live_ro,
    adapters_mod=adapters,
  )
  state_changed = state_changed or bool(friday_reconcile.get("state_changed"))
  if friday_reconcile.get("verified_done") or friday_reconcile.get("escalated"):
   fb_db_fri=adapters.resolve_feedback_ledger_path(getattr(graph,"db_path",None))
   def _fb_set(lbl:str,val:str)->None:
    if hasattr(graph,"set_meta"):
     try:
      if val or not hasattr(graph,"get_meta") or graph.get_meta("pantheon_feedback_last_error",""):
       graph.set_meta("pantheon_feedback_last_error",val)
     except Exception as exm:logging.getLogger("arbiter.arbiter").warning("pantheon feedback %s meta error: %s",lbl,scrub_secrets(f"{type(exm).__name__}:{exm}",120))
   def _fb_fri(lbl:str,rt:str,cid:str,out:str,did:str)->None:
    err,ok="",False
    try:
     r=adapters.record_pantheon_verified_feedback(run_tag=rt,card_id=cid,outcome=out,dispatch_id=did,verified_verdict=True,is_transport_error=False,db_path=fb_db_fri,async_dispatch=True)
     if isinstance(r,dict) and r.get("ok"):ok=True
     else:err=scrub_secrets(f"feedback_not_queued:{(r or {}).get('reason','unknown') if isinstance(r,dict) else 'invalid_res'}",160)
    except Exception as ex:err=scrub_secrets(f"{type(ex).__name__}:{ex}",160)
    if err:logging.getLogger("arbiter.arbiter").warning("pantheon feedback %s error: %s",lbl,err)
    if err or ok:_fb_set(lbl,err)
   for vd in (friday_reconcile.get("verified_done") or []):
    if isinstance(vd,dict) and vd.get("item_id") and vd.get("verify_dispatch_id"):
     try:
      vd_it=(graph.get_item(str(vd["item_id"])) if hasattr(graph,"get_item") else None) or items_by_id.get(str(vd["item_id"]))
      vd_c=adapters.resolve_pantheon_card_id(vd_it,graph.get_dispatch(str(vd["verify_dispatch_id"])) if hasattr(graph,"get_dispatch") else None)
      if fb_db_fri is not None and vd_c:_fb_fri("friday_done",f"friday_verify:{str(vd['item_id'])[:48]}",vd_c,"verified_done",f"friday:{str(vd['verify_dispatch_id'])}")
     except Exception as ex2:
      e2=scrub_secrets(f"{type(ex2).__name__}:{ex2}",160)
      logging.getLogger("arbiter.arbiter").warning("pantheon feedback friday_done error: %s",e2)
      _fb_set("friday_done",e2)
   esc_ids=[str(eid) for eid in (friday_reconcile.get("escalated") or []) if str(eid).strip()]
   if esc_ids and hasattr(graph,"latest_item_decision_meta"):
    dec_meta_esc=graph.latest_item_decision_meta(esc_ids)
    for eid in esc_ids:
     if dec_meta_esc.get(eid,("",""))[0]=="friday_verify_rejected_arbiter":
      try:
       e_it=(graph.get_item(eid) if hasattr(graph,"get_item") else None) or items_by_id.get(eid)
       e_vd=str((e_it or {}).get("verify_dispatch_id") or "")
       v_c=adapters.resolve_pantheon_card_id(e_it,graph.get_dispatch(e_vd) if (e_vd and hasattr(graph,"get_dispatch")) else None)
       if fb_db_fri is not None and v_c:_fb_fri("friday_reject",f"friday_verify:{eid[:48]}",v_c,"verified_hold",f"friday_reject:{e_vd or eid}")
      except Exception as ex3:
       e3=scrub_secrets(f"{type(ex3).__name__}:{ex3}",160)
       logging.getLogger("arbiter.arbiter").warning("pantheon feedback friday_reject error: %s",e3)
       _fb_set("friday_reject",e3)
  active_friday_items = graph.list_active_friday_chats(limit=100) if hasattr(graph, "list_active_friday_chats") else []
  active_friday_peers = _friday_chats_to_peers(active_friday_items)
  eff_lock_peers = list(active_peers) + active_friday_peers
  if pulse_ok:
    active_waits, woken_ids, wake_changed = wake_lock_waits(graph, mode=mode, active_peers=eff_lock_peers, items_by_id=items_by_id, active_waits=active_waits, active_leases=active_leases, active_friday_chats=active_friday_items)
  else:
    woken_ids, wake_changed = [], False
  state_changed = state_changed or wake_changed
  reap_summary = _reap_stale_states(graph, now=now, mode=mode, mcp_fleet_ok=mcp_fleet_ok, items_by_id=items_by_id)
  state_changed = state_changed or bool(reap_summary.get("state_changed"))
  kill_criteria = friday_driver.evaluate_kill_criteria(
    graph,
    now=now,
    chain_ok=bool(chain_pre.get("ok", False)),
    sla_alerts=sla_alerts,
    cognitive_slot_status=cognitive_slot_status,
    mcp_health=mcp_health,
    auto_demote=(mode == "selective"),
  )
  if kill_criteria.get("demoted_now"):
    state_changed = True
    if "KILL_CRITERIA_DEMOTED" not in sla_alerts:
      sla_alerts.append("KILL_CRITERIA_DEMOTED")
  elif kill_criteria.get("transient_paused"):
    if "FRIDAY_TRANSIENT_PAUSE" not in sla_alerts:
      sla_alerts.append("FRIDAY_TRANSIENT_PAUSE")
  elif kill_criteria.get("auto_resumed_now"):
    state_changed = True
  fleet_diag: dict[str, Any] | None = None
  if mode == "selective" and any(a.startswith("HANDOFF_STUCK:") for a in sla_alerts) and isinstance(mcp_health, dict):
    last_fd_ts = parse_utc(graph.get_meta("last_fleet_diag_utc", ""))
    now_ts_fd = parse_utc(now)
    if last_fd_ts <= 0 or (now_ts_fd - last_fd_ts) >= 900.0:
      fleet_diag = adapters.run_mcp_fleet_diag(mcp_health, pulse=pulse)
      graph.set_meta("last_fleet_diag_utc", now)
      graph.set_meta("last_fleet_diag_json", canonical_json(fleet_diag))
      graph.append_decision(item_id="system:mcp_fleet_diag", transition="NOOP_IDLE", mode=mode, reason_code="mcp_fleet_diag_recorded", reason_text=scrub_secrets(str(fleet_diag.get("diagnosis") or "handoff_stuck"), 220), state_hash_before="", state_hash_after=sha256_hex(canonical_json(fleet_diag)), taint_zone=TRUSTED_ZONE,)
  lease = graph.get_budget_lease()
  try:
    _now_ts_l = parse_utc(now)
    _l_issued = parse_utc(str(lease.issued_utc))
    _l_ttl = float(lease.ttl_s)
    _l_valid = _l_issued > 0.0 and 0.0 < _l_ttl < 1e9 and _l_issued <= (_now_ts_l + 60.0)
    _l_rem = (_l_issued + _l_ttl) - _now_ts_l if _l_valid else -1.0
    _warn_window = min(7200.0, 0.15 * _l_ttl) if _l_valid else 0.0
    _ro_only_set = frozenset({"read_only", "worker_pool_ro"})
    if _l_valid and 0.0 < _l_rem <= _warn_window:
      _mins = max(1, int(_l_rem // 60))
      sla_alerts.append(f"LEASE_EXPIRING_SOON:{_mins}m")
      if mode == "selective" and auto_renew_ro_only and lease.allow_classes:
        if lease.allow_classes <= _ro_only_set:
          lease = graph.renew_budget_lease({"allow_classes": sorted(lease.allow_classes), "ttl_s": 86400.0})
          graph.append_decision(item_id="system:budget_lease", transition="NOOP_IDLE", mode=mode, reason_code="budget_lease_auto_renewed_ro", reason_text="Auto-renewed narrow RO BudgetLease (86400s) before expiry", state_hash_before="", state_hash_after=sha256_hex(canonical_json(lease.to_dict())), taint_zone=TRUSTED_ZONE,)
          state_changed = True
        else:
          existing_lr = graph.get_item("system:budget_lease_renew")
          if existing_lr is None or existing_lr.get("status") in ("DONE", "SUPPRESSED"):
            graph.upsert_item({"item_id": "system:budget_lease_renew", "source": "supreme-arbiter", "source_ref": f"lease:{lease.issued_utc}", "title": f"BudgetLease term term {_mins} term — term term term?",
              "scope_key": "service:supreme-arbiter:lease", "lane": "arbiter_policy", "status": "WAITING_OWNER", "severity": "P1", "blast_radius": "reversible_local", "action_class": "reversible_local", "tray_kind": "BUDGET_CAP", "owner_required": True, "taint_zone": TRUSTED_ZONE, "next_action": "term BudgetLease term ActionTray/CLI term term term RO-term",})
            state_changed = True
    elif not _l_valid:
      if "BUDGET_LEASE_EXPIRED" not in sla_alerts:
        sla_alerts.append("BUDGET_LEASE_EXPIRED")
    elif _l_rem <= 0:
      if mode == "selective" and auto_renew_ro_only and lease.allow_classes:
        narrowed_ro = sorted(lease.allow_classes & _ro_only_set)
        if narrowed_ro:
          lease = graph.renew_budget_lease({"allow_classes": narrowed_ro, "ttl_s": 86400.0})
          graph.append_decision(item_id="system:budget_lease", transition="NOOP_IDLE", mode=mode, reason_code="budget_lease_degraded_to_ro_only", reason_text=f"BudgetLease expired -> write classes revoked, narrow RO-only lease renewed ({','.join(narrowed_ro)}, 86400s)", state_hash_before="", state_hash_after=sha256_hex(canonical_json(lease.to_dict())), taint_zone=TRUSTED_ZONE,)
          sla_alerts.append("BUDGET_LEASE_DEGRADED_RO_ONLY")
          state_changed = True
        elif "BUDGET_LEASE_EXPIRED" not in sla_alerts:
          sla_alerts.append("BUDGET_LEASE_EXPIRED")
      elif "BUDGET_LEASE_EXPIRED" not in sla_alerts:
        sla_alerts.append("BUDGET_LEASE_EXPIRED")
  except Exception as exc:
    err_alert = f"BUDGET_LEASE_CHECK_ERROR:{type(exc).__name__}"
    if err_alert not in sla_alerts:
      sla_alerts.append(err_alert)
  hour_ago = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
  tier2_last_hour = graph.count_recent_tier2_dispatches(hour_ago)
  raw_ready_items = graph.list_items(statuses=("READY",), limit=50, fair_split=True)
  active_waits = _enrich_waits()
  agy_inflight = graph.count_in_progress_by_lane("local_agy") + (graph.count_active_friday_chats() if hasattr(graph, "count_active_friday_chats") else 0)
  tick_decisions: list[dict[str, Any]] = []
  ready_items: list[dict[str, Any]] = []
  for cand in raw_ready_items:
    ctaint = parse_taint_zone(cand.get("taint_zone"))
    cclass = str(cand.get("action_class") or "prod_isp").strip().lower()
    if ctaint in UNTRUSTED_ZONES or cclass in HARD_WALL_CLASSES or parse_bool_strict(cand.get("owner_required"), True):
      before_sha = cand["state_hash"]
      after_sha = before_sha
      tray_kind = "PERMISSION_GATE" if ctaint in UNTRUSTED_ZONES else str(cand.get("tray_kind") or "PROD_GO")
      rcode = "untrusted_taint_wall" if ctaint in UNTRUSTED_ZONES else (f"hard_wall:{cclass}" if cclass in HARD_WALL_CLASSES else "owner_required")
      if mode == "selective":
        if _sel_live(cand["item_id"], before_sha, ctaint) is None:
          continue
        updated, cas_ok = graph.upsert_item({"item_id": cand["item_id"], "status": "WAITING_OWNER", "tray_kind": tray_kind, "owner_required": True, "taint_zone": ctaint,}, expected_state_hash=before_sha)
        if not cas_ok:
          continue
        after_sha = updated["state_hash"]
        if after_sha != before_sha:
          state_changed = True
      tick_decisions.append(graph.append_decision(item_id=cand["item_id"], transition="ESCALATE_ACTION_TRAY", mode=mode, reason_code=rcode, reason_text=f"Immediate escalation bypassing lock queue ({rcode})", state_hash_before=before_sha, state_hash_after=after_sha, taint_zone=ctaint))
    else:
      ready_items.append(cand)
  eff_driver_mode_tick = graph.get_driver_mode() if hasattr(graph, "get_driver_mode") else "plan_only"
  friday_cfg_tick = graph.get_friday_config() if hasattr(graph, "get_friday_config") else {"max_concurrent_chats": DEFAULT_FRIDAY_MAX_CONCURRENT, "max_spawns_per_hour": DEFAULT_FRIDAY_MAX_SPAWNS_PER_HOUR, "max_hops_per_hour": DEFAULT_FRIDAY_MAX_HOPS_PER_HOUR, "max_nudges": 2, "model": DEFAULT_FRIDAY_MODEL}
  friday_dispatched_plans: list[dict[str, Any]] = []
  friday_deferred_plan: dict[str, Any] | None = None
  friday_handled_any = False
  ls_env_ok_tick = bool(friday_driver.validate_ls_env(ls_env)[0]) if eff_driver_mode_tick == "ls_live" else False
  def _parse_friday_limits(cfg: Any) -> tuple[int, int, int]:
    if not isinstance(cfg, dict):
      if "FRIDAY_CONFIG_MALFORMED" not in sla_alerts:
        sla_alerts.append("FRIDAY_CONFIG_MALFORMED")
      return 0, 0, 0
    specs = (
      ("max_concurrent_chats", FRIDAY_MAX_CONCURRENT_UPPER),
      ("max_spawns_per_hour", FRIDAY_MAX_SPAWNS_UPPER),
      ("max_hops_per_hour", FRIDAY_MAX_HOPS_UPPER),
    )
    vals: list[int] = []
    malformed = False
    for key, upper in specs:
      v = parse_int_safe(cfg.get(key), -1) if key in cfg else -1
      if v <= 0:
        malformed = True
        vals.append(0)
      elif v > upper:
        malformed = True
        vals.append(upper)
      else:
        vals.append(v)
    if malformed and "FRIDAY_CONFIG_MALFORMED" not in sla_alerts:
      sla_alerts.append("FRIDAY_CONFIG_MALFORMED")
    return vals[0], vals[1], vals[2]
  cfg_conc_tick, cfg_spawns_tick, cfg_hops_tick = _parse_friday_limits(friday_cfg_tick)
  eff_max_conc_tick = max(0, min(cfg_conc_tick, parse_int_safe(lease.max_concurrent_agy, 0)))
  active_fridays_live: list[dict[str, Any]] = list(active_friday_items)
  def _log_cas_race(iid: str) -> None:
    tick_decisions.append(graph.append_decision(item_id="system:tick", transition="NOOP_IDLE", mode=mode, reason_code="concurrent_state_or_kill", reason_text=f"Skipped stale selective action on {iid} (CAS conflict)", state_hash_before="", state_hash_after="", taint_zone=TRUSTED_ZONE))
  def _eff_goal_id(it: dict[str, Any]) -> str:
    for gk in ("goal_id", "parent_goal", "item_id"):
      gv = str(it.get(gk) or "").strip()
      if gv:
        return gv
    return ""
  def _has_recent_same_noop(iid: str, rcode: str, sh: str) -> bool:
    conn_d = getattr(graph, "_conn", None)
    lock_d = getattr(graph, "_lock", None)
    if conn_d is not None and lock_d is not None:
      try:
        with lock_d:
          r_d = conn_d.execute(
            "SELECT transition, reason_code, state_hash_after FROM arbiter_decisions WHERE item_id=? ORDER BY seq DESC LIMIT 1",
            (str(iid),),
          ).fetchone()
        if not r_d:
          return False
        return (
          str(r_d[0] or "") == "NOOP_IDLE"
          and str(r_d[1] or "") == rcode
          and str(r_d[2] or "") == sh
        )
      except Exception:
        pass
    recent = graph.list_decisions(limit=200) if hasattr(graph, "list_decisions") else []
    for rd in recent:
      if str(rd.get("item_id") or "") == str(iid):
        return (
          str(rd.get("transition") or "") == "NOOP_IDLE"
          and str(rd.get("reason_code") or "") == rcode
          and str(rd.get("state_hash_after") or "") == sh
        )
    return False
  transient_paused_tick = bool(kill_criteria.get("transient_paused"))
  agy_non_friday_inflight = graph.count_in_progress_by_lane("local_agy")
  in_tick_spawns = 0
  if mode == "selective" and eff_driver_mode_tick == "ls_live":
    if not transient_paused_tick and ls_env_ok_tick and hasattr(graph, "count_recent_friday_spawns"):
      try:
        in_tick_spawns = graph.count_recent_friday_spawns(hour_ago)
      except Exception:
        in_tick_spawns = cfg_spawns_tick
        if "FRIDAY_SPAWN_COUNT_ERROR" not in sla_alerts:
          sla_alerts.append("FRIDAY_SPAWN_COUNT_ERROR")
    friday_ready = [it for it in ready_items if str(it.get("lane") or "") == "friday_chat"]
    other_ready = [it for it in ready_items if str(it.get("lane") or "") != "friday_chat"]
    if friday_ready:
      friday_handled_any = True
      friday_ready_sorted = sorted(
        friday_ready,
        key=lambda x: (-parse_finite_float(x.get("priority_score"), -1e9, -1e9, 1e9), str(x.get("updated_utc") or "")),
      )
      if transient_paused_tick:
        f0 = friday_ready_sorted[0]
        f0_sha = str(f0.get("state_hash") or "")
        t_reasons = ",".join(str(t.get("criterion") or "") for t in (kill_criteria.get("transient_triggers") or []))
        tp_txt = f"Transient fleet/cognitive pause active ({t_reasons}); keeping {len(friday_ready_sorted)} FRIDAY goal(s) safely READY for auto-resume"
        if not _has_recent_same_noop(f0["item_id"], "friday_transient_pause", f0_sha):
          tick_decisions.append(graph.append_decision(
            item_id=str(f0["item_id"]), transition="NOOP_IDLE", mode=mode,
            reason_code="friday_transient_pause", reason_text=scrub_secrets(tp_txt, 220),
            state_hash_before=f0_sha, state_hash_after=f0_sha, taint_zone=parse_taint_zone(f0.get("taint_zone")),
          ))
        friday_deferred_plan = {
          "item_id": f0["item_id"], "title": f0["title"], "transition": "NOOP_IDLE",
          "reason_code": "friday_transient_pause", "reason_text": tp_txt,
          "priority_score": f0["priority_score"], "dispatch": None,
        }
      elif not ls_env_ok_tick:
        if "LS_UNBOUND_IN_LIVE_MODE" not in sla_alerts:
          sla_alerts.append("LS_UNBOUND_IN_LIVE_MODE")
        f0 = friday_ready_sorted[0]
        f0_sha = str(f0.get("state_hash") or "")
        lu_txt = f"LS unbound in ls_live mode; keeping {len(friday_ready_sorted)} FRIDAY goal(s) safely READY until ls-bind"
        if not _has_recent_same_noop(f0["item_id"], "friday_ls_unbound_waiting", f0_sha):
          tick_decisions.append(graph.append_decision(
            item_id=str(f0["item_id"]),
            transition="NOOP_IDLE",
            mode=mode,
            reason_code="friday_ls_unbound_waiting",
            reason_text=lu_txt,
            state_hash_before=f0_sha,
            state_hash_after=f0_sha,
            taint_zone=parse_taint_zone(f0.get("taint_zone")),
          ))
        friday_deferred_plan = {
          "item_id": f0["item_id"],
          "title": f0["title"],
          "transition": "NOOP_IDLE",
          "reason_code": "friday_ls_unbound_waiting",
          "reason_text": lu_txt,
          "priority_score": f0["priority_score"],
          "dispatch": None,
        }
      else:
        active_fridays_live = list(graph.list_active_friday_chats(limit=100)) if hasattr(graph, "list_active_friday_chats") else list(active_friday_items)
        eff_lock_peers = list(active_peers) + _friday_chats_to_peers(active_fridays_live)
        eff_max_conc = eff_max_conc_tick
        in_tick_global_hops = 0
        in_tick_global_hops_err = False
        if hasattr(graph, "count_recent_friday_hops"):
          try:
            in_tick_global_hops = graph.count_recent_friday_hops(hour_ago)
          except Exception:
            in_tick_global_hops_err = True
        cap_logged = False
        spawn_cap_logged = False
        for fcand in friday_ready_sorted:
          ks_mid, _ = is_kill_switch_active(kill_path)
          if ks_mid:
            break
          if not graph.verify_ledger_chain().get("ok", False):
            if "LEDGER_BROKEN" not in sla_alerts:
              sla_alerts.append("LEDGER_BROKEN")
            break
          ftaint = parse_taint_zone(fcand.get("taint_zone"))
          f_before_sha = str(fcand.get("state_hash") or "")
          fresh_f = _sel_live(fcand["item_id"], f_before_sha, ftaint)
          if fresh_f is None:
            _log_cas_race(fcand["item_id"])
            continue
          f_ac = str(fresh_f.get("action_class") or "prod_isp").strip().lower()
          if ftaint in UNTRUSTED_ZONES or f_ac in HARD_WALL_CLASSES or parse_bool_strict(fresh_f.get("owner_required"), True):
            upd_hw, ok_hw = graph.upsert_item(
              {"item_id": fcand["item_id"], "status": "WAITING_OWNER", "tray_kind": "PERMISSION_GATE" if ftaint in UNTRUSTED_ZONES else str(fresh_f.get("tray_kind") or "PROD_GO"), "owner_required": True, "taint_zone": ftaint},
              expected_state_hash=f_before_sha,
            )
            if ok_hw:
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="ESCALATE_ACTION_TRAY", mode=mode, reason_code=f"hard_wall:{f_ac}", reason_text="Hard-Rule/Biba wall blocked FRIDAY candidate", state_hash_before=f_before_sha, state_hash_after=upd_hw["state_hash"], taint_zone=ftaint))
            else:
              _log_cas_race(fcand["item_id"])
            continue
          if not lease.allows(f_ac):
            upd_ls, ok_ls = graph.upsert_item({"item_id": fcand["item_id"], "status": "WAITING_OWNER", "tray_kind": "BUDGET_CAP", "owner_required": True, "taint_zone": ftaint}, expected_state_hash=f_before_sha)
            if ok_ls:
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="ESCALATE_ACTION_TRAY", mode=mode, reason_code="lease_expired_or_denied", reason_text=f"BudgetLease does not allow {f_ac} or TTL expired", state_hash_before=f_before_sha, state_hash_after=upd_ls["state_hash"], taint_zone=ftaint))
            else:
              _log_cas_race(fcand["item_id"])
            continue
          raw_fhops = fresh_f.get("hop_count")
          eff_fhops = 0 if raw_fhops is None else parse_int_safe(raw_fhops, lease.max_unattended_hops)
          if eff_fhops < 0 or eff_fhops >= lease.max_unattended_hops:
            upd_hp, ok_hp = graph.upsert_item({"item_id": fcand["item_id"], "status": "WAITING_OWNER", "tray_kind": "BUDGET_CAP", "owner_required": True, "taint_zone": ftaint}, expected_state_hash=f_before_sha)
            if ok_hp:
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="ESCALATE_ACTION_TRAY", mode=mode, reason_code="max_unattended_hops_reached", reason_text=f"hop_count={eff_fhops} >= cap={lease.max_unattended_hops}", state_hash_before=f_before_sha, state_hash_after=upd_hp["state_hash"], taint_zone=ftaint))
            else:
              _log_cas_race(fcand["item_id"])
            continue
          raw_fwaves = fresh_f.get("waves_without_ship")
          eff_fwaves = 0 if raw_fwaves is None else parse_int_safe(raw_fwaves, lease.max_waves_without_ship)
          if eff_fwaves < 0 or eff_fwaves >= lease.max_waves_without_ship:
            upd_wv, ok_wv = graph.upsert_item({"item_id": fcand["item_id"], "status": "HOLD", "taint_zone": ftaint}, expected_state_hash=f_before_sha)
            if ok_wv:
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="anti_loop_plateau", reason_text=f"waves_without_ship={eff_fwaves} >= {lease.max_waves_without_ship}", state_hash_before=f_before_sha, state_hash_after=upd_wv["state_hash"], taint_zone=ftaint))
            else:
              _log_cas_race(fcand["item_id"])
            continue
          if pulse_ok is not True:
            upd_pl, ok_pl = graph.upsert_item({"item_id": fcand["item_id"], "status": "HOLD", "taint_zone": ftaint}, expected_state_hash=f_before_sha)
            if ok_pl:
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="pulse_unavailable", reason_text="Supervisor pulse unavailable; fail-closed", state_hash_before=f_before_sha, state_hash_after=upd_pl["state_hash"], taint_zone=ftaint))
            else:
              _log_cas_race(fcand["item_id"])
            continue
          # 1) Lock conflict check BEFORE slot cap so overlapping goals ALWAYS park in WAITING_FOR_LOCK immediately
          f_conflict = friday_driver.check_friday_chat_conflict(fresh_f, active_fridays_live)
          if f_conflict is not None:
            upd_ov, ok_ov = graph.upsert_item({"item_id": fcand["item_id"], "status": "WAITING_FOR_LOCK", "lock_contention": 1.0, "taint_zone": ftaint}, expected_state_hash=f_before_sha)
            if ok_ov:
              graph.record_lock_wait(
                item_id=fcand["item_id"],
                scope_key=str(f_conflict.get("scope_key") or fresh_f.get("scope_key") or "global"),
                holder_cid=str(f_conflict.get("holder_cid") or ""),
                reason=str(f_conflict.get("reason") or "friday_lock_overlap"),
                owner_cid=str(fresh_f.get("lease_owner") or ""),
              )
              state_changed = True
              ov_text = scrub_secrets(f"Lock overlap with active FRIDAY chat {str(f_conflict.get('holder_cid') or '')[:12]} ({f_conflict.get('reason','')})", 200)
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="PARK_LOCK_WAIT", mode=mode, reason_code="friday_lock_overlap_park", reason_text=ov_text, state_hash_before=f_before_sha, state_hash_after=upd_ov["state_hash"], taint_zone=ftaint))
            else:
              _log_cas_race(fcand["item_id"])
            continue
          lv_f = evaluate_lock(fresh_f, eff_lock_peers, active_waits=_enrich_waits(), active_leases=active_leases)
          if lv_f.decision == "PARK_LOCK_WAIT":
            upd_pk, ok_pk = graph.upsert_item({"item_id": fcand["item_id"], "status": "WAITING_FOR_LOCK", "lock_contention": 1.0, "taint_zone": ftaint}, expected_state_hash=f_before_sha)
            if ok_pk:
              graph.record_lock_wait(item_id=fcand["item_id"], scope_key=lv_f.scope_key, holder_cid=lv_f.holder_cid, reason=lv_f.reason, owner_cid=str(fresh_f.get("lease_owner") or ""))
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="PARK_LOCK_WAIT", mode=mode, reason_code="lock_arbitrator_park_and_steal", reason_text=f"{lv_f.reason}; stealing next conflict-free item", state_hash_before=f_before_sha, state_hash_after=upd_pk["state_hash"], taint_zone=ftaint))
            else:
              _log_cas_race(fcand["item_id"])
            continue
          if lv_f.decision in ("DEADLOCK_ESCALATE", "STALE_ESCALATE"):
            upd_es, ok_es = graph.upsert_item({"item_id": fcand["item_id"], "status": "WAITING_OWNER", "tray_kind": "AMBIGUITY_BLOCKER", "owner_required": True, "taint_zone": ftaint}, expected_state_hash=f_before_sha)
            if ok_es:
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="ESCALATE_ACTION_TRAY", mode=mode, reason_code=lv_f.decision.lower(), reason_text=lv_f.reason, state_hash_before=f_before_sha, state_hash_after=upd_es["state_hash"], taint_zone=ftaint))
            else:
              _log_cas_race(fcand["item_id"])
            continue
          # 2) Same-goal concurrency guard (<=1 active chat per goal_id): keep READY queued (NEVER starve into HOLD!)
          f_goal_id = _eff_goal_id(fresh_f)
          f_parent_goal = str(fresh_f.get("parent_goal") or "").strip()
          same_goal_active = bool(f_goal_id) and (
            any(_eff_goal_id(af) == f_goal_id for af in active_fridays_live)
            or (hasattr(graph, "count_active_friday_chats") and graph.count_active_friday_chats(goal_id=f_goal_id) >= 1)
          )
          if same_goal_active:
            rtxt = f"Goal {f_goal_id[:48]} already has >=1 active FRIDAY chat; keeping item cleanly READY"
            if not _has_recent_same_noop(fcand["item_id"], "friday_goal_concurrency_cap", f_before_sha):
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="NOOP_IDLE", mode=mode, reason_code="friday_goal_concurrency_cap", reason_text=rtxt, state_hash_before=f_before_sha, state_hash_after=f_before_sha, taint_zone=ftaint))
            if friday_deferred_plan is None:
              friday_deferred_plan = {"item_id": fcand["item_id"], "title": fcand["title"], "transition": "NOOP_IDLE", "reason_code": "friday_goal_concurrency_cap", "reason_text": rtxt, "priority_score": fcand["priority_score"], "dispatch": None}
            continue
          # 3) Global concurrency & IDE quota guard: keep extra disjoint goals safely READY (NEVER smash to HOLD!)
          if len(active_fridays_live) >= eff_max_conc or (agy_non_friday_inflight + len(active_fridays_live)) >= lease.max_concurrent_agy or agy_quota_pct < lease.min_agy_quota_pct:
            if not cap_logged:
              cap_logged = True
              cap_reason = "agy_budget_or_concurrency_cap" if (agy_quota_pct < lease.min_agy_quota_pct or (agy_non_friday_inflight + len(active_fridays_live)) >= lease.max_concurrent_agy) else "friday_global_concurrency_cap"
              cap_txt = f"Global active FRIDAY chats at cap ({len(active_fridays_live)}/{eff_max_conc}); leaving extra READY goal queued"
              if not _has_recent_same_noop(fcand["item_id"], cap_reason, f_before_sha):
                tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="NOOP_IDLE", mode=mode, reason_code=cap_reason, reason_text=cap_txt, state_hash_before=f_before_sha, state_hash_after=f_before_sha, taint_zone=ftaint))
              if friday_deferred_plan is None:
                friday_deferred_plan = {"item_id": fcand["item_id"], "title": fcand["title"], "transition": "NOOP_IDLE", "reason_code": cap_reason, "reason_text": cap_txt, "priority_score": fcand["priority_score"], "dispatch": None}
            continue
          # 4) Hourly spawn rate cap: transient rate limit -> keep safely READY queued (NEVER starve into HOLD!)
          if in_tick_spawns >= cfg_spawns_tick:
            if not spawn_cap_logged:
              spawn_cap_logged = True
              rtxt = f"Hourly FRIDAY spawn cap reached ({cfg_spawns_tick}/h); keeping READY queued"
              if not _has_recent_same_noop(fcand["item_id"], "friday_spawn_rate_cap", f_before_sha):
                tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="NOOP_IDLE", mode=mode, reason_code="friday_spawn_rate_cap", reason_text=rtxt, state_hash_before=f_before_sha, state_hash_after=f_before_sha, taint_zone=ftaint))
              if friday_deferred_plan is None:
                friday_deferred_plan = {"item_id": fcand["item_id"], "title": fcand["title"], "transition": "NOOP_IDLE", "reason_code": "friday_spawn_rate_cap", "reason_text": rtxt, "priority_score": fcand["priority_score"], "dispatch": None}
            continue
          # 5) Hop stop-crane: strict <= 3/60m per lineage (parent_goal + siblings); global continuation hop cap applies ONLY to continuation/retry hops (NOT brand-new disjoint 1st spawns!)
          lineage_cap = max(0, min(DEFAULT_FRIDAY_MAX_LINEAGE_HOPS_PER_HOUR, cfg_hops_tick))
          lineage_hops = 0
          hop_check_err = False
          if hasattr(graph, "count_recent_friday_hops"):
            try:
              lineage_hops = graph.count_recent_friday_hops(hour_ago, goal_id=f_goal_id, parent_goal=f_parent_goal)
            except Exception:
              hop_check_err = True
          is_continuation_hop = (lineage_hops > 0 or eff_fhops > 0)
          if hop_check_err or in_tick_global_hops_err or lineage_hops >= lineage_cap or eff_fhops >= lineage_cap or (is_continuation_hop and in_tick_global_hops >= cfg_hops_tick):
            upd_hc, ok_hc = graph.upsert_item({"item_id": fcand["item_id"], "status": "HOLD", "taint_zone": ftaint}, expected_state_hash=f_before_sha)
            if ok_hc:
              state_changed = True
              rtxt = "FRIDAY hop stop-crane fail-closed (hop counter error)" if (hop_check_err or in_tick_global_hops_err) else f"FRIDAY hop stop-crane triggered (lineage={lineage_hops}/{lineage_cap}, global_hops={in_tick_global_hops}/{cfg_hops_tick})"
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="friday_hop_stop_crane", reason_text=rtxt, state_hash_before=f_before_sha, state_hash_after=upd_hc["state_hash"], taint_zone=ftaint))
              if friday_deferred_plan is None:
                friday_deferred_plan = {"item_id": fcand["item_id"], "title": fcand["title"], "transition": "HOLD_ANTI_LOOP", "reason_code": "friday_hop_stop_crane", "reason_text": rtxt, "priority_score": fcand["priority_score"], "dispatch": None}
            else:
              _log_cas_race(fcand["item_id"])
            continue
          # 6) Spawn live FRIDAY chat (idempotency persisted BEFORE CreateConversation!)
          f_src_ref = str(fresh_f.get("source_ref") or "").strip()
          f_idem_seed = f"{fcand['item_id']}:ROTATE_OR_CONTINUE_IDE:{f_before_sha}" + (f":{f_src_ref}" if f_src_ref else "")
          f_idem_key = sha256_hex(f_idem_seed)[:24]
          f_disp_id = f"disp_{f_idem_key}"
          upd_ip, ok_ip = graph.upsert_item({"item_id": fcand["item_id"], "status": "IN_PROGRESS", "taint_zone": ftaint}, expected_state_hash=f_before_sha)
          if not ok_ip:
            _log_cas_race(fcand["item_id"])
            continue
          f_inprog_sha = upd_ip["state_hash"]
          f_after_sha = f_inprog_sha
          try:
            f_inserted = graph.record_dispatch(dispatch_id=f_disp_id, item_id=fcand["item_id"], target_plane="local_agy_live", idempotency_key=f_idem_key, status="live_pending", external_ref=f"friday_chat_route:{lv_f.decision.lower()}")
          except Exception as exc:
            f_disp_info: dict[str, Any] = {"ok": False, "mode": "ls_live", "error": type(exc).__name__}
            upd_fb, ok_fb = graph.upsert_item({"item_id": fcand["item_id"], "status": "HOLD", "taint_zone": ftaint}, expected_state_hash=f_inprog_sha)
            if ok_fb:
              f_after_sha = upd_fb["state_hash"]
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="dispatch_fallback", reason_text=f"FRIDAY dispatch fallback to HOLD ({type(exc).__name__})", state_hash_before=f_before_sha, state_hash_after=f_after_sha, taint_zone=ftaint))
            else:
              if "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
                sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
              _log_cas_race(fcand["item_id"])
            continue
          if not f_inserted:
            upd_dup, ok_dup = graph.upsert_item({"item_id": fcand["item_id"], "status": "HOLD", "taint_zone": ftaint}, expected_state_hash=f_inprog_sha)
            if ok_dup:
              f_after_sha = upd_dup["state_hash"]
              state_changed = True
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="dispatch_duplicate", reason_text="Duplicate idempotency_key fallback to HOLD", state_hash_before=f_before_sha, state_hash_after=f_after_sha, taint_zone=ftaint))
            else:
              if "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
                sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
              _log_cas_race(fcand["item_id"])
            continue
          ks_pre_f, ks_pre_f_reason = is_kill_switch_active(kill_path)
          if ks_pre_f:
            try:
              graph.update_dispatch_status(f_disp_id, status="cancelled", error_code="kill_switch_active")
            except Exception as exc:
              err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
              if err_al not in sla_alerts:
                sla_alerts.append(err_al)
            upd_ks, ok_ks = graph.upsert_item({"item_id": fcand["item_id"], "status": "HOLD", "taint_zone": ftaint}, expected_state_hash=f_inprog_sha)
            if ok_ks:
              f_after_sha = upd_ks["state_hash"]
              state_changed = True
              ks_rtxt = scrub_secrets(f"Aborted FRIDAY live spawn before dispatch: KILL_SWITCH active ({ks_pre_f_reason})", 200)
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="kill_switch_active", reason_text=ks_rtxt, state_hash_before=f_before_sha, state_hash_after=f_after_sha, taint_zone=ftaint))
              if friday_deferred_plan is None:
                friday_deferred_plan = {"item_id": fcand["item_id"], "title": fcand["title"], "transition": "HOLD_ANTI_LOOP", "reason_code": "kill_switch_active", "reason_text": ks_rtxt, "priority_score": fcand["priority_score"], "dispatch": None}
            else:
              if "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
                sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
              _log_cas_race(fcand["item_id"])
            break
          try:
            f_disp_info = adapters.dispatch_agy_rotation_plan(
              fresh_f,
              state_dir=sdir,
              active_leases=active_leases,
              driver_mode="ls_live",
              ls_env=ls_env,
              idempotency_key=f_idem_key,
              model=str(friday_cfg_tick.get("model") or DEFAULT_FRIDAY_MODEL),
            )
          except Exception as exc:
            f_disp_info = {"ok": False, "mode": "ls_live", "error": type(exc).__name__}
          new_cid = str(f_disp_info.get("conversation_id") or "").strip() if f_disp_info.get("ok") else ""
          if f_disp_info.get("ok") and new_cid:
            try:
              graph.update_dispatch_status(f_disp_id, status="live_dispatched", external_ref=new_cid, result_sha256=sha256_hex(canonical_json(f_disp_info)))
            except Exception as exc:
              err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
              if err_al not in sla_alerts:
                sla_alerts.append(err_al)
            upd_cid, ok_cid = graph.upsert_item(
              {"item_id": fcand["item_id"], "status": "IN_PROGRESS", "active_cid": new_cid, "goal_id": f_goal_id, "driver_mode": "ls_live", "taint_zone": ftaint},
              expected_state_hash=f_inprog_sha,
            )
            drift_st_f = ""
            if not ok_cid:
              # Retry persisting active_cid ONLY if item is still IN_PROGRESS and has no different active_cid!
              cur_retry = graph.get_item(fcand["item_id"])
              cur_st_f = str((cur_retry or {}).get("status") or "").upper()
              cur_cid_f = str((cur_retry or {}).get("active_cid") or "").strip()
              if cur_retry and cur_st_f == "IN_PROGRESS" and (not cur_cid_f or cur_cid_f == new_cid):
                upd_cid, ok_cid = graph.upsert_item(
                  {"item_id": fcand["item_id"], "status": "IN_PROGRESS", "active_cid": new_cid, "goal_id": f_goal_id, "driver_mode": "ls_live", "taint_zone": parse_taint_zone(cur_retry.get("taint_zone"))},
                  expected_state_hash=str(cur_retry.get("state_hash") or ""),
                )
              elif cur_cid_f and cur_cid_f != new_cid:
                drift_st_f = f"CID_COLLISION:{cur_cid_f[:12]}"
                if "FRIDAY_CID_COLLISION" not in sla_alerts:
                  sla_alerts.append("FRIDAY_CID_COLLISION")
              elif cur_st_f:
                drift_st_f = cur_st_f
                drift_al_f = f"FRIDAY_CID_STATUS_DRIFT:{cur_st_f}"
                if drift_al_f not in sla_alerts:
                  sla_alerts.append(drift_al_f)
            if ok_cid:
              f_after_sha = upd_cid["state_hash"]
              active_fridays_live.append(upd_cid)
              eff_lock_peers.extend(_friday_chats_to_peers([upd_cid]))
              in_tick_spawns += 1
              if is_continuation_hop:
                in_tick_global_hops += 1
              f_disp_info = {**f_disp_info, "dispatch_id": f_disp_id}
              drift_note_f = f", status_drift={drift_st_f}" if drift_st_f else ""
              f_rtxt = scrub_secrets(f"Spawned live FRIDAY chat {new_cid[:12]} (model={f_disp_info.get('model','')}, reused={bool(f_disp_info.get('reused_existing'))}, cid_persisted=True{drift_note_f})", 220)
              state_changed = True
              entry_f = graph.append_decision(item_id=fcand["item_id"], transition="ROTATE_OR_CONTINUE_IDE", mode=mode, reason_code="friday_chat_spawned", reason_text=f_rtxt, state_hash_before=f_before_sha, state_hash_after=f_after_sha, taint_zone=ftaint, rollback_hint=str(fresh_f.get("rollback_hint") or "revert to shadow/off"))
              tick_decisions.append(entry_f)
              friday_dispatched_plans.append({"item_id": fcand["item_id"], "title": fcand["title"], "transition": "ROTATE_OR_CONTINUE_IDE", "reason_code": "friday_chat_spawned", "reason_text": f_rtxt, "priority_score": fcand["priority_score"], "dispatch": f_disp_info})
            else:
              if "FRIDAY_ORPHAN_CID_CAS_FAILED" not in sla_alerts:
                sla_alerts.append("FRIDAY_ORPHAN_CID_CAS_FAILED")
              cur_q_f = graph.get_item(fcand["item_id"])
              if cur_q_f and str(cur_q_f.get("status") or "").upper() == "IN_PROGRESS" and not str(cur_q_f.get("active_cid") or "").strip():
                upd_qf, ok_qf = graph.upsert_item(
                  {"item_id": fcand["item_id"], "status": "HOLD", "taint_zone": parse_taint_zone(cur_q_f.get("taint_zone"))},
                  expected_state_hash=str(cur_q_f.get("state_hash") or ""),
                )
                if ok_qf:
                  f_after_sha = upd_qf["state_hash"]
              try:
                graph.update_dispatch_status(
                  f_disp_id,
                  status="live_failed",
                  external_ref=new_cid,
                  error_code=scrub_secrets(f"orphan_quarantined:{drift_st_f or 'cid_persist_cas_failed'}", 80),
                  result_sha256=sha256_hex(canonical_json(f_disp_info)),
                )
              except Exception as exc:
                err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
                if err_al not in sla_alerts:
                  sla_alerts.append(err_al)
              active_fridays_live.append({**fresh_f, "status": "IN_PROGRESS", "active_cid": new_cid, "goal_id": f_goal_id})
              eff_lock_peers.extend(_friday_chats_to_peers([active_fridays_live[-1]]))
              in_tick_spawns += 1
              if is_continuation_hop:
                in_tick_global_hops += 1
              f_disp_info = {**f_disp_info, "dispatch_id": f_disp_id, "quarantined_orphan": True}
              f_rtxt = scrub_secrets(f"Quarantined orphan FRIDAY chat {new_cid[:12]} after active_cid CAS failure ({drift_st_f or 'cas_conflict'})", 220)
              state_changed = True
              entry_f = graph.append_decision(item_id=fcand["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="friday_orphan_cid_quarantined", reason_text=f_rtxt, state_hash_before=f_before_sha, state_hash_after=f_after_sha, taint_zone=ftaint, rollback_hint="inspect quarantined orphan cid")
              tick_decisions.append(entry_f)
              if friday_deferred_plan is None:
                friday_deferred_plan = {"item_id": fcand["item_id"], "title": fcand["title"], "transition": "HOLD_ANTI_LOOP", "reason_code": "friday_orphan_cid_quarantined", "reason_text": f_rtxt, "priority_score": fcand["priority_score"], "dispatch": f_disp_info}
          else:
            err_agy = scrub_secrets(str(f_disp_info.get("error") or "friday_live_spawn_failed"), 80)
            try:
              graph.update_dispatch_status(f_disp_id, status="live_failed", error_code=err_agy)
            except Exception as exc:
              err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
              if err_al not in sla_alerts:
                sla_alerts.append(err_al)
            upd_fl, ok_fl = graph.upsert_item({"item_id": fcand["item_id"], "status": "HOLD", "taint_zone": ftaint}, expected_state_hash=f_inprog_sha)
            if ok_fl:
              f_after_sha = upd_fl["state_hash"]
              state_changed = True
              f_rtxt = f"Live FRIDAY spawn failed ({err_agy}) -> HOLD"
              tick_decisions.append(graph.append_decision(item_id=fcand["item_id"], transition="HOLD_ANTI_LOOP", mode=mode, reason_code="friday_live_spawn_failed", reason_text=f_rtxt, state_hash_before=f_before_sha, state_hash_after=f_after_sha, taint_zone=ftaint))
              if friday_deferred_plan is None:
                friday_deferred_plan = {"item_id": fcand["item_id"], "title": fcand["title"], "transition": "HOLD_ANTI_LOOP", "reason_code": "friday_live_spawn_failed", "reason_text": f_rtxt, "priority_score": fcand["priority_score"], "dispatch": f_disp_info}
            else:
              if "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
                sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
              _log_cas_race(fcand["item_id"])
        agy_inflight = agy_non_friday_inflight + len(active_fridays_live)
      ready_items = [] if is_kill_switch_active(kill_path)[0] else other_ready
  # Prevent blocked local_agy non-friday_chat items from head-of-line blocking worker_pool_ro items in ls_live mode
  active_fridays_cnt = len(active_fridays_live)
  spawn_cap_blocked = bool(in_tick_spawns >= cfg_spawns_tick)
  local_agy_blocked = (
    mode == "selective"
    and eff_driver_mode_tick == "ls_live"
    and (
      transient_paused_tick
      or not ls_env_ok_tick
      or active_fridays_cnt >= eff_max_conc_tick
      or (agy_non_friday_inflight + active_fridays_cnt) >= lease.max_concurrent_agy
      or agy_quota_pct < lease.min_agy_quota_pct
      or spawn_cap_blocked
    )
  )
  live_arbiter_capped = (mode == "selective"
    and execute_live_ro
    and hasattr(graph, "count_in_flight_live_dispatches")
    and graph.count_in_flight_live_dispatches() >= lease.max_arbiter_inflight)
  if live_arbiter_capped:
    non_live_ready = [it for it in ready_items if str(it.get("action_class") or "").strip().lower() not in ("read_only", "worker_pool_ro") or str(it.get("lane") or "") == "friday_chat"]
    live_ready = [it for it in ready_items if str(it.get("action_class") or "").strip().lower() in ("read_only", "worker_pool_ro") and str(it.get("lane") or "") != "friday_chat"]
    selected, parked = pick_next_ready_item(non_live_ready, eff_lock_peers, active_waits=active_waits, active_leases=active_leases)
    if selected is None and live_ready:
      selected, live_parked = pick_next_ready_item(live_ready, eff_lock_peers, active_waits=active_waits, active_leases=active_leases)
      parked = parked + live_parked
  elif local_agy_blocked:
    non_agy_ready = [it for it in ready_items if str(it.get("action_class") or "").strip().lower() in ("read_only", "worker_pool_ro") and str(it.get("lane") or "") != "friday_chat"]
    agy_ready = [it for it in ready_items if it not in non_agy_ready]
    selected, parked = pick_next_ready_item(non_agy_ready, eff_lock_peers, active_waits=active_waits, active_leases=active_leases)
    if selected is None and agy_ready:
      selected, agy_parked = pick_next_ready_item(agy_ready, eff_lock_peers, active_waits=active_waits, active_leases=active_leases)
      parked = parked + agy_parked
  else:
    selected, parked = pick_next_ready_item(ready_items, eff_lock_peers, active_waits=active_waits, active_leases=active_leases)
  for p_item, p_verdict in parked:
    before_sha = p_item["state_hash"]
    ptaint = parse_taint_zone(p_item.get("taint_zone"))
    if p_verdict.decision == "PARK_LOCK_WAIT":
      if mode == "selective":
        if _sel_live(p_item["item_id"], before_sha, ptaint) is None:
          continue
        updated, cas_ok = graph.upsert_item({"item_id": p_item["item_id"], "status": "WAITING_FOR_LOCK", "lock_contention": 1.0, "taint_zone": ptaint}, expected_state_hash=before_sha)
        if not cas_ok:
          continue
        graph.record_lock_wait(item_id=p_item["item_id"], scope_key=p_verdict.scope_key, holder_cid=p_verdict.holder_cid, reason=p_verdict.reason, owner_cid=str(p_item.get("lease_owner") or ""))
        after_sha = updated["state_hash"]
        if after_sha != before_sha:
          state_changed = True
      else:
        after_sha = before_sha
      tick_decisions.append(graph.append_decision(item_id=p_item["item_id"], transition="PARK_LOCK_WAIT", mode=mode, reason_code="lock_arbitrator_park_and_steal", reason_text=f"{p_verdict.reason}; stealing next conflict-free item", state_hash_before=before_sha, state_hash_after=after_sha, taint_zone=ptaint))
    else:
      after_sha = before_sha
      if mode == "selective":
        if _sel_live(p_item["item_id"], before_sha, ptaint) is None:
          continue
        updated, cas_ok = graph.upsert_item({"item_id": p_item["item_id"], "status": "WAITING_OWNER", "tray_kind": "AMBIGUITY_BLOCKER", "owner_required": True, "taint_zone": ptaint,}, expected_state_hash=before_sha)
        if not cas_ok:
          continue
        after_sha = updated["state_hash"]
        if after_sha != before_sha:
          state_changed = True
      tick_decisions.append(graph.append_decision(item_id=p_item["item_id"], transition="ESCALATE_ACTION_TRAY", mode=mode, reason_code=p_verdict.decision.lower(), reason_text=p_verdict.reason, state_hash_before=before_sha, state_hash_after=after_sha, taint_zone=ptaint))
  selected_plan: dict[str, Any] | None = None
  if selected is not None:
    staint = parse_taint_zone(selected.get("taint_zone"))
    dec = choose_transition(selected, active_peers=eff_lock_peers, active_waits=active_waits, online_workers=online_workers, tier2_last_hour=tier2_last_hour, lease=lease, agy_inflight=agy_inflight, agy_quota_pct=agy_quota_pct, pulse_ok=pulse_ok, active_leases=active_leases,)
    before_sha = selected["state_hash"]
    after_sha = before_sha
    dispatch_info: dict[str, Any] | None = None
    skip_sel = False
    cas_lost = False
    if mode == "selective":
      fresh_sel = _sel_live(selected["item_id"], before_sha, staint)
      fresh_ac = str((fresh_sel or {}).get("action_class") or "prod_isp").strip().lower()
      lv_now = evaluate_lock(fresh_sel, eff_lock_peers, active_waits=_enrich_waits(), active_leases=active_leases) if fresh_sel else None
      if (fresh_sel is None or parse_bool_strict(fresh_sel.get("owner_required"), True) or fresh_ac in HARD_WALL_CLASSES or (lv_now is not None and lv_now.decision not in ("NO_CONFLICT", "AUTO_GRANT_DISJOINT", "AUTO_RECLAIM_ADVISORY"))):
        skip_sel = True
        dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "concurrent_state_or_kill", "reason_text": "Aborted stale selective action after kill/mode/taint/status/hash/policy/lock change"}
    final_dec = dec
    if not skip_sel and mode == "selective" and dec["transition"] == "DISPATCH_ARBITER_24X7":
      src_ref = str(selected.get("source_ref") or "").strip()
      idem_seed = f"{selected['item_id']}:{dec['transition']}:{before_sha}" + (f":{src_ref}" if src_ref else "")
      idem_key = sha256_hex(idem_seed)[:24]
      can_live_ro = execute_live_ro and str(selected.get("action_class") or "").strip().lower() in ("read_only", "worker_pool_ro") and staint == TRUSTED_ZONE and not parse_bool_strict(selected.get("owner_required"), True)
      in_flight_live = graph.count_in_flight_live_dispatches() if (can_live_ro and hasattr(graph, "count_in_flight_live_dispatches")) else 0
      if not graph.verify_ledger_chain().get("ok", False):
        if "LEDGER_BROKEN" not in sla_alerts:
          sla_alerts.append("LEDGER_BROKEN")
        final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "ledger_chain_broken", "reason_text": "Emergency fail-closed stop: ledger chain verification failed"}
      elif can_live_ro and not mcp_fleet_ok:
        upd_md, ok_md = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=before_sha)
        if not ok_md:
          cas_lost = True
        else:
          after_sha = upd_md["state_hash"]
        final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "mcp_fleet_degraded", "reason_text": "Paused live dispatch: :18960 MCP health degraded, killswitch active, or 0 spinning workers"}
      elif can_live_ro and in_flight_live >= lease.max_arbiter_inflight:
        final_dec = {"transition": "NOOP_IDLE", "reason_code": "arbiter_inflight_cap", "reason_text": f"in_flight_live={in_flight_live} >= max_arbiter_inflight={lease.max_arbiter_inflight}"}
      else:
        updated, cas_ok = graph.upsert_item({"item_id": selected["item_id"], "status": "IN_PROGRESS", "taint_zone": staint,}, expected_state_hash=before_sha)
        if not cas_ok:
          cas_lost = True
        else:
          inprog_sha = updated["state_hash"]
          after_sha = inprog_sha
          if can_live_ro:
            disp_id = f"disp_{idem_key}"
            try:
              inserted = graph.record_dispatch(dispatch_id=disp_id, item_id=selected["item_id"], target_plane="worker_pool_live", idempotency_key=idem_key, status="live_pending", external_ref="", error_code="")
            except Exception as exc:
              dispatch_info = {"ok": False, "error": type(exc).__name__}
              next_status = "HOLD"
            else:
              if not inserted:
                dispatch_info = {"ok": False, "skipped": "already_dispatched", "idempotency_key": idem_key}
                next_status = "HOLD"
              else:
                try:
                  dispatch_info = adapters.dispatch_arbiter_24x7_live_async(selected, state_dir=sdir)
                except Exception as exc:
                  dispatch_info = {"ok": False, "error": type(exc).__name__}
                try:
                  graph.update_dispatch_status(disp_id, status="live_dispatched" if dispatch_info.get("ok") else "live_failed", external_ref=str(dispatch_info.get("out_path") or dispatch_info.get("pack_path") or ""), error_code="" if dispatch_info.get("ok") else scrub_secrets(str(dispatch_info.get("error") or "spawn_failed"), 80), result_sha256=sha256_hex(canonical_json(dispatch_info)),)
                except Exception as exc:
                  if dispatch_info.get("ok"):
                    dispatch_info = {**dispatch_info, "status_update_error": type(exc).__name__}
                    if "DISPATCH_STATUS_PERSIST_FAILED" not in sla_alerts:
                      sla_alerts.append("DISPATCH_STATUS_PERSIST_FAILED")
                  else:
                    dispatch_info = {"ok": False, "error": type(exc).__name__}
                next_status = "IN_PROGRESS" if dispatch_info.get("ok") else "HOLD"
            if next_status != "IN_PROGRESS":
              upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": next_status, "taint_zone": staint,}, expected_state_hash=inprog_sha)
              if not ok2:
                cas_lost = True
              else:
                after_sha = upd2["state_hash"]
              final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "dispatch_fallback", "reason_text": f"Live RO dispatch fallback to HOLD ({scrub_secrets(str(dispatch_info.get('error') or dispatch_info.get('skipped') or 'live_failed'), 80)})"}
          elif execute_dry_packs:
            disp_id = f"disp_{idem_key}"
            try:
              inserted = graph.record_dispatch(dispatch_id=disp_id, item_id=selected["item_id"], target_plane="worker_pool", idempotency_key=idem_key, status="dry_pending", external_ref="", error_code="")
            except Exception as exc:
              dispatch_info = {"ok": False, "error": type(exc).__name__}
              next_status = "HOLD"
            else:
              if not inserted:
                dispatch_info = {"ok": False, "skipped": "already_dispatched", "idempotency_key": idem_key}
                next_status = "HOLD"
              else:
                try:
                  dispatch_info = adapters.dispatch_arbiter_24x7_dry(selected, state_dir=sdir)
                except Exception as exc:
                  dispatch_info = {"ok": False, "error": type(exc).__name__}
                try:
                  graph.update_dispatch_status(disp_id, status="dry_planned" if dispatch_info.get("ok") else "dry_failed", external_ref=str(dispatch_info.get("pack_path") or ""), error_code="" if dispatch_info.get("ok") else scrub_secrets(str(dispatch_info.get("error") or "rc_nonzero"), 80), result_sha256=sha256_hex(canonical_json(dispatch_info)),)
                except Exception as exc:
                  if dispatch_info.get("ok"):
                    dispatch_info = {**dispatch_info, "status_update_error": type(exc).__name__}
                    if "DISPATCH_STATUS_PERSIST_FAILED" not in sla_alerts:
                      sla_alerts.append("DISPATCH_STATUS_PERSIST_FAILED")
                  else:
                    dispatch_info = {"ok": False, "error": type(exc).__name__}
                next_status = "IN_PROGRESS" if dispatch_info.get("ok") else "HOLD"
            if next_status != "IN_PROGRESS":
              upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": next_status, "taint_zone": staint,}, expected_state_hash=inprog_sha)
              if not ok2:
                cas_lost = True
              else:
                after_sha = upd2["state_hash"]
              final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "dispatch_fallback", "reason_text": f"Dispatch fallback to HOLD ({scrub_secrets(str(dispatch_info.get('error') or dispatch_info.get('skipped') or 'dry_failed'), 80)})"}
          else:
            try:
              inserted = graph.record_dispatch(dispatch_id=f"disp_{idem_key}", item_id=selected["item_id"], target_plane="worker_pool", idempotency_key=idem_key, status="queued", external_ref=dec["reason_code"],)
            except Exception as exc:
              dispatch_info = {"ok": False, "error": type(exc).__name__}
              upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=inprog_sha)
              if not ok2:
                cas_lost = True
              else:
                after_sha = upd2["state_hash"]
              final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "dispatch_fallback", "reason_text": f"Dispatch fallback to HOLD ({type(exc).__name__})"}
            else:
              if not inserted:
                dispatch_info = {"ok": False, "skipped": "already_dispatched", "idempotency_key": idem_key}
                upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=inprog_sha)
                if not ok2:
                  cas_lost = True
                else:
                  after_sha = upd2["state_hash"]
                final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "dispatch_duplicate", "reason_text": "Duplicate idempotency_key fallback to HOLD"}
    elif not skip_sel and mode == "selective" and dec["transition"] in ("AUTO_DECOMPOSE", "ROTATE_OR_CONTINUE_IDE"):
      chain_mid = graph.verify_ledger_chain()
      ac_sel = str(selected.get("action_class") or "").strip().lower()
      wants_scoped_rw = (
        dec["transition"] != "AUTO_DECOMPOSE"
        and ac_sel in ("reversible_local", "staging")
        and str(selected.get("lane") or "") == "memory_queue"
        and staint == TRUSTED_ZONE
        and not parse_bool_strict(selected.get("owner_required"), True)
      )
      is_live_dec = dec["transition"] == "AUTO_DECOMPOSE" and execute_live_ro and ac_sel in ("read_only", "worker_pool_ro") and staint == TRUSTED_ZONE and not parse_bool_strict(selected.get("owner_required"), True)
      in_flight_dec = (graph.count_in_flight_live_dispatches() if hasattr(graph, "count_in_flight_live_dispatches") else 0) if is_live_dec else 0
      if not chain_mid.get("ok", False):
        if "LEDGER_BROKEN" not in sla_alerts:
          sla_alerts.append("LEDGER_BROKEN")
        final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "ledger_chain_broken", "reason_text": "Emergency fail-closed stop: ledger chain verification failed"}
        updated_cb, ok_cb = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=before_sha)
        if not ok_cb:
          cas_lost = True
        else:
          after_sha = updated_cb["state_hash"]
      elif (wants_scoped_rw or is_live_dec) and not mcp_fleet_ok:
        upd_mh, ok_mh = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=before_sha)
        if not ok_mh:
          cas_lost = True
        else:
          after_sha = upd_mh["state_hash"]
        final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "mcp_fleet_degraded", "reason_text": "Paused dispatch while MCP fleet is degraded"}
        dispatch_info = {"ok": False, "skipped": "mcp_fleet_degraded"}
      elif is_live_dec and in_flight_dec >= lease.max_arbiter_inflight:
        final_dec = {"transition": "NOOP_IDLE", "reason_code": "arbiter_inflight_cap", "reason_text": f"in_flight_live={in_flight_dec} >= max_arbiter_inflight={lease.max_arbiter_inflight}"}
      else:
        src_ref_sel = str(selected.get("source_ref") or "").strip()
        idem_seed_sel = f"{selected['item_id']}:{dec['transition']}:{before_sha}" + (f":{src_ref_sel}" if src_ref_sel else "")
        idem_key = sha256_hex(idem_seed_sel)[:24]
        target_plane = "pantheon_kahn" if dec["transition"] == "AUTO_DECOMPOSE" else ("arbiter_scoped_rw" if wants_scoped_rw else "local_agy")
        eff_driver_mode = graph.get_driver_mode() if hasattr(graph, "get_driver_mode") else "plan_only"
        friday_cfg = graph.get_friday_config() if hasattr(graph, "get_friday_config") else {"max_concurrent_chats": DEFAULT_FRIDAY_MAX_CONCURRENT, "max_spawns_per_hour": DEFAULT_FRIDAY_MAX_SPAWNS_PER_HOUR, "max_hops_per_hour": DEFAULT_FRIDAY_MAX_HOPS_PER_HOUR, "max_nudges": 2, "model": DEFAULT_FRIDAY_MODEL}
        is_friday_live = (target_plane == "local_agy" and eff_driver_mode == "ls_live")
        pre_cap_handled = False
        if is_friday_live:
          sel_goal_id = _eff_goal_id(selected)
          sel_parent_goal = str(selected.get("parent_goal") or "").strip()
          active_fridays = graph.list_active_friday_chats(limit=100) if hasattr(graph, "list_active_friday_chats") else []
          f_conflict_s = friday_driver.check_friday_chat_conflict(selected, active_fridays)
          cfg_conc_s, cfg_spawns_s, cfg_hops_s = _parse_friday_limits(friday_cfg)
          eff_conc_s = max(0, min(cfg_conc_s, parse_int_safe(lease.max_concurrent_agy, 0)))
          active_fridays_cnt_s = graph.count_active_friday_chats() if hasattr(graph, "count_active_friday_chats") else len(active_fridays)
          agy_non_friday_now_s = graph.count_in_progress_by_lane("local_agy") if hasattr(graph, "count_in_progress_by_lane") else agy_non_friday_inflight
          lineage_cap_s = max(0, min(DEFAULT_FRIDAY_MAX_LINEAGE_HOPS_PER_HOUR, cfg_hops_s))
          spawns_s = 0
          if hasattr(graph, "count_recent_friday_spawns"):
            try:
              spawns_s = graph.count_recent_friday_spawns(hour_ago)
            except Exception:
              spawns_s = cfg_spawns_s
              if "FRIDAY_SPAWN_COUNT_ERROR" not in sla_alerts:
                sla_alerts.append("FRIDAY_SPAWN_COUNT_ERROR")
          lin_hops_s = 0
          glob_hops_s = 0
          hop_err_s = False
          sel_item_hops = parse_int_safe(selected.get("hop_count"), 0)
          is_cont_s = (sel_item_hops > 0)
          if hasattr(graph, "count_recent_friday_hops"):
            try:
              lin_hops_s = graph.count_recent_friday_hops(hour_ago, goal_id=sel_goal_id, parent_goal=sel_parent_goal)
              is_cont_s = (lin_hops_s > 0 or sel_item_hops > 0)
              glob_hops_s = graph.count_recent_friday_hops(hour_ago)
            except Exception:
              hop_err_s = True
          if transient_paused_tick:
            final_dec = {"transition": "NOOP_IDLE", "reason_code": "friday_transient_pause", "reason_text": "Transient fleet/cognitive pause active; keeping item safely READY for auto-resume"}
            pre_cap_handled = True
          elif not friday_driver.validate_ls_env(ls_env)[0]:
            if "LS_UNBOUND_IN_LIVE_MODE" not in sla_alerts:
              sla_alerts.append("LS_UNBOUND_IN_LIVE_MODE")
            final_dec = {"transition": "NOOP_IDLE", "reason_code": "friday_ls_unbound_waiting", "reason_text": "LS unbound in ls_live mode; keeping item safely READY"}
            pre_cap_handled = True
          elif f_conflict_s is not None:
            upd_ov, ok_ov = graph.upsert_item({"item_id": selected["item_id"], "status": "WAITING_FOR_LOCK", "lock_contention": 1.0, "taint_zone": staint}, expected_state_hash=before_sha)
            if not ok_ov:
              cas_lost = True
            else:
              graph.record_lock_wait(item_id=selected["item_id"], scope_key=str(f_conflict_s.get("scope_key") or selected.get("scope_key") or "global"), holder_cid=str(f_conflict_s.get("holder_cid") or ""), reason=str(f_conflict_s.get("reason") or "friday_lock_overlap"), owner_cid=str(selected.get("lease_owner") or ""))
              after_sha = upd_ov["state_hash"]
            final_dec = {"transition": "PARK_LOCK_WAIT", "reason_code": "friday_lock_overlap_park", "reason_text": scrub_secrets(f"Lock overlap with active FRIDAY chat {str(f_conflict_s.get('holder_cid') or '')[:12]} ({f_conflict_s.get('reason','')})", 200)}
            pre_cap_handled = True
          elif bool(sel_goal_id) and hasattr(graph, "count_active_friday_chats") and graph.count_active_friday_chats(goal_id=sel_goal_id) >= 1:
            final_dec = {"transition": "NOOP_IDLE", "reason_code": "friday_goal_concurrency_cap", "reason_text": f"Goal {sel_goal_id[:48]} already has >=1 active FRIDAY chat; keeping READY queued"}
            pre_cap_handled = True
          elif active_fridays_cnt_s >= eff_conc_s or (agy_non_friday_now_s + active_fridays_cnt_s) >= lease.max_concurrent_agy or agy_quota_pct < lease.min_agy_quota_pct:
            cap_rc_s = "agy_budget_or_concurrency_cap" if (agy_quota_pct < lease.min_agy_quota_pct or (agy_non_friday_now_s + active_fridays_cnt_s) >= lease.max_concurrent_agy) else "friday_global_concurrency_cap"
            final_dec = {"transition": "NOOP_IDLE", "reason_code": cap_rc_s, "reason_text": f"Global active IDE/FRIDAY chats or quota cap reached (friday={active_fridays_cnt_s}/{eff_conc_s}, agy_total={agy_non_friday_now_s + active_fridays_cnt_s}/{lease.max_concurrent_agy}, quota={agy_quota_pct:.1f}%/{lease.min_agy_quota_pct:.1f}%); leaving READY queued"}
            pre_cap_handled = True
          elif hasattr(graph, "count_recent_friday_spawns") and spawns_s >= cfg_spawns_s:
            final_dec = {"transition": "NOOP_IDLE", "reason_code": "friday_spawn_rate_cap", "reason_text": f"Hourly FRIDAY spawn cap reached ({cfg_spawns_s}/h); keeping READY queued"}
            pre_cap_handled = True
          elif hop_err_s or lin_hops_s >= lineage_cap_s or sel_item_hops >= lineage_cap_s or (is_cont_s and glob_hops_s >= cfg_hops_s):
            upd_c, ok_c = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint}, expected_state_hash=before_sha)
            if not ok_c:
              cas_lost = True
            else:
              after_sha = upd_c["state_hash"]
            final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "friday_hop_stop_crane", "reason_text": "FRIDAY hop stop-crane fail-closed (hop counter error)" if hop_err_s else f"FRIDAY hop stop-crane triggered (lineage_cap={lineage_cap_s}/60m, global_cap={cfg_hops_s}/60m)"}
            pre_cap_handled = True
        if not pre_cap_handled:
          updated, cas_ok = graph.upsert_item({"item_id": selected["item_id"], "status": "IN_PROGRESS", "taint_zone": staint,}, expected_state_hash=before_sha)
          if not cas_ok:
            cas_lost = True
          else:
            inprog_sha = updated["state_hash"]
            after_sha = inprog_sha
            disp_plane = "local_agy_live" if is_friday_live else target_plane
            disp_id = f"disp_{idem_key}"
            try:
              ext_ref_sel = f"scoped_rw_lease_plan:{dec['reason_code']}" if disp_plane == "arbiter_scoped_rw" else dec["reason_code"]
              init_status = "live_pending" if (is_live_dec or is_friday_live) else "queued"
              inserted = graph.record_dispatch(dispatch_id=disp_id, item_id=selected["item_id"], target_plane=disp_plane, idempotency_key=idem_key, status=init_status, external_ref=ext_ref_sel,)
            except Exception as exc:
              dispatch_info = {"ok": False, "error": type(exc).__name__}
              upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=inprog_sha)
              if not ok2:
                cas_lost = True
                if "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
                  sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
              else:
                after_sha = upd2["state_hash"]
              final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "dispatch_fallback", "reason_text": f"Dispatch fallback to HOLD ({type(exc).__name__})"}
            else:
              if not inserted:
                dispatch_info = {"ok": False, "skipped": "already_dispatched", "idempotency_key": idem_key}
                upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=inprog_sha)
                if not ok2:
                  cas_lost = True
                  if "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
                    sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
                else:
                  after_sha = upd2["state_hash"]
                final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "dispatch_duplicate", "reason_text": "Duplicate idempotency_key fallback to HOLD"}
              elif target_plane == "pantheon_kahn" and (execute_live_ro or execute_dry_packs):
                try:
                  dispatch_info = adapters.dispatch_pantheon_kahn_decompose_async(selected, state_dir=sdir, execute_live_ro=execute_live_ro, execute_dry_packs=execute_dry_packs)
                except Exception as exc:
                  dispatch_info = {"ok": False, "error": type(exc).__name__}
                st_next = str(dispatch_info.get("status") or ("live_dispatched" if dispatch_info.get("ok") else ("live_failed" if is_live_dec else "dry_failed")))
                if not dispatch_info.get("ok") and st_next not in ("live_failed", "dry_failed", "failed", "cancelled"):
                  st_next = "live_failed" if is_live_dec else "dry_failed"
                try:
                  graph.update_dispatch_status(disp_id, status=st_next, external_ref=str(dispatch_info.get("out_path") or dispatch_info.get("pack_path") or ""), error_code="" if dispatch_info.get("ok") else scrub_secrets(str(dispatch_info.get("error") or "decompose_failed"), 80), result_sha256=sha256_hex(canonical_json(dispatch_info)),)
                except Exception as exc:
                  err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
                  if err_al not in sla_alerts:
                    sla_alerts.append(err_al)
                  if dispatch_info.get("ok"):
                    dispatch_info = {**dispatch_info, "status_update_error": type(exc).__name__}
                    if "DISPATCH_STATUS_PERSIST_FAILED" not in sla_alerts:
                      sla_alerts.append("DISPATCH_STATUS_PERSIST_FAILED")
                if not dispatch_info.get("ok"):
                  upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=inprog_sha)
                  if not ok2:
                    cas_lost = True
                  else:
                    after_sha = upd2["state_hash"]
                  fb_err = str(dispatch_info.get("error") or "failed")
                  final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "dispatch_fallback", "reason_text": f"AUTO_DECOMPOSE fallback to HOLD ({scrub_secrets(fb_err, 80)})"}
              elif is_friday_live:
                sel_goal_id = _eff_goal_id(selected)
                ks_pre_s, ks_pre_s_reason = is_kill_switch_active(kill_path)
                if ks_pre_s:
                  try:
                    graph.update_dispatch_status(disp_id, status="cancelled", error_code="kill_switch_active")
                  except Exception as exc:
                    err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
                    if err_al not in sla_alerts:
                      sla_alerts.append(err_al)
                  upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=inprog_sha)
                  if not ok2:
                    cas_lost = True
                    if "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
                      sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
                  else:
                    after_sha = upd2["state_hash"]
                  dispatch_info = {"ok": False, "mode": "ls_live", "error": "kill_switch_active", "dispatch_id": disp_id}
                  final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "kill_switch_active", "reason_text": scrub_secrets(f"Aborted FRIDAY live spawn before dispatch: KILL_SWITCH active ({ks_pre_s_reason})", 200)}
                else:
                  try:
                    dispatch_info = adapters.dispatch_agy_rotation_plan(
                      selected,
                      state_dir=sdir,
                      active_leases=active_leases,
                      driver_mode="ls_live",
                      ls_env=ls_env,
                      idempotency_key=idem_key,
                      model=str(friday_cfg.get("model") or DEFAULT_FRIDAY_MODEL),
                    )
                  except Exception as exc:
                    dispatch_info = {"ok": False, "mode": "ls_live", "error": type(exc).__name__}
                  new_cid = str(dispatch_info.get("conversation_id") or "").strip() if dispatch_info.get("ok") else ""
                  if dispatch_info.get("ok") and new_cid:
                    try:
                      graph.update_dispatch_status(disp_id, status="live_dispatched", external_ref=new_cid, result_sha256=sha256_hex(canonical_json(dispatch_info)))
                    except Exception as exc:
                      err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
                      if err_al not in sla_alerts:
                        sla_alerts.append(err_al)
                    upd_cid, ok_cid = graph.upsert_item(
                      {"item_id": selected["item_id"], "status": "IN_PROGRESS", "active_cid": new_cid, "goal_id": sel_goal_id, "driver_mode": "ls_live", "taint_zone": staint},
                      expected_state_hash=inprog_sha,
                    )
                    drift_st_s = ""
                    if not ok_cid:
                      cur_retry_s = graph.get_item(selected["item_id"])
                      cur_st_s = str((cur_retry_s or {}).get("status") or "").upper()
                      cur_cid_s = str((cur_retry_s or {}).get("active_cid") or "").strip()
                      if cur_retry_s and cur_st_s == "IN_PROGRESS" and (not cur_cid_s or cur_cid_s == new_cid):
                        upd_cid, ok_cid = graph.upsert_item(
                          {"item_id": selected["item_id"], "status": "IN_PROGRESS", "active_cid": new_cid, "goal_id": sel_goal_id, "driver_mode": "ls_live", "taint_zone": parse_taint_zone(cur_retry_s.get("taint_zone"))},
                          expected_state_hash=str(cur_retry_s.get("state_hash") or ""),
                        )
                      elif cur_cid_s and cur_cid_s != new_cid:
                        drift_st_s = f"CID_COLLISION:{cur_cid_s[:12]}"
                        if "FRIDAY_CID_COLLISION" not in sla_alerts:
                          sla_alerts.append("FRIDAY_CID_COLLISION")
                      elif cur_st_s:
                        drift_st_s = cur_st_s
                        drift_al_s = f"FRIDAY_CID_STATUS_DRIFT:{cur_st_s}"
                        if drift_al_s not in sla_alerts:
                          sla_alerts.append(drift_al_s)
                    if ok_cid:
                      after_sha = upd_cid["state_hash"]
                      dispatch_info = {**dispatch_info, "dispatch_id": disp_id}
                      drift_note_s = f", status_drift={drift_st_s}" if drift_st_s else ""
                      final_dec = {
                        "transition": "ROTATE_OR_CONTINUE_IDE",
                        "reason_code": "friday_chat_spawned",
                        "reason_text": scrub_secrets(f"Spawned live FRIDAY chat {new_cid[:12]} (model={dispatch_info.get('model','')}, reused={bool(dispatch_info.get('reused_existing'))}, cid_persisted=True{drift_note_s})", 220),
                      }
                    else:
                      if "FRIDAY_ORPHAN_CID_CAS_FAILED" not in sla_alerts:
                        sla_alerts.append("FRIDAY_ORPHAN_CID_CAS_FAILED")
                      cur_q_s = graph.get_item(selected["item_id"])
                      if cur_q_s and str(cur_q_s.get("status") or "").upper() == "IN_PROGRESS" and not str(cur_q_s.get("active_cid") or "").strip():
                        upd_qs, ok_qs = graph.upsert_item(
                          {"item_id": selected["item_id"], "status": "HOLD", "taint_zone": parse_taint_zone(cur_q_s.get("taint_zone"))},
                          expected_state_hash=str(cur_q_s.get("state_hash") or ""),
                        )
                        if ok_qs:
                          after_sha = upd_qs["state_hash"]
                      try:
                        graph.update_dispatch_status(
                          disp_id,
                          status="live_failed",
                          external_ref=new_cid,
                          error_code=scrub_secrets(f"orphan_quarantined:{drift_st_s or 'cid_persist_cas_failed'}", 80),
                          result_sha256=sha256_hex(canonical_json(dispatch_info)),
                        )
                      except Exception as exc:
                        err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
                        if err_al not in sla_alerts:
                          sla_alerts.append(err_al)
                      dispatch_info = {**dispatch_info, "dispatch_id": disp_id, "quarantined_orphan": True}
                      final_dec = {
                        "transition": "HOLD_ANTI_LOOP",
                        "reason_code": "friday_orphan_cid_quarantined",
                        "reason_text": scrub_secrets(f"Quarantined orphan FRIDAY chat {new_cid[:12]} after active_cid CAS failure ({drift_st_s or 'cas_conflict'})", 220),
                      }
                  else:
                    err_agy = scrub_secrets(str(dispatch_info.get("error") or "friday_live_spawn_failed"), 80)
                    try:
                      graph.update_dispatch_status(disp_id, status="live_failed", error_code=err_agy)
                    except Exception as exc:
                      err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
                      if err_al not in sla_alerts:
                        sla_alerts.append(err_al)
                    upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=inprog_sha)
                    if not ok2:
                      cas_lost = True
                      if "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
                        sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
                    else:
                      after_sha = upd2["state_hash"]
                    final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": "friday_live_spawn_failed", "reason_text": f"Live FRIDAY spawn failed ({err_agy}) -> HOLD"}
              elif target_plane == "local_agy" and (execute_live_ro or execute_dry_packs):
                try:
                  dispatch_info = adapters.dispatch_agy_rotation_plan(selected, state_dir=sdir, active_leases=active_leases, driver_mode="plan_only")
                except Exception as exc:
                  dispatch_info = {"ok": False, "error": type(exc).__name__}
                if dispatch_info.get("ok"):
                  try:
                    graph.update_dispatch_status(disp_id, status="running", external_ref=str(dispatch_info.get("plan_path") or ""), result_sha256=sha256_hex(canonical_json(dispatch_info)))
                  except Exception as exc:
                    err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
                    if err_al not in sla_alerts:
                      sla_alerts.append(err_al)
                    dispatch_info = {**dispatch_info, "status_update_error": type(exc).__name__}
                    if "DISPATCH_STATUS_PERSIST_FAILED" not in sla_alerts:
                      sla_alerts.append("DISPATCH_STATUS_PERSIST_FAILED")
                else:
                  err_agy = scrub_secrets(str(dispatch_info.get("error") or "agy_plan_failed"), 80)
                  try:
                    graph.update_dispatch_status(disp_id, status="failed", error_code=err_agy)
                  except Exception as exc:
                    err_al = f"DISPATCH_STATUS_UPDATE_ERROR:{type(exc).__name__}"
                    if err_al not in sla_alerts:
                      sla_alerts.append(err_al)
                  upd2, ok2 = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=inprog_sha)
                  if not ok2:
                    cas_lost = True
                  else:
                    after_sha = upd2["state_hash"]
                  final_dec = {"transition": "HOLD_ANTI_LOOP", "reason_code": err_agy if err_agy == "agy_rotation_lock_held" else "dispatch_fallback", "reason_text": f"Local IDE plan parked ({err_agy})"}
    elif not skip_sel and mode == "selective" and dec["transition"] == "HOLD_ANTI_LOOP":
      updated, cas_ok = graph.upsert_item({"item_id": selected["item_id"], "status": "HOLD", "taint_zone": staint,}, expected_state_hash=before_sha)
      if not cas_ok:
        cas_lost = True
      else:
        after_sha = updated["state_hash"]
    elif not skip_sel and mode == "selective" and dec["transition"] == "ESCALATE_ACTION_TRAY":
      updated, cas_ok = graph.upsert_item({"item_id": selected["item_id"], "status": "WAITING_OWNER", "tray_kind": dec.get("tray_kind") or "AMBIGUITY_BLOCKER", "owner_required": True, "taint_zone": staint,}, expected_state_hash=before_sha)
      if not cas_ok:
        cas_lost = True
      else:
        after_sha = updated["state_hash"]
    if cas_lost:
      if after_sha != before_sha and "CAS_CONFLICT_DISPATCH_ROLLBACK" not in sla_alerts:
        sla_alerts.append("CAS_CONFLICT_DISPATCH_ROLLBACK")
      tick_decisions.append(graph.append_decision(item_id="system:tick", transition="NOOP_IDLE", mode=mode, reason_code="concurrent_state_or_kill", reason_text=f"Skipped stale selective action on {selected['item_id']} (CAS conflict)", state_hash_before="", state_hash_after="", taint_zone=TRUSTED_ZONE))
    else:
      if after_sha != before_sha:
        state_changed = True
      skip_dup_noop = False
      if final_dec["transition"] == "NOOP_IDLE" and after_sha == before_sha and final_dec["reason_code"] in ("friday_ls_unbound_waiting", "friday_transient_pause", "friday_global_concurrency_cap", "friday_spawn_rate_cap", "friday_goal_concurrency_cap"):
        skip_dup_noop = _has_recent_same_noop(selected["item_id"], final_dec["reason_code"], after_sha)
      if not skip_dup_noop:
        entry = graph.append_decision(item_id=selected["item_id"], transition=final_dec["transition"], mode=mode, reason_code=final_dec["reason_code"], reason_text=final_dec["reason_text"], state_hash_before=before_sha, state_hash_after=after_sha, taint_zone=staint, rollback_hint=str(selected.get("rollback_hint") or "revert to shadow/off"),)
        tick_decisions.append(entry)
      selected_plan = {"item_id": selected["item_id"], "title": selected["title"], "transition": final_dec["transition"], "reason_code": final_dec["reason_code"], "reason_text": final_dec["reason_text"], "priority_score": selected["priority_score"], "dispatch": dispatch_info,}
  elif not friday_handled_any:
    tick_decisions.append(graph.append_decision(item_id="system:tick", transition="NOOP_IDLE", mode=mode, reason_code="no_ready_conflict_free_item", reason_text=f"ready={len(ready_items)} parked={len(parked)} online_workers={online_workers}", state_hash_before="", state_hash_after="", taint_zone=TRUSTED_ZONE))
  all_selected_plans = list(friday_dispatched_plans)
  if selected_plan is not None:
    all_selected_plans.append(selected_plan)
  if not all_selected_plans and friday_deferred_plan is not None:
    all_selected_plans.append(friday_deferred_plan)
  if selected_plan is None:
    selected_plan = all_selected_plans[0] if all_selected_plans else None
  ks_end, ks_end_reason = is_kill_switch_active(kill_path)
  ls_bound_end = False
  try:
    ls_bound_end = bool(friday_driver.validate_ls_env(ls_env)[0])
    throughput_health = friday_driver.evaluate_throughput_health(
      graph,
      ls_bound=ls_bound_end,
      kill_switch=ks_end,
      now=now,
    )
  except Exception as exc:
    th_err = f"THROUGHPUT_HEALTH_ERROR:{type(exc).__name__}"
    throughput_health = {
      "ok": False,
      "status": "ERROR",
      "driver_mode": graph.get_driver_mode() if hasattr(graph, "get_driver_mode") else "plan_only",
      "ls_bound": False if ks_end else ls_bound_end,
      "kill_switch": ks_end,
      "warnings": [th_err],
      "evaluated_utc": now,
    }
  for wcode in (throughput_health.get("warnings") or []):
    if wcode not in sla_alerts:
      sla_alerts.append(wcode)
  graph.set_meta("last_tick_utc", now)
  graph.set_meta("kill_switch_reason", ks_end_reason if ks_end else "")
  final_items = graph.list_items(limit=200)
  chain = graph.verify_ledger_chain()
  snap_ok = bool(chain.get("ok", False))
  if not snap_ok and "LEDGER_BROKEN" not in sla_alerts:
    sla_alerts.append("LEDGER_BROKEN")
  snap = {"ok": snap_ok, "mode": mode, "driver_mode": graph.get_driver_mode() if hasattr(graph, "get_driver_mode") else "plan_only", "throughput_health": throughput_health, "kill_criteria": kill_criteria, "friday_reconcile": friday_reconcile, "kill_switch": ks_end, "kill_reason": ks_end_reason, "pulse_ok": pulse_ok, "pulse_error": pulse.get("error", ""), "state_epoch": max(0, parse_int_safe(pulse.get("state_epoch"), 0)), "online_workers": online_workers, "active_peers": len(active_peers), "active_leases_count": len(active_leases), "reaped_leases": reaped_leases, "agy_deck": agy_deck, "mcp_health": mcp_health, "fleet_diag": fleet_diag, "sla_alerts": sla_alerts, "verified_live": verified_live, "reap_summary": reap_summary, "woken_items": woken_ids, "parked_count": len(parked), "selected": selected_plan, "selected_items": all_selected_plans, "ingest": ingest_summary, "decisions_total": chain["count"], "chain_ok": chain["ok"], "last_tick_utc": now, "state_changed": state_changed, "items": final_items, "tick_decisions": tick_decisions}
  snap["cards"] = build_status_card(snap)
  return snap
