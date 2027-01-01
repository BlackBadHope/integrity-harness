"""Pure policy, kill-switch check, and lock-wait wake pass helpers for Supreme Arbiter FSM."""
from __future__ import annotations
from pathlib import Path
from typing import Any
from lock_arbitrator import evaluate_lock
from models import (ALLOW_AUTO_CLASSES, DEFAULT_KILL_SWITCH_PATH, DEFAULT_WAIT_LOCK_TTL_S, HARD_WALL_CLASSES, UNTRUSTED_ZONES, BudgetLease, parse_bool_strict, parse_finite_float, parse_int_safe, parse_taint_zone, parse_utc, utc_iso)
from work_graph import ArbiterWorkGraph
def is_kill_switch_active(kill_path: Path | None = None) -> tuple[bool, str]:
 kp = Path(kill_path or DEFAULT_KILL_SWITCH_PATH)
 try:
  present = kp.exists() or kp.is_symlink()
 except OSError:
  return True, "kill_switch_stat_error"
 if present:
  try:
   reason = kp.read_text(encoding="utf-8", errors="replace").strip()[:200]
  except OSError:
   reason = "kill_switch_present_unreadable"
  return True, reason or "kill_switch_file_present"
 return False, ""
def choose_transition(item: dict[str, Any], *, active_peers: list[dict[str, Any]], active_waits: list[dict[str, Any]], online_workers: int, tier2_last_hour: int, lease: BudgetLease, agy_inflight: int = 0, agy_quota_pct: float = 100.0, pulse_ok: bool = True, active_leases: list[dict[str, Any]] | None = None,) -> dict[str, Any]:
 item_id = str(item.get("item_id") or "")
 action_class = str(item.get("action_class") or "prod_isp").strip().lower()
 taint = parse_taint_zone(item.get("taint_zone"))
 if taint in UNTRUSTED_ZONES:
  return {"transition": "ESCALATE_ACTION_TRAY", "tray_kind": "PERMISSION_GATE", "reason_code": "untrusted_taint_wall", "reason_text": f"taint_zone={taint} cannot self-execute", "lock_verdict": None}
 if action_class in HARD_WALL_CLASSES or parse_bool_strict(item.get("owner_required"), True):
  tray_kind = str(item.get("tray_kind") or "PROD_GO")
  return {"transition": "ESCALATE_ACTION_TRAY", "tray_kind": tray_kind, "reason_code": f"hard_wall:{action_class}", "reason_text": f"Hard-Rule Wall protects action_class={action_class}", "lock_verdict": None}
 if not lease.allows(action_class):
  return {"transition": "ESCALATE_ACTION_TRAY", "tray_kind": "BUDGET_CAP", "reason_code": "lease_expired_or_denied", "reason_text": f"BudgetLease does not allow {action_class} or TTL expired", "lock_verdict": None}
 raw_hops = item.get("hop_count")
 eff_hops = 0 if raw_hops is None else parse_int_safe(raw_hops, lease.max_unattended_hops)
 if eff_hops < 0:
  eff_hops = lease.max_unattended_hops
 if eff_hops >= lease.max_unattended_hops:
  return {"transition": "ESCALATE_ACTION_TRAY", "tray_kind": "BUDGET_CAP", "reason_code": "max_unattended_hops_reached", "reason_text": f"hop_count={eff_hops} >= cap={lease.max_unattended_hops}", "lock_verdict": None}
 raw_waves = item.get("waves_without_ship")
 eff_waves = 0 if raw_waves is None else parse_int_safe(raw_waves, lease.max_waves_without_ship)
 if eff_waves < 0:
  eff_waves = lease.max_waves_without_ship
 if eff_waves >= lease.max_waves_without_ship:
  return {"transition": "HOLD_ANTI_LOOP", "tray_kind": "", "reason_code": "anti_loop_plateau", "reason_text": f"waves_without_ship={eff_waves} >= {lease.max_waves_without_ship}; trigger STRATEGY_SHIFT", "lock_verdict": None,}
 if pulse_ok is not True:
  return {"transition": "HOLD_ANTI_LOOP", "tray_kind": "", "reason_code": "pulse_unavailable", "reason_text": "Supervisor pulse unavailable; fail-closed", "lock_verdict": None}
 lv = evaluate_lock(item, active_peers, active_waits=active_waits, active_leases=active_leases)
 if lv.decision == "PARK_LOCK_WAIT":
  return {"transition": "PARK_LOCK_WAIT", "tray_kind": "", "reason_code": "lock_live_overlap_park", "reason_text": lv.reason, "lock_verdict": lv,}
 if lv.decision in ("DEADLOCK_ESCALATE", "STALE_ESCALATE"):
  return {"transition": "ESCALATE_ACTION_TRAY", "tray_kind": "AMBIGUITY_BLOCKER", "reason_code": lv.decision.lower(), "reason_text": lv.reason, "lock_verdict": lv,}
 lane = str(item.get("lane") or "")
 decomp_req = str(item.get("next_action") or "").lstrip().startswith("[AUTO_DECOMPOSE]")
 if (parse_bool_strict(item.get("unblocks_critical"), False) or decomp_req) and lane not in ("sentinel_ro", "friday_chat") and action_class in ALLOW_AUTO_CLASSES:
  if online_workers > 0 and tier2_last_hour < lease.max_tier2_per_hour:
   return {"transition": "AUTO_DECOMPOSE", "tray_kind": "", "reason_code": "critical_path_decompose", "reason_text": "Complex critical-path item -> PANTHEON + Kahn Swarm decomposition", "lock_verdict": lv,}
 if lane == "friday_chat" and action_class in ALLOW_AUTO_CLASSES:
  if agy_inflight < lease.max_concurrent_agy and agy_quota_pct >= lease.min_agy_quota_pct:
   return {"transition": "ROTATE_OR_CONTINUE_IDE", "tray_kind": "", "reason_code": f"friday_chat_route:{lv.decision.lower()}", "reason_text": f"Safe FRIDAY {action_class} chat route within IDE budget ({agy_inflight}/{lease.max_concurrent_agy})", "lock_verdict": lv,}
  return {"transition": "HOLD_ANTI_LOOP", "tray_kind": "", "reason_code": "agy_budget_or_concurrency_cap", "reason_text": f"agy_inflight={agy_inflight}/{lease.max_concurrent_agy} quota={agy_quota_pct}%", "lock_verdict": lv,}
 if action_class in ("read_only", "worker_pool_ro"):
  if online_workers <= 0:
   return {"transition": "HOLD_ANTI_LOOP", "tray_kind": "", "reason_code": "worker_pool_offline", "reason_text": "Zero online worker_pool workers", "lock_verdict": lv,}
  if tier2_last_hour >= lease.max_tier2_per_hour:
   return {"transition": "HOLD_ANTI_LOOP", "tray_kind": "", "reason_code": "tier2_hourly_cap", "reason_text": f"tier2_last_hour={tier2_last_hour} >= cap={lease.max_tier2_per_hour}", "lock_verdict": lv,}
  return {"transition": "DISPATCH_ARBITER_24X7", "tray_kind": "", "reason_code": f"ro_worker_pool:{lv.decision.lower()}", "reason_text": f"Safe RO route to worker_pool ({online_workers} workers online)", "lock_verdict": lv,}
 if agy_inflight < lease.max_concurrent_agy and agy_quota_pct >= lease.min_agy_quota_pct:
  return {"transition": "ROTATE_OR_CONTINUE_IDE", "tray_kind": "", "reason_code": f"local_agy_continue:{lv.decision.lower()}", "reason_text": f"Reversible {action_class} within IDE budget ({agy_inflight}/{lease.max_concurrent_agy})", "lock_verdict": lv,}
 return {"transition": "HOLD_ANTI_LOOP", "tray_kind": "", "reason_code": "agy_budget_or_concurrency_cap", "reason_text": f"agy_inflight={agy_inflight}/{lease.max_concurrent_agy} quota={agy_quota_pct}%", "lock_verdict": lv,}
def wake_lock_waits(graph: ArbiterWorkGraph, *, mode: str, active_peers: list[dict[str, Any]], items_by_id: dict[str, dict[str, Any]], active_waits: list[dict[str, Any]], active_leases: list[dict[str, Any]] | None = None, active_friday_chats: list[dict[str, Any]] | None = None,) -> tuple[list[dict[str, Any]], list[str], bool]:
 woken_ids: list[str] = []
 cleared_wait_ids: set[str] = set()
 state_changed = False
 if mode != "selective":
  return active_waits, woken_ids, state_changed
 eff_friday_chats = (
  list(active_friday_chats)
  if active_friday_chats is not None
  else (graph.list_active_friday_chats(limit=100) if hasattr(graph, "list_active_friday_chats") else [])
 )
 now_ts = parse_utc(utc_iso())
 active_peer_cids = {str(p.get("root_cid") or p.get("cid") or p.get("chat_id") or "").strip()
  for p in (active_peers or [])
  if isinstance(p, dict)}
 active_peer_cids.discard("")
 for wait in active_waits:
  wid = str(wait.get("item_id") or "")
  witem = items_by_id.get(wid)
  if not witem:
   if wid and wid not in active_peer_cids and "parked_utc" in wait:
    parked_ts = parse_utc(str(wait.get("parked_utc") or ""))
    wait_ttl = parse_finite_float(wait.get("ttl_s"), DEFAULT_WAIT_LOCK_TTL_S, 1.0, 86400.0)
    if parked_ts <= 0.0 or (now_ts - parked_ts) >= wait_ttl:
     graph.clear_lock_wait(wid)
     cleared_wait_ids.add(wid)
     state_changed = True
   continue
  if witem.get("status") != "WAITING_FOR_LOCK":
   if wid:
    graph.clear_lock_wait(wid)
    cleared_wait_ids.add(wid)
    state_changed = True
   continue
  remaining_waits = [w for w in active_waits if str(w.get("item_id") or "") not in cleared_wait_ids]
  friday_conflict: dict[str, Any] | None = None
  if eff_friday_chats:
   import friday_driver
   friday_conflict = friday_driver.check_friday_chat_conflict(witem, eff_friday_chats)
  lv_w = evaluate_lock(witem, active_peers, active_waits=remaining_waits, active_leases=active_leases)
  before_sha = witem["state_hash"]
  wtaint = parse_taint_zone(witem.get("taint_zone"))
  escalate_code = ""
  escalate_reason = ""
  if lv_w.decision in ("STALE_ESCALATE", "DEADLOCK_ESCALATE"):
   escalate_code = lv_w.decision.lower()
   escalate_reason = lv_w.reason
  elif friday_conflict is not None and "parked_utc" in wait:
   parked_ts = parse_utc(str(wait.get("parked_utc") or ""))
   wait_ttl = parse_finite_float(wait.get("ttl_s"), DEFAULT_WAIT_LOCK_TTL_S, 1.0, 86400.0)
   if parked_ts > 0.0 and (now_ts - parked_ts) >= wait_ttl:
    escalate_code = "stale_escalate"
    escalate_reason = f"FRIDAY lock wait exceeded TTL ({int(wait_ttl)}s) on {friday_conflict.get('scope_key') or 'scope'}"
  if escalate_code:
   updated, cas_ok = graph.upsert_item({"item_id": wid, "status": "WAITING_OWNER", "tray_kind": "AMBIGUITY_BLOCKER", "owner_required": True, "taint_zone": wtaint,}, expected_state_hash=before_sha)
   if not cas_ok:
    continue
   items_by_id[wid] = updated
   graph.clear_lock_wait(wid)
   cleared_wait_ids.add(wid)
   graph.append_decision(item_id=wid, transition="ESCALATE_ACTION_TRAY", mode=mode, reason_code=escalate_code, reason_text=escalate_reason, state_hash_before=before_sha, state_hash_after=updated["state_hash"], taint_zone=wtaint,)
   state_changed = True
  elif friday_conflict is not None:
   continue
  elif lv_w.decision in ("NO_CONFLICT", "AUTO_GRANT_DISJOINT", "AUTO_RECLAIM_ADVISORY"):
   updated, cas_ok = graph.upsert_item({"item_id": wid, "status": "READY", "lock_contention": 0.0, "taint_zone": wtaint,}, expected_state_hash=before_sha)
   if not cas_ok:
    continue
   items_by_id[wid] = updated
   graph.clear_lock_wait(wid)
   cleared_wait_ids.add(wid)
   graph.append_decision(item_id=wid, transition="WAKE_LOCK_WAIT", mode=mode, reason_code="lock_wait_cleared_woken", reason_text="Peer lock released/cleared; item returned to READY", state_hash_before=before_sha, state_hash_after=updated["state_hash"], taint_zone=wtaint,)
   woken_ids.append(wid)
   state_changed = True
 if cleared_wait_ids:
  active_waits = [w for w in active_waits if str(w.get("item_id") or "") not in cleared_wait_ids]
 return active_waits, woken_ids, state_changed
