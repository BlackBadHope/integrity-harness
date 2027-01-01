"""Zero-LLM G1/G3 Lock Arbitrator with deadlock cycle detection and work-stealing."""
from __future__ import annotations
from dataclasses import dataclass
import fnmatch
from typing import Any
from models import (ALLOW_AUTO_CLASSES, DEFAULT_STALE_LOCK_TTL_S, normalize_rel_path, normalize_scope, parse_finite_float,)
_NON_ACTIVE_TURN_STATES = frozenset({"closed", "closed_grace", "expired", "idle", "done"})
_WILDCARDS = frozenset({"*", ".", "**"})
@dataclass(frozen=True)
class LockVerdict:
 decision: str
 holder_cid: str = ""
 scope_key: str = ""
 overlapping_paths: tuple[str, ...] = ()
 cycle: tuple[str, ...] = ()
 reason: str = ""
 requires_owner: bool = False
def _glob_prefix(p: str) -> str | None:
 i = min((p.find(c) for c in "*?[" if c in p), default=-1)
 if i < 0:
  return None
 cut = p.rfind("/", 0, i)
 return "" if cut < 0 else p[:cut]
def _paths_overlap(a: list[str], b: list[str]) -> list[str]:
 raw_a = [str(x).strip() for x in a if x is not None and str(x).strip()]
 raw_b = [str(x).strip() for x in b if x is not None and str(x).strip()]
 if not raw_a or not raw_b:
  return ["*"]
 if any(x in _WILDCARDS for x in raw_a) or any(x in _WILDCARDS for x in raw_b):
  return ["*"]
 norm_a = [x for x in (normalize_rel_path(y) for y in raw_a) if x]
 norm_b = [x for x in (normalize_rel_path(y) for y in raw_b) if x]
 if not norm_a or not norm_b:
  return ["*"]
 if any(x in _WILDCARDS for x in norm_a) or any(x in _WILDCARDS for x in norm_b):
  return ["*"]
 overlaps: list[str] = []
 for pa in norm_a:
  ga = _glob_prefix(pa)
  for pb in norm_b:
   gb = _glob_prefix(pb)
   if pa == pb or pa.startswith(pb + "/") or pb.startswith(pa + "/"):
    overlaps.append(pa if len(pa) >= len(pb) else pb)
   elif ga is not None or gb is not None:
    if "" in (ga, gb) or fnmatch.fnmatchcase(pa, pb) or fnmatch.fnmatchcase(pb, pa):
     overlaps.append(pa if len(pa) >= len(pb) else pb)
    else:
     ea, eb = pa if ga is None else ga, pb if gb is None else gb
     if ea == eb or ea.startswith(eb + "/") or eb.startswith(ea + "/"):
      overlaps.append(pa if len(pa) >= len(pb) else pb)
 return sorted(set(overlaps))
def _scopes_overlap(scope_a: str, scope_b: str) -> bool:
 sa = normalize_scope(scope_a)
 sb = normalize_scope(scope_b)
 if sa == sb or sa == "global" or sb == "global":
  return True
 if sa.startswith("dir:") and sb.startswith("dir:"):
  pa, pb = sa[4:], sb[4:]
  return pa.startswith(pb + "/") or pb.startswith(pa + "/")
 if sa.startswith("dir:") and sb.startswith("file:"):
  pa, fb = sa[4:], sb[5:]
  return fb == pa or fb.startswith(pa + "/")
 if sb.startswith("dir:") and sa.startswith("file:"):
  pb, fa = sb[4:], sa[5:]
  return fa == pb or fa.startswith(pb + "/")
 return False
def detect_deadlock_cycle(start_node: str, waits_for: dict[str, Any]) -> list[str]:
 def _neighbors(node: str) -> list[str]:
  nxt = waits_for.get(node)
  if isinstance(nxt, str):
   return [nxt] if nxt else []
  if isinstance(nxt, (list, tuple, set, frozenset)):
   return sorted(str(x) for x in nxt if str(x))
  return []
 if not start_node:
  return []
 path: list[str] = [start_node]
 on_stack: dict[str, int] = {start_node: 0}
 fully_visited: set[str] = set()
 stack: list[tuple[str, list[str], int]] = [(start_node, _neighbors(start_node), 0)]
 while stack:
  cur, nbrs, idx = stack[-1]
  if idx >= len(nbrs):
   stack.pop()
   path.pop()
   del on_stack[cur]
   fully_visited.add(cur)
   continue
  stack[-1] = (cur, nbrs, idx + 1)
  nxt = nbrs[idx]
  if nxt in on_stack:
   return path[on_stack[nxt]:] + [nxt]
  if nxt in fully_visited:
   continue
  on_stack[nxt] = len(path)
  path.append(nxt)
  stack.append((nxt, _neighbors(nxt), 0))
 return []
def leases_to_synthetic_peers(active_leases: list[dict[str, Any]] | None, *, exclude_owners: set[str] | None = None,) -> list[dict[str, Any]]:
 out: list[dict[str, Any]] = []
 excl = {str(x).strip() for x in (exclude_owners or set()) if str(x).strip()}
 for ls in active_leases or []:
  if not isinstance(ls, dict):
   continue
  if ls.get("revoked") or ls.get("is_expired") or ls.get("shadow_only"):
   continue
  if ls.get("is_active") is False:
   continue
  raw_ap = ls.get("allowed_paths")
  if isinstance(raw_ap, str):
   paths = [raw_ap.strip()] if raw_ap.strip() else []
  elif isinstance(raw_ap, (list, tuple, set)):
   paths = [str(p).strip() for p in raw_ap if isinstance(p, str) and p.strip()]
  else:
   paths = []
  if not paths:
   continue
  child_cid = str(ls.get("child_cid") or "").strip()
  root_cid = str(ls.get("root_cid") or "").strip()
  holder_owner = child_cid or root_cid
  if excl and holder_owner and holder_owner in excl:
   continue
  holder = child_cid or str(ls.get("lease_id") or "delegated_lease")
  out.append({"root_cid": holder, "lease_id": str(ls.get("lease_id") or ""), "scope_key": "global", "files": paths, "mode": "write", "turn_status": "open", "age_s": 0.0, "source": "delegated_lease",})
 return out
def evaluate_lock(item: dict[str, Any], active_peers: list[dict[str, Any]], *, active_waits: list[dict[str, Any]] | None = None, active_leases: list[dict[str, Any]] | None = None, stale_ttl_s: float = DEFAULT_STALE_LOCK_TTL_S,) -> LockVerdict:
 item_scope = normalize_scope(str(item.get("scope_key") or "global"))
 raw_tp = item.get("target_paths")
 item_paths = [raw_tp] if isinstance(raw_tp, str) and raw_tp.strip() else (list(raw_tp) if isinstance(raw_tp, (list, tuple, set)) else [])
 item_id = str(item.get("item_id") or "")
 item_class = str(item.get("action_class") or "prod_isp").strip().lower()
 owner_cid = str(item.get("lease_owner") or "")
 if item_class in ("read_only", "worker_pool_ro"):
  return LockVerdict(decision="NO_CONFLICT", scope_key=item_scope, reason="read_only_never_blocks")
 eff_stale_ttl = parse_finite_float(stale_ttl_s, DEFAULT_STALE_LOCK_TTL_S, 1.0, 1e9)
 disjoint_seen = False
 stale_candidate: LockVerdict | None = None
 live_conflicts: list[LockVerdict] = []
 eff_peers = list(active_peers or [])
 if active_leases:
  eff_peers.extend(leases_to_synthetic_peers(active_leases, exclude_owners={owner_cid} if owner_cid else None))
 for peer in eff_peers:
  if not isinstance(peer, dict):
   continue
  raw_mode = str(peer.get("mode") or "").strip().lower()
  if raw_mode in ("read", "ro", "read_only"):
   continue
  raw_scope = str(peer.get("scope_key") or "").strip()
  raw_files = peer.get("files")
  if not raw_files:
   raw_files = peer.get("target_paths")
  peer_paths = [raw_files] if isinstance(raw_files, str) and raw_files.strip() else (list(raw_files) if isinstance(raw_files, (list, tuple, set)) else [])
  if not raw_scope and not peer_paths and raw_mode not in ("write", "rw", "exclusive"):
   continue
  holder_cid = str(peer.get("root_cid") or peer.get("cid") or peer.get("chat_id") or "")
  if owner_cid and holder_cid == owner_cid:
   continue
  peer_scope = normalize_scope(raw_scope)
  if not _scopes_overlap(item_scope, peer_scope):
   continue
  files_truncated = bool(peer.get("files_truncated"))
  if files_truncated:
   overlaps = ["*"]
  else:
   overlaps = _paths_overlap(item_paths, peer_paths)
   if not overlaps:
    disjoint_seen = True
    continue
  turn_status = str(peer.get("turn_status") or "open").strip().lower() or "open"
  age_s = parse_finite_float(peer.get("age_s"), 0.0, 0.0, 1e9)
  is_stale = (turn_status in _NON_ACTIVE_TURN_STATES) or (age_s >= eff_stale_ttl)
  if is_stale:
   if item_class in ALLOW_AUTO_CLASSES and age_s >= eff_stale_ttl and turn_status in _NON_ACTIVE_TURN_STATES:
    if stale_candidate is None or not stale_candidate.requires_owner:
     stale_candidate = LockVerdict(decision="AUTO_RECLAIM_ADVISORY", holder_cid=holder_cid, scope_key=peer_scope, overlapping_paths=tuple(overlaps), reason=f"stale_peer_reclaim(turn={turn_status},age_s={int(age_s)})", requires_owner=False,)
   else:
    stale_candidate = LockVerdict(decision="STALE_ESCALATE", holder_cid=holder_cid, scope_key=peer_scope, overlapping_paths=tuple(overlaps), reason=f"ambiguous_stale_peer(turn={turn_status},age_s={int(age_s)})", requires_owner=True,)
  else:
   reason_pfx = "truncated_peer_files_" if files_truncated else "live_overlap_with_"
   live_conflicts.append(LockVerdict(decision="PARK_LOCK_WAIT", holder_cid=holder_cid, scope_key=peer_scope, overlapping_paths=tuple(overlaps), reason=f"{reason_pfx}{holder_cid[:8] or 'peer'}", requires_owner=False,))
 if live_conflicts:
  waits_for: dict[str, set[str]] = {}
  for w in active_waits or []:
   if not isinstance(w, dict):
    continue
   wi = str(w.get("item_id") or "")
   wh = str(w.get("holder_cid") or "")
   wo = str(w.get("owner_cid") or w.get("lease_owner") or "")
   if wi and wh:
    waits_for.setdefault(wi, set()).add(wh)
   if wo and wh:
    waits_for.setdefault(wo, set()).add(wh)
  for lc in live_conflicts:
   if item_id and lc.holder_cid and lc.holder_cid != item_id:
    waits_for.setdefault(item_id, set()).add(lc.holder_cid)
   if owner_cid and lc.holder_cid and lc.holder_cid != owner_cid:
    waits_for.setdefault(owner_cid, set()).add(lc.holder_cid)
  cycle = detect_deadlock_cycle(item_id, waits_for) or (detect_deadlock_cycle(owner_cid, waits_for) if owner_cid else [])
  if cycle:
   hit = next((lc for lc in live_conflicts if lc.holder_cid and lc.holder_cid in cycle), live_conflicts[0])
   return LockVerdict(decision="DEADLOCK_ESCALATE", holder_cid=hit.holder_cid, scope_key=hit.scope_key, overlapping_paths=hit.overlapping_paths, cycle=tuple(cycle), reason=f"deadlock_cycle:{'->'.join(c[:12] for c in cycle)}", requires_owner=True,)
  return live_conflicts[0]
 if stale_candidate is not None:
  return stale_candidate
 if disjoint_seen:
  return LockVerdict(decision="AUTO_GRANT_DISJOINT", scope_key=item_scope, reason="disjoint_file_scoped_paths", requires_owner=False,)
 return LockVerdict(decision="NO_CONFLICT", scope_key=item_scope, reason="scope_clear")
def find_woken_items(active_waits: list[dict[str, Any]], items_by_id: dict[str, dict[str, Any]], active_peers: list[dict[str, Any]], *, active_leases: list[dict[str, Any]] | None = None, stale_ttl_s: float = DEFAULT_STALE_LOCK_TTL_S,) -> list[str]:
 woken: list[str] = []
 enriched = [{**w, "owner_cid": str(w.get("owner_cid") or (items_by_id.get(str(w.get("item_id") or "")) or {}).get("lease_owner") or "")} for w in active_waits if isinstance(w, dict)]
 for wait in enriched:
  iid = str(wait.get("item_id") or "")
  item = items_by_id.get(iid)
  if not item:
   continue
  verdict = evaluate_lock(item, active_peers, active_waits=enriched, active_leases=active_leases, stale_ttl_s=stale_ttl_s)
  if verdict.decision in ("NO_CONFLICT", "AUTO_GRANT_DISJOINT", "AUTO_RECLAIM_ADVISORY"):
   woken.append(iid)
 return woken
def pick_next_ready_item(candidates: list[dict[str, Any]], active_peers: list[dict[str, Any]], *, active_waits: list[dict[str, Any]] | None = None, active_leases: list[dict[str, Any]] | None = None, stale_ttl_s: float = DEFAULT_STALE_LOCK_TTL_S,) -> tuple[dict[str, Any] | None, list[tuple[dict[str, Any], LockVerdict]]]:
 sorted_cands = sorted(candidates, key=lambda x: (-parse_finite_float(x.get("priority_score"), -1e9, -1e9, 1e9), str(x.get("updated_utc") or "")),)
 parked: list[tuple[dict[str, Any], LockVerdict]] = []
 for cand in sorted_cands:
  v = evaluate_lock(cand, active_peers, active_waits=active_waits, active_leases=active_leases, stale_ttl_s=stale_ttl_s)
  if v.decision in ("NO_CONFLICT", "AUTO_GRANT_DISJOINT", "AUTO_RECLAIM_ADVISORY"):
   return cand, parked
  parked.append((cand, v))
 return None, parked
