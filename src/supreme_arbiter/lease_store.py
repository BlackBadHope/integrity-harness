"""Stage 3 delegated-lease & rotation coordination store (SQLite WAL mixin for ArbiterWorkGraph)."""
from __future__ import annotations
import json
import math
import re
import sqlite3
import threading
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable
from lock_arbitrator import _paths_overlap
from models import (DEFAULT_MAX_UNATTENDED_HOPS, TRUSTED_ZONE, assert_no_secrets, canonical_json, normalize_rel_path, parse_utc, scrub_secrets, sha256_hex, utc_iso, utc_now,)
MAX_LEASE_ID_LEN = 128
MAX_LEASE_LIST_ITEMS = 64
MAX_LEASE_HOP = max(10, DEFAULT_MAX_UNATTENDED_HOPS)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$")
_SAFE_TASK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-/\\ ]{0,127}$")
_URL_USERINFO_OR_QUERY_RE = re.compile(r"(?i)[A-Za-z][A-Za-z0-9+.\-]*://(?:[^\s/?#\"'<>)\]]+@|[^\s?#\"'<>)\]]+[?#])")
def _assert_no_secrets_strict(value: str, context: str) -> None:
 assert_no_secrets(value, context=context)
 if _URL_USERINFO_OR_QUERY_RE.search(value):
  raise ValueError(f"secret_blocked_in_{context}")
_SENSITIVE_LEASE_KEY_RE = re.compile(
 r"^(?:hmac|hmac_sig|hmac_sha256|signature|sig|secret|secret_key|key|raw_key|private_key|reconcile_key|api_key|token|auth_token|access_token|refresh_token|bearer|password|passwd)$",
 re.IGNORECASE,
)
class LeaseConflictError(Exception):
 def __init__(self, code: str, detail: str = "") -> None:
  super().__init__(code)
  self.code = code
  self.detail = detail
class LeaseNotFoundError(Exception):
 """Raised when revoking a lease_id that is absent from the arbiter ledger."""
def reject_sensitive_lease_keys(obj: Any) -> None:
 stack: list[Any] = [obj]
 while stack:
  cur = stack.pop()
  if isinstance(cur, dict):
   for k, v in cur.items():
    if isinstance(k, str) and _SENSITIVE_LEASE_KEY_RE.match(k.strip()):
     raise ValueError(f"forbidden_secret_field:{k.strip().lower()}")
    stack.append(v)
  elif isinstance(cur, list):
   stack.extend(cur)
def _require_bool_strict(raw: Any, field: str) -> bool:
 if isinstance(raw, bool):
  return raw
 if isinstance(raw, int) and not isinstance(raw, bool) and raw in (0, 1):
  return bool(raw)
 if isinstance(raw, str):
  low = raw.strip().lower()
  if low in ("true", "1"):
   return True
  if low in ("false", "0"):
   return False
 raise ValueError(f"invalid_bool_{field}")
def _validate_id(raw: Any, field: str, *, allow_empty: bool = False) -> str:
 if raw is None:
  if allow_empty:
   return ""
  raise ValueError(f"missing_{field}")
 if not isinstance(raw, str):
  raise ValueError(f"invalid_{field}_type")
 val = raw.strip()
 if not val:
  if allow_empty:
   return ""
  raise ValueError(f"missing_{field}")
 if len(val) > MAX_LEASE_ID_LEN or not _SAFE_ID_RE.fullmatch(val):
  raise ValueError(f"invalid_{field}")
 _assert_no_secrets_strict(val, context=field)
 return val
def _validate_hop(raw: Any) -> int:
 if isinstance(raw, bool) or not isinstance(raw, int):
  raise ValueError("invalid_hop")
 if raw < 0 or raw > MAX_LEASE_HOP:
  raise ValueError(f"hop_out_of_range:0..{MAX_LEASE_HOP}")
 return raw
def _validate_allowed_paths(raw: Any) -> list[str]:
 if raw is None:
  return []
 if not isinstance(raw, list):
  raise ValueError("allowed_paths_must_be_list")
 if len(raw) > MAX_LEASE_LIST_ITEMS:
  raise ValueError(f"allowed_paths_too_many:{MAX_LEASE_LIST_ITEMS}")
 out: set[str] = set()
 for entry in raw:
  if not isinstance(entry, str):
   raise ValueError("allowed_paths_must_be_strings")
  s = entry.strip()
  if not s or "\x00" in s or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
   raise ValueError("invalid_allowed_path")
  _assert_no_secrets_strict(s, context="allowed_path")
  if s.startswith(("/", "\\")) or ":" in s:
   raise ValueError("absolute_or_colon_path_blocked")
  if any(ch in s for ch in "*?[]"):
   raise ValueError("wildcard_path_blocked")
  s_clean = s.replace("\\", "/").strip("/")
  if s in (".", "./", ".\\") or s_clean in ("", "."):
   raise ValueError("wildcard_root_path_blocked")
  raw_segs = s.replace("\\", "/").split("/")
  if any(seg == ".." for seg in raw_segs):
   raise ValueError("path_traversal_blocked")
  norm = normalize_rel_path(s)
  if not norm or norm == "." or any(ch in norm for ch in "*?[]"):
   raise ValueError("invalid_allowed_path")
  out.add(norm)
 return sorted(out)
def _validate_allowed_tasks(raw: Any) -> list[str]:
 if raw is None:
  return []
 if not isinstance(raw, list):
  raise ValueError("allowed_local_tasks_must_be_list")
 if len(raw) > MAX_LEASE_LIST_ITEMS:
  raise ValueError(f"allowed_local_tasks_too_many:{MAX_LEASE_LIST_ITEMS}")
 out: set[str] = set()
 for entry in raw:
  if not isinstance(entry, str):
   raise ValueError("allowed_local_tasks_must_be_strings")
  s = entry.strip()
  if not s or not _SAFE_TASK_RE.fullmatch(s):
   raise ValueError("invalid_allowed_local_task")
  _assert_no_secrets_strict(s, context="allowed_local_task")
  out.add(s)
 return sorted(out)
def _validate_expires_utc(raw: Any) -> str:
 if not isinstance(raw, str) or not raw.strip():
  raise ValueError("missing_expires_utc")
 ts = parse_utc(raw.strip())
 if not math.isfinite(ts) or ts <= 0:
  raise ValueError("invalid_expires_utc")
 try:
  return utc_iso(datetime.fromtimestamp(ts, timezone.utc))
 except (OverflowError, OSError, ValueError) as exc:
  raise ValueError("invalid_expires_utc") from exc
def _decode_json_str_list(raw: Any) -> list[str]:
 try:
  parsed = json.loads(raw or "[]")
  if isinstance(parsed, list):
   return [str(x) for x in parsed if isinstance(x, str)]
 except (json.JSONDecodeError, TypeError):
  pass
 return []
def _decode_json_obj_list(raw: Any) -> list[dict[str, Any]]:
 try:
  parsed = json.loads(raw or "[]")
  if isinstance(parsed, list):
   return [x for x in parsed if isinstance(x, dict)]
 except (json.JSONDecodeError, TypeError):
  pass
 return []
def _hydrate_lease_row(row: sqlite3.Row, *, now_ts: float) -> dict[str, Any]:
 exp_s = str(row["expires_utc"] or "")
 exp_ts = parse_utc(exp_s)
 is_expired = (exp_ts <= 0.0) or (now_ts >= exp_ts)
 is_revoked = bool(int(row["revoked"] or 0))
 return {"lease_id": str(row["lease_id"]), "root_cid": str(row["root_cid"]), "parent_cid": str(row["parent_cid"] or ""), "child_cid": str(row["child_cid"]), "hop": int(row["hop"] or 0), "allowed_paths": _decode_json_str_list(row["allowed_paths_json"]),
  "allowed_local_tasks": _decode_json_str_list(row["allowed_local_tasks_json"]), "shadow_only": bool(int(row["shadow_only"] or 0)), "expires_utc": exp_s, "revoked": is_revoked, "revoked_reason": str(row["revoked_reason"] or ""),
  "revoked_utc": str(row["revoked_utc"] or ""), "revoked_sync": bool(int(row["revoked_sync"] or 0)), "owner_go_ev_uid": str(row["owner_go_ev_uid"] or ""), "conflict_advisory": _decode_json_obj_list(row["conflict_advisory_json"]), "registered_utc": str(row["registered_utc"] or ""), "updated_utc": str(row["updated_utc"] or ""), "is_expired": is_expired, "is_active": (not is_revoked) and (not is_expired),}
def _scope_key_to_path(scope_key: str) -> str:
 sk = str(scope_key or "").strip().replace("\\", "/").lower()
 if sk.startswith("dir:"):
  return normalize_rel_path(sk[4:])
 if sk.startswith("file:"):
  return normalize_rel_path(sk[5:])
 if "/" in sk:
  return normalize_rel_path(sk)
 return ""
class WorkGraphLeaseMixin:
 if TYPE_CHECKING:
  _lock: threading.RLock
  _conn: sqlite3.Connection
  get_mode: Callable[[], str]
  append_decision: Callable[..., dict[str, Any]]
 def _compute_lease_conflicts(self, *, lease_id: str, root_cid: str, parent_cid: str, child_cid: str, hop: int, allowed_paths: list[str], active_peers: list[dict[str, Any]] | None, now_ts: float,) -> list[dict[str, Any]]:
  conflicts: list[dict[str, Any]] = []
  if not allowed_paths:
   return conflicts
  rows = self._conn.execute("SELECT * FROM arbiter_delegated_leases WHERE revoked=0 ORDER BY updated_utc DESC").fetchall()
  active_by_child_hop: dict[tuple[str, int], list[sqlite3.Row]] = {}
  for r0 in rows:
   if str(r0["lease_id"]) == lease_id or str(r0["root_cid"]) != root_cid:
    continue
   e0 = parse_utc(str(r0["expires_utc"] or ""))
   if e0 <= 0.0 or now_ts >= e0:
    continue
   active_by_child_hop.setdefault((str(r0["child_cid"] or ""), int(r0["hop"] or 0)), []).append(r0)
  def _paths_covered(sub_paths: list[str], sup_paths: list[str]) -> bool:
   return bool(sup_paths) and all(any(cp == sp or cp.startswith(sp + "/") for sp in sup_paths) for cp in sub_paths)
  verified_ancestors: set[str] = set()
  verified_ancestor_lease_ids: set[str] = set()
  def _walk_verified(cid: str, h_need: int, sub_paths: list[str], seen: set[tuple[str, int]]) -> bool:
   if h_need < 0 or not cid or (cid, h_need) in seen:
    return False
   seen2 = seen | {(cid, h_need)}
   matched = False
   for cand in active_by_child_hop.get((cid, h_need), ()):
    cand_paths = _decode_json_str_list(cand["allowed_paths_json"])
    if not _paths_covered(sub_paths, cand_paths):
     continue
    if h_need == 0:
     verified_ancestors.add(cid)
     verified_ancestor_lease_ids.add(str(cand["lease_id"]))
     matched = True
    else:
     p_up = str(cand["parent_cid"] or "")
     if p_up and _walk_verified(p_up, h_need - 1, cand_paths, seen2):
      verified_ancestors.add(cid)
      verified_ancestor_lease_ids.add(str(cand["lease_id"]))
      matched = True
   return matched
  if hop >= 1 and parent_cid:
   _walk_verified(parent_cid, hop - 1, allowed_paths, set())
  for row in rows:
   other_id = str(row["lease_id"])
   if other_id == lease_id:
    continue
   exp_ts = parse_utc(str(row["expires_utc"] or ""))
   if exp_ts <= 0.0 or now_ts >= exp_ts:
    continue
   other_root = str(row["root_cid"])
   other_child = str(row["child_cid"])
   other_hop = int(row["hop"] or 0)
   if other_id in verified_ancestor_lease_ids:
    continue
   other_paths = _decode_json_str_list(row["allowed_paths_json"])
   if not other_paths:
    continue
   overlaps = _paths_overlap(allowed_paths, other_paths)
   if overlaps:
    conflicts.append({"kind": "active_lease_overlap", "other_lease_id": other_id, "other_root_cid": other_root, "other_child_cid": other_child, "other_hop": other_hop, "other_shadow_only": bool(int(row["shadow_only"] or 0)), "overlapping_paths": overlaps,})
  waits = self._conn.execute("SELECT item_id, scope_key, holder_cid, owner_cid FROM arbiter_lock_waits WHERE woken_utc=''").fetchall()
  wait_lineage = {c for c in (child_cid, *verified_ancestors) if c}
  for w in waits:
   holder = str(w["holder_cid"] or "")
   owner = str(w["owner_cid"] or "")
   if (holder and holder in wait_lineage) or (owner and owner in wait_lineage):
    continue
   wpath = _scope_key_to_path(str(w["scope_key"] or ""))
   if not wpath:
    continue
   overlaps = _paths_overlap(allowed_paths, [wpath])
   if overlaps:
    conflicts.append({"kind": "active_lock_wait_overlap", "item_id": str(w["item_id"]), "holder_cid": holder, "scope_key": str(w["scope_key"] or ""), "overlapping_paths": overlaps,})
  for peer in active_peers or []:
   if not isinstance(peer, dict):
    continue
   mode = str(peer.get("mode") or "").strip().lower()
   if mode in ("read", "ro", "read_only"):
    continue
   peer_cid = str(peer.get("root_cid") or peer.get("cid") or peer.get("chat_id") or "")
   if peer_cid and peer_cid in wait_lineage:
    continue
   raw_files = peer.get("files") if peer.get("files") else peer.get("target_paths")
   peer_paths = ([raw_files] if isinstance(raw_files, str) and raw_files.strip() else (list(raw_files) if isinstance(raw_files, (list, tuple, set)) else []))
   if not peer_paths:
    continue
   overlaps = _paths_overlap(allowed_paths, [str(x) for x in peer_paths if isinstance(x, str)])
   if overlaps:
    conflicts.append({"kind": "active_peer_overlap", "peer_cid": peer_cid, "overlapping_paths": overlaps,})
  return conflicts
 def register_delegated_lease(self, payload: dict[str, Any], *, active_peers: list[dict[str, Any]] | None = None,) -> dict[str, Any]:
  if not isinstance(payload, dict):
   raise ValueError("lease_payload_must_be_object")
  reject_sensitive_lease_keys(payload)
  lease_id = _validate_id(payload.get("lease_id"), "lease_id")
  root_cid = _validate_id(payload.get("root_cid"), "root_cid")
  child_cid = _validate_id(payload.get("child_cid"), "child_cid")
  hop = _validate_hop(payload.get("hop", 0))
  parent_cid = _validate_id(payload.get("parent_cid"), "parent_cid", allow_empty=(hop == 0))
  allowed_paths = _validate_allowed_paths(payload.get("allowed_paths"))
  allowed_local_tasks = _validate_allowed_tasks(payload.get("allowed_local_tasks"))
  shadow_only = _require_bool_strict(payload.get("shadow_only", True), "shadow_only")
  expires_utc = _validate_expires_utc(payload.get("expires_utc"))
  revoked = _require_bool_strict(payload.get("revoked", False), "revoked")
  raw_rev_reason = payload.get("revoked_reason")
  if raw_rev_reason is not None and not isinstance(raw_rev_reason, str):
   raise ValueError("invalid_revoked_reason")
  if raw_rev_reason:
   _assert_no_secrets_strict(raw_rev_reason, context="revoked_reason")
  revoked_reason = scrub_secrets(raw_rev_reason or "", 240) if revoked else ""
  raw_ev_uid = payload.get("owner_go_ev_uid")
  if raw_ev_uid is not None and not isinstance(raw_ev_uid, str):
   raise ValueError("invalid_owner_go_ev_uid")
  if raw_ev_uid:
   _assert_no_secrets_strict(raw_ev_uid, context="owner_go_ev_uid")
  owner_go_ev_uid = scrub_secrets(raw_ev_uid or "", 128)
  paths_json = canonical_json(allowed_paths)
  tasks_json = canonical_json(allowed_local_tasks)
  now_dt = utc_now()
  now_iso = utc_iso(now_dt)
  now_ts = now_dt.timestamp()
  with self._lock:
   self._conn.execute("BEGIN IMMEDIATE")
   try:
    existing = self._conn.execute("SELECT * FROM arbiter_delegated_leases WHERE lease_id=?", (lease_id,),).fetchone()
    if existing is not None:
     ex_revoked = bool(int(existing["revoked"] or 0))
     if ex_revoked and not revoked:
      raise LeaseConflictError("lease_already_revoked", f"lease {lease_id} is revoked")
     immutable_match = (str(existing["root_cid"]) == root_cid and str(existing["parent_cid"] or "") == parent_cid and str(existing["child_cid"]) == child_cid and int(existing["hop"] or 0) == hop and str(existing["allowed_paths_json"]) == paths_json
      and str(existing["allowed_local_tasks_json"]) == tasks_json and bool(int(existing["shadow_only"] or 0)) == shadow_only and str(existing["expires_utc"]) == expires_utc and str(existing["owner_go_ev_uid"] or "") == owner_go_ev_uid)
     if not immutable_match:
      raise LeaseConflictError("lease_id_conflict", f"lease {lease_id} exists with different binding")
     if ex_revoked or (not revoked):
      self._conn.rollback()
      hydrated = _hydrate_lease_row(existing, now_ts=now_ts)
      return {"lease": hydrated, "conflicts": hydrated["conflict_advisory"], "has_conflicts": bool(hydrated["conflict_advisory"]), "idempotent": True, "ledger_seq": None,}
    conflicts = ([] if revoked else self._compute_lease_conflicts(lease_id=lease_id, root_cid=root_cid, parent_cid=parent_cid, child_cid=child_cid, hop=hop, allowed_paths=allowed_paths, active_peers=active_peers, now_ts=now_ts,))
    conflicts_json = canonical_json(conflicts)
    rev_utc = now_iso if revoked else ""
    if existing is None:
     self._conn.execute("INSERT INTO arbiter_delegated_leases(" "lease_id, root_cid, parent_cid, child_cid, hop, " "allowed_paths_json, allowed_local_tasks_json, shadow_only, " "expires_utc, revoked, revoked_reason, revoked_utc, revoked_sync, "
      "owner_go_ev_uid, conflict_advisory_json, registered_utc, updated_utc" ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (lease_id, root_cid, parent_cid, child_cid, hop, paths_json, tasks_json, 1 if shadow_only else 0, expires_utc, 1 if revoked else 0, revoked_reason, rev_utc, 0, owner_go_ev_uid, conflicts_json, now_iso, now_iso,),)
    else:
     self._conn.execute("UPDATE arbiter_delegated_leases " "SET revoked=1, revoked_reason=?, revoked_utc=?, updated_utc=? " "WHERE lease_id=?", (revoked_reason, rev_utc, now_iso, lease_id),)
    ledger_row = self.append_decision(item_id=f"lease:{lease_id}", transition="NOOP_IDLE", mode=self.get_mode(), reason_code="lease_registered_revoked" if revoked else "lease_registered", reason_text=scrub_secrets(f"root={root_cid} child={child_cid} hop={hop} shadow={shadow_only} conflicts={len(conflicts)}",
      240,), state_hash_before="", state_hash_after=sha256_hex(canonical_json({"lease_id": lease_id, "root_cid": root_cid, "parent_cid": parent_cid, "child_cid": child_cid, "hop": hop, "allowed_paths": allowed_paths,
        "allowed_local_tasks": allowed_local_tasks, "owner_go_ev_uid": owner_go_ev_uid, "shadow_only": shadow_only, "expires_utc": expires_utc, "revoked": revoked,})), taint_zone=TRUSTED_ZONE, owner_go_ref=owner_go_ev_uid,)
    self._conn.commit()
   except Exception:
    if self._conn.in_transaction:
     self._conn.rollback()
    raise
   saved = self._conn.execute("SELECT * FROM arbiter_delegated_leases WHERE lease_id=?", (lease_id,),).fetchone()
   hydrated = _hydrate_lease_row(saved, now_ts=now_ts)
   return {"lease": hydrated, "conflicts": conflicts, "has_conflicts": bool(conflicts), "idempotent": False, "ledger_seq": ledger_row.get("seq"),}
 def list_delegated_leases(self, *, limit: int = 100, active_only: bool = False, root_cid: str = "", child_cid: str = "", lease_id: str = "",) -> dict[str, Any]:
  if isinstance(limit, bool) or not isinstance(limit, int):
   raise ValueError("invalid_limit")
  cap = max(0, min(500, limit))
  clauses: list[str] = []
  params: list[Any] = []
  if root_cid:
   clauses.append("root_cid=?")
   params.append(_validate_id(root_cid, "root_cid"))
  if child_cid:
   clauses.append("child_cid=?")
   params.append(_validate_id(child_cid, "child_cid"))
  if lease_id:
   clauses.append("lease_id=?")
   params.append(_validate_id(lease_id, "lease_id"))
  where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
  now_ts = utc_now().timestamp()
  with self._lock:
   rows = self._conn.execute(f"SELECT * FROM arbiter_delegated_leases {where_sql} ORDER BY updated_utc DESC, lease_id ASC", tuple(params),).fetchall()
  active_count = 0
  revoked_count = 0
  expired_count = 0
  all_items: list[dict[str, Any]] = []
  for r in rows:
   item = _hydrate_lease_row(r, now_ts=now_ts)
   if item["revoked"]:
    revoked_count += 1
   elif item["is_expired"]:
    expired_count += 1
   else:
    active_count += 1
   if active_only and not item["is_active"]:
    continue
   all_items.append(item)
  sliced = all_items[:cap]
  return {"count": len(sliced), "total_matched": len(all_items), "active_count": active_count, "revoked_count": revoked_count, "expired_count": expired_count, "leases": sliced,}
 def revoke_delegated_lease(self, lease_id: str, *, reason: str = "manual_revoke", sync: bool = False,) -> dict[str, Any]:
  clean_id = _validate_id(lease_id, "lease_id")
  if reason is not None and not isinstance(reason, str):
   raise ValueError("invalid_revoked_reason")
  raw_reason = (reason if reason is not None else "manual_revoke").strip() or "manual_revoke"
  _assert_no_secrets_strict(raw_reason, context="revoked_reason")
  clean_reason = scrub_secrets(raw_reason, 240)
  sync_flag = _require_bool_strict(sync, "sync")
  now_dt = utc_now()
  now_iso = utc_iso(now_dt)
  now_ts = now_dt.timestamp()
  with self._lock:
   self._conn.execute("BEGIN IMMEDIATE")
   try:
    row = self._conn.execute("SELECT * FROM arbiter_delegated_leases WHERE lease_id=?", (clean_id,),).fetchone()
    if row is None:
     raise LeaseNotFoundError(clean_id)
    already = bool(int(row["revoked"] or 0))
    if already:
     if sync_flag and not bool(int(row["revoked_sync"] or 0)):
      self._conn.execute("UPDATE arbiter_delegated_leases SET revoked_sync=1, updated_utc=? WHERE lease_id=?", (now_iso, clean_id),)
      self._conn.commit()
      row = self._conn.execute("SELECT * FROM arbiter_delegated_leases WHERE lease_id=?", (clean_id,),).fetchone()
     else:
      self._conn.rollback()
     return {"lease": _hydrate_lease_row(row, now_ts=now_ts), "already_revoked": True, "sync_requested": bool(sync_flag or int(row["revoked_sync"] or 0)), "ledger_seq": None,}
    self._conn.execute("UPDATE arbiter_delegated_leases " "SET revoked=1, revoked_reason=?, revoked_utc=?, revoked_sync=?, updated_utc=? " "WHERE lease_id=?", (clean_reason, now_iso, 1 if sync_flag else 0, now_iso, clean_id),)
    ledger_row = self.append_decision(item_id=f"lease:{clean_id}", transition="NOOP_IDLE", mode=self.get_mode(), reason_code="lease_revoked", reason_text=scrub_secrets(f"revoked reason={clean_reason} sync={sync_flag}", 240), state_hash_before=sha256_hex("revoked:0"), state_hash_after=sha256_hex(f"revoked:1:{clean_reason}"), taint_zone=TRUSTED_ZONE,)
    self._conn.commit()
   except Exception:
    if self._conn.in_transaction:
     self._conn.rollback()
    raise
   updated = self._conn.execute("SELECT * FROM arbiter_delegated_leases WHERE lease_id=?", (clean_id,),).fetchone()
   return {"lease": _hydrate_lease_row(updated, now_ts=now_ts), "already_revoked": False, "sync_requested": sync_flag, "ledger_seq": ledger_row.get("seq"),}
 def reap_expired_leases(self, *, now_ts: float | None = None) -> dict[str, Any]:
  if now_ts is None:
   now_dt = utc_now()
   eff_now, now_iso = now_dt.timestamp(), utc_iso(now_dt)
  else:
   if isinstance(now_ts, bool) or not isinstance(now_ts, (int, float)) or not math.isfinite(float(now_ts)) or float(now_ts) <= 0.0:
    raise ValueError("invalid_now_ts")
   eff_now = float(now_ts)
   try:
    now_iso = utc_iso(datetime.fromtimestamp(eff_now, timezone.utc))
   except (OverflowError, OSError, ValueError) as exc:
    raise ValueError("invalid_now_ts") from exc
  reaped: list[str] = []
  with self._lock:
   self._conn.execute("BEGIN IMMEDIATE")
   try:
    rows = self._conn.execute("SELECT lease_id, expires_utc FROM arbiter_delegated_leases WHERE revoked=0 ORDER BY expires_utc ASC").fetchall()
    for r in rows:
     lid = str(r["lease_id"] or "")
     raw_exp = str(r["expires_utc"] or "")
     exp_ts = parse_utc(raw_exp)
     if lid and (exp_ts <= 0.0 or exp_ts <= eff_now):
      rev_reason = "ttl_expired" if exp_ts > 0.0 else "invalid_expires_utc"
      self._conn.execute("UPDATE arbiter_delegated_leases " "SET revoked=1, revoked_reason=?, revoked_utc=?, updated_utc=? " "WHERE lease_id=? AND revoked=0", (rev_reason, now_iso, now_iso, lid),)
      self.append_decision(item_id=f"lease:{lid}", transition="NOOP_IDLE", mode=self.get_mode(), reason_code="lease_ttl_expired" if exp_ts > 0.0 else "lease_invalid_expiry_reaped", reason_text=f"Auto-revoked expired delegated lease {lid} (reason={rev_reason}, expired={raw_exp or 'empty'})",
       state_hash_before=sha256_hex("revoked:0"), state_hash_after=sha256_hex(f"revoked:1:{rev_reason}"), taint_zone=TRUSTED_ZONE,)
      reaped.append(lid)
    self._conn.commit()
   except Exception:
    if self._conn.in_transaction:
     self._conn.rollback()
    raise
  return {"reaped_count": len(reaped), "reaped_ids": reaped}
