"""Two-layer spec_v5.md output formatter (RED > HOLD > ASK > OK; zero slop; dead-man stale guard)."""
from __future__ import annotations
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from models import DEFAULT_PROBE_STALE_S, TRUSTED_ZONE, UNTRUSTED_ZONES, parse_int_safe, parse_taint_zone, parse_utc, scrub_secrets, utc_now
def compute_verdict_prefix(*, has_red: bool = False, has_hold: bool = False, has_ask: bool = False, probe_utc: str = "", taint_zone: str = "T", open_p0: int = 0, open_p1: int = 0, open_p2: int = 0, now_ts: float | None = None, stale_after_s: float = DEFAULT_PROBE_STALE_S,) -> tuple[str, list[str]]:
  """Deterministic prefix: RED > HOLD > ASK > OK. Untrusted/empty/stale NEVER emits OK."""
  import math
  flags: list[str] = []
  now = now_ts if now_ts is not None else utc_now().timestamp()
  probe_ts = parse_utc(probe_utc)
  now_ok = isinstance(now, (int, float)) and not isinstance(now, bool) and math.isfinite(float(now))
  stale_ok = isinstance(stale_after_s, (int, float)) and not isinstance(stale_after_s, bool) and math.isfinite(float(stale_after_s)) and float(stale_after_s) > 0
  is_stale = (not now_ok) or (not stale_ok) or (probe_ts <= 0) or ((float(now) - probe_ts) > float(stale_after_s)) or ((probe_ts - float(now)) > 60.0)
  is_tainted = parse_taint_zone(taint_zone) in UNTRUSTED_ZONES
  def _cnt_ok(v: Any) -> bool:
    if not isinstance(v, (int, float)) or isinstance(v, bool):
      return False
    try:
      fv = float(v)
    except (OverflowError, ValueError, TypeError):
      return False
    return math.isfinite(fv) and fv >= 0
  bad_counts = not (_cnt_ok(open_p0) and _cnt_ok(open_p1) and _cnt_ok(open_p2))
  if is_stale:
    flags.append("UNVERIFIED_STALE")
  if is_tainted:
    flags.append("TAINTED_SOURCE")
  if bad_counts:
    flags.append("INVALID_COUNTS")
  if has_red or (not bad_counts and float(open_p0) > 0):
    return "RED", flags
  if has_hold or bad_counts or float(open_p1) > 0 or float(open_p2) > 0 or is_stale or is_tainted:
    return "HOLD", flags
  if has_ask:
    return "ASK", flags
  return "OK", flags
def _oneline(text: Any) -> str:
  return " ".join(str(text or "").splitlines()).strip()
def format_phone_card(*, prefix: str, verdict: str, delta: str = "", risk: str = "", need: str = "nothing", flags: list[str] | None = None, details_url: str = "",) -> str:
  """Strictly <=5 lines and <=280 chars (excluding URL target)."""
  fl = f" | {' '.join(_oneline(f) for f in flags if _oneline(f))}" if flags else ""
  l1 = scrub_secrets(_oneline(f"[{prefix}{fl}] {verdict}"), 115)
  l2 = scrub_secrets(_oneline(delta) or "Delta: none", 55)
  l3 = scrub_secrets(_oneline(risk) or "Risk: contained", 45)
  l4 = scrub_secrets(f"Need: {_oneline(need)}", 40)
  clean_url = ""
  if details_url:
    raw_u = scrub_secrets(str(details_url), 240).strip()
    try:
      sp = urlsplit(raw_u)
      if sp.scheme.lower() in ("http", "https") and sp.hostname:
        host = sp.hostname
        host_fmt = f"[{host}]" if ":" in host else host
        port_part = f":{sp.port}" if sp.port is not None else ""
        safe_path = sp.path.replace("\r", "%0D").replace("\n", "%0A").replace("\t", "%09").replace("(", "%28").replace(")", "%29").replace(" ", "%20").replace("<", "%3C").replace(">", "%3E")
        clean_url = urlunsplit((sp.scheme.lower(), f"{host_fmt}{port_part}", safe_path, "", ""))
    except ValueError:
      clean_url = ""
  l5 = f"[details]({clean_url})" if clean_url else "[details] local :18929"
  l5_disp = 9 if clean_url else len(l5)
  rem = max(0, 276 - len(l1) - l5_disp)
  if len(l2) + len(l3) + len(l4) > rem:
    l2 = l2[: min(len(l2), rem // 3)]
    l3 = l3[: min(len(l3), (rem - len(l2)) // 2)]
    l4 = l4[: max(0, rem - len(l2) - len(l3))]
  return "\n".join((l1, l2, l3, l4, l5))
def format_pc_card(*, prefix: str, verdict: str, summary_lines: list[str], need: str = "nothing", rollback: str = "", flags: list[str] | None = None,) -> str:
  """Strictly <=12 lines and <=900 chars."""
  fl = f" | {' '.join(_oneline(f) for f in flags if _oneline(f))}" if flags else ""
  out = [scrub_secrets(_oneline(f"[{prefix}{fl}] {verdict}"), 120)]
  for ln in summary_lines[:8]:
    out.append(scrub_secrets(_oneline(ln), 120))
  if rollback:
    out.append(scrub_secrets(f"Rollback: {_oneline(rollback)}", 120))
  out.append(scrub_secrets(f"Need: {_oneline(need)}", 80))
  lines = "\n".join(out).splitlines()[:12]
  return "\n".join(lines)[:900]
def format_night_line(*, prefix: str, fact: str, need: str = "nothing", state_changed: bool = True, flags: list[str] | None = None) -> str | None:
  """Strictly <=2 lines and <=110 chars; returns None on unchanged OK (zero push noise)."""
  if prefix == "OK" and not state_changed and not flags:
    return None
  fl = f" | {' '.join(_oneline(f) for f in flags if _oneline(f))}" if flags else ""
  l1 = scrub_secrets(_oneline(f"[{prefix}{fl}] {fact}"), 72)
  l2 = scrub_secrets(f"Need: {_oneline(need)}", 36)
  return f"{l1}\n{l2}"
def build_status_card(snapshot: dict[str, Any]) -> dict[str, Any]:
  items = snapshot.get("items") or []
  by_st = (snapshot.get("stats") or {}).get("items_by_status") or {}
  chain_ok = bool(snapshot.get("chain_ok", False))
  kill_active = bool(snapshot.get("kill_switch", False))
  _sla_raw = [str(x).strip() for x in (snapshot.get("sla_alerts") or []) if str(x).strip()]
  has_red = (not chain_ok) or kill_active or any(a.startswith(("LEDGER_BROKEN", "KILL_SWITCH")) for a in _sla_raw) or bool(snapshot.get("has_active_p0")) or any(str(i.get("severity") or "").upper() == "P0" and str(i.get("status") or "").upper() not in ("DONE", "SUPPRESSED") for i in items)
  def _st_n(k: str) -> int:
    return max(max(0, parse_int_safe(by_st.get(k), 0)), sum(1 for i in items if str(i.get("status") or "").upper() == k))
  has_hold = _st_n("HOLD") > 0 or any(a.startswith(("MCP_FLEET_DEGRADED", "MCP_FLEET_UNCHECKED", "HANDOFF_STUCK")) for a in _sla_raw)
  has_ask = _st_n("WAITING_OWNER") > 0
  tray_count = _st_n("WAITING_OWNER")
  parked = _st_n("WAITING_FOR_LOCK")
  ready = _st_n("READY")
  total_items = max(len(items), sum(max(0, parse_int_safe(v, 0)) for v in by_st.values()) if isinstance(by_st, dict) else 0)
  snap_taint = parse_taint_zone(snapshot.get("taint_zone", TRUSTED_ZONE))
  item_tainted = bool(snapshot.get("has_active_tainted")) or any(parse_taint_zone(i.get("taint_zone")) in UNTRUSTED_ZONES for i in items if str(i.get("status") or "").upper() not in ("DONE", "SUPPRESSED"))
  eff_taint = "U" if (snap_taint in UNTRUSTED_ZONES or item_tainted) else TRUSTED_ZONE
  prefix, flags = compute_verdict_prefix(has_red=has_red, has_hold=has_hold, has_ask=has_ask, probe_utc=str(snapshot.get("last_tick_utc") or ""), taint_zone=eff_taint,)
  if not chain_ok and "LEDGER_BROKEN" not in flags:
    flags.append("LEDGER_BROKEN")
  if kill_active and "KILL_SWITCH" not in flags:
    flags.append("KILL_SWITCH")
  _crit_prefixes = ("LEDGER_BROKEN", "KILL_SWITCH", "MCP_FLEET_DEGRADED", "MCP_FLEET_UNCHECKED", "HANDOFF_STUCK")
  _sla_clean = [scrub_secrets(_oneline(sa), 48) for sa in _sla_raw if _oneline(sa)]
  for sa_s in _sla_clean:
    if sa_s.startswith(_crit_prefixes) and sa_s not in flags and len(flags) < 6:
      flags.append(sa_s)
  for sa_s in _sla_clean:
    if sa_s and sa_s not in flags and len(flags) < 6:
      flags.append(sa_s)
  verdict = f"mode={snapshot.get('mode')} ready={ready} lock_wait={parked} tray={tray_count}"
  need = f"1/{tray_count} tray" if tray_count else "nothing"
  return {"prefix": prefix, "flags": flags, "phone": format_phone_card(prefix=prefix, verdict=verdict, delta=f"decisions={snapshot.get('decisions_total', 0)} peers={snapshot.get('online_workers', 0)}", risk="Hard-Wall ON" if not snapshot.get("kill_switch") else "KILL_SWITCH ACTIVE", need=need, flags=flags,),
    "pc": format_pc_card(prefix=prefix, verdict=verdict, summary_lines=[f"Items: total={total_items} ready={ready} lock_wait={parked} waiting_owner={tray_count}", f"Workers: worker_pool={snapshot.get('online_workers', 0)} active_peers={snapshot.get('active_peers', 0)}", f"Ledger chain: {'OK' if snapshot.get('chain_ok') else 'BROKEN'} ({snapshot.get('decisions_total', 0)} entries)",],
      need=need, rollback="touch KILL_SWITCH or POST /api/arbiter/mode {mode:off}", flags=flags,), "night": format_night_line(prefix=prefix, fact=verdict, need=need, state_changed=bool(snapshot.get("state_changed")), flags=flags),}
