"""Dedicated self-rotating Cognitive Slot manager for Arbiter Supreme Arbiter."""
from __future__ import annotations
import codecs
import json
import logging
import math
_LOG=logging.getLogger("arbiter.arbiter")
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import work_graph_ops  # noqa: F401
from models import (DEFAULT_STATE_DIR, TRUSTED_ZONE, canonical_json, parse_bool_strict, parse_finite_float, parse_int_safe, parse_utc, scrub_secrets, sha256_hex, utc_iso,)
REPO_ROOT = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd()))
NS_DISPATCH = REPO_ROOT / "operator-tools" / "kahn-bridge" / "swarm_dispatch.py"
_DEFAULT_WIN_PYTHON = Path(sys.executable)
PYTHON_EXE = _DEFAULT_WIN_PYTHON if _DEFAULT_WIN_PYTHON.is_file() else Path(sys.executable)
WIN_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
ALLOWED_COGNITIVE_MODEL = "gemini-helium"
RESERVED_LANE_NAME = "arbiter_cognitive_reserved"
DEFAULT_MAX_TURNS = 20
DEFAULT_MAX_AGE_S = 3600.0
DEFAULT_MAX_CTX_TOKENS = 80_000
DEFAULT_FAILURE_ROTATE_THRESHOLD = 2
DEFAULT_CIRCUIT_OPEN_THRESHOLD = 3
DEFAULT_CIRCUIT_COOLDOWN_S = 300.0
HALF_OPEN_PROBE_TTL_S = 180.0
MAX_DIGEST_BYTES = 2048
PACER_MIN_GAP_S=16.0
PACER_MAX_2M=6
PACER_MAX_10M=24
PACER_MAX_60M=120
DEFAULT_BG_SLOT_CAP=3
DEFAULT_BG_HOURLY_BUDGET=24
DEFAULT_BG_DAILY_BUDGET=120
PACER_BASE_BACKOFF_S=30.0
PACER_MAX_BACKOFF_S=1800.0
DEFAULT_DIFF_CAP_24H=400
DEFAULT_DEADMAN_ZERO_STREAK=3
DEFAULT_DEADMAN_PACER_15M=2
_SLOT_STATES = frozenset({"HEALTHY", "ROTATING", "DEGRADED_LOCAL_FALLBACK", "CIRCUIT_OPEN"})
_END_FENCE_RE = re.compile(r"(\r?\n?\[ARBITER_SNAPSHOT_END nonce=[A-Za-z0-9_-]{1,64}\])\s*$")
_PACER_ERROR_RE=re.compile(r"(?:(?:http(?:/[12](?:\.\d)?)?|status|code|err(?:or)?|rc|(?<![a-z])pacer)[\s:=_-]{1,6}429\b|\b429[\s_-]*(?:too[_ -]?many|rate[_ -]?limit)|(?<![a-z])pacer(?![a-z])|captcha|turnstile|recaptcha|rate[_ -]?limit|too[_ -]?many[_ -]?requests|cloudflare[^\n]{0,40}\b403\b)",re.IGNORECASE)
_BK=r"(?:[a-z_][a-z0-9_-]{0,23})?(?:captcha|pacer|turnstile|recaptcha|rate[_-]?limit)[a-z0-9_-]{0,24}"
_BV=r"(?:false|none|null|idle|normal|ok|clear|ready|off|disabled|inactive|healthy|green|standby|pass(?:ed)?)"
_BC=r"(?:[a-z_][a-z0-9_-]{0,15})?(?:captcha|pacer|turnstile|recaptcha)[_-](?:hits?|count|events?(?:_\d+[smhd])?|cooldown(?:_s)?|backoff(?:_s)?|wait(?:_s|_ms)?|delay(?:_s|_ms)?|errors?|failures?)"
_BENIGN_PACER_META_RE=re.compile(rf'(?:(?:"{_BK}"|\'{_BK}\'|(?<![a-z0-9_-]){_BK})\s*[:=]\s*(?:(?:""|\'\'|\[\]|\{{\}}|"{_BV}"|\'{_BV}\')(?=[,}}\s;)\]]|$)|{_BV}(?=[,}}\s;)\]"\']|$))|(?:"{_BC}"|\'{_BC}\'|(?<![a-z0-9_-]){_BC})\s*[:=]\s*(?:0(?:\.0+)?|"0(?:\.0+)?"|\'0(?:\.0+)?\')(?=[,}}\s;)\]]|$)|(?:["\']|(?<![a-z0-9_-]))rate[_-]?limit(?:_remaining|_limit|_max|_window)["\']?\s*[:=]\s*(?:[1-9]\d*|"[1-9]\d*"|\'[1-9]\d*\')(?=[,}}\s;)\]]|$)|\bpacer=\d+(?:\.\d+)?%\s*\(\d+(?:\.\d+)?s\))',re.IGNORECASE)
_ALREADY_DISPATCHED_WORD_RE=re.compile(r"(?:^|[:\s])already_dispatched(?:\b|$)",re.IGNORECASE)
def _is_pacer_or_captcha_error(error:str)->bool:
 return bool(_PACER_ERROR_RE.search(str(error or "")))
def _has_pacer_signal(text:str)->bool:
 s=str(text or "")
 def _hit(x:str)->bool:return _is_pacer_or_captcha_error(_BENIGN_PACER_META_RE.sub(" ",scrub_secrets(x,len(x)*2+32)))
 if len(s)<=65536:return _hit(s)
 n,pos=len(s),0
 while pos<n:
  if _hit(s[max(0,pos-128):min(n,pos+65536)]):return True
  pos+=65536
 return False
def _load_kahn_primitives()->tuple[Any,Any,Any,Any,Any]:
 bridge_dir=str(REPO_ROOT/"operator-tools"/"kahn-bridge")
 if bridge_dir not in sys.path:sys.path.insert(0,bridge_dir)
 from kahn_swarm.contracts import QuorumPolicy,TickEnvelope
 from kahn_swarm.core import BarrierPauseLeaseExpired,GraphValidator,QuorumWaveBarrier
 return GraphValidator,QuorumWaveBarrier,BarrierPauseLeaseExpired,QuorumPolicy,TickEnvelope
def _scrub_obj(val:Any,depth:int=0)->Any:
 if depth>6:return {"_truncated_depth":True,"preview":scrub_secrets(str(val),200)}
 if isinstance(val,str):return scrub_secrets(val,1200)
 if isinstance(val,(list,tuple,set,frozenset)):
  s=sorted(val,key=str) if isinstance(val,(set,frozenset)) else list(val)
  r=[_scrub_obj(x,depth+1) for x in s[:64]]
  if len(s)>64:r.append({"_truncated_items":len(s)-64})
  return r
 if isinstance(val,dict):
  it=list(val.items())
  r={scrub_secrets(str(k),96):_scrub_obj(v,depth+1) for k,v in it[:64]}
  if len(it)>64:r["_truncated_keys"]=len(it)-64
  return r
 return val
def compute_lane_b_capacity(fleet_summary:dict[str,Any]|None,*,active_owner_dispatches:int=0,pending_verifying:int=0,inflight_p0_p1:int=0,bg_slot_cap:int=DEFAULT_BG_SLOT_CAP,max_2m:int=PACER_MAX_2M,s2m:int=0)->dict[str,Any]:
 pi=parse_int_safe
 fl=fleet_summary if isinstance(fleet_summary,dict) else {}
 ok,ks_ok=fl.get("ok") is True,fl.get("killswitch_ok") is True
 v7=max(0,pi(fl.get("spinning_online"),0))
 v2=fl.get("handoff_waiting")
 v3=("handoff_waiting" in fl and isinstance(v2,int) and not isinstance(v2,bool) and v2>=0)
 v8=int(v2) if v3 else -1
 v9,w1,v5=max(0,pi(active_owner_dispatches,0)),max(0,pi(pending_verifying,0)),max(0,pi(inflight_p0_p1,0))
 w0,w2,w3=max(0,pi(bg_slot_cap,DEFAULT_BG_SLOT_CAP)),max(0,pi(max_2m,PACER_MAX_2M)),max(0,pi(s2m,0))
 v0,v1,v4=max(2,v9+w1),max(0,min(w0,w2-w3)),0
 if not ok:v6="fleet_not_ok"
 elif not ks_ok:v6="fleet_killswitch_active_or_unknown"
 elif not v3:v6="handoff_waiting_unknown"
 elif v8>0:v6=f"handoff_waiting:{v8}"
 elif v7<=0:v6="no_online_workers"
 else:
  v4=max(0,min(v7-v0-v5,v1))
  v6="ok" if v4>0 else ("pacer_headroom_zero" if v1<=0 else "interactive_reserve_full")
 return {"allowed":v4>0,"bg_max":v4,"reserve_interactive":v0,"pacer_headroom":v1,"spinning_online":v7,"handoff_waiting":v8,"inflight_p0_p1":v5,"s2m":w3,"max_2m":w2,"reason":v6}
def clip_preserving_fence(prompt: str, max_len: int) -> str:
 cap = max(64, parse_int_safe(max_len, 5200))
 raw = str(prompt or "")
 m = _END_FENCE_RE.search(raw)
 if not m:
  return scrub_secrets(raw, cap)
 end_tag = m.group(1)
 if len(end_tag) >= cap:
  return end_tag[:cap]
 body = scrub_secrets(raw[: m.start()], cap - len(end_tag))
 return body + end_tag
class _NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
  raise urllib.error.HTTPError(req.full_url, code, f"redirect_blocked_{code}", headers, fp)
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
def _is_loopback_http_url(url: str) -> bool:
 raw = str(url or "").strip()
 if not raw:
  return False
 try:
  sp = urllib.parse.urlsplit(raw)
  host_ok = (sp.hostname or "").lower() in ("127.0.0.1", "localhost")
  port_ok = sp.port is None or (1 <= int(sp.port) <= 65535)
  return sp.scheme.lower() == "http" and host_ok and port_ok and sp.username is None and sp.password is None
 except ValueError:
  return False
def build_compact_state_digest(graph: Any, *, max_bytes: int = MAX_DIGEST_BYTES) -> dict[str, Any]:
 st = graph.stats() if hasattr(graph, "stats") else {}
 by_st = st.get("items_by_status") if isinstance(st.get("items_by_status"), dict) else {}
 chain = graph.verify_ledger_chain() if hasattr(graph, "verify_ledger_chain") else {"ok": False, "count": 0, "head_sha256": ""}
 digest: dict[str, Any] = {"ts_utc": utc_iso(), "mode": str(st.get("mode") or (graph.get_mode() if hasattr(graph, "get_mode") else "shadow")), "items_by_status": {str(k): int(v) for k, v in sorted(by_st.items())}, "items_total": parse_int_safe(st.get("items_total"), 0), "active_p0": parse_int_safe(st.get("active_p0_total"), 0), "active_tainted": parse_int_safe(st.get("active_tainted_total"), 0),
  "active_lock_waits": parse_int_safe(st.get("active_lock_waits"), 0), "decisions_total": parse_int_safe(chain.get("count"), 0), "chain_ok": bool(chain.get("ok", False)), "head_sha12": str(chain.get("head_sha256") or "")[:12],}
 limit_b = max(2, parse_int_safe(max_bytes, MAX_DIGEST_BYTES))
 def _fits(d: dict[str, Any]) -> bool:
  return len(canonical_json(d).encode("utf-8")) <= limit_b
 if not _fits(digest):
  digest["items_by_status"] = dict(list(digest["items_by_status"].items())[:8])
 if not _fits(digest):
  digest["items_by_status"] = {}
 for drop_key in ("items_by_status", "head_sha12", "ts_utc", "active_lock_waits", "active_tainted", "decisions_total", "items_total", "active_p0", "mode", "chain_ok",):
  if _fits(digest):
   break
  digest.pop(drop_key, None)
 if not _fits(digest):
  return {}
 return digest
_OPEN_DELTA_STATUSES=("READY","IN_PROGRESS","VERIFYING","HOLD","WAITING_OWNER","WAITING_FOR_LOCK")
_SELF_ECHO_ITEM_PREFIXES=("system:cognitive_","ns.reply")
def compute_external_delta_fingerprint(graph:Any,*,fleet_summary:dict[str,Any]|None=None,sla_alerts:list[str]|None=None,pending_cog_events:list[dict[str,Any]]|None=None,kill_switch:bool=False)->dict[str,Any]:
 pi,g=parse_int_safe,graph
 if pending_cog_events is None:w3=g.list_cog_events(statuses=("PENDING",),limit=100) if hasattr(g,"list_cog_events") else []
 else:w3=[e for e in pending_cog_events if isinstance(e,dict) and str(e.get("status") or "PENDING").upper()=="PENDING"]
 v1=sorted([[pi(e.get("seq"),0),str(e.get("event_kind") or ""),str(e.get("lane") or "lane_b"),str(e.get("dedupe_key") or "")] for e in w3],key=lambda r:(r[0],r[3]))
 w1=g.list_items(statuses=_OPEN_DELTA_STATUSES,limit=1000) if hasattr(g,"list_items") else []
 v2=[it for it in w1 if isinstance(it,dict) and str(it.get("item_id") or "") and not str(it.get("item_id") or "").startswith(_SELF_ECHO_ITEM_PREFIXES)]
 lm=(g.latest_item_decision_meta([str(it["item_id"]) for it in v2]) if (v2 and hasattr(g,"latest_item_decision_meta")) else {})
 v0:list[list[str]]=[]
 for it in v2:
  iid,st=str(it.get("item_id") or ""),str(it.get("status") or "").upper()
  rc,rt=lm.get(iid,("",""))
  v7=str(rc or "").lower()
  v8=(v7.startswith(("cognitive_triage:","cognitive_advisory:","ns.reply")) or v7 in ("already_dispatched","duplicate_dispatch","dispatch_duplicate") or (v7=="dispatch_fallback" and bool(_ALREADY_DISPATCHED_WORD_RE.search(str(rt or "")))))
  v0.append([iid,st,"" if v8 else str(it.get("updated_utc") or "")])
 v0.sort(key=lambda r:(r[0],r[1]))
 w9=sorted({str(a).strip() for a in (sla_alerts or []) if str(a).strip()})
 fl=fleet_summary if isinstance(fleet_summary,dict) else {}
 v6,w2=fl.get("spinning_online"),fl.get("handoff_waiting")
 v9=pi(v6,-1) if ("spinning_online" in fl and v6 is not None and not isinstance(v6,bool)) else -1
 w7=pi(w2,-1) if ("handoff_waiting" in fl and w2 is not None and not isinstance(w2,bool)) else -1
 w5={"ok":fl.get("ok") is True,"killswitch_ok":fl.get("killswitch_ok") is True if "killswitch_ok" in fl else None,"spinning_online":v9 if v9>=0 else -1,"handoff_waiting":w7 if w7>=0 else -1}
 v5,w0="",""
 if hasattr(g,"external_delta_digests"):
  dg=g.external_delta_digests(_OPEN_DELTA_STATUSES,_SELF_ECHO_ITEM_PREFIXES,{r[0] for r in v0},{int(r[0]) for r in v1})
  v4,v3=max(len(v0),pi(dg.get("items_total"),len(v0))),max(len(v1),pi(dg.get("pending_total"),len(v1)))
  v5,w0=str(dg.get("overflow_items_sha") or ""),str(dg.get("overflow_pending_sha") or "")
 else:
  v4=max(len(v0),pi(g.count_external_items(_SELF_ECHO_ITEM_PREFIXES),len(v0))) if hasattr(g,"count_external_items") else len(v0)
  v3=max(len(v1),pi(g.count_pending_cog_events(),len(v1))) if hasattr(g,"count_pending_cog_events") else len(v1)
 w4={"pending_cog_events":v1,"pending_events_total":v3,"overflow_pending_sha":w0,"open_items":v0,"items_total":v4,"overflow_items_sha":v5,"sla_alerts":w9,"kill_switch":bool(kill_switch),"mcp_fleet":w5}
 w6=sha256_hex(canonical_json([v0,v5])) if v5 else sha256_hex(canonical_json(v0))
 return {"fingerprint":sha256_hex(canonical_json(w4)),"items_fingerprint":w6,"pending_events_count":len(v1),"open_items_count":len(v0),"payload":w4}
def _kill_proc_tree(proc: subprocess.Popen[Any]) -> None:
 pid = getattr(proc, "pid", None)
 if isinstance(pid, int) and pid > 0:
  try:
   if os.name == "nt":
    subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=5, creationflags=WIN_NO_WINDOW)
   else:
    os.killpg(pid, signal.SIGKILL)
  except Exception:
   pass
 for fn in (proc.kill, lambda: proc.wait(timeout=2.0)):
  try:
   fn()
  except Exception:
   pass
class CognitiveSlotManager:
 def __init__(self, graph: Any, *, state_dir: Path | None = None, max_turns: int = DEFAULT_MAX_TURNS, max_age_s: float = DEFAULT_MAX_AGE_S, max_ctx_tokens: int = DEFAULT_MAX_CTX_TOKENS, circuit_cooldown_s: float = DEFAULT_CIRCUIT_COOLDOWN_S, secondary_url: str | None = None, secondary_token: str | None = None, web_enabled: bool | None = None,) -> None:
  self._graph = graph
  self.state_dir = Path(state_dir or DEFAULT_STATE_DIR)
  self.max_turns = max(1, min(100, parse_int_safe(max_turns, DEFAULT_MAX_TURNS)))
  self.max_age_s = parse_finite_float(max_age_s, DEFAULT_MAX_AGE_S, 60.0, 86400.0)
  self.max_ctx_tokens = max(4000, min(200_000, parse_int_safe(max_ctx_tokens, DEFAULT_MAX_CTX_TOKENS)))
  self.circuit_cooldown_s = parse_finite_float(circuit_cooldown_s, DEFAULT_CIRCUIT_COOLDOWN_S, 5.0, 3600.0)
  raw_sec = secondary_url if secondary_url is not None else os.environ.get("ARBITER_COGNITIVE_SECONDARY_URL", "")
  self.secondary_url = str(raw_sec or "").strip() if _is_loopback_http_url(str(raw_sec or "")) else ""
  self._secondary_token = str(secondary_token or "").strip() if secondary_token is not None else ""
  if web_enabled is None:
   env_w = str(os.environ.get("ARBITER_COGNITIVE_WEB", "1") or "1").strip().lower()
   self.web_enabled = env_w not in ("0", "false", "no", "off")
  else:
   self.web_enabled = bool(web_enabled)
  self._lock = threading.RLock()
  self._state = self._load_or_init_state()
  def _init_pd()->None:
   self._pacer=self._load_pacer_state()
   self._deadman=self._load_deadman_state()
  self._atomic_or(_init_pd)
  self._lane_b_runtime_state:str="IDLE"
  self._lane_b_yield_events_total:int=0
  self._lane_b_killed_workers_total:int=0
  self._lane_b_last_yield_ms:float=0.0
 def _prune_ts(self,values:list[Any],*,cutoff:float,max_ts:float,cap:int=300)->list[float]:
  out:list[float]=[]
  for x in values:
   if isinstance(x,bool) or not isinstance(x,(int,float)):continue
   try:fv=float(x)
   except (TypeError,ValueError,OverflowError):continue
   if math.isfinite(fv) and cutoff<=fv<=max_ts:out.append(fv)
  out.sort()
  return out[-cap:] if cap>0 else []
 def _is_valid_finite_num(self,val:Any,*,lo:float=0.0,hi:float=1e13)->bool:
  if isinstance(val,bool) or not isinstance(val,(int,float)):return False
  try:fv=float(val)
  except (TypeError,ValueError,OverflowError):return False
  return math.isfinite(fv) and lo<=fv<=hi
 def _is_valid_nonneg_int(self,val:Any)->bool:
  return isinstance(val,int) and not isinstance(val,bool) and val>=0
 def _valid_cap(self,val:Any)->int|None:return val if (isinstance(val,int) and not isinstance(val,bool) and val>=1) else None
 def _pf0(self,v:Any)->float:return parse_finite_float(v,0.0,0.0,1e13)
 def _cd_msg(self,rem:float)->str:return f"pool_pacer_cooldown:{max(1,math.ceil(rem))}s"
 def _dm_msg(self,r:Any)->str:return f"lane_b_deadman_paused:{scrub_secrets(str(r or 'paused'),80)}"
 def _pi0(self,v:Any)->int:return max(0,parse_int_safe(v,0))
 def _ev15(self,en:float)->list[float]:return self._prune_ts(list(self._pacer.get("pacer_events_15m") or []),cutoff=en-900.0,max_ts=en+60.0,cap=100)
 def _atomic_or(self,fn:Any)->None:
  if hasattr(self._graph,"atomic_tx"):
   with self._graph.atomic_tx():fn()
  else:fn()
 def _emit_pacer(self,res:dict[str,Any])->None:
  cm=self._mode()
  self._emit("system:cognitive_pacer","NOOP_IDLE","pool_pacer_backoff",f"hits={res['consecutive_pacer_hits']} until={res['cooldown_until_utc']} reason={res['reason']}",sha256_hex(canonical_json(res)),mode=cm)
  if res.get("deadman_newly_paused"):self._emit("system:lane_b_deadman","HOLD_ANTI_LOOP","lane_b_deadman_paused",str(res.get("deadman_pause_reason") or "pacer_events_15m"),sha256_hex(canonical_json([res.get("deadman_pause_reason") or ""])),mode=cm)
 def _now(self,now_ts:float|None)->float:
  return parse_finite_float(now_ts,time.time(),1.0,1e12) if now_ts is not None else time.time()
 def _iso(self,ts:float)->str:
  return utc_iso(datetime.fromtimestamp(ts,timezone.utc))
 def _mode(self)->str:return self._graph.get_mode() if hasattr(self._graph,"get_mode") else "shadow"
 def _load_meta_dict(self,key:str)->tuple[dict[str,Any]|None,bool]:
  raw=self._graph.get_meta(key,"") if hasattr(self._graph,"get_meta") else ""
  if not raw:return None,False
  try:
   ld=json.loads(raw)
   return (ld,False) if isinstance(ld,dict) else (None,True)
  except Exception:return None,True
 def _emit(self,item_id:str,transition:str,reason_code:str,reason_text:str,after_hash:str,*,mode:str|None=None)->None:
  if hasattr(self._graph,"append_decision"):self._graph.append_decision(item_id=item_id,transition=transition,mode=mode or self._mode(),reason_code=reason_code,reason_text=scrub_secrets(reason_text,220),state_hash_before="",state_hash_after=after_hash,taint_zone=TRUSTED_ZONE)
 def _load_pacer_state(self)->dict[str,Any]:
  b={"cooldown_until_ts":0.0,"cooldown_until_utc":"","consecutive_pacer_hits":0,"pacer_events_15m":[],"dispatch_timestamps":[],"bg_dispatch_timestamps":[],"last_dispatch_ts":0.0,"last_bg_dispatch_ts":0.0,"last_pacer_reason":""}
  vf,g=self._is_valid_finite_num,self._graph
  ld,bad=self._load_meta_dict("cognitive_pacer_state")
  if ld is not None:
   if any(k in ld and not vf(ld[k]) for k in ("cooldown_until_ts","last_dispatch_ts","last_bg_dispatch_ts")) or ("consecutive_pacer_hits" in ld and not self._is_valid_nonneg_int(ld["consecutive_pacer_hits"])) or any(k in ld and (not isinstance(ld[k],list) or any(not vf(x) for x in ld[k])) for k in ("pacer_events_15m","dispatch_timestamps","bg_dispatch_timestamps")) or any(k in ld and not isinstance(ld[k],str) for k in ("cooldown_until_utc","last_pacer_reason")):bad=True
   else:
    for k in b:
     if k in ld:b[k]=ld[k]
  self._pacer_corrupt_on_load=bad
  if bad:
   b["cooldown_until_ts"]=round(time.time()+PACER_BASE_BACKOFF_S,3)
   b["cooldown_until_utc"]=self._iso(b["cooldown_until_ts"])
   b["last_pacer_reason"]="corrupt_pacer_state_fail_closed"
  for fk in ("cooldown_until_ts","last_dispatch_ts","last_bg_dispatch_ts"):b[fk]=self._pf0(b.get(fk))
  b["consecutive_pacer_hits"]=self._pi0(b.get("consecutive_pacer_hits"))
  b["last_pacer_reason"]=scrub_secrets(str(b.get("last_pacer_reason") or ""),120)
  for lk in ("pacer_events_15m","dispatch_timestamps","bg_dispatch_timestamps"):
   if not isinstance(b.get(lk),list):b[lk]=[]
  if bad and hasattr(g,"set_meta"):g.set_meta("cognitive_pacer_state",canonical_json(b))
  return b
 def _persist_pacer_locked(self)->None:
  if hasattr(self._graph,"set_meta"):self._graph.set_meta("cognitive_pacer_state",canonical_json(self._pacer))
 def _load_deadman_state(self)->dict[str,Any]:
  b={"paused":False,"pause_reason":"","paused_utc":"","corrupt_state_requires_clear":False,"consecutive_zero_improvement_waves":0,"diff_lines_24h_events":[],"autonomous_wall_breaches":[],"total_waves_completed":0,"diff_cap_24h":DEFAULT_DIFF_CAP_24H,"last_diff_ref":""}
  vi,vf,g=self._is_valid_nonneg_int,self._is_valid_finite_num,self._graph
  ld,bad=self._load_meta_dict("lane_b_deadman_state")
  if ld is not None:
   dl,bl=ld.get("diff_lines_24h_events"),ld.get("autonomous_wall_breaches")
   if any(k in ld and not isinstance(ld[k],bool) for k in ("paused","corrupt_state_requires_clear")) or any(k in ld and not vi(ld[k]) for k in ("consecutive_zero_improvement_waves","total_waves_completed")) or ("diff_cap_24h" in ld and (not vi(ld["diff_cap_24h"]) or ld["diff_cap_24h"]<1)) or any(k in ld and not isinstance(ld[k],str) for k in ("pause_reason","paused_utc","last_diff_ref")) or ("diff_lines_24h_events" in ld and (not isinstance(dl,list) or any((not isinstance(e,dict)) or (not vf(e.get("ts"))) or (not vi(e.get("lines"))) or ("refs" in e and (not isinstance(e.get("refs"),list) or any(not isinstance(r,str) for r in e.get("refs")))) for e in dl))) or ("autonomous_wall_breaches" in ld and (not isinstance(bl,list) or any(not isinstance(e,dict) for e in bl))):bad=True
   else:
    for k in b:
     if k in ld:b[k]=ld[k]
  if bad or getattr(self,"_pacer_corrupt_on_load",False):
   b.update({"paused":True,"pause_reason":"corrupt_persisted_state_fail_closed","paused_utc":utc_iso(),"corrupt_state_requires_clear":True})
   if hasattr(g,"set_meta"):g.set_meta("lane_b_deadman_state",canonical_json(b))
  b["paused"]=bool(parse_bool_strict(b.get("paused"),False))
  for ik in ("consecutive_zero_improvement_waves","total_waves_completed"):b[ik]=self._pi0(b.get(ik))
  b["diff_cap_24h"]=max(1,parse_int_safe(b.get("diff_cap_24h"),DEFAULT_DIFF_CAP_24H))
  b["last_diff_ref"]=scrub_secrets(str(b.get("last_diff_ref") or ""),120)
  for lk in ("diff_lines_24h_events","autonomous_wall_breaches"):
   if not isinstance(b.get(lk),list):b[lk]=[]
  return b
 def _persist_deadman_locked(self,*,sync_cap:int|None=None)->None:
  if not hasattr(self._graph,"set_meta"):return
  def _w()->None:
   self._graph.set_meta("lane_b_deadman_state",canonical_json(self._deadman))
   if sync_cap is not None:self._graph.set_meta("lane_b_diff_cap_24h",str(sync_cap))
  self._atomic_or(_w) if sync_cap is not None else _w()
 def _record_dispatch_ts_locked(self,eff_now:float,*,lane:str="lane_a")->None:
  pc,max_ts=self._pacer,eff_now+60.0
  pc["dispatch_timestamps"]=self._prune_ts(list(pc.get("dispatch_timestamps") or [])+[eff_now],cutoff=eff_now-3600.0,max_ts=max_ts,cap=400)
  pc["last_dispatch_ts"]=max(eff_now,self._pf0(pc.get("last_dispatch_ts")))
  if lane=="lane_b":
   pc["bg_dispatch_timestamps"]=self._prune_ts(list(pc.get("bg_dispatch_timestamps") or [])+[eff_now],cutoff=eff_now-86400.0,max_ts=max_ts,cap=400)
   pc["last_bg_dispatch_ts"]=max(eff_now,self._pf0(pc.get("last_bg_dispatch_ts")))
  self._persist_pacer_locked()
 def _record_pacer_signal_locked(self,*,reason:str,eff_now:float)->dict[str,Any]:
  pc,st,dm,en=self._pacer,self._state,self._deadman,eff_now
  crsn,ni=scrub_secrets(str(reason or "pacer_429"),120),self._iso(en)
  eev=self._ev15(en)
  hits=self._pi0(pc.get("consecutive_pacer_hits"))+1
  pc["consecutive_pacer_hits"]=hits
  ev15=self._prune_ts(eev+[en],cutoff=en-900.0,max_ts=en+60.0,cap=100)
  pc["pacer_events_15m"]=ev15
  capu=en+PACER_MAX_BACKOFF_S
  bs=min(PACER_MAX_BACKOFF_S,PACER_BASE_BACKOFF_S*(2**min(8,hits-1)))
  rawu=min(capu,en+bs+(secrets.randbelow(1000)/1000.0)*min(15.0,bs*0.25))
  pstp=min(capu,self._pf0(pc.get("cooldown_until_ts")))
  newu=capu if pstp>=capu else min(capu,max(pstp+1.0,rawu))
  uiso=self._iso(newu)
  pc.update({"cooldown_until_ts":round(newu,3),"cooldown_until_utc":uiso,"last_pacer_reason":crsn})
  st.update({"circuit_open_until_utc":uiso,"slot_state":"CIRCUIT_OPEN","last_error":crsn})
  if not str(st.get("circuit_opened_utc") or "").strip():st["circuit_opened_utc"]=ni
  dmnp,dmpr=False,""
  if len(ev15)>=DEFAULT_DEADMAN_PACER_15M and not dm.get("paused"):
   dmpr=f"pacer_events_15m:{len(ev15)}"
   dm.update({"paused":True,"pause_reason":dmpr,"paused_utc":ni})
   dmnp=True
  def _persist_all()->None:
   self._persist_pacer_locked()
   self._persist_locked(st)
   if dmnp:self._persist_deadman_locked()
  self._atomic_or(_persist_all)
  return {"ok":True,"consecutive_pacer_hits":hits,"cooldown_until_ts":round(newu,3),"cooldown_until_utc":uiso,"cooldown_remaining_s":round(max(0.0,newu-en),1),"pacer_events_15m":len(ev15),"reason":crsn,"deadman_newly_paused":dmnp,"deadman_pause_reason":dmpr}
 def _record_pacer_signal(self,*,reason:str,now_ts:float|None=None)->dict[str,Any]:
  with self._lock:res=self._record_pacer_signal_locked(reason=reason,eff_now=self._now(now_ts))
  self._emit_pacer(res)
  return res
 def pacer_status(self,*,now_ts:float|None=None)->dict[str,Any]:
  with self._lock:
   pc,en=self._pacer,self._now(now_ts)
   mt=en+60.0
   tsa=self._prune_ts(list(pc.get("dispatch_timestamps") or []),cutoff=en-3600.0,max_ts=mt,cap=400)
   tsb=self._prune_ts(list(pc.get("bg_dispatch_timestamps") or []),cutoff=en-86400.0,max_ts=mt,cap=400)
   ev15=self._ev15(en)
   cdu=self._pf0(pc.get("cooldown_until_ts"))
   rem=max(0.0,cdu-en)
   cdr=round(rem,1) if rem<=0.0 else max(0.1,round(rem,1))
   return {"cooldown_active":rem>0.0,"cooldown_until_ts":cdu,"cooldown_until_utc":str(pc.get("cooldown_until_utc") or ""),"cooldown_remaining_s":cdr,"consecutive_pacer_hits":parse_int_safe(pc.get("consecutive_pacer_hits"),0),"pacer_events_15m":len(ev15),"last_pacer_reason":scrub_secrets(str(pc.get("last_pacer_reason") or ""),120),"s2m":sum(1 for t in tsa if t>=en-120.0),"max_2m":PACER_MAX_2M,"s10m":sum(1 for t in tsa if t>=en-600.0),"max_10m":PACER_MAX_10M,"s60m":len(tsa),"max_60m":PACER_MAX_60M,"min_gap_s":PACER_MIN_GAP_S,"bg_turns_1h":sum(1 for t in tsb if t>=en-3600.0),"bg_hourly_budget":DEFAULT_BG_HOURLY_BUDGET,"bg_turns_24h":len(tsb),"bg_daily_budget":DEFAULT_BG_DAILY_BUDGET}
 def _bucket_diff_events(self,raw_diff:list[Any],*,eff_now:float,extra_lines:int=0,extra_ref:str="")->list[dict[str,Any]]:
  v4,v7=eff_now-86400.0,eff_now+60.0
  v2,v1,bm={},{},{}
  evs=list(raw_diff)+([{"ts":eff_now,"lines":extra_lines,"refs":[extra_ref] if extra_ref else []}] if extra_lines>0 else [])
  for e in evs:
   if not isinstance(e,dict):continue
   ets,v5=self._pf0(e.get("ts")),self._pi0(e.get("lines"))
   if v4<=ets<=v7 and v5>0:
    bk=int(ets//300)*300
    v2[bk],bm[bk]=v2.get(bk,0)+v5,max(bm.get(bk,0.0),ets)
    v6=e.get("refs") if isinstance(e.get("refs"),list) else ([e.get("diff_ref")] if isinstance(e.get("diff_ref"),str) else [])
    v0=v1.setdefault(bk,[])
    for r_it in v6:
     cr=scrub_secrets(str(r_it or "").strip(),120)
     if cr and cr not in v0 and len(v0)<8:v0.append(cr)
  return [{"ts":float(bm[b]),"lines":int(v),**({"refs":v1[b]} if v1.get(b) else {})} for b,v in sorted(v2.items())]
 def evaluate_lane_b_deadman(self,*,now_ts:float|None=None,diff_cap_24h:int|None=None,persist:bool=True)->dict[str,Any]:
  pi=parse_int_safe
  with self._lock:
   dm,pc,en=self._deadman,self._pacer,self._now(now_ts)
   rd=list(dm.get("diff_lines_24h_events") or [])
   nd=self._bucket_diff_events(rd,eff_now=en)
   dy=(nd!=rd)
   if persist:dm["diff_lines_24h_events"]=nd
   d24=sum(int(e["lines"]) for e in nd)
   ev15=self._ev15(en)
   br=[b for b in (dm.get("autonomous_wall_breaches") or []) if isinstance(b,dict)]
   zst,vc=pi(dm.get("consecutive_zero_improvement_waves"),0),self._valid_cap(diff_cap_24h)
   ec=vc if vc is not None else max(1,pi(dm.get("diff_cap_24h"),DEFAULT_DIFF_CAP_24H))
   tr=[]
   if zst>=DEFAULT_DEADMAN_ZERO_STREAK:tr.append(f"zero_improvement_streak:{zst}")
   if len(ev15)>=DEFAULT_DEADMAN_PACER_15M:tr.append(f"pacer_15m:{len(ev15)}")
   if br:tr.append(f"autonomous_wall_breach:{scrub_secrets(str(br[-1].get('code') or 'hard_wall').strip(),80) or 'hard_wall'}")
   if diff_cap_24h is not None and vc is None:tr.append("invalid_diff_cap_24h")
   if d24>ec:tr.append(f"diff_cap_24h_exceeded:{d24}>{ec}")
   npd,epd,prsn,pusn=False,bool(dm.get("paused",False)),scrub_secrets(str(dm.get("pause_reason") or ""),160),str(dm.get("paused_utc") or "")
   if tr and not epd:
    epd,prsn,pusn=True,scrub_secrets(";".join(tr),160),self._iso(en)
    if persist:
     dm.update({"paused":True,"pause_reason":prsn,"paused_utc":pusn})
     npd=dy=True
   if persist and dy:self._persist_deadman_locked()
   od={"paused":epd,"pause_reason":prsn,"paused_utc":pusn,"triggers":tr,"consecutive_zero_improvement_waves":zst,"diff_lines_24h":d24,"diff_cap_24h":ec,"last_diff_ref":str(dm.get("last_diff_ref") or ""),"pacer_events_15m":len(ev15),"autonomous_wall_breaches_count":len(br),"total_waves_completed":pi(dm.get("total_waves_completed"),0)}
  if persist and npd:self._emit("system:lane_b_deadman","HOLD_ANTI_LOOP","lane_b_deadman_paused",prsn,sha256_hex(canonical_json(tr)))
  return od
 def record_lane_b_wave_outcome(self,*,improved:bool,diff_lines:int=0,wall_violation_code:str="",diff_ref:str="",now_ts:float|None=None,diff_cap_24h:int|None=None)->dict[str,Any]:
  with self._lock:
   dm,v2=self._deadman,self._now(now_ts)
   dm["total_waves_completed"]=parse_int_safe(dm.get("total_waves_completed"),0)+1
   dm["consecutive_zero_improvement_waves"]=0 if improved else parse_int_safe(dm.get("consecutive_zero_improvement_waves"),0)+1
   vc=self._valid_cap(diff_cap_24h)
   if vc is not None:dm["diff_cap_24h"]=vc
   v0=scrub_secrets(str(diff_ref or "").strip(),120)
   if v0:dm["last_diff_ref"]=v0
   added=self._pi0(diff_lines)
   if added>0:dm["diff_lines_24h_events"]=self._bucket_diff_events(list(dm.get("diff_lines_24h_events") or []),eff_now=v2,extra_lines=added,extra_ref=v0)
   v1=scrub_secrets(str(wall_violation_code or "").strip(),80)
   if v1:dm["autonomous_wall_breaches"]=(list(dm.get("autonomous_wall_breaches") or [])+[{"ts":v2,"code":v1}])[-50:]
   self._persist_deadman_locked(sync_cap=vc)
  return self.evaluate_lane_b_deadman(now_ts=now_ts,diff_cap_24h=diff_cap_24h)
 def resume_lane_b_deadman(self,*,reason:str="owner_resume",clear_pacer:bool=False,clear_diff_window:bool=False,diff_cap_24h:int|None=None,now_ts:float|None=None)->dict[str,Any]:
  crsn,en,dres=scrub_secrets(str(reason or "owner_resume"),120),self._now(now_ts),False
  with self._lock:
   dm,pc,st=self._deadman,self._pacer,self._state
   sc=max(1,parse_int_safe(dm.get("diff_cap_24h"),DEFAULT_DIFF_CAP_24H))
   rem,capv,vc=[],False,self._valid_cap(diff_cap_24h)
   if diff_cap_24h is None:ec=sc
   elif vc is not None:ec,capv=vc,True
   else:ec=sc;rem.append("invalid_diff_cap_24h")
   ev15=[] if clear_pacer else self._ev15(en)
   d24=sum(int(e["lines"]) for e in ([] if clear_diff_window else self._bucket_diff_events(list(dm.get("diff_lines_24h_events") or []),eff_now=en)))
   if dm.get("corrupt_state_requires_clear") and (not clear_pacer or not clear_diff_window):rem.append("corrupt_state_requires_clear")
   if len(ev15)>=DEFAULT_DEADMAN_PACER_15M:rem.append(f"pacer_15m:{len(ev15)}")
   if d24>ec:rem.append(f"diff_cap_24h_exceeded:{d24}>{ec}")
   cd=self._pf0(pc.get("cooldown_until_ts"))
   if rem:
    dm.update({"paused":True,"pause_reason":";".join(rem)})
    if not str(dm.get("paused_utc") or "").strip():dm["paused_utc"]=self._iso(en)
    self._persist_deadman_locked()
   else:
    odm,opc,ost=dict(dm),dict(pc),dict(st)
    if capv:dm["diff_cap_24h"]=ec
    dm.update({"consecutive_zero_improvement_waves":0,"autonomous_wall_breaches":[],"paused":False,"pause_reason":"","paused_utc":"","corrupt_state_requires_clear":False})
    if clear_diff_window:dm["diff_lines_24h_events"]=[]
    if clear_pacer:
     pc.update({"cooldown_until_ts":0.0,"cooldown_until_utc":"","consecutive_pacer_hits":0,"pacer_events_15m":[]})
     st.update({"circuit_opened_utc":"","circuit_open_until_utc":"","consecutive_failures":0,"half_open_probe_pending":False,"half_open_probe_started_utc":""})
     if self.web_enabled:st["slot_state"]="HEALTHY"
    elif cd>en and self.web_enabled:
     st["slot_state"],st["circuit_open_until_utc"]="CIRCUIT_OPEN",str(pc.get("cooldown_until_utc") or self._iso(cd))
     if not str(st.get("circuit_opened_utc") or "").strip():st["circuit_opened_utc"]=self._iso(en)
    def _w_res()->None:
     if clear_pacer:self._persist_pacer_locked()
     if clear_pacer or (cd>en and self.web_enabled):self._persist_locked(st)
     if hasattr(self._graph,"set_meta"):
      self._graph.set_meta("lane_b_deadman_state",canonical_json(dm))
      if capv:self._graph.set_meta("lane_b_diff_cap_24h",str(ec))
    try:self._atomic_or(_w_res)
    except Exception:
     dm.clear();dm.update(odm);pc.clear();pc.update(opc);st.clear();st.update(ost);raise
    dres=True
  if dres:self._emit("system:lane_b_deadman","NOOP_IDLE","lane_b_deadman_resumed",crsn,sha256_hex(f"resumed:{crsn}:{self._iso(en)}"))
  rd=self.evaluate_lane_b_deadman(now_ts=en,diff_cap_24h=ec if dres else diff_cap_24h)
  rd["resumed"]=dres and not bool(rd.get("paused"))
  return rd
 def can_attempt_background(self,*,now_ts:float|None=None,fleet_summary:dict[str,Any]|None=None,active_owner_dispatches:int=0,pending_verifying:int=0,inflight_p0_p1:int=0,bg_slot_cap:int=DEFAULT_BG_SLOT_CAP,min_gap_s:float=PACER_MIN_GAP_S,diff_cap_24h:int|None=None)->tuple[bool,str,dict[str,Any]]:
  pf,sc=parse_finite_float,scrub_secrets
  if not self.web_enabled:return False,"cognitive_web_disabled",{"pacer":{},"deadman":{},"capacity":{}}
  v3=self._now(now_ts)
  dm=self.evaluate_lane_b_deadman(now_ts=v3,diff_cap_24h=diff_cap_24h)
  with self._lock:
   if not self.web_enabled:return False,"cognitive_web_disabled",{"pacer":{},"deadman":{},"capacity":{}}
   ps,pc=self.pacer_status(now_ts=v3),self._pacer
   if self._deadman.get("paused") and not dm.get("paused"):dm={**dm,"paused":True,"pause_reason":sc(str(self._deadman.get("pause_reason") or "paused"),160)}
   cap=compute_lane_b_capacity(fleet_summary,active_owner_dispatches=active_owner_dispatches,pending_verifying=pending_verifying,inflight_p0_p1=inflight_p0_p1,bg_slot_cap=bg_slot_cap,max_2m=PACER_MAX_2M,s2m=ps["s2m"])
   dg={"pacer":ps,"deadman":dm,"capacity":cap}
   if dm.get("paused") or self._deadman.get("paused"):return False,self._dm_msg(dm.get("pause_reason") or self._deadman.get("pause_reason")),dg
   if ps["cooldown_active"]:return False,self._cd_msg(ps["cooldown_remaining_s"]),dg
   st=self._state
   ou=parse_utc(str(st.get("circuit_open_until_utc") or ""))
   if ou>v3:
    if st.get("slot_state")!="CIRCUIT_OPEN":
     st["slot_state"]="CIRCUIT_OPEN"
     self._persist_locked(st)
    return False,f"circuit_open:{max(1,math.ceil(ou-v3))}s",dg
   expired_half_open=False
   if parse_bool_strict(st.get("half_open_probe_pending"),False):
    pts=parse_utc(str(st.get("half_open_probe_started_utc") or ""))
    if pts<=0.0:
     st["half_open_probe_started_utc"]=self._iso(v3) if now_ts is not None else utc_iso()
     self._persist_locked(st)
     return False,"half_open_probe_in_flight",dg
    if (v3-pts)<HALF_OPEN_PROBE_TTL_S:return False,"half_open_probe_in_flight",dg
    expired_half_open=True
   v2=max(self._pf0(pc.get("last_bg_dispatch_ts")),self._pf0(pc.get("last_dispatch_ts")))
   v1=pf(min_gap_s,PACER_MIN_GAP_S,0.0,600.0)
   if v1>0.0 and v2>0.0:
    v0=v3-v2
    if v0<0.0:return False,f"pacer_min_gap_wait:{round(v1, 1)}s",dg
    if v0<v1:return False,f"pacer_min_gap_wait:{round(v1 - v0, 1)}s",dg
   for k,lim,tag in (("s2m",PACER_MAX_2M,"pacer_window_2m_cap"),("s10m",PACER_MAX_10M,"pacer_window_10m_cap"),("s60m",PACER_MAX_60M,"pacer_window_60m_cap"),("bg_turns_1h",DEFAULT_BG_HOURLY_BUDGET,"bg_hourly_budget_cap"),("bg_turns_24h",DEFAULT_BG_DAILY_BUDGET,"bg_daily_budget_cap")):
    if ps[k]>=lim:return False,f"{tag}:{ps[k]}/{lim}",dg
   if not cap["allowed"]:return False,f"capacity_unavailable:{cap['reason']}",dg
   if expired_half_open:
    st["half_open_probe_started_utc"]=self._iso(v3) if now_ts is not None else utc_iso()
    self._persist_locked(st)
   return True,"ok",dg
 def _resolve_secondary_token(self) -> str:
  tok = self._secondary_token or str(os.environ.get("ARBITER_COGNITIVE_SECONDARY_TOKEN", "") or "").strip()
  if tok:
   return tok
  tf = str(os.environ.get("ARBITER_COGNITIVE_SECONDARY_TOKEN_FILE", "") or "").strip()
  if tf:
   try:
    return Path(tf).read_text(encoding="utf-8").strip() if Path(tf).is_file() else ""
   except OSError:
    return ""
  return ""
 def _new_slot_id(self) -> str:
  return f"cogslot-{secrets.token_hex(6)}"
 def _default_state(self) -> dict[str, Any]:
  now = utc_iso()
  return {"slot_id": self._new_slot_id(), "model": ALLOWED_COGNITIVE_MODEL, "lane": RESERVED_LANE_NAME, "backend_mode": "reserved_lane" if self.web_enabled else "local_only", "slot_state": "HEALTHY" if self.web_enabled else "DEGRADED_LOCAL_FALLBACK", "created_utc": now, "turns_used": 0, "est_ctx_tokens": 0, "rotations_total": 0, "last_rotation_utc": "", "last_rotation_reason": "",
   "last_latency_ms": 0.0, "last_run_utc": "", "last_source": "", "last_error": "", "consecutive_failures": 0, "failure_rotated": False, "circuit_opened_utc": "", "circuit_open_until_utc": "", "half_open_probe_pending": False, "half_open_probe_started_utc": "", "state_digest": {},}
 def _load_or_init_state(self) -> dict[str, Any]:
  raw = self._graph.get_meta("cognitive_slot_state", "") if hasattr(self._graph, "get_meta") else ""
  base = self._default_state()
  if raw:
   try:
    loaded = json.loads(raw)
    if isinstance(loaded, dict) and str(loaded.get("slot_id") or "").startswith("cogslot-"):
     for k in base:
      if k in loaded:
       base[k] = loaded[k]
   except Exception:
    pass
  base["model"] = ALLOWED_COGNITIVE_MODEL
  base["lane"] = RESERVED_LANE_NAME
  base["turns_used"] = max(0, parse_int_safe(base.get("turns_used"), 0))
  base["est_ctx_tokens"] = max(0, parse_int_safe(base.get("est_ctx_tokens"), 0))
  base["rotations_total"] = max(0, parse_int_safe(base.get("rotations_total"), 0))
  base["consecutive_failures"] = max(0, parse_int_safe(base.get("consecutive_failures"), 0))
  base["failure_rotated"] = bool(parse_bool_strict(base.get("failure_rotated"), False))
  base["half_open_probe_pending"] = False
  base["half_open_probe_started_utc"] = ""
  if not isinstance(base.get("state_digest"), dict):
   base["state_digest"] = {}
  if not self.web_enabled:
   base["slot_state"] = "DEGRADED_LOCAL_FALLBACK"
   base["backend_mode"] = "local_only"
  elif parse_utc(str(base.get("circuit_open_until_utc") or "")) > time.time():
   base["slot_state"] = "CIRCUIT_OPEN"
  elif base.get("slot_state") not in _SLOT_STATES:
   base["slot_state"] = "HEALTHY"
  base["backend_mode"] = scrub_secrets(str(base.get("backend_mode") or ("reserved_lane" if self.web_enabled else "local_only")), 48)
  self._persist_locked(base)
  return base
 def _persist_locked(self, st: dict[str, Any]) -> None:
  if not hasattr(self._graph, "set_meta"):
   return
  compact = dict(st)
  dig = compact.get("state_digest")
  if isinstance(dig, dict) and len(canonical_json(dig).encode("utf-8")) > MAX_DIGEST_BYTES:
   compact["state_digest"] = {"head_sha12": str(dig.get("head_sha12") or "")[:12], "ts_utc": str(dig.get("ts_utc") or "")}
  self._graph.set_meta("cognitive_slot_state", canonical_json(compact))
 def status(self, *, now_ts: float | None = None) -> dict[str, Any]:
  with self._lock:
   eff_now = parse_finite_float(now_ts, time.time(), 1.0, 1e12) if now_ts is not None else time.time()
   created_ts = parse_utc(str(self._state.get("created_utc") or ""))
   age_s = round(max(0.0, eff_now - created_ts), 1) if created_ts > 0 else 0.0
   open_until_ts = parse_utc(str(self._state.get("circuit_open_until_utc") or ""))
   circuit_rem_s = round(max(0.0, open_until_ts - eff_now), 1) if open_until_ts > eff_now else 0.0
   st_name = str(self._state.get("slot_state") or "HEALTHY")
   backend_mode = scrub_secrets(str(self._state.get("backend_mode") or "reserved_lane"), 48)
   if not self.web_enabled:
    st_name = "DEGRADED_LOCAL_FALLBACK"
    backend_mode = "local_only"
   elif st_name == "CIRCUIT_OPEN" and circuit_rem_s <= 0.0:
    st_name = "DEGRADED_LOCAL_FALLBACK"
   raw_dig = self._state.get("state_digest")
   safe_dig = dict(raw_dig) if isinstance(raw_dig, dict) else {}
   return {"ok": True, "slot_id": str(self._state["slot_id"]), "model": ALLOWED_COGNITIVE_MODEL, "lane": RESERVED_LANE_NAME, "web_enabled": self.web_enabled, "secondary_configured": bool(self.secondary_url), "backend_mode": backend_mode, "slot_state": st_name, "created_utc": str(self._state.get("created_utc") or ""), "slot_age_s": age_s, "max_age_s": self.max_age_s,
    "turns_used": parse_int_safe(self._state.get("turns_used"), 0), "max_turns": self.max_turns, "est_ctx_tokens": parse_int_safe(self._state.get("est_ctx_tokens"), 0), "max_ctx_tokens": self.max_ctx_tokens, "rotations_total": parse_int_safe(self._state.get("rotations_total"), 0), "last_rotation_utc": str(self._state.get("last_rotation_utc") or ""),
    "last_rotation_reason": str(self._state.get("last_rotation_reason") or ""), "last_latency_ms": round(parse_finite_float(self._state.get("last_latency_ms"), 0.0, 0.0, 600000.0), 1), "last_run_utc": str(self._state.get("last_run_utc") or ""), "last_source": str(self._state.get("last_source") or ""), "last_error": str(self._state.get("last_error") or ""),
    "consecutive_failures":parse_int_safe(self._state.get("consecutive_failures"),0),"circuit_opened_utc":str(self._state.get("circuit_opened_utc") or ""),"circuit_open_until_utc":str(self._state.get("circuit_open_until_utc") or ""),"circuit_remaining_s":circuit_rem_s,"half_open_probe_pending":bool(parse_bool_strict(self._state.get("half_open_probe_pending"),False)),"state_digest":safe_dig,"lane_b_state":self._lane_b_runtime_state,"lane_b_yield_events_total":self._lane_b_yield_events_total,"lane_b_killed_workers_total":self._lane_b_killed_workers_total,"lane_b_last_yield_ms":self._lane_b_last_yield_ms}
 def rotation_reason(self, *, now_ts: float | None = None) -> str:
  with self._lock:
   eff_now = parse_finite_float(now_ts, time.time(), 1.0, 1e12) if now_ts is not None else time.time()
   turns = parse_int_safe(self._state.get("turns_used"), 0)
   ctx = parse_int_safe(self._state.get("est_ctx_tokens"), 0)
   fails = parse_int_safe(self._state.get("consecutive_failures"), 0)
   created_ts = parse_utc(str(self._state.get("created_utc") or ""))
   age_s = max(0.0, eff_now - created_ts) if created_ts > 0 else 0.0
   if turns >= self.max_turns:
    return f"max_turns_reached:{turns}/{self.max_turns}"
   if age_s >= self.max_age_s:
    return f"max_age_reached:{int(age_s)}s/{int(self.max_age_s)}s"
   if ctx >= self.max_ctx_tokens:
    return f"max_ctx_tokens_reached:{ctx}/{self.max_ctx_tokens}"
   if fails >= DEFAULT_FAILURE_ROTATE_THRESHOLD and not bool(parse_bool_strict(self._state.get("failure_rotated"), False)):
    return f"consecutive_failures:{fails}"
   return ""
 def rotate(self, *, reason: str = "manual_rotate", now_ts: float | None = None) -> dict[str, Any]:
  clean_reason = scrub_secrets(str(reason or "manual_rotate").strip() or "manual_rotate", 120)
  with self._lock:
   old_slot = str(self._state.get("slot_id") or "")
   old_turns = parse_int_safe(self._state.get("turns_used"), 0)
   eff_now = parse_finite_float(now_ts, time.time(), 1.0, 1e12) if now_ts is not None else time.time()
   now_iso = utc_iso(datetime.fromtimestamp(eff_now, timezone.utc)) if now_ts is not None else utc_iso()
   digest = build_compact_state_digest(self._graph)
   new_slot = self._new_slot_id()
   new_state = dict(self._state)
   new_state["slot_id"] = new_slot
   new_state["created_utc"] = now_iso
   new_state["turns_used"] = 0
   new_state["est_ctx_tokens"] = 0
   new_state["rotations_total"] = parse_int_safe(new_state.get("rotations_total"), 0) + 1
   new_state["last_rotation_utc"] = now_iso
   new_state["last_rotation_reason"] = clean_reason
   new_state["state_digest"] = digest
   is_manual = clean_reason.startswith(("manual", "api_manual", "hud_manual", "cli_manual", "post_deploy"))
   if clean_reason.startswith(("web_failures", "consecutive_failures")):
    new_state["failure_rotated"] = True
   if is_manual:
    new_state["consecutive_failures"] = 0
    new_state["failure_rotated"] = False
    new_state["circuit_opened_utc"] = ""
    new_state["circuit_open_until_utc"] = ""
    new_state["half_open_probe_pending"] = False
    new_state["half_open_probe_started_utc"] = ""
    new_state["slot_state"] = "HEALTHY" if self.web_enabled else "DEGRADED_LOCAL_FALLBACK"
   else:
    open_until_ts = parse_utc(str(new_state.get("circuit_open_until_utc") or ""))
    fails_now = parse_int_safe(new_state.get("consecutive_failures"), 0)
    if open_until_ts > eff_now:
     new_state["slot_state"] = "CIRCUIT_OPEN"
    elif (not self.web_enabled) or fails_now > 0 or clean_reason.startswith(("web_failures", "consecutive_failures")):
     new_state["slot_state"] = "DEGRADED_LOCAL_FALLBACK"
    else:
     new_state["slot_state"] = "HEALTHY"
   ledger_seq = None
   def _apply_atomic() -> None:
    nonlocal ledger_seq
    if hasattr(self._graph, "append_decision"):
     row = self._graph.append_decision(item_id="system:cognitive_slot", transition="NOOP_IDLE", mode=self._graph.get_mode() if hasattr(self._graph, "get_mode") else "shadow", reason_code="cognitive_slot_rotated",
      reason_text=scrub_secrets(f"Rotated {old_slot} (turns={old_turns}) -> {new_slot} reason={clean_reason}", 220,), state_hash_before=sha256_hex(old_slot or "none"), state_hash_after=sha256_hex(f"{new_slot}:{canonical_json(digest)}"), taint_zone=TRUSTED_ZONE,)
     ledger_seq = row.get("seq")
    self._persist_locked(new_state)
   if hasattr(self._graph, "atomic_tx"):
    with self._graph.atomic_tx():
     _apply_atomic()
   else:
    _apply_atomic()
   self._state = new_state
   return {"ok": True, "rotated": True, "old_slot_id": old_slot, "new_slot_id": new_slot, "reason": clean_reason, "digest_bytes": len(canonical_json(digest).encode("utf-8")), "ledger_seq": ledger_seq, "slot": self.status(now_ts=now_ts),}
 def maybe_rotate(self, *, now_ts: float | None = None) -> dict[str, Any] | None:
  reason = self.rotation_reason(now_ts=now_ts)
  if not reason:
   return None
  return self.rotate(reason=reason, now_ts=now_ts)
 def can_attempt_web(self, *, now_ts: float | None = None, lane: str = "lane_b") -> tuple[bool, str]:
  if not self.web_enabled:
   return False, "cognitive_web_disabled"
  eff_now = parse_finite_float(now_ts, time.time(), 1.0, 1e12) if now_ts is not None else time.time()
  is_la=str(lane or "lane_b").strip().lower()=="lane_a"
  dm={} if is_la else self.evaluate_lane_b_deadman(now_ts=eff_now)
  with self._lock:
   if not self.web_enabled:
    return False, "cognitive_web_disabled"
   pacer_until=self._pf0(self._pacer.get("cooldown_until_ts"))
   if pacer_until>eff_now:
    if self._state.get("slot_state")!="CIRCUIT_OPEN":
     self._state["slot_state"]="CIRCUIT_OPEN"
     self._persist_locked(self._state)
    return False,f"pool_pacer_cooldown:{max(1, math.ceil(pacer_until - eff_now))}s"
   open_until_ts = parse_utc(str(self._state.get("circuit_open_until_utc") or ""))
   if open_until_ts > eff_now:
    if self._state.get("slot_state") != "CIRCUIT_OPEN":
     self._state["slot_state"] = "CIRCUIT_OPEN"
     self._persist_locked(self._state)
    return False,f"circuit_open:{max(1, math.ceil(open_until_ts - eff_now))}s"
   if (not is_la) and (dm.get("paused") or self._deadman.get("paused")):
    return False,f"lane_b_deadman_paused:{scrub_secrets(str(dm.get('pause_reason') or self._deadman.get('pause_reason') or 'paused'),80)}"
   eff_open_until=max(open_until_ts,pacer_until)
   probe_pend=bool(parse_bool_strict(self._state.get("half_open_probe_pending"),False))
   if (eff_open_until>0 and eff_open_until<=eff_now) or self._state.get("slot_state")=="CIRCUIT_OPEN" or probe_pend:
    probe_iso = utc_iso(datetime.fromtimestamp(eff_now, timezone.utc)) if now_ts is not None else utc_iso()
    if probe_pend:
     probe_ts = parse_utc(str(self._state.get("half_open_probe_started_utc") or ""))
     if probe_ts <= 0.0:
      self._state["half_open_probe_started_utc"] = probe_iso
      self._persist_locked(self._state)
      return False, "half_open_probe_in_flight"
     if (eff_now - probe_ts) < HALF_OPEN_PROBE_TTL_S:
      return False, "half_open_probe_in_flight"
    self._state["half_open_probe_pending"] = True
    self._state["half_open_probe_started_utc"] = probe_iso
    if self._state.get("slot_state")=="CIRCUIT_OPEN":self._state["slot_state"]="DEGRADED_LOCAL_FALLBACK"
    self._persist_locked(self._state)
    return True, "half_open_probe"
   return True, "ok"
 def record_success(self, *, source: str, latency_ms: float, est_tokens_added: int = 1200, now_ts: float | None = None, lane: str | None = None,) -> None:
  with self._lock:
   eff_now = parse_finite_float(now_ts, time.time(), 1.0, 1e12) if now_ts is not None else time.time()
   now_iso = utc_iso(datetime.fromtimestamp(eff_now, timezone.utc)) if now_ts is not None else utc_iso()
   self._state["turns_used"] = parse_int_safe(self._state.get("turns_used"), 0) + 1
   self._state["est_ctx_tokens"] = parse_int_safe(self._state.get("est_ctx_tokens"), 0) + max(100, parse_int_safe(est_tokens_added, 1200))
   self._state["last_latency_ms"] = round(parse_finite_float(latency_ms, 0.0, 0.0, 600000.0), 1)
   self._state["last_run_utc"] = now_iso
   clean_src = scrub_secrets(str(source or "worker_pool_reserved"), 64)
   self._state["last_source"] = clean_src
   self._state["last_error"] = ""
   self._state["consecutive_failures"] = 0
   self._state["failure_rotated"] = False
   self._state["circuit_opened_utc"] = ""
   self._state["circuit_open_until_utc"] = ""
   self._state["half_open_probe_pending"] = False
   self._state["half_open_probe_started_utc"] = ""
   self._state["slot_state"] = "HEALTHY"
   self._state["backend_mode"] = "reserved_lane" if ("reserved" in clean_src or "worker_pool" in clean_src) else scrub_secrets(clean_src, 48)
   if self._pf0(self._pacer.get("cooldown_until_ts"))<=eff_now:
    self._pacer["consecutive_pacer_hits"]=0
    self._pacer["cooldown_until_ts"]=0.0
    self._pacer["cooldown_until_utc"]=""
   nl=str(lane or "").strip().lower()
   self._record_dispatch_ts_locked(eff_now,lane="lane_a" if (nl=="lane_a" or (not nl and ("lane_a" in clean_src.lower() or "owner_inbox" in clean_src.lower()))) else "lane_b")
   self._persist_locked(self._state)
 def record_failure(self, *, error: str, latency_ms: float, now_ts: float | None = None,) -> dict[str, Any] | None:
  raw_err=str(error or "web_failed")
  clean_err=scrub_secrets(raw_err,120) or "web_failed"
  if _has_pacer_signal(raw_err):
   pacer_err=clean_err if _is_pacer_or_captcha_error(clean_err) else scrub_secrets(f"pacer_signal:{clean_err}",120)
   with self._lock:
    eff_now=self._now(now_ts)
    now_iso=self._iso(eff_now) if now_ts is not None else utc_iso()
    self._state.update({"last_latency_ms":round(parse_finite_float(latency_ms,0.0,0.0,600000.0),1),"last_run_utc":now_iso,"last_source":"pool_pacer_backoff","last_error":pacer_err,"half_open_probe_pending":False,"half_open_probe_started_utc":""})
    pacer_res=self._record_pacer_signal_locked(reason=pacer_err,eff_now=eff_now)
    self._persist_locked(self._state)
   self._emit_pacer(pacer_res)
   return None
  with self._lock:
   eff_now = parse_finite_float(now_ts, time.time(), 1.0, 1e12) if now_ts is not None else time.time()
   now_iso = utc_iso(datetime.fromtimestamp(eff_now, timezone.utc)) if now_ts is not None else utc_iso()
   fails = parse_int_safe(self._state.get("consecutive_failures"), 0) + 1
   self._state["consecutive_failures"] = fails
   self._state["last_latency_ms"] = round(parse_finite_float(latency_ms, 0.0, 0.0, 600000.0), 1)
   self._state["last_run_utc"] = now_iso
   self._state["last_source"] = "local_deterministic"
   self._state["last_error"]=clean_err
   was_half_open = bool(parse_bool_strict(self._state.get("half_open_probe_pending"), False))
   self._state["half_open_probe_pending"] = False
   self._state["half_open_probe_started_utc"] = ""
   if fails >= DEFAULT_CIRCUIT_OPEN_THRESHOLD or was_half_open:
    until_iso = utc_iso(datetime.fromtimestamp(eff_now + self.circuit_cooldown_s, timezone.utc))
    if not str(self._state.get("circuit_opened_utc") or "").strip():
     self._state["circuit_opened_utc"] = now_iso
    self._state["circuit_open_until_utc"] = until_iso
    self._state["slot_state"] = "CIRCUIT_OPEN"
   else:
    self._state["slot_state"] = "DEGRADED_LOCAL_FALLBACK"
   should_rot = (fails >= DEFAULT_FAILURE_ROTATE_THRESHOLD) and not bool(parse_bool_strict(self._state.get("failure_rotated"), False))
   self._persist_locked(self._state)
   if should_rot:
    return self.rotate(reason=f"web_failures:{fails}", now_ts=eff_now)
  return None
 def query_web(self, prompt: str, *, timeout_s: float = 120.0, now_ts: float | None = None, lane: str = "lane_b",) -> tuple[str | None, str, float]:
  t0 = time.monotonic()
  allowed, gate_reason = self.can_attempt_web(now_ts=now_ts, lane=lane)
  if not allowed:
   return None, gate_reason, round((time.monotonic() - t0) * 1000.0, 1)
  try:
   self.maybe_rotate(now_ts=now_ts)
   raw_text, primary_status = self._dispatch_reserved_lane(prompt, timeout_s=timeout_s)
   if raw_text is not None:
    dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
    post_ts = (now_ts + dt_ms / 1000.0) if now_ts is not None else None
    est_toks = max(400, (len(prompt) + len(raw_text)) // 4)
    self.record_success(source=primary_status, latency_ms=dt_ms, est_tokens_added=est_toks, now_ts=post_ts, lane=lane)
    self.maybe_rotate(now_ts=post_ts)
    return raw_text, primary_status, dt_ms
   if self.secondary_url and not _has_pacer_signal(primary_status):
    sec_text, sec_status = self._query_secondary_host(prompt, timeout_s=parse_finite_float(timeout_s, 15.0, 2.0, 15.0))
    if sec_text is not None:
     dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
     post_ts = (now_ts + dt_ms / 1000.0) if now_ts is not None else None
     est_toks = max(400, (len(prompt) + len(sec_text)) // 4)
     self.record_success(source=sec_status, latency_ms=dt_ms, est_tokens_added=est_toks, now_ts=post_ts, lane=lane)
     self.maybe_rotate(now_ts=post_ts)
     return sec_text, sec_status, dt_ms
    primary_status = f"{primary_status}|sec:{sec_status}"
  except Exception as exc:
   primary_status = f"query_web_exception:{type(exc).__name__}"
  dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
  post_ts = (now_ts + dt_ms / 1000.0) if now_ts is not None else None
  self.record_failure(error=primary_status, latency_ms=dt_ms, now_ts=post_ts)
  return None, primary_status, dt_ms
 def _dispatch_reserved_lane(self, prompt: str, *, timeout_s: float = 120.0) -> tuple[str | None, str]:
  py_exe = PYTHON_EXE if PYTHON_EXE.is_file() else (Path(sys.executable) if sys.executable else None)
  if not NS_DISPATCH.is_file() or py_exe is None or not py_exe.is_file():
   return None, "ns_dispatch_unavailable"
  with self._lock:
   slot_id = str(self._state.get("slot_id") or "cogslot")
  safe_slot=re.sub(r"[^A-Za-z0-9_.-]+","_",slot_id).strip(".")[:48] or "cogslot"
  run_tag = secrets.token_hex(4)
  runs_root=(self.state_dir/"triage_runs").resolve()
  run_dir=(runs_root/f"{safe_slot}_{run_tag}").resolve()
  if not run_dir.is_relative_to(runs_root):
   return None,"invalid_triage_run_dir"
  run_dir.mkdir(parents=True, exist_ok=True)
  tasks_path = run_dir / "tasks.json"
  out_path = run_dir / f"out_{run_tag}.md"
  pack={"schema":"arbiter.task-pack.v2","provenance":{"author_kind":"ai_draft","source_chat_id":f"supreme-arbiter:{safe_slot}","created_utc":utc_iso(),"owner_reviewed":False,"live_ui_inspected":False,"live_ui_urls":[],"verified_against_live_utc":None},"tasks":[{"id":f"cog_{safe_slot[-6:]}_{run_tag}","title":f"Arbiter cognitive triage ({safe_slot})","model":ALLOWED_COGNITIVE_MODEL,"prompt":clip_preserving_fence(prompt,5600)}]}
  try:
   fd, tmp_name = tempfile.mkstemp(prefix="cog_pack_", suffix=".tmp", dir=str(run_dir))
   try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
     fh.write(json.dumps(pack, ensure_ascii=False))
     fh.flush()
     os.fsync(fh.fileno())
    os.replace(tmp_name, tasks_path)
   except Exception:
    Path(tmp_name).unlink(missing_ok=True)
    return None, "pack_write_failed"
   eff_timeout = parse_finite_float(timeout_s, 120.0, 5.0, 150.0)
   inner_timeout = max(1, int(eff_timeout) - 2)
   cmd = [str(py_exe), "-B", str(NS_DISPATCH), "--engine", "kahn", "--transport", "arbiter", "--backend", "worker_pool", "--model", ALLOWED_COGNITIVE_MODEL, "--priority", "0", "--lane", "arbiter", "--reserved-lane", "--tasks-json", str(tasks_path), "--out", str(out_path), "--allow-ai-draft", "--concurrency", "1", "--timeout", str(inner_timeout), "--no-evidence-contract", "--no-stack-card", "--no-integrity",]
   proc: subprocess.Popen[str] | None = None
   try:
    proc = subprocess.Popen(cmd, cwd=str(REPO_ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", start_new_session=(os.name != "nt"), creationflags=WIN_NO_WINDOW,)
    proc.communicate(timeout=eff_timeout)
   except subprocess.TimeoutExpired:
    if proc is not None:
     _kill_proc_tree(proc)
     try:
      proc.communicate(timeout=1.0)
     except Exception:
      pass
    return None, "web_worker_timeout"
   except Exception as exc:
    if proc is not None and proc.poll() is None:
     _kill_proc_tree(proc)
    return None, f"web_worker_error:{type(exc).__name__}"
   if proc.returncode != 0 or not out_path.is_file():
    return None, f"web_worker_rc:{proc.returncode}"
   try:
    with out_path.open("rb") as fh_out:
     raw_out = fh_out.read(262_145)
    if len(raw_out) > 262_144:
     return None, "web_worker_too_large"
    return raw_out.decode("utf-8", errors="replace"), "worker_pool_reserved"
   except OSError:
    return None, "web_worker_read_failed"
  finally:
   shutil.rmtree(run_dir, ignore_errors=True)
 def _query_secondary_host(self, prompt: str, *, timeout_s: float = 15.0) -> tuple[str | None, str]:
  if not _is_loopback_http_url(self.secondary_url):
   return None, "secondary_non_loopback"
  with self._lock:
   slot_id = str(self._state.get("slot_id") or "cogslot")
  payload = json.dumps({"slot_id": slot_id, "model": ALLOWED_COGNITIVE_MODEL, "prompt": clip_preserving_fence(prompt, 5200)}, ensure_ascii=False,).encode("utf-8")
  headers = {"Content-Type": "application/json", "Accept": "application/json"}
  sec_tok = self._resolve_secondary_token()
  if sec_tok:
   headers["X-Arbiter-Token"] = sec_tok
   headers["Authorization"] = f"Bearer {sec_tok}"
  req = urllib.request.Request(self.secondary_url, data=payload, method="POST", headers=headers,)
  eff_to = parse_finite_float(timeout_s, 15.0, 2.0, 30.0)
  try:
   with _OPENER.open(req, timeout=eff_to) as resp:
    raw = resp.read(262_145)
    if len(raw) > 262_144:
     return None, "secondary_too_large"
    return raw.decode("utf-8", errors="replace"), "secondary_host_loopback"
  except Exception as exc:
   return None, f"secondary_err:{type(exc).__name__}"
 def _dispatch_lane_b_stage(self,*,wave_id:str,stage:str,depends_on:list[str],prompt:str,concurrency:int=1,timeout_s:float=90.0,yield_event:threading.Event|None=None,stop_event:threading.Event|None=None,barrier:Any=None,yield_tracker:dict[str,Any]|None=None,interactive_yield_cap_s:float=300.0)->tuple[str|None,str]:
  v9=PYTHON_EXE if PYTHON_EXE.is_file() else (Path(sys.executable) if sys.executable else None)
  if not NS_DISPATCH.is_file() or v9 is None or not v9.is_file():return None,"ns_dispatch_unavailable"
  sw=re.sub(r"[^A-Za-z0-9_.-]+","_",str(wave_id or "wave")).strip(".")[:48] or "wave"
  ss=re.sub(r"[^A-Za-z0-9_.-]+","_",str(stage or "stage")).strip(".")[:24] or "stage"
  v2=secrets.token_hex(4)
  rroot=(self.state_dir/"lane_b_runs").resolve()
  rdir=(rroot/f"{sw}_{ss}_{v2}").resolve()
  if not rdir.is_relative_to(rroot):return None,"invalid_lane_b_run_dir"
  rdir.mkdir(parents=True,exist_ok=True)
  tpath=rdir/"tasks.json"
  opath=rdir/f"out_{ss}_{v2}.md"
  tent:dict[str,Any]={"id":f"lb_{ss}_{v2}","title":f"Lane B {ss} ({sw})","model":ALLOWED_COGNITIVE_MODEL,"prompt":clip_preserving_fence(prompt,5600),"lane_b_stage":stage,"logical_depends_on":list(depends_on)}
  pack={"schema":"arbiter.task-pack.v2","provenance":{"author_kind":"ai_draft","source_chat_id":f"supreme-arbiter:lane_b:{sw}","created_utc":utc_iso(),"owner_reviewed":False,"live_ui_inspected":False,"live_ui_urls":[],"verified_against_live_utc":None},"tasks":[tent]}
  try:
   fd,v5=tempfile.mkstemp(prefix=f"lb_{ss}_",suffix=".tmp",dir=str(rdir))
   try:
    with os.fdopen(fd,"w",encoding="utf-8") as fh:
     fh.write(json.dumps(pack,ensure_ascii=False))
     fh.flush()
     os.fsync(fh.fileno())
    os.replace(v5,tpath)
   except Exception:
    Path(v5).unlink(missing_ok=True)
    return None,"pack_write_failed"
   eto=parse_finite_float(timeout_s,90.0,1.0,1800.0)
   mye=parse_finite_float(interactive_yield_cap_s,300.0,0.05,1800.0)
   ito=max(5,int(math.ceil(eto+mye)))
   w1=max(1,min(3,parse_int_safe(concurrency,1)))
   cmd=[str(v9),"-B",str(NS_DISPATCH),"--engine","kahn","--transport","arbiter","--backend","worker_pool","--model",ALLOWED_COGNITIVE_MODEL,"--priority","3","--lane","arbiter_bg","--tasks-json",str(tpath),"--out",str(opath),"--allow-ai-draft","--concurrency",str(w1),"--timeout",str(ito),"--no-evidence-contract","--no-stack-card","--no-integrity"]
   proc:subprocess.Popen[str]|None=None
   outf,errf,llr,iyp,plf,yde=rdir/"stdout.log",rdir/"stderr.log",time.monotonic(),False,False,0.0
   v7,w2,yt,br,se,ye=llr+eto,llr,yield_tracker,barrier,stop_event,yield_event
   def _yerr(exc:Exception)->str:
    em=scrub_secrets(f"{type(exc).__name__}:{exc}",120)
    if isinstance(yt,dict):yt.update({"yield_cap_auto_resumed":True,"yield_lease_error":em})
    return em
   def _ey()->None:
    try:
     ps=parse_finite_float(br.exit_pause(),0.0,0.0,1e9)
     with self._lock:
      if isinstance(yt,dict):yt["yield_paused_s"]=round(parse_finite_float(yt.get("yield_paused_s"),0.0,0.0,1e9)+ps,3)
      self._lane_b_runtime_state,self._lane_b_last_yield_ms="RUNNING",round(ps*1000.0,1)
    except Exception as w7:
     em=scrub_secrets(f"{type(w7).__name__}:{w7}",120)
     with self._lock:
      if isinstance(yt,dict):yt["yield_lease_error"]=em
      self._lane_b_runtime_state="RUNNING"
     _LOG.warning("lane_b exit_pause failed stage=%s err=%s",stage,em)
   try:
    with outf.open("w",encoding="utf-8") as fo,errf.open("w",encoding="utf-8") as fe:
     proc=subprocess.Popen(cmd,cwd=str(REPO_ROOT),stdout=fo,stderr=fe,text=True,encoding="utf-8",errors="replace",start_new_session=(os.name!="nt"),creationflags=WIN_NO_WINDOW)
     while proc.poll() is None:
      nm=time.monotonic()
      w3,w2=max(0.0,nm-w2),nm
      if se is not None and se.is_set():
       _kill_proc_tree(proc)
       return None,"stopped"
      if ye is not None and ye.is_set():
       if not iyp and not plf and br is not None:
        try:br.enter_pause("INTERACTIVE_YIELD")
        except Exception as w5:
         plf=True
         _yerr(w5)
        else:
         iyp,llr=True,nm
         with self._lock:
          self._lane_b_runtime_state="INTERACTIVE_YIELD"
          self._lane_b_yield_events_total+=1
         if isinstance(yt,dict):
          yt["yield_events"]=parse_int_safe(yt.get("yield_events"),0)+1
          ys=yt.get("yield_stages")
          if not isinstance(ys,list):ys=yt["yield_stages"]=[]
          ys.append(f"during_{stage}")
       elif iyp and br is not None and (nm-llr)>=5.0:
        try:
         br.renew_pause_lease()
         llr=nm
        except Exception as w6:
         iyp,plf=False,True
         with self._lock:self._lane_b_runtime_state="RUNNING"
         _yerr(w6)
       if iyp and yde<mye:
        w0=min(w3,mye-yde)
        v7+=w0
        yde+=w0
      elif iyp and br is not None:
       _ey()
       iyp=False
      if nm>=v7:
       _kill_proc_tree(proc)
       with self._lock:self._lane_b_killed_workers_total+=1
       if isinstance(yt,dict):yt["killed_workers"]=int(yt.get("killed_workers",0))+1
       return None,"lane_b_stage_timeout"
      time.sleep(0.05)
   except Exception as exc:
    if proc is not None and proc.poll() is None:_kill_proc_tree(proc)
    return None,f"lane_b_{'spawn' if proc is None else 'stage'}_error:{type(exc).__name__}"
   finally:
    if iyp and br is not None:_ey()
    with self._lock:
     if self._lane_b_runtime_state=="INTERACTIVE_YIELD":self._lane_b_runtime_state="RUNNING"
   def _scan_log(p:Path,strip_meta:bool=False)->tuple[bool,str,bool]:
    if not p.is_file():return False,"",False
    hit,tail,prev,rb,sz=False,"","",0,p.stat().st_size
    dec=codecs.getincrementaldecoder("utf-8")("replace")
    def _chk(tx:str)->None:
     nonlocal hit,prev,tail
     if not tx:return
     if not hit:
      v=_BENIGN_PACER_META_RE.sub(" ",prev[-128:]+tx) if strip_meta else (prev[-128:]+tx)
      if _is_pacer_or_captcha_error(v):hit=True
     tb=tail+tx
     tr=tb[len(tb.rstrip()):][-8:]
     prev,tail=tx,(scrub_secrets(tb,len(tb)*2+32)+tr)[-4096:]
    with p.open("rb") as fh:
     while rb<4_194_304:
      ch=fh.read(65536)
      if not ch:break
      rb+=len(ch)
      _chk(dec.decode(ch,False))
     gap=sz>rb+1_048_576
     if sz>rb:
      if gap:
       _chk(dec.decode(b"",True))
       dec.reset()
       prev=tail=""
       fh.seek(sz-1_048_576)
      trb=0
      while trb<1_114_112:
       ch=fh.read(65536)
       if not ch:break
       trb+=len(ch)
       _chk(dec.decode(ch,False))
     _chk(dec.decode(b"",True))
    return hit,tail.strip(),gap
   v1,v0,v3,v4=False,"",False,False
   for lf,sm in ((errf,False),(outf,True)):
    try:
     h,t,g=_scan_log(lf,sm)
     v1,v3,v0=(v1 or h),(v3 or g),(v0+"\n"+t if v0 else t)
    except OSError:v4=True
   if proc is None or proc.returncode!=0 or not opath.is_file():
    if v1:return None,"pacer_429_detected"
    rc_v=proc.returncode if proc is not None else -1
    v0s=v0.strip()
    v6=scrub_secrets(v0s,len(v0s)*2+32)[-200:] if v0s else ("log_read_failed" if v4 else "")
    return None,(f"lane_b_stage_rc:{rc_v}:{v6}" if v6 else f"lane_b_stage_rc:{rc_v}")
   if v1:return None,"pacer_429_detected"
   if v4:return None,"lane_b_log_read_failed"
   if v3:return None,"lane_b_log_too_large"
   try:
    with opath.open("rb") as w4:v8=w4.read(262_145)
    if len(v8)>262_144:return None,"lane_b_too_large"
    return v8.decode("utf-8",errors="replace"),"worker_pool_lane_b"
   except OSError:return None,"lane_b_read_failed"
  finally:
   shutil.rmtree(rdir,ignore_errors=True)
 def _extract_json_object(self,text:str)->dict[str,Any]|None:
  dec=json.JSONDecoder()
  pos=0
  s=str(text or "")
  found:list[dict[str,Any]]=[]
  while True:
   idx=s.find("{",pos)
   if idx<0:break
   try:obj,end_idx=dec.raw_decode(s,idx)
   except Exception:
    pos=idx+1
    continue
   if isinstance(obj,dict):found.append(obj)
   pos=max(idx+1,end_idx)
  if not found:return None
  stage_keys=frozenset({"minority_findings","critique","synthesis","recommendations","proposals","plan","steps","summary","risks","observations","hypotheses"})
  for d in reversed(found):
   if any(k in d for k in stage_keys):return d
  return None
 def run_lane_b_wave(self,*,observe_snapshot:dict[str,Any],approved_goal_ids:list[str]|set[str],fleet_summary:dict[str,Any]|None=None,yield_event:threading.Event|None=None,stop_event:threading.Event|None=None,use_web:bool=True,timeout_s:float=90.0,stage_runner:Any=None,now_ts:float|None=None,active_owner_dispatches:int=0,pending_verifying:int=0,inflight_p0_p1:int=0,bg_slot_cap:int=DEFAULT_BG_SLOT_CAP,interactive_yield_cap_s:float=300.0)->dict[str,Any]:
  sc,ye,se,sr=scrub_secrets,yield_event,stop_event,stage_runner
  w5,v7,v1,w12,v8=_load_kahn_primitives()
  v6,v2=self._now(now_ts),f"laneb-{secrets.token_hex(4)}"
  w15=w5.build_plan(["observe","plan","critique","synthesize"],[("observe","plan"),("plan","critique"),("critique","synthesize")])
  def _fail(reason:str,**kw:Any)->dict[str,Any]:return {"ok":False,"wave_id":v2,"plan_sha256":w15.plan_sha256,"reason":reason,**kw}
  gs=sorted({str(g).strip() for g in approved_goal_ids if str(g).strip()})
  ckw=dict(active_owner_dispatches=active_owner_dispatches,pending_verifying=pending_verifying,inflight_p0_p1=inflight_p0_p1,bg_slot_cap=bg_slot_cap)
  if use_web:
   ok_bg,grsn,gd=self.can_attempt_background(now_ts=v6,fleet_summary=fleet_summary,**ckw)
   if not ok_bg:return _fail(grsn,skipped=True,**gd)
   w3=int(gd["capacity"]["bg_max"])
   if w3<=0:return _fail("no_bg_capacity",skipped=True,**gd)
  else:
   ps,dm=self.pacer_status(now_ts=v6),self.evaluate_lane_b_deadman(now_ts=v6)
   if dm["paused"]:return _fail(self._dm_msg(dm.get("pause_reason")),skipped=True,pacer=ps,deadman=dm)
   if ps["cooldown_active"]:return _fail(self._cd_msg(ps["cooldown_remaining_s"]),skipped=True,pacer=ps,deadman=dm)
   if not isinstance(fleet_summary,dict) or fleet_summary.get("killswitch_ok") is not True:return _fail("fleet_killswitch_active_or_unknown",skipped=True,pacer=ps,deadman=dm)
   cap=compute_lane_b_capacity(fleet_summary,max_2m=PACER_MAX_2M,s2m=ps["s2m"],**ckw)
   w3,gd=max(0,int(cap["bg_max"])),{"pacer":ps,"deadman":dm,"capacity":cap}
   if w3<=0:return _fail(f"capacity_unavailable:{cap['reason']}",skipped=True,**gd)
  eto,eycap=parse_finite_float(timeout_s,90.0,1.0,1800.0),parse_finite_float(interactive_yield_cap_s,300.0,0.05,1800.0)
  v4=v7(wave_id=v2,generation=1,quorum=4,active_budget_s=max(30.0,eto*4.0),lease_ttl_s=25.0,quorum_policy=w12.ALL)
  v4.interactive_yield_cap_s=eycap
  yt,sm,v9={"yield_events":0,"yield_paused_s":0.0,"yield_stages":[],"yield_cap_auto_resumed":False,"killed_workers":0},[],time.monotonic()
  def _cyb(b:str)->None:
   if ye is None or not ye.is_set():return
   w13=False
   try:
    v4.enter_pause("INTERACTIVE_YIELD")
    w13=True;yt["yield_events"]+=1;yt["yield_stages"].append(b)
    with self._lock:self._lane_b_runtime_state,self._lane_b_yield_events_total="INTERACTIVE_YIELD",self._lane_b_yield_events_total+1
   except v1:yt["yield_cap_auto_resumed"]=True;return
   except RuntimeError:return
   w2=w6=time.monotonic()
   w16=min(0.05,max(0.005,eycap/4.0))
   while ye.is_set() and (se is None or not se.is_set()):
    time.sleep(w16);nm=time.monotonic()
    if (nm-w2)>=eycap:yt["yield_cap_auto_resumed"]=True;break
    if (nm-w6)>=5.0:
     try:v4.renew_pause_lease();w6=nm
     except (v1,RuntimeError):yt["yield_cap_auto_resumed"],w13=True,False;break
   if w13:
    try:
     w14=float(v4.exit_pause());yt["yield_paused_s"]=round(float(yt["yield_paused_s"])+w14,3)
     with self._lock:self._lane_b_last_yield_ms=round(w14*1000.0,1)
    except (v1,RuntimeError):yt["yield_cap_auto_resumed"]=True
   with self._lock:self._lane_b_runtime_state="RUNNING"
  with self._lock:
   self._lane_b_active_waves=getattr(self,"_lane_b_active_waves",0)+1
   self._lane_b_runtime_state="RUNNING"
  try:
   sobs=_scrub_obj(observe_snapshot)
   opay={"ok":True,"llm_calls":0,"approved_goal_ids":gs,"snapshot":sobs,"ts_utc":utc_iso()}
   v4.record_result(v8(v2,v2,"observe",1,f"{v2}:observe",time.monotonic(),opay))
   sm.append({"stage":"observe","depends_on":[],"ok":True,"source":"deterministic_local","latency_ms":0.0})
   sout={"observe":sc(json.dumps({"approved_goal_ids":gs[:12],"snapshot":sobs},ensure_ascii=False,separators=(",",":")),2600)}
   w24=[("plan",["observe"],lambda:f'Stage PLAN (Lane B background Kahn DAG, read-only advisory).\nAllowed owner_approved_goal_ids ONLY: {json.dumps(gs[:12], ensure_ascii=False)}.\nPropose safe reversible/RO hypotheses strictly within approved goals; never touch prod_isp/secrets/billing/hooks.\nReturn compact JSON: {{"hypotheses":[{{"goal_id":"...","action_class":"read_only","summary":"..."}}]}}.\nOBSERVE_DATA:\n{sout["observe"]}'),("critique",["plan"],lambda:f'Stage CRITIQUE (Lane B Kahn DAG, depends_on=[plan]).\nAdversarially falsify PLAN against Hard-Rule Wall (prod_isp, secrets, billing, hooks, taint_zone!=T, Goal-Origin Whitelist).\nPreserve dissenting risks in minority_findings[]. Return compact JSON: {{"critique":"...","minority_findings":[{{"id":"mf1","risk":"..."}}],"wall_flags":[]}}.\nPLAN_OUTPUT:\n{sc(sout.get("plan", ""), 2200)}'),("synthesize",["critique"],lambda:f'Stage SYNTHESIZE (Lane B Kahn DAG, depends_on=[critique]).\nSynthesize PLAN and CRITIQUE while strictly preserving all minority_findings[] without erasing them.\nReturn ONLY one JSON object: {{"summary":"...","recommendations":[],"proposals":[],"minority_findings":[]}}.\nPLAN_OUTPUT:\n{sc(sout.get("plan", ""), 1200)}\nCRITIQUE_OUTPUT:\n{sc(sout.get("critique", ""), 1400)}')]
   ptrip=False
   for v0,deps,w18 in w24:
    if se is not None and se.is_set():return _fail("stopped",stages=sm,**yt)
    _cyb(f"before_{v0}")
    if se is not None and se.is_set():return _fail("stopped",stages=sm,**yt)
    w0=(v6+(time.monotonic()-v9)) if now_ts is not None else None
    pchk=self.pacer_status(now_ts=w0)
    if pchk["cooldown_active"]:return _fail(self._cd_msg(pchk["cooldown_remaining_s"]),stages=sm,pacer=pchk,**yt)
    if use_web:
     with self._lock:ou=parse_utc(str(self._state.get("circuit_open_until_utc") or ""))
     en=self._now(w0)
     if ou>en:return _fail(f"circuit_open:{max(1, math.ceil(ou-en))}s",stages=sm,pacer=pchk,**yt)
    t_st,w11=time.monotonic(),w18()
    if sr is not None:w1,v3=sr(v0,deps,w11,v4,ye)
    elif use_web:w1,v3=self._dispatch_lane_b_stage(wave_id=v2,stage=v0,depends_on=deps,prompt=w11,concurrency=min(w3,2),timeout_s=eto,yield_event=ye,stop_event=se,barrier=v4,yield_tracker=yt,interactive_yield_cap_s=eycap)
    else:w1,v3=json.dumps({"stage":v0,"summary":f"local_{v0}_noop","recommendations":[],"proposals":[],"minority_findings":[]},ensure_ascii=False),"local_lane_b_ro"
    w7=round((time.monotonic()-t_st)*1000.0,1)
    if w1 is None:
     w4=(v6+(time.monotonic()-v9)) if now_ts is not None else time.time()
     if sr is None and use_web and not str(v3 or "").startswith(("pack_write_failed","ns_dispatch_unavailable","invalid_lane_b_run_dir","ns_dispatch_missing","python_missing","lane_b_spawn_error")):
      with self._lock:self._record_dispatch_ts_locked(w4,lane="lane_b")
     if _has_pacer_signal(v3):
      self._record_pacer_signal(reason=f"lane_b_{v0}:{v3}",now_ts=w0)
      ptrip=True
     sm.append({"stage":v0,"depends_on":deps,"ok":False,"source":v3,"latency_ms":w7})
     return _fail(f"stage_failed:{v0}:{v3}",pacer_tripped=ptrip,stages=sm,pacer=self.pacer_status(now_ts=w0),**yt)
    if v3=="worker_pool_lane_b":
     v5=(v6+(time.monotonic()-v9)) if now_ts is not None else time.time()
     with self._lock:
      self._record_dispatch_ts_locked(v5,lane="lane_b")
      if self._pf0(self._pacer.get("cooldown_until_ts"))<=v5:self._pacer["consecutive_pacer_hits"]=0
      self._persist_pacer_locked()
    sout[v0]=w1
    v4.record_result(v8(v2,v2,v0,1,f"{v2}:{v0}",time.monotonic(),{"ok":True,"source":v3,"latency_ms":w7,"chars":len(w1)}))
    sm.append({"stage":v0,"depends_on":deps,"ok":True,"source":v3,"latency_ms":w7})
   w8,w9=self._extract_json_object(sout.get("critique","")),self._extract_json_object(sout.get("synthesize",""))
   w20=(v6+(time.monotonic()-v9)) if now_ts is not None else None
   if w8 is None or w9 is None:return _fail(f"stage_invalid_json:{'critique' if w8 is None else 'synthesize'}",skipped=False,stages=sm,stage_previews={k:sc(v,300) for k,v in sout.items()},capacity=gd.get("capacity",{}),pacer=self.pacer_status(now_ts=w20),**yt)
   w22,w10=_scrub_obj(w8),_scrub_obj(w9)
   mfc,sk=[],set()
   for w17 in (w22,w10):
    w23=w17.get("minority_findings") if isinstance(w17,dict) else None
    if isinstance(w23,list):
     for e in w23:
      if not isinstance(e,dict):continue
      ce={(lambda ks,s: s if len(s)<=64 else f"{s[:55]}_{sha256_hex(ks)[:8]}")(str(k),sc(str(k),max(64,len(str(k))*2))):(sc(v,700) if isinstance(v,str) else _scrub_obj(v)) for k,v in e.items()}
      w19=str(ce.get("id") or "").strip().lower()
      ch=sha256_hex(canonical_json({k:(v.strip().lower() if isinstance(v,str) else v) for k,v in ce.items()}))[:16]
      dk=f"id:{w19}:{ch}" if w19 else f"json:{ch}"
      if dk not in sk:
       sk.add(dk)
       mfc.append(ce)
   w21=round((time.monotonic()-v9)*1000.0,1)
   return {"ok":True,"skipped":False,"wave_id":v2,"plan_sha256":w15.plan_sha256,"quorum_reached":v4.is_quorum_reached(),"completed_stages":v4.completed_count,"bg_max":w3,"total_latency_ms":w21,"stages":sm,"synthesis":w10,"minority_findings":mfc,"stage_previews":{k:sc(v,300) for k,v in sout.items()},"capacity":gd.get("capacity",{}),"pacer":self.pacer_status(now_ts=w20),**yt}
  finally:
   with self._lock:
    self._lane_b_active_waves=max(0,getattr(self,"_lane_b_active_waves",1)-1)
    if self._lane_b_active_waves==0:self._lane_b_runtime_state="IDLE"
