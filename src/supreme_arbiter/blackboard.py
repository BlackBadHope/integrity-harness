"""Phase 3 deterministic Blackboard Capsule & Role Delta reducer (Clause H7)."""
from __future__ import annotations
import copy
from typing import Any
from models import(ALL_TAINT_ZONES,TRUSTED_ZONE,assert_no_secrets,canonical_json,scrub_secrets,sha256_hex,utc_iso)
BLACKBOARD_SCHEMA="arbiter.blackboard_state.v1"
ROLE_DELTA_SCHEMA="arbiter.role_delta.v1"
_ALLOWED_ROLES=frozenset({"planner","critic","synthesizer","verifier","owner","observer"})
_WRITER_ROLES=frozenset({"planner","critic","synthesizer","verifier","owner"})
_VERIFIER_ROLES=frozenset({"verifier","owner"})
_GOAL_WRITE_ROLES=frozenset({"planner","synthesizer","verifier","owner"})
_UNKNOWN_RESOLVE_ROLES=frozenset({"planner","critic","synthesizer","verifier","owner"})
_MAX_TAINT_TOMBSTONES=5000
_MAX_TAINT_TOMBSTONES_NON_OWNER=4500
_MAX_INVARIANTS=100
_MAX_INVARIANTS_NON_OWNER=80
_MAX_MINORITY_FINDINGS=200
_TOP_LEVEL_KEYS=frozenset({"schema","base_state_epoch","fence_epoch","nonce","role","model_id","session_id","wave_id","summary","ops"})
_TOP_LEVEL_REQUIRED=frozenset({"schema","base_state_epoch","fence_epoch","nonce","role","model_id","ops"})
_TZD=("taint_zone","derived_from")
_OP_ALLOWED_KEYS:dict[str,frozenset[str]]={"add_hypothesis":frozenset(("op","id","text","goal_id","evidence_ref",*_TZD)),"promote_fact":frozenset(("op","id","hypothesis_id","text","evidence_ref",*_TZD)),"add_unknown":frozenset(("op","id","question","goal_id",*_TZD)),"resolve_unknown":frozenset(("op","id","resolution","evidence_ref",*_TZD)),"upsert_goal":frozenset(("op","goal_id","title","status",*_TZD)),"add_minority_finding":frozenset(("op","id","risk","wave_id","author_role",*_TZD)),"add_invariant":frozenset(("op","id","rule",*_TZD)),"add_artifact_ref":frozenset(("op","label","path","kind",*_TZD)),"clear_taint_owner":frozenset({"op","record_id","reason","bucket"})}
_RECORD_BUCKETS=(("verified_facts","id"),("hypotheses","id"),("open_unknowns","id"),("active_goals","goal_id"),("minority_findings","id"),("invariants","id"),("artifact_refs","label"))
_MAX_NONCES=2000
_MAX_MODEL_HISTORY=100
_MAX_OPS_PER_DELTA=64
class BlackboardDeltaError(ValueError):
 def __init__(self,code:str,*,status_code:int=400)->None:
  super().__init__(code)
  self.code=code
  self.status_code=int(status_code)
def _bde(msg:str,status_code:int=400)->BlackboardDeltaError:
 return BlackboardDeltaError(msg,status_code=status_code)
def make_initial_blackboard_state()->dict[str,Any]:
 return {"schema":BLACKBOARD_SCHEMA,"state_epoch":0,"fence_epoch":0,"verified_facts":[],"hypotheses":[],"open_unknowns":[],"active_goals":[],"minority_findings":[],"invariants":[],"artifact_refs":[],"model_history":[],"applied_nonces":[],"tainted_id_tombstones":[],"last_model_id":"","last_role":"","last_session_id":"","updated_utc":""}
def compute_capsule_sha256(state:dict[str,Any])->str:
 return sha256_hex(canonical_json(state))
def _is_exact_int(val:Any)->bool:
 return isinstance(val,int) and not isinstance(val,bool)
def _require_str(val:Any,field:str,*,max_len:int=1000)->str:
 if not isinstance(val,str):raise _bde(f"invalid_type:{field}")
 s=val.strip()
 if not s:raise _bde(f"empty_required:{field}")
 if len(s)>max_len:raise _bde(f"value_too_long:{field}:{max_len}")
 c=scrub_secrets(s,max_len)
 if not c:raise _bde(f"empty_required:{field}")
 return c
def _optional_str(val:Any,field:str,*,max_len:int=1000)->str:
 if val is None:return ""
 if not isinstance(val,str):raise _bde(f"invalid_type:{field}")
 s=val.strip()
 if len(s)>max_len:raise _bde(f"value_too_long:{field}:{max_len}")
 return scrub_secrets(s,max_len)
_ALLOWED_GOAL_STATUSES=frozenset({"active","blocked","paused","completed","done","cancelled","waiting_owner"})
def _require_explicit_taint(val:Any,field:str="taint_zone")->str:
 if not isinstance(val,str):raise _bde(f"missing_or_invalid_{field}")
 tz=val.strip().upper()
 if tz not in ALL_TAINT_ZONES:raise _bde(f"invalid_{field}")
 return tz
def _parse_derived_from(raw:Any)->list[str]:
 if raw is None:return []
 if not isinstance(raw,list):raise _bde("invalid_type:derived_from")
 if len(raw)>16:raise _bde("derived_from_too_long")
 out,seen=[],set()
 for item in raw:
  if not isinstance(item,str) or not item.strip():raise _bde("invalid_derived_from_entry")
  stripped=item.strip()
  if len(stripped)>128:raise _bde("derived_from_entry_too_long")
  cid=scrub_secrets(stripped,128)
  lx=cid.lower()
  if cid and lx not in seen:
   seen.add(lx)
   out.append(cid)
 return out
def _merge_df(base:list[Any],extra:list[str])->list[str]:
 out,seen=[],set()
 for x in list(base or [])+list(extra or []):
  if isinstance(x,str) and x:
   lx=x.strip().lower()
   if lx and lx not in seen:
    seen.add(lx)
    out.append(x)
 if len(out)>32:raise _bde("derived_from_capacity_reached",409)
 return out
_VALID_BUCKET_NAMES=frozenset(b for b,_ in _RECORD_BUCKETS)
def _tombstone_key(bucket:str,rid:str)->str:
 return f"{bucket}:{rid}"
def _parse_tombstone(entry:str)->tuple[str,str,str]:
 s=str(entry or "").strip()
 if ":" in s:
  h,r=s.split(":",1)
  r=r.strip()
  if r:
   if "|" in h:
    bc,tz=h.split("|",1)
    tu=tz.strip().upper()
    if (bc=="" or bc in _VALID_BUCKET_NAMES) and tu in ("U","WEB","AMBIENT"):return bc,r,tu
   if h in _VALID_BUCKET_NAMES:return h,r,"U"
 return "",s,"U"
_TAINT_RANK={TRUSTED_ZONE:0,"U":1,"WEB":2,"AMBIENT":3}
def _max_tz(a:str|None,b:str)->str:return a if a and _TAINT_RANK.get(a,1)>=_TAINT_RANK.get(b,1) else b
def _nt(rec:dict[str,Any])->str:
 tz=str(rec.get("taint_zone") or "U").strip().upper()
 return tz if tz in ALL_TAINT_ZONES else "U"
def _oc(rec:dict[str,Any],tz:str)->bool:return rec.get("taint_cleared_by_owner") is True and tz==TRUSTED_ZONE
def _rdeps(rec:dict[str,Any])->list[str]:
 ds=[str(d) for d in (rec.get("derived_from") or []) if isinstance(d,str) and d.strip()]
 h=str(rec.get("hypothesis_id") or "").strip()
 if h:ds.append(h)
 return ds
def _merge_taint_index(taint_index:tuple[dict[tuple[str,str],str],dict[str,str]],bucket:str,rid:str,tz:str)->str:
 bi,di=taint_index
 nr=rid.strip().lower()
 bk=(bucket,nr)
 eb=_max_tz(bi.get(bk),tz)
 bi[bk]=eb
 for dk in (nr,_tombstone_key(bucket,nr)):di[dk]=_max_tz(di.get(dk),eb)
 return eb
def _build_taint_index(state:dict[str,Any])->tuple[dict[tuple[str,str],str],dict[str,str]]:
 q2:dict[tuple[str,str],str]={}
 q0:dict[str,str]={}
 for tid in state.get("tainted_id_tombstones") or []:
  tb,trid,tz=_parse_tombstone(str(tid or ""))
  if not trid:continue
  q1=trid.lower()
  q2[(tb,q1)]=_max_tz(q2.get((tb,q1)),tz)
  q0[q1]=_max_tz(q0.get(q1),tz)
  if tb:
   tk=_tombstone_key(tb,q1)
   q0[tk]=_max_tz(q0.get(tk),tz)
 q3=(q2,q0)
 for q5,q4 in _RECORD_BUCKETS:
  for rec in state.get(q5) or []:
   if isinstance(rec,dict):
    rid=str(rec.get(q4) or "").strip()
    if rid:_merge_taint_index(q3,q5,rid,_nt(rec))
 return q3
def _iter_matching_records(state:dict[str,Any],ref:str)->list[dict[str,Any]]:
 s=str(ref or "").strip()
 if not s:return []
 target_b=""
 target_r=s
 if ":" in s:
  bp,rp=s.split(":",1)
  bpl=bp.strip().lower()
  if bpl in _VALID_BUCKET_NAMES and rp.strip():
   target_b,target_r=bpl,rp.strip()
 nr=target_r.lower()
 out:list[dict[str,Any]]=[]
 for b,kf in _RECORD_BUCKETS:
  if target_b and b!=target_b:continue
  for rec in state.get(b) or []:
   if isinstance(rec,dict) and str(rec.get(kf) or "").strip().lower()==nr:out.append(rec)
 return out
def _find_bucket_record(state:dict[str,Any],bucket:str,rid:str)->dict[str,Any]|None:
 nr=str(rid or "").strip().lower()
 if not nr:return None
 kf=next((k for b,k in _RECORD_BUCKETS if b==bucket),"id")
 for rec in state.get(bucket) or []:
  if isinstance(rec,dict) and str(rec.get(kf) or "").strip().lower()==nr:return rec
 return None
def _resolve_sticky_taint(raw_tz:str,derived_from:list[str],taint_index:tuple[dict[tuple[str,str],str],dict[str,str]],*,state:dict[str,Any]|None=None,target_bucket:str="",target_id:str="")->tuple[str,bool]:
 q3,q5=taint_index
 q0,best,q2=False,raw_tz,target_id.strip().lower()
 def _hit(tz:str|None)->None:
  nonlocal best,q0
  if tz and tz!=TRUSTED_ZONE:best,q0=_max_tz(best,tz),True
 if q2:
  for k in ((target_bucket,q2),("",q2)):_hit(q3.get(k))
 queue:list[str]=[str(x) for x in (derived_from or []) if isinstance(x,str) and x.strip()]
 if state is not None and target_bucket and q2:
  ex_rec=_find_bucket_record(state,target_bucket,q2)
  if ex_rec is not None and not _oc(ex_rec,_nt(ex_rec)):queue.extend(_rdeps(ex_rec))
 visited:set[str]=set()
 qi=0
 while qi<len(queue):
  tok=queue[qi].strip();qi+=1
  if not tok:continue
  tu=tok.upper()
  if tu in ("U","WEB","AMBIENT"):_hit(tu);continue
  tl=tok.lower()
  if tl in visited:continue
  visited.add(tl);_hit(q5.get(tl))
  if ":" in tl:
   bp,rp=tl.split(":",1)
   if bp in _VALID_BUCKET_NAMES and rp.strip():
    for k in ((bp,rp.strip()),("",rp.strip())):_hit(q3.get(k))
  if state is not None:
   for rec in _iter_matching_records(state,tok):
    rtz=_nt(rec);_hit(rtz)
    if not _oc(rec,rtz):queue.extend(d for d in _rdeps(rec) if d.strip().lower() not in visited)
 return best,q0
def _propagate_taint_fixed_point(state:dict[str,Any],taint_index:tuple[dict[tuple[str,str],str],dict[str,str]])->int:
 escalated=0
 max_passes=max(2,sum(len(state.get(b) or []) for b,_ in _RECORD_BUCKETS)+1)
 for _ in range(max_passes):
  changed=False
  for b,kf in _RECORD_BUCKETS:
   for rec in state.get(b) or []:
    if not isinstance(rec,dict):continue
    rid=str(rec.get(kf) or "").strip()
    if not rid:continue
    ctz=_nt(rec)
    if _oc(rec,ctz):continue
    deps=_rdeps(rec)
    if not deps:continue
    ntz,_=_resolve_sticky_taint(ctz,deps,taint_index,state=state,target_bucket=b,target_id=rid)
    if _TAINT_RANK.get(ntz,1)>_TAINT_RANK.get(ctz,1):
     rec["taint_zone"]=ntz
     rec["taint_inherited"]=True
     rec.pop("taint_cleared_by_owner",None)
     _merge_taint_index(taint_index,b,rid,ntz)
     escalated+=1
     changed=True
  if not changed:break
 return escalated
def _upsert_by_key(items:list[dict[str,Any]],key_field:str,rec:dict[str,Any],*,bucket:str="",max_items:int=200,allow_evict:bool=True,taint_tombstones:list[str]|None=None,taint_index:tuple[dict[tuple[str,str],str],dict[str,str]]|None=None,tombstone_cap:int=_MAX_TAINT_TOMBSTONES)->None:
 nt=str(rec[key_field]).strip().lower()
 for i,e in enumerate(items):
  if isinstance(e,dict) and str(e.get(key_field) or "").strip().lower()==nt:
   items[i]=rec
   return
 if len(items)>=max_items and not allow_evict:raise _bde("bucket_capacity_reached",409)
 nts:list[str]=[]
 uts:dict[int,str]={}
 if len(items)+1>max_items and taint_tombstones is not None:
  ex:dict[tuple[str,str],tuple[int,str]]={}
  for j,x in enumerate(taint_tombstones):
   eb,er,ez=_parse_tombstone(str(x or ""))
   if er:
    ek=(eb,er.lower())
    pr=ex.get(ek)
    if pr is None or _TAINT_RANK.get(ez,1)>_TAINT_RANK.get(pr[1],1):ex[ek]=(j,ez)
  bi=taint_index[0] if taint_index is not None else {}
  for ev in items[:(len(items)+1)-max_items]:
   if not isinstance(ev,dict):continue
   eid=str(ev.get(key_field) or "").strip()
   if not eid:continue
   nev=eid.lower()
   etz=_nt(ev)
   for bk in ((bucket,nev),("",nev)):
    itz=bi.get(bk)
    if itz and itz!=TRUSTED_ZONE:etz=_max_tz(etz,itz)
   if etz!=TRUSTED_ZONE:
    ek=(bucket,nev)
    te=f"{bucket}|{etz}:{nev}" if bucket else f"|{etz}:{nev}"
    pr=ex.get(ek)
    if pr is None:
     ex[ek]=(-1-len(nts),etz)
     nts.append(te)
    elif _TAINT_RANK.get(etz,1)>_TAINT_RANK.get(pr[1],1):
     pi=pr[0]
     if pi>=0:uts[pi]=te
     else:nts[-1-pi]=te
     ex[ek]=(pi,etz)
  if len(taint_tombstones)+len(nts)>tombstone_cap:raise _bde("taint_tombstone_capacity_reached",409)
 items.append(rec)
 if len(items)>max_items:
  if taint_tombstones is not None:
   for pi,val in uts.items():taint_tombstones[pi]=val
   if nts:taint_tombstones.extend(nts)
  del items[:len(items)-max_items]
def apply_role_delta(current_state:dict[str,Any],delta:dict[str,Any],*,durable_nonce_checked:bool=False)->tuple[dict[str,Any],dict[str,Any]]:
 cs=current_state
 if not isinstance(cs,dict):raise _bde("corrupt_blackboard_state",500)
 if not isinstance(delta,dict):raise _bde("delta_must_be_object")
 try:assert_no_secrets(canonical_json(delta),context="blackboard_delta")
 except ValueError as exc:raise _bde(str(exc)) from exc
 etop=sorted(set(delta.keys())-_TOP_LEVEL_KEYS)
 if etop:raise _bde(f"extra_property_forbidden:{etop[0]}")
 mtop=sorted(_TOP_LEVEL_REQUIRED-set(delta.keys()))
 if mtop:raise _bde(f"missing_required:{mtop[0]}")
 sval=_require_str(delta.get("schema"),"schema",max_len=64)
 if sval!=ROLE_DELTA_SCHEMA:raise _bde(f"invalid_schema:{sval}")
 z0=delta.get("base_state_epoch")
 fep=delta.get("fence_epoch")
 if not _is_exact_int(z0) or z0<0:raise _bde("invalid_base_state_epoch")
 if not _is_exact_int(fep) or fep<0 or fep>9007199254740991:raise _bde("invalid_fence_epoch")
 rcep=cs.get("state_epoch",0)
 rcf=cs.get("fence_epoch",0)
 if not _is_exact_int(rcep) or rcep<0:raise _bde("corrupt_blackboard_state:state_epoch",500)
 if not _is_exact_int(rcf) or rcf<0:raise _bde("corrupt_blackboard_state:fence_epoch",500)
 q5=int(rcep)
 cfen=int(rcf)
 z19=_require_str(delta.get("nonce"),"nonce",max_len=128)
 rnon=cs.get("applied_nonces")
 if rnon is not None and not isinstance(rnon,list):raise _bde("corrupt_blackboard_state:applied_nonces",500)
 anex=list(rnon or [])
 if z19 in anex:raise _bde("duplicate_nonce",409)
 if not durable_nonce_checked and len(anex)>=_MAX_NONCES:raise _bde("nonce_history_capacity_reached",409)
 if z0!=q5:raise _bde(f"stale_epoch:expected={q5},got={z0}",409)
 if fep<cfen:raise _bde(f"stale_fence:min={cfen},got={fep}",409)
 role=_require_str(delta.get("role"),"role",max_len=32).lower()
 if role not in _ALLOWED_ROLES:raise _bde(f"invalid_role:{role}")
 if role!="owner" and fep>cfen+1:raise _bde(f"fence_epoch_jump_forbidden:max={cfen+1},got={fep}",403)
 q3=_require_str(delta.get("model_id"),"model_id",max_len=96)
 q6=_optional_str(delta.get("session_id"),"session_id",max_len=96)
 z7=_optional_str(delta.get("wave_id"),"wave_id",max_len=96)
 dsum=_optional_str(delta.get("summary"),"summary",max_len=300)
 rops=delta.get("ops")
 if not isinstance(rops,list) or not rops:raise _bde("ops_must_be_non_empty_list")
 if len(rops)>_MAX_OPS_PER_DELTA:raise _bde("too_many_ops")
 ns=make_initial_blackboard_state()
 for k,defv in list(ns.items()):
  if k in cs:
   q9=cs[k]
   if isinstance(defv,list):
    if q9 is not None and not isinstance(q9,list):raise _bde(f"corrupt_blackboard_state:{k}",500)
    ns[k]=copy.deepcopy(q9) if isinstance(q9,list) else []
   elif isinstance(defv,dict):
    if q9 is not None and not isinstance(q9,dict):raise _bde(f"corrupt_blackboard_state:{k}",500)
    ns[k]=copy.deepcopy(q9) if isinstance(q9,dict) else {}
   else:ns[k]=copy.deepcopy(q9)
 tmbs:list[str]=ns["tainted_id_tombstones"]
 tcap=_MAX_TAINT_TOMBSTONES if role=="owner" else _MAX_TAINT_TOMBSTONES_NON_OWNER
 ti=_build_taint_index(ns)
 now=utc_iso()
 oc:dict[str,int]={}
 tp=0
 def _put(b:str,kf:str,r:dict[str,Any],rid:str,mx:int=200,ev:bool=True)->None:
  nonlocal tp
  _upsert_by_key(ns[b],kf,r,bucket=b,max_items=mx,allow_evict=ev,taint_tombstones=tmbs,taint_index=ti,tombstone_cap=tcap)
  _merge_taint_index(ti,b,rid,str(r["taint_zone"]))
  tp+=_propagate_taint_fixed_point(ns,ti)
 def _rs(o:dict[str,Any],k:str,m:int=96)->str:return _require_str(o.get(k),k,max_len=m)
 def _os(o:dict[str,Any],k:str,m:int=96)->str:return _optional_str(o.get(k),k,max_len=m)
 def _mk(tz:str,inh:bool,df:list[str],**kw:Any)->dict[str,Any]:return {**kw,"taint_zone":tz,"taint_inherited":inh,"derived_from":df,"state_epoch":q5+1,"ts_utc":now}
 def _rt(o:dict[str,Any],b:str,tid:str,cnt:bool=True,extra_df:list[Any]|None=None,merge_ex:bool=False)->tuple[str,bool,list[str]]:
  nonlocal tp
  df=_parse_derived_from(o.get("derived_from"))
  if merge_ex and extra_df is None:
   exr=_find_bucket_record(ns,b,tid)
   extra_df=exr.get("derived_from") if exr is not None else None
  if extra_df:df=_merge_df(extra_df,df)
  ez,inh=_resolve_sticky_taint(_require_explicit_taint(o.get("taint_zone")),df,ti,state=ns,target_bucket=b,target_id=tid)
  if cnt and inh:tp+=1
  return ez,inh,df
 def _esc_dup(rec:dict[str,Any],b:str,rid:str,ez:str,inh:bool,df:list[str])->None:
  nonlocal tp
  mdf=_merge_df(rec.get("derived_from") or [],df)
  ctz=str(rec.get("taint_zone") or "U").strip().upper()
  rtz,rinh=_resolve_sticky_taint(_max_tz(ctz,ez),mdf,ti,state=ns,target_bucket=b,target_id=rid)
  ntz=_max_tz(_max_tz(ctz,ez),rtz)
  rec["derived_from"]=mdf
  if _TAINT_RANK.get(ntz,1)>_TAINT_RANK.get(ctz,1):
   rec["taint_zone"]=ntz
   rec["taint_inherited"]=bool(rec.get("taint_inherited")) or inh or rinh or (ntz!=ez)
   rec.pop("taint_cleared_by_owner",None)
   if inh or rinh or ntz!=ctz:tp+=1
   _merge_taint_index(ti,b,rid,ntz)
   tp+=_propagate_taint_fixed_point(ns,ti)
 for idx,op in enumerate(rops):
  if not isinstance(op,dict):raise _bde(f"op_not_object:{idx}")
  q1=_require_str(op.get("op"),f"ops[{idx}].op",max_len=48)
  z27=_OP_ALLOWED_KEYS.get(q1)
  if z27 is None:raise _bde(f"invalid_op_type:{q1}")
  eop=sorted(set(op.keys())-z27)
  if eop:raise _bde(f"extra_op_property_forbidden:{q1}.{eop[0]}")
  if role not in _WRITER_ROLES:raise _bde(f"observer_role_read_only:{q1}",403)
  oc[q1]=oc.get(q1,0)+1
  if q1=="add_hypothesis":
   hid=_rs(op,"id")
   ex_h=_find_bucket_record(ns,"hypotheses",hid)
   if ex_h is not None and str(ex_h.get("status") or "").lower()=="promoted":raise _bde("promoted_hypothesis_immutable",409)
   text=_rs(op,"text",1000)
   z3=_os(op,"goal_id")
   q8=_os(op,"evidence_ref",240)
   q2,inh,q0=_rt(op,"hypotheses",hid,extra_df=(ex_h.get("derived_from") if ex_h is not None else None))
   _put("hypotheses","id",_mk(q2,inh,q0,id=hid,text=text,goal_id=z3,evidence_ref=q8,status="open",author_role=role,model_id=q3),hid)
  elif q1=="promote_fact":
   if role not in _VERIFIER_ROLES:raise _bde("verifier_role_required_for_promote_fact",403)
   fid=_rs(op,"id")
   ex_f=_find_bucket_record(ns,"verified_facts",fid)
   if ex_f is not None and str(ex_f.get("verified_by_role") or "").strip().lower()=="owner" and role!="owner":raise _bde("owner_fact_overwrite_forbidden",403)
   q8=_rs(op,"evidence_ref",300)
   q7=_os(op,"hypothesis_id")
   z25=_require_explicit_taint(op.get("taint_zone"))
   q0=_merge_df(ex_f.get("derived_from") if ex_f is not None else [],_parse_derived_from(op.get("derived_from")))
   q4=None
   if q7:
    q4=_find_bucket_record(ns,"hypotheses",q7)
    if q4 is None:raise _bde(f"hypothesis_not_found:{q7}",404)
    if str(q4.get("status") or "").lower()=="promoted" and str(q4.get("promoted_fact_id") or "").strip().lower()!=fid.lower():raise _bde("hypothesis_already_promoted",409)
    q0=_merge_df(q0,[q7])
   z15=_os(op,"text",1000)
   ftxt=z15 or (str(q4.get("text") or "").strip() if q4 else "")
   if not ftxt:raise _bde("empty_required:text")
   q2,inh=_resolve_sticky_taint(z25,q0,ti,state=ns,target_bucket="verified_facts",target_id=fid)
   if inh:tp+=1
   rec=_mk(q2,inh,q0,id=fid,text=ftxt,hypothesis_id=q7,evidence_ref=q8,verified_by_role=role,verified_by_model=q3)
   _put("verified_facts","id",rec,fid)
   if q4 is not None:
    q4["status"]="promoted"
    q4["promoted_fact_id"]=fid
  elif q1=="add_unknown":
   uid=_rs(op,"id")
   z16,z3=_rs(op,"question",600),_os(op,"goal_id")
   q2,inh,q0=_rt(op,"open_unknowns",uid,merge_ex=True)
   _put("open_unknowns","id",_mk(q2,inh,q0,id=uid,question=z16,goal_id=z3,status="open",author_role=role,model_id=q3),uid,150)
  elif q1=="resolve_unknown":
   if role not in _UNKNOWN_RESOLVE_ROLES:raise _bde("role_not_authorized_for_resolve_unknown",403)
   uid=_rs(op,"id")
   z6=_rs(op,"resolution",600)
   q8=_os(op,"evidence_ref",240)
   fu=_find_bucket_record(ns,"open_unknowns",uid)
   if fu is None:raise _bde(f"unknown_not_found:{uid}",404)
   q2,inh,mdf=_rt(op,"open_unknowns",uid,extra_df=fu.get("derived_from") or [])
   fu.update({"status":"resolved","resolution":z6,"taint_zone":q2,"taint_inherited":(bool(fu.get("taint_inherited")) or inh) if q2!=TRUSTED_ZONE else inh,"derived_from":mdf,"resolved_by_role":role,"resolved_by_model":q3,"resolved_utc":now})
   if q8 or not str(fu.get("evidence_ref") or "").strip():fu["evidence_ref"]=q8
   if q2!=TRUSTED_ZONE or role!="owner":fu.pop("taint_cleared_by_owner",None)
   _merge_taint_index(ti,"open_unknowns",uid,q2)
   tp+=_propagate_taint_fixed_point(ns,ti)
  elif q1=="upsert_goal":
   if role not in _GOAL_WRITE_ROLES:raise _bde("role_not_authorized_for_upsert_goal",403)
   gid,title=_rs(op,"goal_id"),_rs(op,"title",240)
   z13=_os(op,"status",32).lower() or "active"
   if z13 not in _ALLOWED_GOAL_STATUSES:raise _bde("invalid_goal_status")
   q2,inh,q0=_rt(op,"active_goals",gid,merge_ex=True)
   _put("active_goals","goal_id",_mk(q2,inh,q0,goal_id=gid,title=title,status=z13,updated_by_model=q3),gid,100)
  elif q1=="add_minority_finding":
   z10=_rs(op,"id")
   risk=_rs(op,"risk",800)
   z20=_os(op,"wave_id") or z7
   z26=_os(op,"author_role",32).lower()
   if z26 and z26!=role:raise _bde("author_role_mismatch",403)
   z11=role
   q2,inh,q0=_rt(op,"minority_findings",z10,False)
   dupx=False
   for emf in ns["minority_findings"]:
    if isinstance(emf,dict) and str(emf.get("id") or "").strip().lower()==z10.lower():
     if str(emf.get("risk") or "")!=risk:raise _bde("minority_finding_overwrite_forbidden",409)
     _esc_dup(emf,"minority_findings",z10,q2,inh,q0)
     dupx=True
     break
   if not dupx:
    if len(ns["minority_findings"])>=_MAX_MINORITY_FINDINGS:raise _bde("minority_findings_capacity_reached",409)
    if inh:tp+=1
    rec=_mk(q2,inh,q0,id=z10,risk=risk,wave_id=z20,author_role=z11,model_id=q3)
    ns["minority_findings"].append(rec)
    _merge_taint_index(ti,"minority_findings",z10,q2)
    tp+=_propagate_taint_fixed_point(ns,ti)
  elif q1=="add_invariant":
   z2=_rs(op,"id")
   rule=_rs(op,"rule",600)
   q2,inh,q0=_rt(op,"invariants",z2,False)
   rec=_mk(q2,inh,q0,id=z2,rule=rule,author_role=role,model_id=q3)
   z14=False
   for einv in ns["invariants"]:
    if isinstance(einv,dict) and str(einv.get("id") or "").strip().lower()==z2.lower():
     if str(einv.get("rule") or "")!=rule and role!="owner":raise _bde("invariant_overwrite_forbidden",409)
     if str(einv.get("rule") or "")==rule:
      _esc_dup(einv,"invariants",z2,q2,inh,q0)
      z14=True
     break
   if not z14:
    if inh:tp+=1
    _put("invariants","id",rec,z2,_MAX_INVARIANTS if role=="owner" else _MAX_INVARIANTS_NON_OWNER,False)
  elif q1=="add_artifact_ref":
   z21,z17=_rs(op,"label",120),_rs(op,"path",360)
   kind=_os(op,"kind",48) or "artifact"
   q2,inh,q0=_rt(op,"artifact_refs",z21,merge_ex=True)
   _put("artifact_refs","label",_mk(q2,inh,q0,label=z21,path=z17,kind=kind,model_id=q3),z21,100)
  elif q1=="clear_taint_owner":
   if role!="owner":raise _bde("owner_role_required_for_taint_clear",403)
   z8=_rs(op,"record_id",128)
   z24=_rs(op,"reason",240)
   rbk=_os(op,"bucket",48)
   if rbk and rbk not in _VALID_BUCKET_NAMES:raise _bde(f"invalid_bucket:{rbk}")
   z23=z8.lower()
   mtgt=[(b,r) for b,kf in _RECORD_BUCKETS if not rbk or b==rbk for r in ns[b] if isinstance(r,dict) and str(r.get(kf) or "").strip().lower()==z23]
   mtb=[(tb,z1) for z1 in tmbs for tb,trid,_ in (_parse_tombstone(z1),) if trid.lower()==z23 and (not rbk or tb==rbk)]
   if not mtgt and not mtb:raise _bde(f"record_not_found:{z8}",404)
   mbk={b for b,_ in mtgt}|{tb for tb,_ in mtb if tb}
   if not rbk and len(mbk)>1:raise _bde(f"ambiguous_record_id_requires_bucket:{z8}",409)
   for _,rec in mtgt:rec.update({"taint_zone":TRUSTED_ZONE,"taint_inherited":False,"taint_cleared_by_owner":True,"taint_clear_reason":z24,"taint_clear_utc":now})
   if mtb:
    z22={z1 for _,z1 in mtb}
    tmbs[:]=[t for t in tmbs if t not in z22]
   ti=_build_taint_index(ns)
 z9=q5+1
 hist=(list(ns.get("model_history") or [])+[{"state_epoch":z9,"fence_epoch":fep,"role":role,"model_id":q3,"session_id":q6,"wave_id":z7,"ops_count":len(rops),"summary":dsum,"ts_utc":now}])[-_MAX_MODEL_HISTORY:]
 ns.update({"schema":BLACKBOARD_SCHEMA,"state_epoch":z9,"fence_epoch":fep,"last_model_id":q3,"last_role":role,"last_session_id":q6,"updated_utc":now,"applied_nonces":(anex+[z19])[-_MAX_NONCES:],"model_history":hist})
 z18={"new_state_epoch":z9,"fence_epoch":fep,"nonce":z19,"role":role,"model_id":q3,"session_id":q6,"ops_applied":len(rops),"op_counts":oc,"taint_propagations":tp}
 return ns,z18
