"""Kahn Swarm v3.0.0 Runtime Executor: Adaptive Batch Runner, StreamingKahnScheduler,
_LockLeaseKeeper, Crash-Safe WAL CheckpointStore, AIMD Concurrency & DeterministicReducer.

100% Python stdlib, Windows + POSIX safe, LEAKS=0, 100% backward-compatible with v2.3.0 callers.
"""
from __future__ import annotations

from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
import copy
from dataclasses import dataclass, field
import hashlib
import heapq
import math
from pathlib import Path
import random
import re
import threading
import time
from types import MappingProxyType
from typing import Any, Callable

from kahn_swarm.aimd import AIMDConfig, AdaptiveConcurrencyController
from kahn_swarm.audit_bundle import (
    compute_dag_critical_path,
    compute_fault_histogram,
    write_audit_bundle,
)
from kahn_swarm.checkpoint import CheckpointLoadReport, CheckpointStore
from kahn_swarm.contracts import (
    DepFailurePolicy,
    FaultClass,
    NodeTiming,
    QuorumPolicy,
    RetryPolicy,
    ScheduleMode,
    SessionContract,
    TickEnvelope,
    TrafficClass,
    UpstreamContext,
    WIN_RESERVED_STEMS,
    canonical_json_bytes,
    classify_fault,
    compute_results_p0_sha256,
)
from kahn_swarm.core import (
    BoundedChannel,
    DeterministicReducer,
    DupGuard,
    ExecutionPlan,
    GraphValidationError,
    GraphValidator,
    QuorumWaveBarrier,
    SubgraphAutomaton,
)
from kahn_swarm.toggle import (
    DEFAULT_KILL_FILE,
    DEFAULT_LOCK_FILE,
    WorkLock,
    inspect_kill_switch,
    latch_kill_switch,
)
from kahn_swarm.trace_writer import TraceWriter


_LOCAL_NON_GEMINI_FAULT_MARKERS = ("bad_request", "notebook_", "invalid_task", "schema", "arbiter_", "claim_timeout", "no_live_")


def _is_local_non_gemini_fault(err_txt: object) -> bool:
    """True for client/local faults that never reached Google (e.g. HTTP 400 from a local worker).

    Such faults may trip the per-run breaker but MUST NOT latch the global .kahn_kill,
    which downstream is surfaced as PAUSED_CAPTCHA (false CAPTCHA flag, EV selfdiag-20261211).
    """
    s = str(err_txt or "").lower()
    if any(m in s for m in ("sorry", "captcha", "unusual traffic", "recaptcha")):
        return False
    return any(m in s for m in _LOCAL_NON_GEMINI_FAULT_MARKERS)


@dataclass
class KahnRunReport:
    """Structured execution report for Kahn DAG and v3 streaming runs (100% v2 compat)."""

    run_tag: str
    ordered_results: list[dict[str, Any]]
    waves: list[list[str]]
    breaker_tripped: bool
    kill_latched: bool
    abort_reason: str
    p0_sha256: str
    audit_bundle_dir: Path | None
    trace_path: Path | None
    metrics: dict[str, Any] = field(default_factory=dict)
    automaton_events: list[str] = field(default_factory=list)
    resumed_count: int = 0
    # v3.0.0 additive defaulted fields
    dag_plan_sha256: str = ""
    critical_path_s: float = 0.0
    critical_path_nodes: list[str] = field(default_factory=list)
    parallelism_efficiency: float = 0.0
    fault_histogram: dict[str, int] = field(default_factory=dict)
    trace_paths: list[Path] = field(default_factory=list)
    reduction_root_sha256: str = ""

    @property
    def ok_count(self) -> int:
        return sum(1 for r in self.ordered_results if r.get("ok"))

    @property
    def failed_count(self) -> int:
        return sum(1 for r in self.ordered_results if not r.get("ok") and not r.get("skipped"))

    @property
    def skipped_count(self) -> int:
        return sum(1 for r in self.ordered_results if r.get("skipped"))

    @property
    def ok(self) -> bool:
        return (
            not self.breaker_tripped
            and not self.kill_latched
            and len(self.ordered_results) > 0
            and self.ok_count == len(self.ordered_results)
        )


def _norm_schedule_mode(val: ScheduleMode | str) -> ScheduleMode:
    if isinstance(val, ScheduleMode):
        return val
    s = str(val or "waves").strip().lower()
    for sm in ScheduleMode:
        if sm.value == s:
            return sm
    raise ValueError(f"Unsupported schedule_mode: {val!r}")


def _norm_dep_policy(val: DepFailurePolicy | str) -> DepFailurePolicy:
    if isinstance(val, DepFailurePolicy):
        return val
    s = str(val or "skip").strip().lower()
    for dp in DepFailurePolicy:
        if dp.value == s:
            return dp
    raise ValueError(f"Unsupported on_dep_failure: {val!r}")


def _validate_positive_finite(val: float | None, name: str) -> float | None:
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError(f"{name} must be a finite number > 0, not bool")
    fv = float(val)
    if not math.isfinite(fv) or fv <= 0.0:
        raise ValueError(f"{name} must be finite and > 0, got {val!r}")
    return fv


def _safe_int(val: Any) -> int:
    if isinstance(val, bool) or val is None:
        return 0
    try:
        fv = float(val)
        return int(fv) if math.isfinite(fv) else 0
    except Exception:
        return 0


def _task_id(idx: int, task: dict[str, Any]) -> str:
    raw = task.get("id")
    if isinstance(raw, bool):
        return f"w{idx}"
    return str(raw if raw not in (None, "") else f"w{idx}")


def _emit_event(hook: Callable[[dict[str, Any]], None] | None, event: str, data: dict[str, Any]) -> None:
    if hook is None:
        return
    try:
        payload = {"event": event, "ts_mono": round(time.monotonic(), 4)}
        payload.update(data)
        hook(payload)
    except Exception:
        pass


def _bounded_artifact_copy(val: Any, max_bytes: int) -> Any:
    """Deep-copy an upstream artifact if it fits within max_bytes; else return a digest summary."""
    try:
        copied = copy.deepcopy(val)
        raw = canonical_json_bytes(copied)
        if len(raw) <= max(64, int(max_bytes)):
            return copied
        return {
            "_truncated_artifact": True,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    except Exception:
        return {"_unserializable_artifact": True, "type": type(val).__name__}


class _LockLeaseKeeper:
    """Background WorkLock lease keeper ensuring zero TTL expiry and LEAKS=0 shutdown."""

    def __init__(self, lock: WorkLock, *, run_tag: str) -> None:
        self.lock = lock
        self.run_tag = str(run_tag)
        self.lease_lost = threading.Event()
        self.lost_reason: str = ""
        self._stop = threading.Event()
        self._interval_s = min(max(0.05, float(lock.ttl_sec) * 0.35), 10.0)
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        t = threading.Thread(
            target=self._run_loop,
            name=f"kahn-lock-{self.run_tag[:24]}",
            daemon=True,
        )
        self._thread = t
        t.start()

    def _run_loop(self) -> None:
        while not self._stop.wait(self._interval_s):
            try:
                res = self.lock.renew()
                if not res.ok:
                    self.lost_reason = res.reason or "lease_lost"
                    self.lease_lost.set()
                    return
            except Exception as exc:
                self.lost_reason = f"heartbeat_exc:{type(exc).__name__}"
                self.lease_lost.set()
                return

    def stop_and_join(self, *, timeout_s: float = 5.0) -> bool:
        self._stop.set()
        if self._thread is None:
            return True
        self._thread.join(timeout=max(0.5, float(timeout_s)))
        if self._thread.is_alive():
            return False
        self._thread = None
        return True


def _safe_trace_path(audit_base_dir: Path, run_tag: str) -> Path:
    """Sanitize run_tag into a portable, traversal-safe trace JSONL path inside audit_base_dir."""
    base = Path(audit_base_dir).resolve()
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(run_tag or "run")).strip(". ")[:96]
    if not cleaned or cleaned.split(".", 1)[0].upper() in WIN_RESERVED_STEMS or cleaned.upper() in WIN_RESERVED_STEMS:
        cleaned = f"run_{cleaned or 'tag'}"
    cleaned = cleaned[:96].strip(". ") or "run"
    cand = (base / f"{cleaned}_trace.sanitized.jsonl").resolve()
    if not cand.is_relative_to(base):
        raise ValueError(f"Unsafe trace path escapes audit_base_dir: {run_tag!r}")
    return cand


def _safe_elapsed_s(val: Any) -> float:
    if val is None or isinstance(val, bool):
        return 0.0
    try:
        f = float(val)
        return f if (math.isfinite(f) and f >= 0.0) else 0.0
    except (ValueError, TypeError):
        return 0.0


def _check_abort_fail_closed(abort_check_fn: Callable[[], str | None] | None) -> str | None:
    if abort_check_fn is None:
        return None
    try:
        res = abort_check_fn()
        return str(res) if res else None
    except Exception as exc:
        return f"abort_check_error:{type(exc).__name__}" 


def _settle_inflight_futures(
    futures: list[Future[Any]],
    *,
    lease_keeper: _LockLeaseKeeper | None,
    cap_s: float,
) -> None:
    """Wait boundedly for inflight futures to finish before releasing WorkLock."""
    alive = [f for f in futures if not f.done()]
    if not alive:
        return
    settle_deadline = time.monotonic() + max(0.1, float(cap_s))
    while alive and time.monotonic() < settle_deadline:
        if lease_keeper is not None and lease_keeper.lease_lost.is_set():
            break
        step = min(0.2, max(0.01, settle_deadline - time.monotonic()))
        _, not_done = wait(alive, timeout=step, return_when=FIRST_COMPLETED)
        alive = list(not_done)


def _defer_release_until_settled(lock: WorkLock, futures: list[Future[Any]]) -> None:
    """Keep WorkLock held while unsettled threads run; release the instant all finish."""
    unsettled = [f for f in futures if not f.done()]
    if not unsettled:
        try:
            lock.release()
        except Exception:
            pass
        return

    def _watcher() -> None:
        try:
            wait(unsettled, timeout=max(1.0, float(lock.ttl_sec)))
        except Exception:
            pass
        if all(f.done() for f in unsettled):
            try:
                lock.release()
            except Exception:
                pass

    threading.Thread(target=_watcher, name="kahn-lock-defer-rel", daemon=True).start()


def _exec_with_retry(
    worker_fn: Callable[..., dict[str, Any]],
    task_idx: int,
    wid: str,
    task_obj: dict[str, Any],
    *,
    retry_policy: RetryPolicy,
    cancel_event: threading.Event,
    abort_check_fn: Callable[[], str | None] | None,
    deadline: float | None,
    lease_keeper: _LockLeaseKeeper | None,
    run_tag: str,
    event_hook: Callable[[dict[str, Any]], None] | None,
    upstream_ctx: UpstreamContext | None = None,
    pass_upstream_context: bool = False,
) -> tuple[dict[str, Any], int, float, float]:
    """Execute worker_fn with bounded jittered retries, returning (res, attempts, start_mono, end_mono)."""
    rng = random.Random(f"{run_tag}:{wid}")
    attempt = 0
    start_mono = time.monotonic()
    last_res: dict[str, Any] | None = None

    def _pre_attempt_abort_reason() -> tuple[str | None, bool]:
        if cancel_event.is_set():
            return "cancelled_before_attempt", False
        if lease_keeper is not None and lease_keeper.lease_lost.is_set():
            return f"kahn_worklock_lost:{lease_keeper.lost_reason or 'lease_lost'}", True
        if deadline is not None and time.monotonic() >= deadline:
            return "kahn_batch_timeout_before_attempt", True
        ext_r = _check_abort_fail_closed(abort_check_fn)
        if ext_r:
            return f"kahn_pacer_abort:{ext_r[:80]}", True
        return None, False

    while True:
        abort_r, is_hard_abort = _pre_attempt_abort_reason()
        if abort_r is not None:
            end_mono = time.monotonic()
            if last_res is not None:
                last_res["_kahn_retry_abort"] = abort_r
                return last_res, max(1, attempt), start_mono, end_mono
            out_skip: dict[str, Any] = {
                "id": wid,
                "ok": False,
                "skipped": True,
                "error": abort_r,
                "elapsed_s": 0.0,
            }
            if is_hard_abort:
                out_skip["_kahn_retry_abort"] = abort_r
            return out_skip, 0, start_mono, end_mono

        attempt += 1
        t0 = time.monotonic()
        try:
            if pass_upstream_context and upstream_ctx is not None:
                raw_res = worker_fn(task_idx, task_obj, upstream_ctx)
            else:
                raw_res = worker_fn(task_idx, task_obj)
            res = dict(raw_res) if isinstance(raw_res, dict) else {"id": wid, "ok": False, "error": "invalid_worker_result"}
        except Exception as exc:
            res = {
                "id": wid,
                "ok": False,
                "schema_ok": False,
                "error": f"worker_exception:{type(exc).__name__}:{exc}",
                "elapsed_s": round(time.monotonic() - t0, 3),
            }
        res["id"] = wid
        res.setdefault("elapsed_s", round(time.monotonic() - t0, 3))
        last_res = res
        if res.get("ok") or res.get("skipped"):
            return res, attempt, start_mono, time.monotonic()

        f_cls = classify_fault(str(res.get("error") or ""))
        if not retry_policy.should_retry(f_cls, attempt - 1):
            return res, attempt, start_mono, time.monotonic()

        # Unconditionally check abort/lease/deadline before scheduling retry (even when delay_s == 0)
        pre_r, _ = _pre_attempt_abort_reason()
        if pre_r is not None:
            res["_kahn_retry_abort"] = pre_r
            return res, attempt, start_mono, time.monotonic()

        delay_s = retry_policy.delay_for_attempt(attempt - 1, rng_val=rng.random())
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0.0 or delay_s >= rem:
                res["_kahn_retry_abort"] = "kahn_batch_timeout_during_retry"
                return res, attempt, start_mono, time.monotonic()

        _emit_event(
            event_hook,
            "node_retry_scheduled",
            {
                "run_tag": run_tag,
                "node_id": wid,
                "attempt": attempt,
                "fault_class": f_cls.value,
                "delay_s": round(delay_s, 3),
            },
        )
        if delay_s > 0.0:
            sleep_end = time.monotonic() + delay_s
            while time.monotonic() < sleep_end:
                if cancel_event.is_set():
                    res["_kahn_retry_abort"] = "cancelled_during_retry_backoff"
                    return res, attempt, start_mono, time.monotonic()
                if lease_keeper is not None and lease_keeper.lease_lost.is_set():
                    res["_kahn_retry_abort"] = f"kahn_worklock_lost:{lease_keeper.lost_reason or 'lease_lost'}"
                    return res, attempt, start_mono, time.monotonic()
                if deadline is not None and time.monotonic() >= deadline:
                    res["_kahn_retry_abort"] = "kahn_batch_timeout_during_retry"
                    return res, attempt, start_mono, time.monotonic()
                ext_r = _check_abort_fail_closed(abort_check_fn)
                if ext_r:
                    res["_kahn_retry_abort"] = f"kahn_pacer_abort:{ext_r[:80]}"
                    return res, attempt, start_mono, time.monotonic()
                step = min(0.2, max(0.005, sleep_end - time.monotonic()))
                cancel_event.wait(step)


def _compute_dag_timings_summary(
    plan: ExecutionPlan,
    timings: dict[str, NodeTiming],
    wall_s: float,
    max_workers: int,
) -> tuple[float, list[str], float]:
    """Compute real DAG critical_path_s, critical_path_nodes, and parallelism_efficiency."""
    if not timings:
        return 0.0, [], 0.0
    preds: dict[str, list[str]] = {n: [] for n in plan.nodes}
    for u, v in plan.edges:
        preds[v].append(u)

    dp: dict[str, float] = {}
    parent: dict[str, str | None] = {}
    for w in plan.waves:
        for v in w:
            dur = max(0.0, float(timings[v].duration_s)) if v in timings else 0.0
            valid_preds = [u for u in preds[v] if u in dp]
            if not valid_preds:
                dp[v] = dur
                parent[v] = None
            else:
                best_u = min(valid_preds, key=lambda u: (-dp[u], u))
                dp[v] = dur + dp[best_u]
                parent[v] = best_u

    executed_dp = [n for n in dp.keys() if n in timings]
    if not executed_dp:
        return 0.0, [], 0.0
    end_node = min(executed_dp, key=lambda n: (-dp[n], n))
    cp_nodes: list[str] = []
    cur: str | None = end_node
    while cur is not None:
        if cur in timings:
            cp_nodes.append(cur)
        cur = parent[cur]
    cp_nodes.reverse()
    cp_s = round(dp[end_node], 4)

    total_work = sum(max(0.0, float(t.duration_s)) for t in timings.values())
    eff = 0.0
    denom_workers = max(1, min(int(max_workers), len(timings)))
    if wall_s > 0.0:
        eff = round(min(1.0, (total_work / wall_s) / denom_workers), 4)
    return cp_s, cp_nodes, eff


def run_kahn_batch(
    tasks: list[dict[str, Any]],
    worker_fn: Callable[[int, dict[str, Any]], dict[str, Any]],
    *,
    run_tag: str,
    max_workers: int,
    audit_base_dir: Path,
    kill_file: Path = DEFAULT_KILL_FILE,
    breaker_threshold: int = 3,
    active_budget_s: float = 90.0,
    inter_submit_stagger_s: float = 0.0,
    abort_check_fn: Callable[[], str | None] | None = None,
    batch_timeout_s: float | None = None,
    enforce_active_budget: bool = False,
    retry_policy: RetryPolicy | None = None,
    quorum_policy: QuorumPolicy = QuorumPolicy.ALL,
    quorum_target: int | None = None,
    pacer_abort_threshold: int = 2,
    latch_on_auth_fault: bool = True,
    use_work_lock: bool = False,
    lock_file: Path = DEFAULT_LOCK_FILE,
    event_hook: Callable[[dict[str, Any]], None] | None = None,
    checkpoint_path: Path | None = None,
    generation: int = 1,
    wave_index: int = 0,
    _report_out: dict[str, Any] | None = None,
    # v3.0.0 opt-in additions (all defaulted for 100% v2.3.0 caller compatibility)
    aimd_config: AIMDConfig | None = None,
    checkpoint_salt: str = "",
    checkpoint_fsync: bool = True,
    requeue_on_queue_timeout: int = 1,
    work_lock_ttl_sec: float = 240.0,
    _external_lock_keeper: _LockLeaseKeeper | None = None,
    _shared_breaker_state: dict[str, int] | None = None,
    _allow_legacy_checkpoint: bool = False,
    _out_unsettled_futures: list[Any] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Execute a bounded batch under Kahn v3 control-plane ordering with AIMD & crash-safe WAL.

    Returns (confluent_sorted_results, breaker_tripped).
    """
    t_run_start = time.monotonic()
    validated_timeout = _validate_positive_finite(batch_timeout_s, "batch_timeout_s")
    stagger_s = float(inter_submit_stagger_s or 0.0)
    if not math.isfinite(stagger_s) or stagger_s < 0.0:
        raise ValueError("inter_submit_stagger_s must be finite and >= 0")
    ks = inspect_kill_switch(kill_file, requested_mode="kahn")
    if ks.active and ks.blocks_request:
        if _report_out is not None:
            _report_out.update({
                "breaker_tripped": True,
                "kill_latched": True,
                "abort_reason": f"kahn_kill_latched:{ks.reason or 'active'}",
                "quorum_reached": False,
            })
        raise RuntimeError(f"kahn_kill latched at {kill_file}; clear manually before re-enabling")

    if not tasks:
        if _report_out is not None:
            _report_out.update(
                {
                    "breaker_tripped": False,
                    "kill_latched": False,
                    "abort_reason": "",
                    "p0_sha256": compute_results_p0_sha256([]),
                    "audit_bundle_dir": None,
                    "trace_path": None,
                    "resumed_count": 0,
                    "quorum_reached": True,
                    "metrics": {},
                    "timings": {},
                }
            )
        return [], False

    eff_workers = max(1, int(max_workers))
    eff_retry = retry_policy if retry_policy is not None else RetryPolicy(max_retries=0)
    eff_pacer_thresh = max(1, int(pacer_abort_threshold))
    eff_breaker_thresh = max(1, int(breaker_threshold))
    eff_requeue_cap = max(0, int(requeue_on_queue_timeout))
    eff_quorum = len(tasks) if quorum_target is None else max(1, min(len(tasks), int(quorum_target)))
    q_policy = quorum_policy if isinstance(quorum_policy, QuorumPolicy) else QuorumPolicy(str(quorum_policy))

    if aimd_config is not None:
        eff_aimd_cfg = aimd_config
    else:
        eff_aimd_cfg = AIMDConfig(
            min_limit=1,
            max_limit=eff_workers,
            initial_limit=eff_workers,
            cooldown_backpressure_s=0.25,
            cooldown_queue_timeout_s=0.05,
            queue_timeout_abort_threshold=max(4, eff_workers * 2),
        )
    aimd = AdaptiveConcurrencyController(eff_aimd_cfg)

    own_work_lock: WorkLock | None = None
    own_keeper: _LockLeaseKeeper | None = None
    active_keeper: _LockLeaseKeeper | None = _external_lock_keeper

    all_settled = True
    try:
        if use_work_lock and _external_lock_keeper is None:
            own_work_lock = WorkLock(lock_file=lock_file, ttl_sec=work_lock_ttl_sec, run_id=run_tag)
            if not own_work_lock.acquire(run_tag):
                raise RuntimeError(f"WorkLock already held by another live process: {lock_file}")
            own_keeper = _LockLeaseKeeper(own_work_lock, run_tag=run_tag)
            own_keeper.start()
            active_keeper = own_keeper

        contract = SessionContract(
            session_id=run_tag,
            generation=max(0, int(generation)),
            ttl_s=max(float(active_budget_s), 60.0),
            capacity_authority=eff_workers,
            traffic_class=TrafficClass.PROD,
            allow_mutations=False,
        )
        channel = BoundedChannel(contract)
        barrier = QuorumWaveBarrier(
            wave_id=run_tag,
            generation=contract.generation,
            quorum=eff_quorum,
            active_budget_s=max(0.05, float(active_budget_s)),
            quorum_policy=q_policy,
        )
        dup_guard = DupGuard()
        trace_path = _safe_trace_path(Path(audit_base_dir), run_tag)
        tracer = TraceWriter(trace_path)

        # Assign collision-free unique deterministic node IDs
        planned: list[tuple[int, str, dict[str, Any]]] = []
        allocated_ids: set[str] = set()
        seen_ids: dict[str, int] = {}
        for idx, t in enumerate(tasks, 1):
            base_id = _task_id(idx, t)
            cnt = seen_ids.get(base_id, 0) + 1
            seen_ids[base_id] = cnt
            wid = base_id if cnt == 1 else f"{base_id}__dup{cnt}"
            while wid in allocated_ids:
                cnt += 1
                seen_ids[base_id] = cnt
                wid = f"{base_id}__dup{cnt}"
            allocated_ids.add(wid)
            planned.append((idx, wid, t))

        cp_store = CheckpointStore(
            checkpoint_path,
            fsync=checkpoint_fsync,
            allow_legacy_v2=_allow_legacy_checkpoint,
        )
        cp_report: CheckpointLoadReport = cp_store.load_and_heal(
            planned,
            contract_salt=checkpoint_salt,
        )
        resumed_map = cp_report.valid
        fp_by_id: dict[str, str] = {
            wid: cp_store.task_fingerprint(t_obj, contract_salt=checkpoint_salt)
            for _, wid, t_obj in planned
        }
        deps_by_id: dict[str, tuple[str, ...]] = {}
        for _, wid, t_obj in planned:
            raw_deps = t_obj.get("depends_on")
            if isinstance(raw_deps, (list, tuple)):
                deps_by_id[wid] = tuple(str(d) for d in raw_deps if d not in (None, "") and not isinstance(d, bool))
            else:
                deps_by_id[wid] = ()
    except BaseException:
        if own_keeper is not None:
            try:
                own_keeper.stop_and_join()
            except Exception:
                pass
        if own_work_lock is not None:
            try:
                own_work_lock.release()
            except Exception:
                pass
        raise

    b_state = _shared_breaker_state if _shared_breaker_state is not None else {}
    consec_fails = int(b_state.get("consec_fails", 0))
    consec_non_auth_fails = int(b_state.get("consec_non_auth_fails", 0))
    consec_fatal_fails = int(b_state.get("consec_fatal_fails", 0))
    consec_auth_fails = int(b_state.get("consec_auth_fails", 0))
    consec_pacer = int(b_state.get("consec_pacer", 0))
    breaker_tripped = False
    kill_latched = False
    aborted = False
    breaker_reason = ""
    resumed_count = 0
    retries_total = 0
    requeues_total = 0
    tick_seq = 0
    cancel_event = threading.Event()
    deadline = (time.monotonic() + validated_timeout) if validated_timeout is not None else None
    timings: dict[str, NodeTiming] = {}
    requeue_counts: dict[str, int] = {}

    def _record_node(
        wid: str,
        res: dict[str, Any],
        *,
        attempt: int,
        skipped: bool,
        deps_count: int,
        start_mono: float | None = None,
        end_mono: float | None = None,
    ) -> FaultClass:
        nonlocal tick_seq
        tick_seq += 1
        err_s = str(res.get("error") or "")
        f_cls = FaultClass.NONE if (res.get("ok") or skipped) else classify_fault(err_s)
        out_res = dict(res)
        out_res["id"] = wid
        out_res["fault_class"] = f_cls.value
        out_res["skipped"] = bool(skipped)
        env = TickEnvelope(
            session_id=run_tag,
            wave_id=run_tag,
            node_id=wid,
            generation=contract.generation,
            dispatch_nonce=f"{run_tag}:{wid}:t{tick_seq}",
            mono_ts=time.monotonic(),
            payload=out_res,
            traffic_class=TrafficClass.PROD,
            synthetic_fault=False,
            is_mutating=False,
        )
        dup_guard.check_and_record(env, current_generation=contract.generation)
        barrier.record_result(env)
        now_m = time.monotonic()
        st_m = now_m if start_mono is None else start_mono
        en_m = now_m if end_mono is None else end_mono
        dur_s = max(0.0, en_m - st_m) if start_mono is not None else _safe_elapsed_s(out_res.get("elapsed_s"))
        timings[wid] = NodeTiming(
            node_id=wid,
            enqueue_mono=t_run_start,
            start_mono=st_m,
            end_mono=en_m,
            duration_s=dur_s,
            attempts=attempt,
            fault_class=f_cls,
        )
        tracer.write_record(
            {
                "tick_id": tick_seq,
                "wave_id": run_tag,
                "wave_index": int(wave_index),
                "node_id": wid,
                "generation": contract.generation,
                "status": "skipped" if skipped else ("ok" if out_res.get("ok") else "error"),
                "latency_ms": round(dur_s * 1000.0, 2),
                "error_code": err_s[:80],
                "fault_class": f_cls.value,
                "attempt": attempt,
                "skipped": bool(skipped),
                "dag_deps_count": deps_count,
                "payload_sha256": str(out_res.get("sha256") or ""),
                "payload_len": _safe_int(out_res.get("chars")),
                "traffic_class": TrafficClass.PROD.value,
            }
        )
        _emit_event(
            event_hook,
            "node_done",
            {
                "run_tag": run_tag,
                "node_id": wid,
                "ok": bool(out_res.get("ok")),
                "skipped": bool(skipped),
                "fault_class": f_cls.value,
                "attempt": attempt,
            },
        )
        return f_cls

    _emit_event(
        event_hook,
        "batch_start",
        {
            "run_tag": run_tag,
            "total": len(planned),
            "max_workers": eff_workers,
            "quorum_policy": q_policy.value,
            "wave_index": int(wave_index),
        },
    )

    pool = ThreadPoolExecutor(max_workers=eff_workers)
    pending: dict[Future[tuple[dict[str, Any], int, float, float]], tuple[int, str, dict[str, Any]]] = {}
    aborted_inflight: list[Future[Any]] = []
    submitted_any = False
    next_submit_at = 0.0
    to_run: deque[tuple[int, str, dict[str, Any]]] = deque()

    try:
        for task_idx, wid, task_obj in planned:
            if wid in resumed_map:
                cached = dict(resumed_map[wid])
                cached["id"] = wid
                cached["resumed"] = True
                cached["skipped"] = False
                resumed_count += 1
                _record_node(wid, cached, attempt=0, skipped=False, deps_count=len(deps_by_id[wid]))
            else:
                to_run.append((task_idx, wid, task_obj))

        while to_run or pending:
            now = time.monotonic()

            # Check WorkLock lease loss immediately
            if active_keeper is not None and active_keeper.lease_lost.is_set() and not aborted:
                breaker_tripped = True
                aborted = True
                breaker_reason = f"kahn_worklock_lost:{active_keeper.lost_reason or 'lease_lost'}"
                cancel_event.set()
                break

            # Pre-dispatch & in-flight external abort / deadline / active budget checks
            if not aborted:
                ext_abort = _check_abort_fail_closed(abort_check_fn)
                if ext_abort:
                    breaker_tripped = True
                    aborted = True
                    breaker_reason = f"kahn_pacer_abort:{ext_abort[:80]}"
                    cancel_event.set()
                    break
                if deadline is not None and now >= deadline:
                    breaker_tripped = True
                    aborted = True
                    breaker_reason = f"kahn_batch_timeout:{validated_timeout}s"
                    cancel_event.set()
                    break
                if enforce_active_budget and barrier.is_active_budget_exceeded():
                    breaker_tripped = True
                    aborted = True
                    breaker_reason = f"kahn_active_budget_exceeded:{active_budget_s}s"
                    cancel_event.set()
                    break

            # Non-blocking dispatch gated by AIMD effective_limit + cooldown + inter_submit_stagger_s
            while to_run and not aborted:
                allowed, aimd_wait = aimd.can_dispatch(len(pending))
                if not allowed:
                    break
                now = time.monotonic()
                if submitted_any and stagger_s > 0.0 and now < next_submit_at:
                    break
                if deadline is not None and now >= deadline:
                    breaker_tripped = True
                    aborted = True
                    breaker_reason = f"kahn_batch_timeout:{validated_timeout}s"
                    cancel_event.set()
                    break

                task_idx, wid, task_obj = to_run[0]
                disp_env = TickEnvelope(
                    session_id=run_tag,
                    wave_id=run_tag,
                    node_id=wid,
                    generation=contract.generation,
                    dispatch_nonce=f"submit:{run_tag}:{wid}:r{requeue_counts.get(wid, 0)}",
                    mono_ts=now,
                    payload={},
                    traffic_class=TrafficClass.PROD,
                    synthetic_fault=False,
                    is_mutating=False,
                )
                if not channel.try_put(disp_env):
                    break
                to_run.popleft()
                submitted_any = True
                if stagger_s > 0.0:
                    next_submit_at = now + stagger_s
                fut = pool.submit(
                    _exec_with_retry,
                    worker_fn,
                    task_idx,
                    wid,
                    task_obj,
                    retry_policy=eff_retry,
                    cancel_event=cancel_event,
                    abort_check_fn=abort_check_fn,
                    deadline=deadline,
                    lease_keeper=active_keeper,
                    run_tag=run_tag,
                    event_hook=event_hook,
                )
                pending[fut] = (task_idx, wid, task_obj)

            if aborted:
                break

            # Compute bounded poll interval so stagger/cooldown NEVER stalls heartbeats or fast breaker
            wait_s = 0.25
            now = time.monotonic()
            if deadline is not None:
                wait_s = min(wait_s, max(0.01, deadline - now))
            if to_run:
                _, aimd_wait = aimd.can_dispatch(len(pending))
                if aimd_wait > 0.0:
                    wait_s = min(wait_s, max(0.01, aimd_wait))
                if submitted_any and stagger_s > 0.0 and now < next_submit_at:
                    wait_s = min(wait_s, max(0.01, next_submit_at - now))

            if pending:
                done, _ = wait(pending.keys(), timeout=wait_s, return_when=FIRST_COMPLETED)
            else:
                # Waiting for AIMD cooldown or inter_submit_stagger_s with 0 inflight
                cancel_event.wait(wait_s)
                done = set()

            if active_keeper is not None and active_keeper.lease_lost.is_set():
                breaker_tripped = True
                aborted = True
                breaker_reason = f"kahn_worklock_lost:{active_keeper.lost_reason or 'lease_lost'}"
                cancel_event.set()
                break

            if not breaker_tripped:
                ext_abort_now = _check_abort_fail_closed(abort_check_fn)
                if ext_abort_now:
                    breaker_tripped = True
                    aborted = True
                    breaker_reason = f"kahn_pacer_abort:{ext_abort_now[:80]}"
                    cancel_event.set()
            if not breaker_tripped and deadline is not None and time.monotonic() >= deadline:
                breaker_tripped = True
                aborted = True
                breaker_reason = f"kahn_batch_timeout:{validated_timeout}s"
                cancel_event.set()
            if not breaker_tripped and enforce_active_budget and barrier.is_active_budget_exceeded():
                breaker_tripped = True
                aborted = True
                breaker_reason = f"kahn_active_budget_exceeded:{active_budget_s}s"
                cancel_event.set()
            if not breaker_tripped and active_keeper is not None and active_keeper.lease_lost.is_set():
                breaker_tripped = True
                aborted = True
                breaker_reason = f"kahn_worklock_lost:{active_keeper.lost_reason or 'lease_lost'}"
                cancel_event.set()

            for fut in sorted(done, key=lambda f: pending[f][1]):
                task_idx, wid, task_obj = pending.pop(fut)
                channel.get()
                try:
                    res, attempts, st_m, en_m = fut.result()
                except Exception as exc:
                    res = {
                        "id": wid,
                        "ok": False,
                        "schema_ok": False,
                        "error": f"future_exception:{type(exc).__name__}:{exc}",
                        "elapsed_s": 0.0,
                    }
                    attempts = 1
                    st_m = en_m = time.monotonic()

                if attempts > 1:
                    retries_total += attempts - 1

                err_txt = str(res.get("error") or "")
                retry_abort = str(res.get("_kahn_retry_abort") or "")
                pre_fcls = FaultClass.NONE if res.get("ok") else classify_fault(err_txt)

                # PACER_QUEUE_TIMEOUT: AIMD slowdown + bounded requeue BEFORE polluting barrier
                if (not res.get("ok")) and (not retry_abort) and pre_fcls == FaultClass.PACER_QUEUE_TIMEOUT:
                    dec = aimd.on_fault(wid, FaultClass.PACER_QUEUE_TIMEOUT)
                    _emit_event(
                        event_hook,
                        "aimd_update",
                        {
                            "run_tag": run_tag,
                            "node_id": wid,
                            "fault_class": pre_fcls.value,
                            "effective_limit": dec.effective_limit,
                            "reason": dec.reason,
                        },
                    )
                    if dec.trip_non_latching_abort and not breaker_tripped:
                        breaker_tripped = True
                        aborted = True
                        breaker_reason = dec.reason
                        cancel_event.set()
                        _emit_event(
                            event_hook,
                            "breaker_tripped",
                            {"run_tag": run_tag, "reason": breaker_reason, "kill_latched": False},
                        )
                    elif (not aborted) and requeue_counts.get(wid, 0) < eff_requeue_cap:
                        requeue_counts[wid] = requeue_counts.get(wid, 0) + 1
                        requeues_total += 1
                        to_run.append((task_idx, wid, task_obj))
                        _emit_event(
                            event_hook,
                            "node_requeued",
                            {
                                "run_tag": run_tag,
                                "node_id": wid,
                                "requeue_num": requeue_counts[wid],
                                "fault_class": pre_fcls.value,
                            },
                        )
                        continue

                f_cls = _record_node(
                    wid,
                    res,
                    attempt=attempts,
                    skipped=bool(res.get("skipped", False)),
                    deps_count=len(deps_by_id[wid]),
                    start_mono=st_m,
                    end_mono=en_m,
                )

                lease_is_lost = active_keeper is not None and active_keeper.lease_lost.is_set()
                if lease_is_lost and not breaker_tripped:
                    breaker_tripped = True
                    aborted = True
                    breaker_reason = breaker_reason or "kahn_work_lock_lease_lost"
                    cancel_event.set()
                    _emit_event(
                        event_hook,
                        "breaker_tripped",
                        {"run_tag": run_tag, "reason": breaker_reason, "kill_latched": False},
                    )
                if res.get("ok") and not res.get("skipped"):
                    aimd.on_success(wid)
                    if not lease_is_lost:
                        cp_ok, cp_err = cp_store.append(
                            wid,
                            {**res, "id": wid},
                            input_sha256=fp_by_id[wid],
                            deps=deps_by_id[wid],
                        )
                        if not cp_ok:
                            _emit_event(
                                event_hook,
                                "checkpoint_append_error",
                                {"run_tag": run_tag, "node_id": wid, "error": cp_err},
                            )
                    consec_fails = 0
                    consec_non_auth_fails = 0
                    consec_fatal_fails = 0
                    consec_auth_fails = 0
                    consec_pacer = 0
                elif res.get("skipped"):
                    if retry_abort and not breaker_tripped:
                        breaker_tripped = True
                        aborted = True
                        breaker_reason = retry_abort
                        cancel_event.set()
                        _emit_event(
                            event_hook,
                            "breaker_tripped",
                            {"run_tag": run_tag, "reason": breaker_reason, "kill_latched": False},
                        )
                elif not breaker_tripped:
                    if retry_abort:
                        breaker_tripped = True
                        aborted = True
                        breaker_reason = retry_abort
                        cancel_event.set()
                        _emit_event(
                            event_hook,
                            "breaker_tripped",
                            {"run_tag": run_tag, "reason": breaker_reason, "kill_latched": False},
                        )
                    elif f_cls == FaultClass.PACER_QUEUE_TIMEOUT:
                        # Exhausted requeues on queue timeout: never latch .kahn_kill and never kill healthy siblings
                        pass
                    elif f_cls == FaultClass.PACER_BACKPRESSURE:
                        aimd.on_fault(wid, f_cls)
                        consec_fails = 0
                        consec_non_auth_fails = 0
                        consec_fatal_fails = 0
                        consec_auth_fails = 0
                        consec_pacer += 1
                        if consec_pacer >= eff_pacer_thresh:
                            breaker_tripped = True
                            aborted = True
                            breaker_reason = f"kahn_pacer_abort:{consec_pacer}_consec:{err_txt[:80]}"
                            cancel_event.set()
                            _emit_event(
                                event_hook,
                                "breaker_tripped",
                                {"run_tag": run_tag, "reason": breaker_reason, "kill_latched": False},
                            )
                    else:
                        consec_pacer = 0
                        if f_cls == FaultClass.TRANSIENT:
                            aimd.on_fault(wid, f_cls)
                            consec_fatal_fails = 0
                            consec_auth_fails = 0
                        elif f_cls == FaultClass.FATAL:
                            consec_fatal_fails += 1
                            consec_auth_fails = 0
                        elif f_cls == FaultClass.AUTH_CONFIG:
                            consec_auth_fails += 1
                            consec_fatal_fails = 0
                        consec_fails += 1
                        if f_cls != FaultClass.AUTH_CONFIG:
                            consec_non_auth_fails += 1
                        if consec_fails >= eff_breaker_thresh:
                            breaker_tripped = True
                            aborted = True
                            breaker_reason = f"kahn_breaker:{consec_fails}_consec_fails:{err_txt[:80]}"
                            cancel_event.set()
                            # Latch global .kahn_kill on eff_breaker_thresh consecutive non-auth faults (U3.5 contract),
                            # or consecutive AUTH_CONFIG faults when latch_on_auth_fault=True (blocks mixed AUTH+1 non-auth).
                            # PACER_QUEUE_TIMEOUT (incl. kahn_queue_timeout) and PACER_BACKPRESSURE never reach this branch.
                            should_latch = bool(
                                consec_non_auth_fails >= eff_breaker_thresh
                                or (latch_on_auth_fault and consec_auth_fails >= eff_breaker_thresh)
                            ) and not _is_local_non_gemini_fault(err_txt)
                            if should_latch:
                                latch_kill_switch(
                                    breaker_reason,
                                    task_id=wid,
                                    kill_file=kill_file,
                                    fault_class=f_cls.value,
                                )
                                kill_latched = True
                            _emit_event(
                                event_hook,
                                "breaker_tripped",
                                {
                                    "run_tag": run_tag,
                                    "reason": breaker_reason,
                                    "kill_latched": kill_latched,
                                    "fault_class": f_cls.value,
                                },
                            )

                if not breaker_tripped and barrier.is_quorum_impossible(len(planned)):
                    breaker_tripped = True
                    aborted = True
                    breaker_reason = f"kahn_quorum_impossible:{q_policy.value}"
                    cancel_event.set()

        if aborted:
            cancel_event.set()
            for fut, (task_idx, wid, task_obj) in sorted(pending.items(), key=lambda kv: kv[1][1]):
                channel.get()
                cancelled = fut.cancel()
                if not cancelled and fut.done():
                    try:
                        res, attempts, st_m, en_m = fut.result()
                        if attempts > 1:
                            retries_total += attempts - 1
                        _record_node(
                            wid,
                            res,
                            attempt=attempts,
                            skipped=bool(res.get("skipped", False)),
                            deps_count=len(deps_by_id[wid]),
                            start_mono=st_m,
                            end_mono=en_m,
                        )
                        if (
                            res.get("ok")
                            and not res.get("skipped")
                            and not (active_keeper is not None and active_keeper.lease_lost.is_set())
                        ):
                            cp_store.append(
                                wid,
                                {**res, "id": wid},
                                input_sha256=fp_by_id[wid],
                                deps=deps_by_id[wid],
                            )
                        continue
                    except Exception as exc:
                        _record_node(
                            wid,
                            {
                                "id": wid,
                                "ok": False,
                                "schema_ok": False,
                                "error": f"future_exception:{type(exc).__name__}:{exc}",
                                "elapsed_s": 0.0,
                            },
                            attempt=1,
                            skipped=False,
                            deps_count=len(deps_by_id[wid]),
                        )
                        continue
                if not cancelled and not fut.done():
                    aborted_inflight.append(fut)
                _record_node(
                    wid,
                    {
                        "id": wid,
                        "ok": False,
                        "schema_ok": False,
                        "skipped": True,
                        "error": f"aborted:{breaker_reason}",
                        "elapsed_s": 0.0,
                    },
                    attempt=0,
                    skipped=True,
                    deps_count=len(deps_by_id[wid]),
                )
            for task_idx, wid, task_obj in sorted(to_run, key=lambda item: item[1]):
                _record_node(
                    wid,
                    {
                        "id": wid,
                        "ok": False,
                        "schema_ok": False,
                        "skipped": True,
                        "error": f"aborted:{breaker_reason}",
                        "elapsed_s": 0.0,
                    },
                    attempt=0,
                    skipped=True,
                    deps_count=len(deps_by_id[wid]),
                )
    except Exception as exc:
        cancel_event.set()
        for fut in list(pending.keys()):
            if not fut.cancel() and not fut.done():
                aborted_inflight.append(fut)
        breaker_tripped = True
        breaker_reason = f"kahn_unhandled:{type(exc).__name__}"
        latch_kill_switch(breaker_reason, task_id=run_tag, kill_file=kill_file, fault_class=FaultClass.FATAL.value)
        kill_latched = True
        raise
    except BaseException:
        cancel_event.set()
        for fut in list(pending.keys()):
            if not fut.cancel() and not fut.done():
                aborted_inflight.append(fut)
        raise
    finally:
        # Isolated cleanup blocks so a failure in one never leaks pool or WorkLock
        try:
            channel.close()
        except Exception:
            pass
        try:
            if aborted_inflight or active_keeper is not None:
                settle_cap = min(
                    5.0,
                    max(0.2, float(active_keeper.lock.ttl_sec) * 0.5) if active_keeper is not None else 2.0,
                )
                if validated_timeout is not None:
                    settle_cap = min(settle_cap, validated_timeout)
                _settle_inflight_futures(aborted_inflight, lease_keeper=active_keeper, cap_s=settle_cap)
                all_settled = all(f.done() for f in aborted_inflight)
                if _out_unsettled_futures is not None and not all_settled:
                    _out_unsettled_futures.extend(f for f in aborted_inflight if not f.done())
                pool.shutdown(wait=all_settled, cancel_futures=True)
            else:
                pool.shutdown(wait=not aborted, cancel_futures=aborted)
        except Exception:
            all_settled = False
        keeper_stopped = True
        if own_keeper is not None:
            try:
                keeper_stopped = bool(own_keeper.stop_and_join())
            except Exception:
                keeper_stopped = False
        if own_work_lock is not None and keeper_stopped:
            if all_settled:
                try:
                    own_work_lock.release()
                except Exception:
                    pass
            else:
                _defer_release_until_settled(own_work_lock, aborted_inflight)

    if active_keeper is not None and active_keeper.lease_lost.is_set() and not breaker_tripped:
        breaker_tripped = True
        aborted = True
        breaker_reason = breaker_reason or "kahn_work_lock_lease_lost"
        cancel_event.set()
        _emit_event(
            event_hook,
            "breaker_tripped",
            {"run_tag": run_tag, "reason": breaker_reason, "kill_latched": False},
        )

    if _shared_breaker_state is not None:
        _shared_breaker_state["consec_fails"] = consec_fails
        _shared_breaker_state["consec_non_auth_fails"] = consec_non_auth_fails
        _shared_breaker_state["consec_fatal_fails"] = consec_fatal_fails
        _shared_breaker_state["consec_auth_fails"] = consec_auth_fails
        _shared_breaker_state["consec_pacer"] = consec_pacer

    ordered = [payload for _, payload in barrier.ordered_results()]
    p0_sha = compute_results_p0_sha256(ordered)
    ok_n = sum(1 for r in ordered if r.get("ok") and not r.get("skipped"))
    skipped_n = sum(1 for r in ordered if r.get("skipped"))
    failed_n = sum(1 for r in ordered if not r.get("ok") and not r.get("skipped"))
    fault_hist = compute_fault_histogram(ordered)
    metrics: dict[str, Any] = {
        "total": len(ordered),
        "ok": ok_n,
        "failed": failed_n,
        "skipped": skipped_n,
        "resumed": resumed_count,
        "retries_total": retries_total,
        "requeues_total": requeues_total,
        "consec_fails": consec_fails,
        "consec_pacer": consec_pacer,
        "quorum_policy": q_policy.value,
        "quorum_reached": barrier.is_quorum_reached(),
        "active_elapsed_s": round(barrier.active_elapsed_s, 3),
        "channel_stats": channel.stats(),
        "dup_guard_size": dup_guard.size,
        "trace_redacted_total": tracer.redacted_total,
        "aimd": aimd.snapshot(),
        "checkpoint": {**cp_report.to_metrics(), "append_errors": len(cp_store.append_errors)},
        "fault_histogram": fault_hist,
    }
    bundle_dir = write_audit_bundle(
        Path(audit_base_dir),
        run_id=run_tag,
        mode="kahn",
        reason=breaker_reason if breaker_tripped else "kahn_run_ok",
        p0_sha256=p0_sha,
        diff_legacy_vs_kahn={
            "engine": "kahn",
            "version": "3.1.0",
            "ok": ok_n,
            "total": len(ordered),
            "breaker_tripped": breaker_tripped,
            "kill_latched": kill_latched,
        },
        metrics=metrics,
        replay_fixture={
            "ordered_ids": [str(r.get("id") or "") for r in ordered],
            "baseline_rows": [
                {
                    "id": str(r.get("id") or ""),
                    "ok": bool(r.get("ok")),
                    "skipped": bool(r.get("skipped", False)),
                    "sha256": str(r.get("sha256") or ""),
                    "chars": _safe_int(r.get("chars")),
                    "fault_class": str(r.get("fault_class") or "NONE"),
                }
                for r in ordered
            ],
        },
        trace_records=ordered,
        trace_path=trace_path,
    )
    if _report_out is not None:
        _report_out.update(
            {
                "breaker_tripped": breaker_tripped,
                "kill_latched": kill_latched,
                "abort_reason": breaker_reason,
                "p0_sha256": p0_sha,
                "audit_bundle_dir": bundle_dir,
                "trace_path": trace_path,
                "resumed_count": resumed_count,
                "quorum_reached": barrier.is_quorum_reached(),
                "active_elapsed_s": barrier.active_elapsed_s,
                "metrics": metrics,
                "timings": timings,
            }
        )
    _emit_event(
        event_hook,
        "batch_done",
        {
            "run_tag": run_tag,
            "ok": ok_n,
            "total": len(ordered),
            "breaker_tripped": breaker_tripped,
            "kill_latched": kill_latched,
            "p0_sha256": p0_sha,
        },
    )
    return ordered, breaker_tripped


class StreamingKahnScheduler:
    """Event-driven Streaming Kahn DAG Executor v3.0.0 (zero wave-barrier head-of-line blocking)."""

    def __init__(
        self,
        plan: ExecutionPlan,
        tasks: list[dict[str, Any]],
        worker_fn: Callable[..., dict[str, Any]],
        *,
        run_tag: str,
        max_workers: int,
        audit_base_dir: Path,
        kill_file: Path = DEFAULT_KILL_FILE,
        breaker_threshold: int = 3,
        active_budget_s: float = 90.0,
        inter_submit_stagger_s: float = 0.0,
        abort_check_fn: Callable[[], str | None] | None = None,
        batch_timeout_s: float | None = None,
        enforce_active_budget: bool = False,
        retry_policy: RetryPolicy | None = None,
        quorum_policy: QuorumPolicy = QuorumPolicy.ALL,
        quorum_at_least: int = 1,
        pacer_abort_threshold: int = 2,
        latch_on_auth_fault: bool = True,
        on_dep_failure: DepFailurePolicy = DepFailurePolicy.SKIP,
        pass_upstream_context: bool = False,
        artifact_key: str = "artifact",
        max_artifact_bytes: int = 262_144,
        aimd_config: AIMDConfig | None = None,
        checkpoint_path: Path | None = None,
        checkpoint_salt: str = "",
        checkpoint_fsync: bool = True,
        requeue_on_queue_timeout: int = 1,
        lease_keeper: _LockLeaseKeeper | None = None,
        event_hook: Callable[[dict[str, Any]], None] | None = None,
        generation: int = 1,
    ) -> None:
        self.plan = plan
        self.tasks = tasks
        self.worker_fn = worker_fn
        self.run_tag = str(run_tag)
        self.max_workers = max(1, int(max_workers))
        self.audit_base_dir = Path(audit_base_dir)
        self.kill_file = Path(kill_file)
        self.breaker_threshold = max(1, int(breaker_threshold))
        self.active_budget_s = max(1.0, float(active_budget_s))
        self.stagger_s = float(inter_submit_stagger_s or 0.0)
        if not math.isfinite(self.stagger_s) or self.stagger_s < 0.0:
            raise ValueError("inter_submit_stagger_s must be finite and >= 0")
        self.abort_check_fn = abort_check_fn
        self.validated_timeout = _validate_positive_finite(batch_timeout_s, "batch_timeout_s")
        self.enforce_active_budget = bool(enforce_active_budget)
        self.retry_policy = retry_policy if retry_policy is not None else RetryPolicy(max_retries=0)
        self.quorum_policy = (
            quorum_policy if isinstance(quorum_policy, QuorumPolicy) else QuorumPolicy(str(quorum_policy))
        )
        self.quorum_at_least = max(1, int(quorum_at_least))
        self.pacer_abort_threshold = max(1, int(pacer_abort_threshold))
        self.latch_on_auth_fault = bool(latch_on_auth_fault)
        self.on_dep_failure = _norm_dep_policy(on_dep_failure)
        self.pass_upstream_context = bool(pass_upstream_context)
        self.artifact_key = str(artifact_key or "artifact")
        self.max_artifact_bytes = max(64, int(max_artifact_bytes))
        self.aimd_config = aimd_config
        self.checkpoint_path = checkpoint_path
        self.checkpoint_salt = str(checkpoint_salt or "")
        self.checkpoint_fsync = bool(checkpoint_fsync)
        self.requeue_on_queue_timeout = max(0, int(requeue_on_queue_timeout))
        self.lease_keeper = lease_keeper
        self.event_hook = event_hook
        self.generation = max(1, int(generation))
        self.all_settled: bool = True
        self._unsettled_futures: list[Future[Any]] = []

    def _required_quorum(self, total: int) -> int:
        if total <= 0:
            return 0
        if self.quorum_policy == QuorumPolicy.ALL:
            return total
        if self.quorum_policy == QuorumPolicy.FAIL_FAST:
            return total
        if self.quorum_policy == QuorumPolicy.MAJORITY:
            return (total // 2) + 1
        if self.quorum_policy == QuorumPolicy.AT_LEAST:
            return min(total, self.quorum_at_least)
        return total

    def run(self) -> KahnRunReport:
        t_wall_start = time.monotonic()
        total_nodes = len(self.plan.nodes)
        deadline = (t_wall_start + self.validated_timeout) if self.validated_timeout is not None else None

        task_by_id: dict[str, dict[str, Any]] = {}
        input_idx_by_id: dict[str, int] = {}
        priority_by_id: dict[str, float] = {}
        for idx, t in enumerate(self.tasks, 1):
            nid = _task_id(idx, t)
            task_by_id[nid] = t
            input_idx_by_id[nid] = idx
            raw_p = t.get("priority", 0.0)
            try:
                pf = float(raw_p) if not isinstance(raw_p, bool) else 0.0
                priority_by_id[nid] = pf if math.isfinite(pf) else 0.0
            except Exception:
                priority_by_id[nid] = 0.0

        topo_depth: dict[str, int] = {}
        for w_idx, wave in enumerate(self.plan.waves):
            for nid in wave:
                topo_depth[nid] = w_idx

        preds: dict[str, list[str]] = {n: [] for n in self.plan.nodes}
        succs: dict[str, list[str]] = {n: [] for n in self.plan.nodes}
        in_degree: dict[str, int] = {n: 0 for n in self.plan.nodes}
        for u, v in self.plan.edges:
            succs[u].append(v)
            preds[v].append(u)
            in_degree[v] += 1
        for n in self.plan.nodes:
            preds[n].sort()
            succs[n].sort()

        planned = [(input_idx_by_id[n], n, task_by_id[n]) for n in self.plan.nodes]
        cp_store = CheckpointStore(self.checkpoint_path, fsync=self.checkpoint_fsync, allow_legacy_v2=False)
        cp_report = cp_store.load_and_heal(planned, contract_salt=self.checkpoint_salt)
        resumed_map = cp_report.valid
        fp_by_id = {n: cp_store.task_fingerprint(task_by_id[n], contract_salt=self.checkpoint_salt) for n in self.plan.nodes}

        eff_aimd_cfg = self.aimd_config or AIMDConfig(
            min_limit=1,
            max_limit=self.max_workers,
            initial_limit=self.max_workers,
            cooldown_backpressure_s=0.25,
            cooldown_queue_timeout_s=0.05,
            queue_timeout_abort_threshold=max(4, self.max_workers * 2),
        )
        aimd = AdaptiveConcurrencyController(eff_aimd_cfg)
        trace_path = _safe_trace_path(self.audit_base_dir, self.run_tag)
        tracer = TraceWriter(trace_path)
        reducer = DeterministicReducer(self.plan, session_id=self.run_tag, generation=self.generation)
        automaton = SubgraphAutomaton(generation=self.generation)

        results_by_id: dict[str, dict[str, Any]] = {}
        timings: dict[str, NodeTiming] = {}
        finalized: set[str] = set()
        ready_heap: list[tuple[float, int, int, str]] = []
        enqueued: set[str] = set()

        consec_fails = 0
        consec_non_auth_fails = 0
        consec_fatal_fails = 0
        consec_auth_fails = 0
        consec_pacer = 0
        dag_breaker_tripped = False
        dag_kill_latched = False
        dag_abort_reason = ""
        resumed_count = 0
        retries_total = 0
        requeues_total = 0
        tick_seq = 0
        ok_count = 0
        req_quorum = self._required_quorum(total_nodes)
        cancel_event = threading.Event()
        requeue_counts: dict[str, int] = {}

        def _push_ready(nid: str) -> None:
            if nid not in finalized and nid not in enqueued:
                enqueued.add(nid)
                heapq.heappush(ready_heap, (-priority_by_id[nid], topo_depth[nid], input_idx_by_id[nid], nid))

        def _finalize_node(
            nid: str,
            res: dict[str, Any],
            *,
            attempt: int,
            skipped: bool,
            start_mono: float | None = None,
            end_mono: float | None = None,
        ) -> FaultClass:
            nonlocal tick_seq, ok_count
            if nid in finalized:
                return FaultClass.NONE
            tick_seq += 1
            err_s = str(res.get("error") or "")
            f_cls = FaultClass.NONE if (res.get("ok") or skipped) else classify_fault(err_s)
            out_res = dict(res)
            out_res["id"] = nid
            out_res["fault_class"] = f_cls.value
            out_res["skipped"] = bool(skipped)
            results_by_id[nid] = out_res
            finalized.add(nid)
            if out_res.get("ok"):
                ok_count += 1
            now_m = time.monotonic()
            st_m = now_m if start_mono is None else start_mono
            en_m = now_m if end_mono is None else end_mono
            dur_s = max(0.0, en_m - st_m) if start_mono is not None else _safe_elapsed_s(out_res.get("elapsed_s"))
            timings[nid] = NodeTiming(
                node_id=nid,
                enqueue_mono=t_wall_start,
                start_mono=st_m,
                end_mono=en_m,
                duration_s=dur_s,
                attempts=attempt,
                fault_class=f_cls,
            )
            try:
                reducer.record(nid, out_res)
            except Exception:
                pass
            tracer.write_record(
                {
                    "tick_id": tick_seq,
                    "wave_id": self.run_tag,
                    "wave_index": topo_depth[nid],
                    "node_id": nid,
                    "generation": self.generation,
                    "status": "skipped" if skipped else ("ok" if out_res.get("ok") else "error"),
                    "latency_ms": round(dur_s * 1000.0, 2),
                    "error_code": err_s[:80],
                    "fault_class": f_cls.value,
                    "attempt": attempt,
                    "skipped": bool(skipped),
                    "dag_deps_count": len(preds[nid]),
                    "payload_sha256": str(out_res.get("sha256") or ""),
                    "payload_len": _safe_int(out_res.get("chars")),
                    "traffic_class": TrafficClass.PROD.value,
                }
            )
            _emit_event(
                self.event_hook,
                "node_done",
                {
                    "run_tag": self.run_tag,
                    "node_id": nid,
                    "ok": bool(out_res.get("ok")),
                    "skipped": bool(skipped),
                    "fault_class": f_cls.value,
                    "attempt": attempt,
                },
            )
            return f_cls

        def _propagate_dep_failure(root_id: str) -> None:
            nonlocal dag_breaker_tripped, dag_abort_reason
            if self.on_dep_failure == DepFailurePolicy.FAIL_FAST:
                if not dag_breaker_tripped:
                    dag_breaker_tripped = True
                    dag_abort_reason = f"dep_failure_fail_fast:{root_id}"
                    cancel_event.set()
                return
            if self.on_dep_failure == DepFailurePolicy.CONTINUE:
                return
            # SKIP policy: BFS transitive skip of descendants unless allow_failed_deps=True
            q_bfs: deque[str] = deque([root_id])
            while q_bfs:
                cur = q_bfs.popleft()
                for child in succs[cur]:
                    if child in finalized:
                        continue
                    if bool(task_by_id[child].get("allow_failed_deps", False)):
                        continue
                    bad_preds = sorted(
                        p for p in preds[child]
                        if p in results_by_id and not results_by_id[p].get("ok")
                    )
                    if not bad_preds:
                        bad_preds = [cur]
                    _finalize_node(
                        child,
                        {
                            "id": child,
                            "ok": False,
                            "schema_ok": False,
                            "skipped": True,
                            "error": f"skipped_upstream_failed:{','.join(bad_preds)}",
                            "elapsed_s": 0.0,
                        },
                        attempt=0,
                        skipped=True,
                    )
                    # Decrement successors of skipped child so allow_failed_deps descendants can still wake
                    for gc in succs[child]:
                        in_degree[gc] = max(0, in_degree[gc] - 1)
                        if in_degree[gc] == 0 and gc not in finalized and bool(task_by_id[gc].get("allow_failed_deps", False)):
                            _push_ready(gc)
                    q_bfs.append(child)

        def _unlock_successors(nid: str, ok_flag: bool, *, push_ready: bool = True) -> None:
            if not ok_flag:
                _propagate_dep_failure(nid)
            for child in succs[nid]:
                if child in finalized:
                    continue
                in_degree[child] = max(0, in_degree[child] - 1)
                if push_ready and in_degree[child] == 0:
                    _push_ready(child)

        def _build_task_and_ctx(nid: str) -> tuple[dict[str, Any], UpstreamContext]:
            task_copy = copy.deepcopy(task_by_id[nid])
            up_res: dict[str, dict[str, Any]] = {}
            up_art: dict[str, Any] = {}
            failed_deps: list[str] = []
            skipped_deps: list[str] = []
            for p in preds[nid]:
                pr = results_by_id.get(p)
                if pr is None:
                    continue
                if pr.get("skipped"):
                    skipped_deps.append(p)
                elif not pr.get("ok"):
                    failed_deps.append(p)
                if self.artifact_key in pr:
                    bounded_art = _bounded_artifact_copy(pr[self.artifact_key], self.max_artifact_bytes)
                    up_art[p] = bounded_art
                    pr_safe = {k: copy.deepcopy(v) for k, v in pr.items() if k != self.artifact_key}
                    pr_safe[self.artifact_key] = bounded_art
                    up_res[p] = pr_safe
                else:
                    up_res[p] = copy.deepcopy(pr)
            if up_res:
                task_copy["_kahn_upstream"] = {k: dict(v) for k, v in up_res.items()}
            if up_art:
                task_copy["_kahn_artifacts"] = dict(up_art)
            ctx = UpstreamContext(
                node_id=nid,
                results=MappingProxyType(up_res),
                artifacts=MappingProxyType(up_art),
                failed_deps=tuple(sorted(failed_deps)),
                skipped_deps=tuple(sorted(skipped_deps)),
                dag_plan_sha256=self.plan.plan_sha256,
            )
            return task_copy, ctx

        # Seed resumed nodes in topological wave order WITHOUT prematurely pushing later waves to ready_heap
        for wave in self.plan.waves:
            for nid in wave:
                if nid in resumed_map and in_degree[nid] == 0:
                    cached = dict(resumed_map[nid])
                    cached["id"] = nid
                    cached["resumed"] = True
                    cached["skipped"] = False
                    resumed_count += 1
                    _finalize_node(nid, cached, attempt=0, skipped=False)
                    _unlock_successors(nid, True, push_ready=False)

        for nid in self.plan.nodes:
            if nid not in finalized and in_degree[nid] == 0:
                _push_ready(nid)

        pool = ThreadPoolExecutor(max_workers=self.max_workers)
        pending: dict[Future[tuple[dict[str, Any], int, float, float]], str] = {}
        aborted_inflight: list[Future[Any]] = []
        submitted_any = False
        next_submit_at = 0.0

        try:
            while (ready_heap or pending) and not dag_breaker_tripped:
                now = time.monotonic()
                if self.lease_keeper is not None and self.lease_keeper.lease_lost.is_set():
                    dag_breaker_tripped = True
                    dag_abort_reason = f"kahn_worklock_lost:{self.lease_keeper.lost_reason or 'lease_lost'}"
                    cancel_event.set()
                    break
                ext_r = _check_abort_fail_closed(self.abort_check_fn)
                if ext_r:
                    dag_breaker_tripped = True
                    dag_abort_reason = f"kahn_pacer_abort:{ext_r[:80]}"
                    cancel_event.set()
                    break
                if deadline is not None and now >= deadline:
                    dag_breaker_tripped = True
                    dag_abort_reason = f"kahn_batch_timeout:{self.validated_timeout}s"
                    cancel_event.set()
                    break
                if self.enforce_active_budget and (now - t_wall_start) > self.active_budget_s:
                    dag_breaker_tripped = True
                    dag_abort_reason = f"kahn_active_budget_exceeded:{self.active_budget_s}s"
                    cancel_event.set()
                    break

                # Non-blocking priority dispatch from ready_heap
                while ready_heap and not dag_breaker_tripped:
                    allowed, _ = aimd.can_dispatch(len(pending))
                    if not allowed:
                        break
                    now = time.monotonic()
                    if submitted_any and self.stagger_s > 0.0 and now < next_submit_at:
                        break
                    if deadline is not None and now >= deadline:
                        dag_breaker_tripped = True
                        dag_abort_reason = f"kahn_batch_timeout:{self.validated_timeout}s"
                        cancel_event.set()
                        break

                    _, _, idx_in, nid = heapq.heappop(ready_heap)
                    if nid in finalized:
                        continue
                    task_copy, up_ctx = _build_task_and_ctx(nid)
                    submitted_any = True
                    if self.stagger_s > 0.0:
                        next_submit_at = now + self.stagger_s
                    fut = pool.submit(
                        _exec_with_retry,
                        self.worker_fn,
                        idx_in,
                        nid,
                        task_copy,
                        retry_policy=self.retry_policy,
                        cancel_event=cancel_event,
                        abort_check_fn=self.abort_check_fn,
                        deadline=deadline,
                        lease_keeper=self.lease_keeper,
                        run_tag=self.run_tag,
                        event_hook=self.event_hook,
                        upstream_ctx=up_ctx,
                        pass_upstream_context=self.pass_upstream_context,
                    )
                    pending[fut] = nid

                if dag_breaker_tripped:
                    break

                wait_s = 0.25
                now = time.monotonic()
                if deadline is not None:
                    wait_s = min(wait_s, max(0.01, deadline - now))
                if ready_heap:
                    _, aimd_wait = aimd.can_dispatch(len(pending))
                    if aimd_wait > 0.0:
                        wait_s = min(wait_s, max(0.01, aimd_wait))
                    if submitted_any and self.stagger_s > 0.0 and now < next_submit_at:
                        wait_s = min(wait_s, max(0.01, next_submit_at - now))

                if pending:
                    done, _ = wait(pending.keys(), timeout=wait_s, return_when=FIRST_COMPLETED)
                else:
                    cancel_event.wait(wait_s)
                    done = set()

                if self.lease_keeper is not None and self.lease_keeper.lease_lost.is_set():
                    dag_breaker_tripped = True
                    dag_abort_reason = f"kahn_worklock_lost:{self.lease_keeper.lost_reason or 'lease_lost'}"
                    cancel_event.set()

                for fut in sorted(done, key=lambda f: pending[f]):
                    nid = pending.pop(fut)
                    try:
                        res, attempts, st_m, en_m = fut.result()
                    except Exception as exc:
                        res = {
                            "id": nid,
                            "ok": False,
                            "schema_ok": False,
                            "error": f"future_exception:{type(exc).__name__}:{exc}",
                            "elapsed_s": 0.0,
                        }
                        attempts = 1
                        st_m = en_m = time.monotonic()

                    if attempts > 1:
                        retries_total += attempts - 1

                    err_txt = str(res.get("error") or "")
                    retry_abort = str(res.get("_kahn_retry_abort") or "")
                    pre_fcls = FaultClass.NONE if res.get("ok") else classify_fault(err_txt)

                    if (not res.get("ok")) and (not retry_abort) and pre_fcls == FaultClass.PACER_QUEUE_TIMEOUT:
                        dec = aimd.on_fault(nid, pre_fcls)
                        if dec.trip_non_latching_abort and not dag_breaker_tripped:
                            dag_breaker_tripped = True
                            dag_abort_reason = dec.reason
                            cancel_event.set()
                        elif (not dag_breaker_tripped) and requeue_counts.get(nid, 0) < self.requeue_on_queue_timeout:
                            requeue_counts[nid] = requeue_counts.get(nid, 0) + 1
                            requeues_total += 1
                            enqueued.discard(nid)
                            _push_ready(nid)
                            continue

                    f_cls = _finalize_node(
                        nid,
                        res,
                        attempt=attempts,
                        skipped=bool(res.get("skipped", False)),
                        start_mono=st_m,
                        end_mono=en_m,
                    )

                    lease_is_lost = self.lease_keeper is not None and self.lease_keeper.lease_lost.is_set()
                    if lease_is_lost:
                        if not dag_breaker_tripped:
                            dag_breaker_tripped = True
                            dag_abort_reason = dag_abort_reason or "kahn_work_lock_lease_lost"
                            cancel_event.set()
                            _emit_event(
                                self.event_hook,
                                "breaker_tripped",
                                {"run_tag": self.run_tag, "reason": dag_abort_reason, "kill_latched": False},
                            )
                    elif res.get("ok") and not res.get("skipped"):
                        aimd.on_success(nid)
                        cp_store.append(nid, {**res, "id": nid}, input_sha256=fp_by_id[nid], deps=tuple(preds[nid]))
                        consec_fails = 0
                        consec_non_auth_fails = 0
                        consec_fatal_fails = 0
                        consec_auth_fails = 0
                        consec_pacer = 0
                        _unlock_successors(nid, True)
                    elif res.get("skipped"):
                        if retry_abort and not dag_breaker_tripped:
                            dag_breaker_tripped = True
                            dag_abort_reason = retry_abort
                            cancel_event.set()
                        _unlock_successors(nid, False)
                    else:
                        if retry_abort and not dag_breaker_tripped:
                            dag_breaker_tripped = True
                            dag_abort_reason = retry_abort
                            cancel_event.set()
                        elif f_cls == FaultClass.PACER_QUEUE_TIMEOUT:
                            pass
                        elif f_cls == FaultClass.PACER_BACKPRESSURE:
                            aimd.on_fault(nid, f_cls)
                            consec_fails = 0
                            consec_non_auth_fails = 0
                            consec_fatal_fails = 0
                            consec_auth_fails = 0
                            consec_pacer += 1
                            if consec_pacer >= self.pacer_abort_threshold and not dag_breaker_tripped:
                                dag_breaker_tripped = True
                                dag_abort_reason = f"kahn_pacer_abort:{consec_pacer}_consec:{err_txt[:80]}"
                                cancel_event.set()
                        else:
                            consec_pacer = 0
                            if f_cls == FaultClass.TRANSIENT:
                                aimd.on_fault(nid, f_cls)
                                consec_fatal_fails = 0
                                consec_auth_fails = 0
                            elif f_cls == FaultClass.FATAL:
                                consec_fatal_fails += 1
                                consec_auth_fails = 0
                            elif f_cls == FaultClass.AUTH_CONFIG:
                                consec_auth_fails += 1
                                consec_fatal_fails = 0
                            consec_fails += 1
                            if f_cls != FaultClass.AUTH_CONFIG:
                                consec_non_auth_fails += 1
                            if consec_fails >= self.breaker_threshold and not dag_breaker_tripped:
                                dag_breaker_tripped = True
                                dag_abort_reason = f"kahn_breaker:{consec_fails}_consec_fails:{err_txt[:80]}"
                                cancel_event.set()
                                should_latch = bool(
                                    consec_non_auth_fails >= self.breaker_threshold
                                    or (self.latch_on_auth_fault and consec_auth_fails >= self.breaker_threshold)
                                ) and not _is_local_non_gemini_fault(err_txt)
                                if should_latch:
                                    latch_kill_switch(
                                        dag_abort_reason,
                                        task_id=nid,
                                        kill_file=self.kill_file,
                                        fault_class=f_cls.value,
                                    )
                                    dag_kill_latched = True
                        _unlock_successors(nid, False)

                    # Check global quorum impossibility (only trip on FAIL_FAST or explicit impossible quorum)
                    if not dag_breaker_tripped:
                        unfinalized = total_nodes - len(finalized)
                        if self.quorum_policy == QuorumPolicy.FAIL_FAST and (ok_count + unfinalized) < req_quorum:
                            dag_breaker_tripped = True
                            dag_abort_reason = f"kahn_quorum_impossible:{self.quorum_policy.value}"
                            cancel_event.set()

            if dag_breaker_tripped:
                cancel_event.set()
                for fut, nid in sorted(pending.items(), key=lambda kv: kv[1]):
                    cancelled = fut.cancel()
                    if not cancelled and fut.done():
                        try:
                            res, attempts, st_m, en_m = fut.result()
                            if attempts > 1:
                                retries_total += attempts - 1
                            _finalize_node(
                                nid,
                                res,
                                attempt=attempts,
                                skipped=bool(res.get("skipped", False)),
                                start_mono=st_m,
                                end_mono=en_m,
                            )
                            if (
                                res.get("ok")
                                and not res.get("skipped")
                                and not (self.lease_keeper is not None and self.lease_keeper.lease_lost.is_set())
                            ):
                                cp_store.append(
                                    nid,
                                    {**res, "id": nid},
                                    input_sha256=fp_by_id[nid],
                                    deps=tuple(preds[nid]),
                                )
                            continue
                        except Exception as exc:
                            _finalize_node(
                                nid,
                                {
                                    "id": nid,
                                    "ok": False,
                                    "schema_ok": False,
                                    "error": f"future_exception:{type(exc).__name__}:{exc}",
                                    "elapsed_s": 0.0,
                                },
                                attempt=1,
                                skipped=False,
                            )
                            continue
                    if not cancelled and not fut.done():
                        aborted_inflight.append(fut)
                    _finalize_node(
                        nid,
                        {
                            "id": nid,
                            "ok": False,
                            "schema_ok": False,
                            "skipped": True,
                            "error": f"skipped_wave_aborted:{dag_abort_reason}",
                            "elapsed_s": 0.0,
                        },
                        attempt=0,
                        skipped=True,
                    )

            # Finalize any remaining unstarted nodes in deterministic topological order
            for wave in self.plan.waves:
                for nid in wave:
                    if nid not in finalized:
                        _finalize_node(
                            nid,
                            {
                                "id": nid,
                                "ok": False,
                                "schema_ok": False,
                                "skipped": True,
                                "error": f"skipped_wave_aborted:{dag_abort_reason or 'unreachable'}",
                                "elapsed_s": 0.0,
                            },
                            attempt=0,
                            skipped=True,
                        )
        except BaseException:
            cancel_event.set()
            for fut in list(pending.keys()):
                if not fut.cancel() and not fut.done():
                    aborted_inflight.append(fut)
            raise
        finally:
            try:
                if aborted_inflight or self.lease_keeper is not None:
                    settle_cap = min(
                        5.0,
                        max(0.2, float(self.lease_keeper.lock.ttl_sec) * 0.5) if self.lease_keeper is not None else 2.0,
                    )
                    if self.validated_timeout is not None:
                        settle_cap = min(settle_cap, self.validated_timeout)
                    _settle_inflight_futures(aborted_inflight, lease_keeper=self.lease_keeper, cap_s=settle_cap)
                    self._unsettled_futures = [f for f in aborted_inflight if not f.done()]
                    self.all_settled = len(self._unsettled_futures) == 0
                    pool.shutdown(wait=self.all_settled, cancel_futures=True)
                else:
                    pool.shutdown(wait=not dag_breaker_tripped, cancel_futures=dag_breaker_tripped)
            except Exception:
                self.all_settled = False

        wall_s = max(0.0, time.monotonic() - t_wall_start)
        ordered_all = [results_by_id[n] for n in self.plan.nodes]
        p0_sha = compute_results_p0_sha256(ordered_all)
        cp_s, cp_nodes, par_eff = _compute_dag_timings_summary(self.plan, timings, wall_s, self.max_workers)
        fault_hist = compute_fault_histogram(ordered_all)
        reduction_error = ""
        try:
            receipt = reducer.finalize()
            red_root_sha = receipt.root_sha256
        except Exception as exc:
            red_root_sha = ""
            reduction_error = f"{type(exc).__name__}:{exc}"

        quorum_reached = ok_count >= req_quorum and (
            self.quorum_policy != QuorumPolicy.FAIL_FAST or ok_count == total_nodes
        )
        wave_metrics: list[dict[str, Any]] = []
        for w_idx, wave in enumerate(self.plan.waves):
            w_rows = [results_by_id[n] for n in wave]
            w_ok = sum(1 for r in w_rows if r.get("ok") and not r.get("skipped"))
            w_skip = sum(1 for r in w_rows if r.get("skipped"))
            w_fail = sum(1 for r in w_rows if not r.get("ok") and not r.get("skipped"))
            w_req = self._required_quorum(len(wave))
            w_q_ok = (w_ok >= w_req) and (
                self.quorum_policy != QuorumPolicy.FAIL_FAST or (w_fail == 0 and w_skip == 0)
            )
            wave_metrics.append(
                {
                    "wave_index": w_idx,
                    "nodes": list(wave),
                    "total": len(wave),
                    "ok": w_ok,
                    "failed": w_fail,
                    "skipped": w_skip,
                    "breaker_tripped": dag_breaker_tripped,
                    "quorum_reached": w_q_ok,
                }
            )

        dag_nodes_meta = [
            {
                "id": n,
                "deps": preds[n],
                "latency_ms": round(timings[n].duration_s * 1000.0, 3) if n in timings else 0.0,
            }
            for n in self.plan.nodes
        ]
        dag_metrics: dict[str, Any] = {
            "schedule_mode": ScheduleMode.STREAMING.value,
            "on_dep_failure": self.on_dep_failure.value,
            "dag_plan_sha256": self.plan.plan_sha256,
            "reduction_root_sha256": red_root_sha,
            "reduction_error": reduction_error,
            "waves_count": len(self.plan.waves),
            "total": total_nodes,
            "ok": ok_count,
            "failed": sum(1 for r in ordered_all if not r.get("ok") and not r.get("skipped")),
            "skipped": sum(1 for r in ordered_all if r.get("skipped")),
            "resumed": resumed_count,
            "retries_total": retries_total,
            "requeues_total": requeues_total,
            "quorum_policy": self.quorum_policy.value,
            "quorum_reached": quorum_reached,
            "wall_s": round(wall_s, 4),
            "critical_path_s": cp_s,
            "critical_path_nodes": cp_nodes,
            "parallelism_efficiency": par_eff,
            "aimd": aimd.snapshot(),
            "checkpoint": {**cp_report.to_metrics(), "append_errors": len(cp_store.append_errors)},
            "fault_histogram": fault_hist,
            "waves": wave_metrics,
        }
        bundle_dir = write_audit_bundle(
            self.audit_base_dir,
            run_id=self.run_tag,
            mode="kahn_dag_streaming",
            reason=dag_abort_reason if dag_breaker_tripped else "kahn_dag_ok",
            p0_sha256=p0_sha,
            diff_legacy_vs_kahn={
                "engine": "kahn_dag_streaming",
                "version": "3.1.0",
                "waves": [list(w) for w in self.plan.waves],
                "ok": ok_count,
                "total": total_nodes,
                "breaker_tripped": dag_breaker_tripped,
                "kill_latched": dag_kill_latched,
                "quorum_reached": quorum_reached,
            },
            metrics=dag_metrics,
            replay_fixture={
                "ordered_ids": list(self.plan.nodes),
                "waves": [list(w) for w in self.plan.waves],
                "dag_plan_sha256": self.plan.plan_sha256,
            },
            dag_nodes=dag_nodes_meta,
            trace_records=ordered_all,
            trace_path=trace_path,
        )
        return KahnRunReport(
            run_tag=self.run_tag,
            ordered_results=ordered_all,
            waves=[list(w) for w in self.plan.waves],
            breaker_tripped=dag_breaker_tripped,
            kill_latched=dag_kill_latched,
            abort_reason=dag_abort_reason,
            p0_sha256=p0_sha,
            audit_bundle_dir=bundle_dir,
            trace_path=trace_path,
            metrics=dag_metrics,
            automaton_events=[f"{e[0]}:gen={e[1]}:{e[2]}" for e in automaton.events],
            resumed_count=resumed_count,
            dag_plan_sha256=self.plan.plan_sha256,
            critical_path_s=cp_s,
            critical_path_nodes=cp_nodes,
            parallelism_efficiency=par_eff,
            fault_histogram=fault_hist,
            trace_paths=[trace_path],
            reduction_root_sha256=red_root_sha,
        )


def run_kahn_dag(
    tasks: list[dict[str, Any]],
    worker_fn: Callable[..., dict[str, Any]],
    *,
    run_tag: str,
    max_workers: int,
    audit_base_dir: Path,
    kill_file: Path = DEFAULT_KILL_FILE,
    breaker_threshold: int = 3,
    active_budget_s: float = 90.0,
    inter_submit_stagger_s: float = 0.0,
    abort_check_fn: Callable[[], str | None] | None = None,
    batch_timeout_s: float | None = None,
    enforce_active_budget: bool = False,
    retry_policy: RetryPolicy | None = None,
    quorum_policy: QuorumPolicy = QuorumPolicy.ALL,
    pacer_abort_threshold: int = 2,
    latch_on_auth_fault: bool = True,
    delay_nodes: set[str] | None = None,
    use_work_lock: bool = False,
    lock_file: Path = DEFAULT_LOCK_FILE,
    event_hook: Callable[[dict[str, Any]], None] | None = None,
    checkpoint_path: Path | None = None,
    # v3.0.0 opt-in additions (all defaulted for 100% v2.3.0 caller compatibility)
    schedule_mode: ScheduleMode | str = ScheduleMode.WAVES,
    on_dep_failure: DepFailurePolicy | str = DepFailurePolicy.SKIP,
    pass_upstream_context: bool = False,
    artifact_key: str = "artifact",
    max_artifact_bytes: int = 262_144,
    quorum_at_least: int = 1,
    aimd_config: AIMDConfig | None = None,
    checkpoint_salt: str = "",
    checkpoint_fsync: bool = True,
    requeue_on_queue_timeout: int = 1,
    work_lock_ttl_sec: float = 240.0,
) -> KahnRunReport:
    """Validate task DAG and execute in waves (v2 compat) or event-driven streaming (v3)."""
    ks = inspect_kill_switch(kill_file, requested_mode="kahn")
    if ks.active and ks.blocks_request:
        raise RuntimeError(f"kahn_kill latched at {kill_file}; clear manually before re-enabling")
    validated_timeout = _validate_positive_finite(batch_timeout_s, "batch_timeout_s")
    s_mode = _norm_schedule_mode(schedule_mode)
    dep_pol = _norm_dep_policy(on_dep_failure)
    q_policy = quorum_policy if isinstance(quorum_policy, QuorumPolicy) else QuorumPolicy(str(quorum_policy))

    if not tasks:
        return KahnRunReport(
            run_tag=run_tag,
            ordered_results=[],
            waves=[],
            breaker_tripped=False,
            kill_latched=False,
            abort_reason="",
            p0_sha256=compute_results_p0_sha256([]),
            audit_bundle_dir=None,
            trace_path=None,
        )

    plan = GraphValidator.plan_from_tasks(tasks, delay_nodes=delay_nodes)

    work_lock: WorkLock | None = None
    lease_keeper: _LockLeaseKeeper | None = None
    dag_all_settled = True
    dag_unsettled_futures: list[Future[Any]] = []

    try:
        if use_work_lock:
            work_lock = WorkLock(lock_file=lock_file, ttl_sec=work_lock_ttl_sec, run_id=run_tag)
            if not work_lock.acquire(run_tag):
                raise RuntimeError(f"WorkLock already held by another live process: {lock_file}")
            lease_keeper = _LockLeaseKeeper(work_lock, run_tag=run_tag)
            lease_keeper.start()

        if s_mode == ScheduleMode.STREAMING:
            sched = StreamingKahnScheduler(
                plan,
                tasks,
                worker_fn,
                run_tag=run_tag,
                max_workers=max_workers,
                audit_base_dir=audit_base_dir,
                kill_file=kill_file,
                breaker_threshold=breaker_threshold,
                active_budget_s=active_budget_s,
                inter_submit_stagger_s=inter_submit_stagger_s,
                abort_check_fn=abort_check_fn,
                batch_timeout_s=validated_timeout,
                enforce_active_budget=enforce_active_budget,
                retry_policy=retry_policy,
                quorum_policy=q_policy,
                quorum_at_least=quorum_at_least,
                pacer_abort_threshold=pacer_abort_threshold,
                latch_on_auth_fault=latch_on_auth_fault,
                on_dep_failure=dep_pol,
                pass_upstream_context=pass_upstream_context,
                artifact_key=artifact_key,
                max_artifact_bytes=max_artifact_bytes,
                aimd_config=aimd_config,
                checkpoint_path=checkpoint_path,
                checkpoint_salt=checkpoint_salt,
                checkpoint_fsync=checkpoint_fsync,
                requeue_on_queue_timeout=requeue_on_queue_timeout,
                lease_keeper=lease_keeper,
                event_hook=event_hook,
            )
            try:
                return sched.run()
            finally:
                dag_all_settled = sched.all_settled
                dag_unsettled_futures = list(sched._unsettled_futures)

        # --- WAVES mode (v2.3.0 compat + all v3 P0/P1 fixes) ---
        t_wall_start = time.monotonic()
        dag_deadline = (t_wall_start + validated_timeout) if validated_timeout is not None else None
        task_by_id: dict[str, dict[str, Any]] = {}
        preds: dict[str, list[str]] = {n: [] for n in plan.nodes}
        for u, v in plan.edges:
            preds[v].append(u)
        for idx, t in enumerate(tasks, 1):
            task_by_id[_task_id(idx, t)] = t

        automaton = SubgraphAutomaton(generation=1)
        reducer = DeterministicReducer(plan, session_id=run_tag, generation=1)
        results_by_id: dict[str, dict[str, Any]] = {}
        all_timings: dict[str, NodeTiming] = {}
        wave_metrics: list[dict[str, Any]] = []
        trace_paths: list[Path] = []
        dag_breaker_tripped = False
        dag_kill_latched = False
        dag_abort_reason = ""
        last_trace_path: Path | None = None
        total_resumed = 0
        cumulative_active_s = 0.0
        shared_breaker_state: dict[str, int] = {
            "consec_fails": 0,
            "consec_non_auth_fails": 0,
            "consec_pacer": 0,
        }

        for w_idx, wave_ids_t in enumerate(plan.waves):
            wave_ids = list(wave_ids_t)
            if not dag_breaker_tripped and lease_keeper is not None and lease_keeper.lease_lost.is_set():
                dag_breaker_tripped = True
                dag_abort_reason = f"kahn_worklock_lost:{lease_keeper.lost_reason or 'lease_lost'}"
            if not dag_breaker_tripped and dag_deadline is not None and time.monotonic() >= dag_deadline:
                dag_breaker_tripped = True
                dag_abort_reason = f"kahn_batch_timeout:{validated_timeout}s"
            if not dag_breaker_tripped and enforce_active_budget and cumulative_active_s >= active_budget_s:
                dag_breaker_tripped = True
                dag_abort_reason = f"kahn_active_budget_exceeded:{active_budget_s}s"

            if dag_breaker_tripped:
                for nid in wave_ids:
                    skip_row = {
                        "id": nid,
                        "ok": False,
                        "schema_ok": False,
                        "skipped": True,
                        "fault_class": FaultClass.NONE.value,
                        "error": f"skipped_wave_aborted:{dag_abort_reason}",
                        "elapsed_s": 0.0,
                    }
                    results_by_id[nid] = skip_row
                    try:
                        reducer.record(nid, skip_row)
                    except Exception:
                        pass
                wave_metrics.append(
                    {
                        "wave_index": w_idx,
                        "nodes": wave_ids,
                        "total": len(wave_ids),
                        "ok": 0,
                        "failed": 0,
                        "skipped": len(wave_ids),
                        "breaker_tripped": True,
                        "quorum_reached": False,
                    }
                )
                continue

            _emit_event(
                event_hook,
                "wave_start",
                {"run_tag": run_tag, "wave_index": w_idx, "nodes": wave_ids, "generation": automaton.generation},
            )

            runnable_tasks: list[dict[str, Any]] = []
            ctx_by_id: dict[str, UpstreamContext] = {}
            skipped_in_wave = 0
            for nid in wave_ids:
                t_orig = copy.deepcopy(task_by_id[nid])
                dep_ids = preds[nid]
                failed_deps = [d for d in dep_ids if d in results_by_id and not results_by_id[d].get("ok")]
                skipped_deps = [d for d in dep_ids if d in results_by_id and results_by_id[d].get("skipped")]

                if failed_deps and dep_pol == DepFailurePolicy.FAIL_FAST:
                    dag_breaker_tripped = True
                    dag_abort_reason = f"dep_failure_fail_fast:{failed_deps[0]}"
                    skip_row = {
                        "id": nid,
                        "ok": False,
                        "schema_ok": False,
                        "skipped": True,
                        "fault_class": FaultClass.NONE.value,
                        "error": f"skipped_wave_aborted:{dag_abort_reason}",
                        "elapsed_s": 0.0,
                    }
                    results_by_id[nid] = skip_row
                    skipped_in_wave += 1
                    try:
                        reducer.record(nid, skip_row)
                    except Exception:
                        pass
                    continue

                if failed_deps and dep_pol == DepFailurePolicy.SKIP and not t_orig.get("allow_failed_deps", False):
                    skip_row = {
                        "id": nid,
                        "ok": False,
                        "schema_ok": False,
                        "skipped": True,
                        "fault_class": FaultClass.NONE.value,
                        "error": f"skipped_upstream_failed:{','.join(sorted(failed_deps))}",
                        "elapsed_s": 0.0,
                    }
                    results_by_id[nid] = skip_row
                    skipped_in_wave += 1
                    try:
                        reducer.record(nid, skip_row)
                    except Exception:
                        pass
                    continue

                t_orig["id"] = nid
                up_res: dict[str, dict[str, Any]] = {}
                up_art: dict[str, Any] = {}
                for d in dep_ids:
                    if d not in results_by_id:
                        continue
                    pr = results_by_id[d]
                    if artifact_key in pr:
                        b_art = _bounded_artifact_copy(pr[artifact_key], max_artifact_bytes)
                        up_art[d] = b_art
                        pr_safe = {k: copy.deepcopy(v) for k, v in pr.items() if k != artifact_key}
                        pr_safe[artifact_key] = b_art
                        up_res[d] = pr_safe
                    else:
                        up_res[d] = copy.deepcopy(pr)
                if up_res:
                    t_orig["_kahn_upstream"] = {k: dict(v) for k, v in up_res.items()}
                if up_art:
                    t_orig["_kahn_artifacts"] = dict(up_art)
                ctx_by_id[nid] = UpstreamContext(
                    node_id=nid,
                    results=MappingProxyType(up_res),
                    artifacts=MappingProxyType(up_art),
                    failed_deps=tuple(sorted(failed_deps)),
                    skipped_deps=tuple(sorted(skipped_deps)),
                    dag_plan_sha256=plan.plan_sha256,
                )
                runnable_tasks.append(t_orig)

            # Re-check deadline & active budget right after prep (no post-deadline wave dispatch!)
            rem_timeout: float | None = None
            post_prep_abort = ""
            if dag_deadline is not None:
                rem = dag_deadline - time.monotonic()
                if rem <= 0.0:
                    post_prep_abort = f"kahn_batch_timeout:{validated_timeout}s"
                else:
                    rem_timeout = rem
            if not post_prep_abort and enforce_active_budget and (active_budget_s - cumulative_active_s) <= 0.0:
                post_prep_abort = f"kahn_active_budget_exceeded:{active_budget_s}s"

            if post_prep_abort:
                dag_breaker_tripped = True
                dag_abort_reason = post_prep_abort
                for t_r in runnable_tasks:
                    nid_r = str(t_r["id"])
                    skip_row = {
                        "id": nid_r,
                        "ok": False,
                        "schema_ok": False,
                        "skipped": True,
                        "fault_class": FaultClass.NONE.value,
                        "error": f"skipped_wave_aborted:{dag_abort_reason}",
                        "elapsed_s": 0.0,
                    }
                    results_by_id[nid_r] = skip_row
                    skipped_in_wave += 1
                    try:
                        reducer.record(nid_r, skip_row)
                    except Exception:
                        pass
                wave_metrics.append(
                    {
                        "wave_index": w_idx,
                        "nodes": wave_ids,
                        "total": len(wave_ids),
                        "ok": 0,
                        "failed": 0,
                        "skipped": skipped_in_wave,
                        "breaker_tripped": True,
                        "quorum_reached": False,
                    }
                )
                automaton.request_graceful_reset(active_go=False, wave_id=f"{run_tag}-w{w_idx}")
                _emit_event(
                    event_hook,
                    "wave_done",
                    {"run_tag": run_tag, "wave_index": w_idx, "breaker_tripped": True, "quorum_reached": False},
                )
                continue

            if not runnable_tasks:
                w_ok = 0
                w_total = len(wave_ids)
                w_quorum_ok = False
                wave_metrics.append(
                    {
                        "wave_index": w_idx,
                        "nodes": wave_ids,
                        "total": w_total,
                        "ok": w_ok,
                        "failed": 0,
                        "skipped": skipped_in_wave,
                        "breaker_tripped": dag_breaker_tripped,
                        "quorum_reached": w_quorum_ok,
                    }
                )
                if dag_breaker_tripped:
                    automaton.request_graceful_reset(active_go=False, wave_id=f"{run_tag}-w{w_idx}")
                _emit_event(
                    event_hook,
                    "wave_done",
                    {"run_tag": run_tag, "wave_index": w_idx, "breaker_tripped": dag_breaker_tripped, "quorum_reached": w_quorum_ok},
                )
                continue

            rem_active_budget = max(0.05, active_budget_s - cumulative_active_s) if enforce_active_budget else active_budget_s

            def _wave_worker(idx_w: int, t_w: dict[str, Any]) -> dict[str, Any]:
                if pass_upstream_context:
                    nid_w = str(t_w["id"])
                    return worker_fn(idx_w, t_w, ctx_by_id[nid_w])
                return worker_fn(idx_w, t_w)

            wave_meta: dict[str, Any] = {}
            wave_res, wave_tripped = run_kahn_batch(
                runnable_tasks,
                _wave_worker,
                run_tag=f"{run_tag}-w{w_idx}",
                max_workers=max_workers,
                audit_base_dir=Path(audit_base_dir),
                kill_file=kill_file,
                breaker_threshold=breaker_threshold,
                active_budget_s=rem_active_budget,
                inter_submit_stagger_s=inter_submit_stagger_s,
                abort_check_fn=abort_check_fn,
                batch_timeout_s=rem_timeout,
                enforce_active_budget=enforce_active_budget,
                retry_policy=retry_policy,
                quorum_policy=q_policy,
                quorum_target=quorum_at_least if q_policy == QuorumPolicy.AT_LEAST else None,
                pacer_abort_threshold=pacer_abort_threshold,
                latch_on_auth_fault=latch_on_auth_fault,
                use_work_lock=False,
                lock_file=lock_file,
                event_hook=event_hook,
                checkpoint_path=checkpoint_path,
                generation=automaton.generation,
                wave_index=w_idx,
                _report_out=wave_meta,
                aimd_config=aimd_config,
                checkpoint_salt=checkpoint_salt,
                checkpoint_fsync=checkpoint_fsync,
                requeue_on_queue_timeout=requeue_on_queue_timeout,
                _external_lock_keeper=lease_keeper,
                _shared_breaker_state=shared_breaker_state,
                _out_unsettled_futures=dag_unsettled_futures,
            )

            total_resumed += int(wave_meta.get("resumed_count", 0))
            cumulative_active_s += float(wave_meta.get("active_elapsed_s", 0.0) or 0.0)
            wt = wave_meta.get("trace_path")
            if isinstance(wt, Path):
                last_trace_path = wt
                trace_paths.append(wt)
            w_timings = wave_meta.get("timings")
            if isinstance(w_timings, dict):
                all_timings.update(w_timings)

            for r in wave_res:
                nid_r = str(r.get("id") or "")
                results_by_id[nid_r] = r
                try:
                    reducer.record(nid_r, r)
                except Exception:
                    pass

            # Evaluate wave quorum against FULL len(wave_ids), counting upstream-skipped as non-OK
            w_total = len(wave_ids)
            w_ok = sum(1 for n in wave_ids if results_by_id.get(n, {}).get("ok") and not results_by_id.get(n, {}).get("skipped"))
            w_skip = sum(1 for n in wave_ids if results_by_id.get(n, {}).get("skipped"))
            w_fail = sum(1 for n in wave_ids if not results_by_id.get(n, {}).get("ok") and not results_by_id.get(n, {}).get("skipped"))
            if q_policy == QuorumPolicy.ALL:
                w_quorum_ok = w_ok == w_total
            elif q_policy == QuorumPolicy.FAIL_FAST:
                w_quorum_ok = w_ok == w_total and w_fail == 0 and w_skip == 0
            elif q_policy == QuorumPolicy.MAJORITY:
                w_quorum_ok = w_ok >= ((w_total // 2) + 1)
            elif q_policy == QuorumPolicy.AT_LEAST:
                w_quorum_ok = w_ok >= min(w_total, quorum_at_least)
            else:
                w_quorum_ok = w_ok == w_total

            wave_metrics.append(
                {
                    "wave_index": w_idx,
                    "nodes": wave_ids,
                    "total": w_total,
                    "ok": w_ok,
                    "failed": w_fail,
                    "skipped": w_skip,
                    "breaker_tripped": wave_tripped,
                    "quorum_reached": w_quorum_ok,
                }
            )

            if wave_tripped:
                dag_breaker_tripped = True
                dag_kill_latched = dag_kill_latched or bool(wave_meta.get("kill_latched", False))
                dag_abort_reason = str(wave_meta.get("abort_reason") or "wave_breaker_tripped")
                automaton.request_graceful_reset(active_go=False, wave_id=f"{run_tag}-w{w_idx}")
            elif dep_pol == DepFailurePolicy.FAIL_FAST and (w_fail > 0 or w_skip > 0):
                dag_breaker_tripped = True
                dag_abort_reason = f"dep_failure_fail_fast:wave_{w_idx}"
                automaton.request_graceful_reset(active_go=False, wave_id=f"{run_tag}-w{w_idx}")
            elif q_policy == QuorumPolicy.FAIL_FAST and not w_quorum_ok:
                dag_breaker_tripped = True
                dag_abort_reason = f"kahn_quorum_impossible:{q_policy.value}"
                automaton.request_graceful_reset(active_go=False, wave_id=f"{run_tag}-w{w_idx}")

            _emit_event(
                event_hook,
                "wave_done",
                {"run_tag": run_tag, "wave_index": w_idx, "breaker_tripped": wave_tripped, "quorum_reached": w_quorum_ok},
            )

        wall_s = max(0.0, time.monotonic() - t_wall_start)
        ordered_all = [results_by_id[nid] for nid in plan.nodes if nid in results_by_id]
        p0_sha = compute_results_p0_sha256(ordered_all)
        ok_n = sum(1 for r in ordered_all if r.get("ok"))
        total_n = len(plan.nodes)
        cp_s, cp_nodes, par_eff = _compute_dag_timings_summary(plan, all_timings, wall_s, max_workers)
        fault_hist = compute_fault_histogram(ordered_all)
        try:
            receipt = reducer.finalize()
            red_root_sha = receipt.root_sha256
        except Exception:
            red_root_sha = ""

        if q_policy == QuorumPolicy.ALL:
            dag_quorum_ok = ok_n == total_n
        elif q_policy == QuorumPolicy.FAIL_FAST:
            dag_quorum_ok = ok_n == total_n
        elif q_policy == QuorumPolicy.MAJORITY:
            dag_quorum_ok = ok_n >= ((total_n // 2) + 1)
        elif q_policy == QuorumPolicy.AT_LEAST:
            dag_quorum_ok = ok_n >= min(total_n, quorum_at_least)
        else:
            dag_quorum_ok = ok_n == total_n

        dag_nodes_meta = [
            {
                "id": n,
                "deps": preds[n],
                "latency_ms": round(all_timings[n].duration_s * 1000.0, 3) if n in all_timings else 0.0,
            }
            for n in plan.nodes
        ]
        dag_metrics = {
            "schedule_mode": ScheduleMode.WAVES.value,
            "on_dep_failure": dep_pol.value,
            "dag_plan_sha256": plan.plan_sha256,
            "reduction_root_sha256": red_root_sha,
            "waves_count": len(plan.waves),
            "total": total_n,
            "ok": ok_n,
            "failed": sum(1 for r in ordered_all if not r.get("ok") and not r.get("skipped")),
            "skipped": sum(1 for r in ordered_all if r.get("skipped")),
            "resumed": total_resumed,
            "quorum_policy": q_policy.value,
            "quorum_reached": dag_quorum_ok,
            "wall_s": round(wall_s, 4),
            "critical_path_s": cp_s,
            "critical_path_nodes": cp_nodes,
            "parallelism_efficiency": par_eff,
            "fault_histogram": fault_hist,
            "waves": wave_metrics,
        }
        bundle_dir = write_audit_bundle(
            Path(audit_base_dir),
            run_id=run_tag,
            mode="kahn_dag",
            reason=dag_abort_reason if dag_breaker_tripped else "kahn_dag_ok",
            p0_sha256=p0_sha,
            diff_legacy_vs_kahn={
                "engine": "kahn_dag",
                "version": "3.1.0",
                "waves": [list(w) for w in plan.waves],
                "ok": ok_n,
                "total": total_n,
                "breaker_tripped": dag_breaker_tripped,
                "kill_latched": dag_kill_latched,
                "quorum_reached": dag_quorum_ok,
            },
            metrics=dag_metrics,
            replay_fixture={
                "ordered_ids": [str(r.get("id") or "") for r in ordered_all],
                "waves": [list(w) for w in plan.waves],
                "dag_plan_sha256": plan.plan_sha256,
            },
            dag_nodes=dag_nodes_meta,
            trace_records=ordered_all,
            trace_path=last_trace_path,
        )
        return KahnRunReport(
            run_tag=run_tag,
            ordered_results=ordered_all,
            waves=[list(w) for w in plan.waves],
            breaker_tripped=dag_breaker_tripped,
            kill_latched=dag_kill_latched,
            abort_reason=dag_abort_reason,
            p0_sha256=p0_sha,
            audit_bundle_dir=bundle_dir,
            trace_path=last_trace_path,
            metrics=dag_metrics,
            automaton_events=[f"{e[0]}:gen={e[1]}:{e[2]}" for e in automaton.events],
            resumed_count=total_resumed,
            dag_plan_sha256=plan.plan_sha256,
            critical_path_s=cp_s,
            critical_path_nodes=cp_nodes,
            parallelism_efficiency=par_eff,
            fault_histogram=fault_hist,
            trace_paths=trace_paths,
            reduction_root_sha256=red_root_sha,
        )
    finally:
        keeper_stopped = True
        if lease_keeper is not None:
            try:
                keeper_stopped = bool(lease_keeper.stop_and_join())
            except Exception:
                keeper_stopped = False
        if any(not f.done() for f in dag_unsettled_futures):
            dag_all_settled = False
        if work_lock is not None and keeper_stopped:
            if dag_all_settled:
                try:
                    work_lock.release()
                except Exception:
                    pass
            else:
                _defer_release_until_settled(work_lock, dag_unsettled_futures)
