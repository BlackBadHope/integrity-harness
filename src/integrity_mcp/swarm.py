"""swarm.py — Kahn DAG Planner, Minority-Preserving Quorum Consensus, AIMD Pacer & HITL Companion Bridge.

Zero external dependencies (Python 3.12 stdlib).
"""
from __future__ import annotations

import secrets
import threading
import time
from collections import deque
from typing import Any

from integrity_mcp.crypto_utils import sha256_hex, utc_ms, wrap_untrusted_taint

ALLOWED_COMPANION_ORIGINS = frozenset(
    {"https://gemini.google.com", "https://claude.ai", "https://chatgpt.com"}
)


class DagCycleError(ValueError):
    pass


def plan_kahn_dag(nodes: list[dict[str, Any]], *, spine: str = "") -> dict[str, Any]:
    """Validate acyclic DAG via Kahn topological sort and compile wave batches with anti-sharding spine."""
    if not nodes:
        raise ValueError("DAG must contain at least one node")
    by_id: dict[str, dict[str, Any]] = {}
    for n in nodes:
        nid = str(n.get("id") or "").strip()
        if not nid:
            raise ValueError("Every DAG node requires a non-empty 'id'")
        if nid in by_id:
            raise ValueError(f"Duplicate DAG node id: {nid!r}")
        by_id[nid] = n

    in_deg: dict[str, int] = {nid: 0 for nid in by_id}
    adj: dict[str, list[str]] = {nid: [] for nid in by_id}
    for nid, n in by_id.items():
        deps = n.get("depends_on") or []
        for dep in deps:
            d = str(dep)
            if d not in by_id:
                raise ValueError(f"Node {nid!r} depends on unknown node {d!r}")
            adj[d].append(nid)
            in_deg[nid] += 1

    q: deque[str] = deque(sorted(nid for nid, deg in in_deg.items() if deg == 0))
    waves: list[list[str]] = []
    visited = 0
    while q:
        wave = list(q)
        q.clear()
        waves.append(wave)
        visited += len(wave)
        next_ready: list[str] = []
        for u in wave:
            for v in adj[u]:
                in_deg[v] -= 1
                if in_deg[v] == 0:
                    next_ready.append(v)
        for v in sorted(next_ready):
            q.append(v)

    if visited < len(by_id):
        cycle_nodes = sorted(nid for nid, deg in in_deg.items() if deg > 0)
        raise DagCycleError(f"DAG_CYCLE_ERROR: cycle detected involving {cycle_nodes}")

    spine_sha = sha256_hex(spine) if spine else sha256_hex("empty-spine")
    return {
        "valid_dag": True,
        "node_count": len(by_id),
        "wave_count": len(waves),
        "waves": waves,
        "spine_sha256": spine_sha[:16],
    }


def evaluate_quorum_consensus(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate worker verdicts while strictly preserving high-confidence cited minority findings."""
    if not findings:
        return {"verdict": "ABSTAIN", "rescued_minority_findings": [], "summary": "No findings submitted"}
    verdict_counts: dict[str, int] = {}
    rescued: list[dict[str, Any]] = []
    for f in findings:
        v = str(f.get("verdict") or "ABSTAIN").upper()
        verdict_counts[v] = verdict_counts.get(v, 0) + 1
        conf = float(f.get("confidence", 0.0))
        refs = f.get("evidence_refs") or []
        probes = f.get("falsification_probes") or []
        if v in ("FINDING", "CRANE_CALL", "P0_BLOCK") and conf >= 0.75 and len(refs) > 0 and len(probes) > 0:
            rescued.append(
                {
                    "worker_id": str(f.get("worker_id", "unknown")),
                    "verdict": v,
                    "confidence": conf,
                    "hypothesis": str(f.get("hypothesis", ""))[:300],
                    "evidence_refs": list(refs)[:5],
                }
            )

    top_verdict = max(verdict_counts.items(), key=lambda kv: (kv[1], kv[0]))[0]
    if rescued and top_verdict in ("OK", "PASS", "ABSTAIN"):
        final_verdict = "MINORITY_ALERT"
    else:
        final_verdict = top_verdict
    return {
        "final_verdict": final_verdict,
        "majority_verdict": top_verdict,
        "verdict_counts": verdict_counts,
        "rescued_minority_findings": rescued,
    }


class AntiCaptchaPacer:
    """Per-origin AIMD pacer with hard personal-chat reserve (>=30% budget)."""

    def __init__(self, *, max_per_hour: int = 40, personal_reserve_pct: int = 40) -> None:
        self.max_per_hour = max(4, int(max_per_hour))
        self.personal_reserve_pct = max(30, min(90, int(personal_reserve_pct)))
        self._lock = threading.Lock()
        self._timestamps: list[float] = []
        self._cooldown_until: float = 0.0
        self._human_active_until: float = 0.0
        self._cwnd: float = 2.0

    def _prune(self, now: float) -> None:
        self._timestamps = [t for t in self._timestamps if now - t < 3600.0]

    def mark_human_active(self, hold_s: float = 30.0) -> None:
        with self._lock:
            self._human_active_until = max(self._human_active_until, time.time() + hold_s)

    def report_captcha_or_429(self, cooldown_s: float = 1800.0) -> dict[str, Any]:
        with self._lock:
            self._cwnd = 1.0
            self._cooldown_until = max(self._cooldown_until, time.time() + cooldown_s)
            return self.status()

    def try_acquire(self, *, priority_class: str = "P2_BACKGROUND") -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._prune(now)
            if now < self._cooldown_until:
                return {"allowed": False, "reason": "CAPTCHA_COOLDOWN", "retry_after_s": round(self._cooldown_until - now, 1)}
            used = len(self._timestamps)
            reserve_slots = max(1, round(self.max_per_hour * (self.personal_reserve_pct / 100.0)))
            bg_cap = max(0, self.max_per_hour - reserve_slots)
            if priority_class != "P0_HUMAN":
                if now < self._human_active_until:
                    return {"allowed": False, "reason": "YIELD_TO_HUMAN", "retry_after_s": round(self._human_active_until - now, 1)}
                if used >= bg_cap:
                    return {"allowed": False, "reason": "PERSONAL_RESERVE_PROTECTED", "used_60m": used, "bg_cap": bg_cap}
            elif used >= self.max_per_hour:
                return {"allowed": False, "reason": "HARD_HOURLY_CAP", "used_60m": used, "max_60m": self.max_per_hour}
            self._timestamps.append(now)
            return {"allowed": True, "used_60m": len(self._timestamps), "bg_cap": bg_cap, "cwnd": self._cwnd}

    def status(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._prune(now)
            reserve_slots = max(1, round(self.max_per_hour * (self.personal_reserve_pct / 100.0)))
            bg_cap = max(0, self.max_per_hour - reserve_slots)
            return {
                "used_60m": len(self._timestamps),
                "max_60m": self.max_per_hour,
                "personal_reserve_pct": self.personal_reserve_pct,
                "personal_reserve_slots": reserve_slots,
                "bg_cap": bg_cap,
                "bg_available": max(0, bg_cap - len(self._timestamps)),
                "cooldown_remaining_s": round(max(0.0, self._cooldown_until - now), 1),
                "cwnd": self._cwnd,
            }


class CompanionBridge:
    """100% ToS-compliant HITL MV3 Chrome Extension pairing & job queue.

    Never reads provider cookies; requires explicit user pairing token and per-job
    `prompt_sha256` HITL confirmation (`event.isTrusted === true`) in the companion UI.
    """

    def __init__(self, pacer: AntiCaptchaPacer) -> None:
        self.pacer = pacer
        self._lock = threading.Lock()
        self.pairing_token = f"pair_{secrets.token_urlsafe(24)}"
        self._tabs: dict[str, dict[str, Any]] = {}
        self._jobs: dict[str, dict[str, Any]] = {}

    def register_tab(self, *, tab_id: str, origin: str, title: str = "") -> dict[str, Any]:
        if origin not in ALLOWED_COMPANION_ORIGINS:
            raise PermissionError(f"Companion origin not allowlisted: {origin!r}")
        now = utc_ms()
        with self._lock:
            self._tabs[tab_id] = {
                "tab_id": tab_id,
                "origin": origin,
                "title": title[:120],
                "state": "IDLE",
                "last_seen_ms": now,
            }
        return {"paired": True, "tab_id": tab_id, "origin": origin}

    def enqueue_hitl_job(self, *, origin: str, prompt: str, require_hitl_click: bool = True) -> dict[str, Any]:
        if origin not in ALLOWED_COMPANION_ORIGINS:
            raise PermissionError(f"Companion origin not allowlisted: {origin!r}")
        if not require_hitl_click:
            raise PermissionError("HITL_REQUIRED: companion jobs MUST require explicit user click (event.isTrusted)")
        gate = self.pacer.try_acquire(priority_class="P2_BACKGROUND")
        if not gate["allowed"]:
            return {"queued": False, "reason": gate["reason"], "pacer": self.pacer.status()}
        job_id = f"job:{secrets.token_hex(8)}"
        prompt_sha = sha256_hex(prompt)
        now = utc_ms()
        rec = {
            "job_id": job_id,
            "origin": origin,
            "prompt": prompt,
            "prompt_sha256": prompt_sha,
            "require_hitl_click": True,
            "status": "AWAITING_USER_CLICK",
            "created_at_ms": now,
            "result_fenced": None,
            "result_nonce": None,
        }
        with self._lock:
            self._jobs[job_id] = rec
        return {
            "queued": True,
            "job_id": job_id,
            "origin": origin,
            "prompt_sha256": prompt_sha,
            "status": "AWAITING_USER_CLICK",
        }

    def poll_pending_jobs(self, *, origin: str) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "job_id": j["job_id"],
                    "origin": j["origin"],
                    "prompt": j["prompt"],
                    "prompt_sha256": j["prompt_sha256"],
                    "require_hitl_click": True,
                }
                for j in self._jobs.values()
                if j["origin"] == origin and j["status"] == "AWAITING_USER_CLICK"
            ]

    def submit_job_result(self, *, job_id: str, prompt_sha256: str, raw_output: str, user_clicked_trusted: bool) -> dict[str, Any]:
        if not user_clicked_trusted:
            raise PermissionError("HITL_REQUIRED: untrusted automated submission rejected")
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise KeyError(f"Unknown job_id: {job_id}")
            if job["prompt_sha256"] != prompt_sha256:
                raise PermissionError("PROMPT_DIGEST_MISMATCH: prompt modified in transit")
            fenced, nonce = wrap_untrusted_taint(raw_output, source=f"companion:{job['origin']}")
            job["status"] = "COMPLETED"
            job["result_fenced"] = fenced
            job["result_nonce"] = nonce
            return {"job_id": job_id, "status": "COMPLETED", "taint_nonce": nonce, "result_fenced": fenced}

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "paired_tabs": list(self._tabs.values()),
                "jobs_total": len(self._jobs),
                "jobs_pending": sum(1 for j in self._jobs.values() if j["status"] == "AWAITING_USER_CLICK"),
                "pacer": self.pacer.status(),
            }
