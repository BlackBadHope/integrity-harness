"""Personalized Pop-on-Read Feed & Arrival-Delta Gating over Kahn Swarm + Integrity Bus.

100% Python stdlib, thread-safe, room-isolated (HumanX), Mind <= 8 KB safe, 0 MiB VRAM.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import heapq
import json
import re
import threading
import time
from typing import Any, Callable
import urllib.request

HARD_BYPASS_PREFIXES: tuple[str, ...] = (".kahn_kill", "killswitch", "/killswitch")
HARD_BYPASS_ROLES: frozenset[str] = frozenset({"arbiter", "owner", "killswitch"})
_WORD_RE = re.compile(r"[a-z0-9_./:-]{2,}|[\u0430-\u044f\u0451]{2,}", re.IGNORECASE)


@dataclass(frozen=True)
class WorkerProfile:
    worker_id: str
    room_id: str
    role: str
    task_brief: str
    owned_paths: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    spawn_ts: float = 0.0
    mind_digests: frozenset[str] = frozenset()

    def profile_text(self) -> str:
        parts = [self.task_brief.strip()]
        if self.owned_paths:
            parts.append("paths: " + " ".join(self.owned_paths))
        if self.tags:
            parts.append("tags: " + " ".join(self.tags))
        return " | ".join(p for p in parts if p)


@dataclass(frozen=True)
class FeedEvent:
    event_id: str
    room_id: str
    sender: str
    sender_role: str
    text: str
    posted_ts: float
    paths: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    mentions: tuple[str, ...] = ()
    reply_to_worker: str | None = None
    status: str = "active"
    supersedes_id: str | None = None

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.text.strip().encode("utf-8")).hexdigest()

    def event_text(self) -> str:
        parts = [self.text.strip()]
        if self.paths:
            parts.append("paths: " + " ".join(self.paths))
        if self.tags:
            parts.append("tags: " + " ".join(self.tags))
        return " | ".join(p for p in parts if p)


@dataclass(frozen=True)
class ScoreDecision:
    tier: int
    score: float
    source: str
    latency_ms: float
    bypass: bool = False


def is_hard_bypass(ev: FeedEvent, worker: WorkerProfile) -> tuple[bool, str]:
    low = ev.text.strip().lower()
    if any(low.startswith(p) or p in low for p in HARD_BYPASS_PREFIXES):
        return True, "killswitch_signal"
    if ev.sender_role.strip().lower() in HARD_BYPASS_ROLES:
        return True, f"role:{ev.sender_role.strip().lower()}"
    if ev.reply_to_worker and ev.reply_to_worker == worker.worker_id:
        return True, "direct_reply"
    if worker.worker_id in ev.mentions or f"@{worker.worker_id}" in ev.text:
        return True, "mention"
    return False, ""


def is_substantive_text_change(old_text: str, new_text: str, *, threshold: float = 0.15) -> bool:
    t1 = set(_WORD_RE.findall((old_text or "").lower()))
    t2 = set(_WORD_RE.findall((new_text or "").lower()))
    if not t1 and not t2:
        return False
    union = t1 | t2
    return (len(t1 ^ t2) / max(1, len(union))) >= float(threshold)


def heuristic_path_score(ev: FeedEvent, worker: WorkerProfile) -> float:
    epaths = tuple(p.replace("\\", "/").lower() for p in ev.paths)
    wpaths = tuple(p.replace("\\", "/").lower() for p in worker.owned_paths)
    path_hits = sum(
        1 for ep in epaths for wp in wpaths
        if ep and wp and (ep.startswith(wp) or wp.startswith(ep))
    )
    tag_hits = len({t.lower() for t in ev.tags} & {t.lower() for t in worker.tags})
    if path_hits > 0:
        return min(0.95, 0.55 + 0.15 * path_hits + 0.05 * tag_hits)
    if tag_hits > 0:
        return min(0.65, 0.35 + 0.10 * tag_hits)
    return 0.05


class LocalFeedScorer:
    """Semaphore-bounded feed scorer (local Model2Vec fn or :18923 HTTP) with instant heuristic fallback."""

    def __init__(
        self,
        model_fn: Callable[[FeedEvent, WorkerProfile], float] | None = None,
        *,
        endpoint_url: str = "http://127.0.0.1:18923/api/pantheon/score_feed",
        max_concurrency: int = 8,
        timeout_s: float = 0.012,
        low_threshold: float = 0.32,
        urgent_threshold: float = 0.68,
    ) -> None:
        self._model_fn = model_fn
        self._endpoint_url = endpoint_url
        self._sem = threading.BoundedSemaphore(max(1, int(max_concurrency)))
        self._timeout_s = max(0.001, float(timeout_s))
        self.low_threshold = float(low_threshold)
        self.urgent_threshold = float(urgent_threshold)
        self._lock = threading.Lock()
        self.fallback_count = 0
        self.bypass_count = 0
        self.scored_count = 0

    def _bucket(self, sim: float) -> int:
        if sim >= self.urgent_threshold:
            return 2
        if sim >= self.low_threshold:
            return 1
        return 0

    def _call_http(self, ev: FeedEvent, worker: WorkerProfile) -> tuple[int, float, str]:
        payload = json.dumps({
            "event": {
                "event_id": ev.event_id,
                "room_id": ev.room_id,
                "sender": ev.sender,
                "sender_role": ev.sender_role,
                "text": ev.text,
                "paths": list(ev.paths),
                "tags": list(ev.tags),
                "mentions": list(ev.mentions),
                "reply_to_worker": ev.reply_to_worker,
            },
            "worker": {
                "worker_id": worker.worker_id,
                "room_id": worker.room_id,
                "role": worker.role,
                "task_brief": worker.task_brief,
                "owned_paths": list(worker.owned_paths),
                "tags": list(worker.tags),
            },
            "low_threshold": self.low_threshold,
            "urgent_threshold": self.urgent_threshold,
        }).encode("utf-8")
        req = urllib.request.Request(
            self._endpoint_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return int(data["tier"]), float(data["score"]), str(data.get("source") or "sidecar_18923")

    def score(self, ev: FeedEvent, worker: WorkerProfile) -> ScoreDecision:
        t0 = time.perf_counter()
        bypass, reason = is_hard_bypass(ev, worker)
        if bypass:
            with self._lock:
                self.bypass_count += 1
                self.scored_count += 1
            return ScoreDecision(
                tier=2,
                score=1.0,
                source=f"bypass:{reason}",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                bypass=True,
            )
        acquired = self._sem.acquire(timeout=self._timeout_s)
        if not acquired:
            sim = heuristic_path_score(ev, worker)
            with self._lock:
                self.fallback_count += 1
                self.scored_count += 1
            return ScoreDecision(
                tier=self._bucket(sim),
                score=round(sim, 4),
                source="fallback:semaphore_saturated",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        try:
            if self._model_fn is not None:
                sim = float(self._model_fn(ev, worker))
                tier = self._bucket(sim)
                src = "model2vec_local"
            else:
                tier, sim, src = self._call_http(ev, worker)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            with self._lock:
                self.scored_count += 1
            return ScoreDecision(tier=tier, score=round(sim, 4), source=src, latency_ms=elapsed_ms)
        except Exception:
            sim = heuristic_path_score(ev, worker)
            with self._lock:
                self.fallback_count += 1
                self.scored_count += 1
            return ScoreDecision(
                tier=self._bucket(sim),
                score=round(sim, 4),
                source="fallback:exception",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        finally:
            self._sem.release()


class ArrivalDeltaGate:
    """Timer-free nudge controller: triggers only on new relevant arrivals with adaptive batch sizing."""

    def __init__(self, *, min_tools_between_nudges: int = 3) -> None:
        self.min_tools_between_nudges = max(1, int(min_tools_between_nudges))
        self._lock = threading.Lock()
        self._tools_since_nudge: dict[str, int] = {}
        self._last_seen_seq: dict[str, int] = {}

    def record_tool_call(self, worker_id: str) -> None:
        with self._lock:
            self._tools_since_nudge[worker_id] = self._tools_since_nudge.get(worker_id, 0) + 1

    def should_nudge(
        self,
        worker_id: str,
        *,
        latest_seq: int,
        unread_count: int,
        urgent_count: int,
    ) -> tuple[bool, int]:
        if unread_count <= 0:
            return False, 0
        with self._lock:
            if urgent_count > 0:
                self._tools_since_nudge[worker_id] = 0
                self._last_seen_seq[worker_id] = latest_seq
                return True, min(unread_count, 5)
            if latest_seq <= self._last_seen_seq.get(worker_id, 0):
                return False, 0
            if self._tools_since_nudge.get(worker_id, 0) < self.min_tools_between_nudges:
                return False, 0
            self._tools_since_nudge[worker_id] = 0
            self._last_seen_seq[worker_id] = latest_seq
            adaptive_batch = 1 if unread_count <= 2 else (3 if unread_count <= 6 else 5)
            return True, min(unread_count, adaptive_batch)


class PersonalizedFeedQueue:
    """Per-worker Pop-on-Read priority queue with room isolation, seed-on-spawn, and outdated eviction."""

    def __init__(
        self,
        scorer: LocalFeedScorer,
        *,
        max_per_worker: int = 64,
        min_tools_between_nudges: int = 3,
    ) -> None:
        self._scorer = scorer
        self._max_per_worker = max(4, int(max_per_worker))
        self.gate = ArrivalDeltaGate(min_tools_between_nudges=min_tools_between_nudges)
        self._lock = threading.RLock()
        self._workers: dict[str, WorkerProfile] = {}
        self._heaps: dict[str, list[tuple[int, float, int, str, FeedEvent]]] = {}
        self._events: dict[str, FeedEvent] = {}
        self._outdated_ids: set[str] = set()
        self._seq = 0
        self._worker_latest_seq: dict[str, int] = {}
        self._urgent_dropped = 0

    def register_worker(self, profile: WorkerProfile, *, seed_history: list[FeedEvent] | None = None) -> int:
        with self._lock:
            self._workers[profile.worker_id] = profile
            self._heaps.setdefault(profile.worker_id, [])
            self._worker_latest_seq.setdefault(profile.worker_id, 0)
        seeded = 0
        for ev in seed_history or ():
            if ev.body_sha256 in profile.mind_digests:
                continue
            if self._route_to_worker(ev, profile):
                seeded += 1
        return seeded

    def publish(self, ev: FeedEvent) -> int:
        with self._lock:
            prev = self._events.get(ev.event_id)
            if ev.status == "outdated":
                self._outdated_ids.add(ev.event_id)
                self._events[ev.event_id] = ev
                return 0
            if ev.supersedes_id:
                self._outdated_ids.add(ev.supersedes_id)
            if prev is not None and not is_substantive_text_change(prev.text, ev.text):
                self._events[ev.event_id] = ev
                return 0
            self._events[ev.event_id] = ev
            targets = [w for w in self._workers.values() if w.room_id == ev.room_id]
        delivered = 0
        for w in targets:
            if self._route_to_worker(ev, w):
                delivered += 1
        return delivered

    def _route_to_worker(self, ev: FeedEvent, worker: WorkerProfile) -> bool:
        if ev.room_id != worker.room_id or ev.event_id in self._outdated_ids:
            return False
        dec = self._scorer.score(ev, worker)
        if dec.tier <= 0:
            return False
        with self._lock:
            self._purge_outdated_locked(worker.worker_id)
            h = self._heaps.setdefault(worker.worker_id, [])
            h[:] = [item for item in h if item[3] != ev.event_id]
            heapq.heapify(h)
            if len(h) >= self._max_per_worker:
                h.sort()
                evicted = h.pop()
                if -evicted[0] >= 2:
                    self._urgent_dropped += 1
                heapq.heapify(h)
            self._seq += 1
            heapq.heappush(h, (-dec.tier, -dec.score, self._seq, ev.event_id, ev))
            self._worker_latest_seq[worker.worker_id] = self._seq
        return True

    def _purge_outdated_locked(self, worker_id: str) -> None:
        h = self._heaps.get(worker_id)
        if not h:
            return
        cleaned = [item for item in h if item[3] not in self._outdated_ids]
        if len(cleaned) != len(h):
            heapq.heapify(cleaned)
            self._heaps[worker_id] = cleaned

    def piggyback_hint(self, worker_id: str) -> str:
        with self._lock:
            self._purge_outdated_locked(worker_id)
            h = self._heaps.get(worker_id, [])
            if not h:
                return ""
            urgent = sum(1 for item in h if -item[0] >= 2)
            return f"[feed] unread_relevant={len(h)} urgent={urgent}"

    def check_nudge(self, worker_id: str) -> tuple[bool, int, str]:
        with self._lock:
            self._purge_outdated_locked(worker_id)
            h = self._heaps.get(worker_id, [])
            unread = len(h)
            urgent = sum(1 for item in h if -item[0] >= 2)
            latest_seq = self._worker_latest_seq.get(worker_id, 0)
            hint = f"[feed] unread_relevant={unread} urgent={urgent}" if unread else ""
        nudge, batch = self.gate.should_nudge(
            worker_id,
            latest_seq=latest_seq,
            unread_count=unread,
            urgent_count=urgent,
        )
        return nudge, batch, hint

    def pop_batch(self, worker_id: str, limit: int = 5) -> list[FeedEvent]:
        with self._lock:
            self._purge_outdated_locked(worker_id)
            h = self._heaps.get(worker_id, [])
            out: list[FeedEvent] = []
            while h and len(out) < max(1, int(limit)):
                _, _, _, _, ev = heapq.heappop(h)
                out.append(ev)
            return out

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "workers": len(self._workers),
                "events_tracked": len(self._events),
                "outdated_count": len(self._outdated_ids),
                "urgent_dropped": self._urgent_dropped,
                "scorer_fallback_count": self._scorer.fallback_count,
                "scorer_bypass_count": self._scorer.bypass_count,
                "scorer_total": self._scorer.scored_count,
            }
