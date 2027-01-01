"""Kahn Process Network primitives v3.0.0 (BoundedChannel, QuorumWaveBarrier, DelayFby,
SubgraphAutomaton, DupGuard, GraphValidator + ExecutionPlan, DeterministicReducer).

100% Python stdlib, thread-safe, deterministic, 100% backward-compatible with v2.3.0 callers.
"""
from __future__ import annotations

from collections import OrderedDict, deque
import copy
from dataclasses import dataclass
import hashlib
import math
import threading
import time
from types import MappingProxyType
from typing import Any, Callable

from kahn_swarm.contracts import (
    QuorumPolicy,
    SessionContract,
    StaleGenerationError,
    TickEnvelope,
    canonical_json_bytes,
)


class BarrierPauseLeaseExpired(RuntimeError):
    """Raised when a pause state lease or cumulative cap expires."""


class WaveSupersededError(RuntimeError):
    """Raised when an envelope targets a superseded or future wave/generation."""


class DuplicateNodeResultError(ValueError):
    """Raised when a duplicate node_id result arrives with allow_overwrite=False."""


class DupGuardRejectedError(RuntimeError):
    """Raised when a duplicate mutating/non-mutating dispatch nonce is rejected."""


class GraphCycleError(ValueError):
    """Raised when a cycle without a DelayFby node is detected in a Kahn DAG."""

    def __init__(self, message: str, *, cycle_path: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.cycle_path: tuple[str, ...] = tuple(cycle_path)


class GraphValidationError(ValueError):
    """Raised when a Kahn DAG definition contains invalid nodes, edges, or weights."""


class _ChannelEOF:
    """Singleton sentinel returned when a closed BoundedChannel is drained."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "CHANNEL_EOF"

    def __bool__(self) -> bool:
        return False


CHANNEL_EOF = _ChannelEOF()
EOF = CHANNEL_EOF


class BoundedChannel:
    """Thread-safe bounded KPN channel with blocking/EOF semantics & watermark hysteresis.

    Accounting invariant at every quiescent point:
        enqueued == dequeued + depth + dropped
    """

    def __init__(
        self,
        contract: SessionContract,
        *,
        high_watermark_ratio: float = 0.8,
        low_watermark_ratio: float = 0.5,
        on_watermark: Callable[[str, int, int], None] | None = None,
    ) -> None:
        hw = float(high_watermark_ratio)
        lw = float(low_watermark_ratio)
        if not (math.isfinite(lw) and math.isfinite(hw) and 0.0 < lw <= hw <= 1.0):
            raise ValueError("Watermark ratios must satisfy 0.0 < low_watermark_ratio <= high_watermark_ratio <= 1.0")
        self._contract = contract
        self._cap = max(1, int(contract.capacity_authority))
        self._high_ratio = hw
        self._low_ratio = lw
        self._on_watermark = on_watermark
        self._high_water_active = False
        self._high_water_events = 0
        self._wm_seq = 0
        self._wm_dispatched_seq = 0
        self._cb_lock = threading.Lock()
        self._buf: deque[TickEnvelope] = deque()
        self._lock = threading.RLock()
        self._not_full = threading.Condition(self._lock)
        self._not_empty = threading.Condition(self._lock)
        self._closed = False
        self._enqueued = 0
        self._dequeued = 0
        self._rejected = 0
        self._dropped = 0
        self._put_timeouts = 0
        self._get_timeouts = 0
        self._waiters_put = 0
        self._waiters_get = 0
        self._high_water = 0

    @property
    def capacity(self) -> int:
        with self._lock:
            return self._cap

    @property
    def is_closed(self) -> bool:
        with self._lock:
            return self._closed

    def _check_watermark_locked(self) -> tuple[int, str, int, int] | None:
        depth = len(self._buf)
        cap = self._cap
        hi_thresh = max(1, int(math.ceil(cap * self._high_ratio)))
        lo_thresh = int(math.floor(cap * self._low_ratio))
        if not self._high_water_active and depth >= hi_thresh:
            self._high_water_active = True
            self._high_water_events += 1
            self._wm_seq += 1
            return (self._wm_seq, "HIGH", depth, cap)
        if self._high_water_active and depth <= lo_thresh:
            self._high_water_active = False
            self._wm_seq += 1
            return (self._wm_seq, "LOW", depth, cap)
        return None

    def _fire_watermark(self, ev: tuple[int, str, int, int] | None) -> None:
        if ev is None or self._on_watermark is None:
            return
        seq, state, depth, cap = ev
        with self._cb_lock:
            if seq <= self._wm_dispatched_seq:
                return
            self._wm_dispatched_seq = seq
            try:
                self._on_watermark(state, depth, cap)
            except Exception:
                pass

    def set_capacity_authority(self, new_cap: int) -> None:
        if isinstance(new_cap, bool) or int(new_cap) < 1:
            raise ValueError("capacity_authority must be >= 1")
        wm_ev: tuple[int, str, int, int] | None = None
        with self._lock:
            self._cap = int(new_cap)
            wm_ev = self._check_watermark_locked()
            self._not_full.notify_all()
        self._fire_watermark(wm_ev)

    def __len__(self) -> int:
        with self._lock:
            return len(self._buf)

    def try_put(self, item: TickEnvelope) -> bool:
        wm_ev: tuple[int, str, int, int] | None = None
        with self._lock:
            if self._closed or len(self._buf) >= self._cap:
                self._rejected += 1
                return False
            self._buf.append(item)
            self._enqueued += 1
            if len(self._buf) > self._high_water:
                self._high_water = len(self._buf)
            wm_ev = self._check_watermark_locked()
            self._not_empty.notify()
        self._fire_watermark(wm_ev)
        return True

    def put(self, item: TickEnvelope, *, timeout_s: float | None = None) -> bool:
        if timeout_s is None:
            return self.try_put(item)
        return self.put_blocking(item, timeout_s=timeout_s)

    def put_blocking(self, item: TickEnvelope, *, timeout_s: float | None = None) -> bool:
        """Block until space is available (or channel closes / timeout_s elapses)."""
        if timeout_s is not None:
            t_val = float(timeout_s)
            if not math.isfinite(t_val):
                raise ValueError("timeout_s must be finite")
            deadline: float | None = time.monotonic() + max(0.0, t_val)
        else:
            deadline = None

        wm_ev: tuple[int, str, int, int] | None = None
        with self._not_full:
            while not self._closed and len(self._buf) >= self._cap:
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        self._rejected += 1
                        self._put_timeouts += 1
                        return False
                else:
                    rem = None
                self._waiters_put += 1
                try:
                    self._not_full.wait(timeout=rem)
                finally:
                    self._waiters_put -= 1
            if self._closed:
                self._rejected += 1
                return False
            self._buf.append(item)
            self._enqueued += 1
            if len(self._buf) > self._high_water:
                self._high_water = len(self._buf)
            wm_ev = self._check_watermark_locked()
            self._not_empty.notify()
        self._fire_watermark(wm_ev)
        return True

    def get(self) -> TickEnvelope | None:
        wm_ev: tuple[int, str, int, int] | None = None
        with self._lock:
            if not self._buf:
                return None
            item = self._buf.popleft()
            self._dequeued += 1
            wm_ev = self._check_watermark_locked()
            self._not_full.notify()
        self._fire_watermark(wm_ev)
        return item

    def try_get(self) -> TickEnvelope | _ChannelEOF | None:
        """Non-blocking get distinguishing CHANNEL_EOF (closed & empty) from open-empty (None)."""
        wm_ev: tuple[int, str, int, int] | None = None
        with self._lock:
            if not self._buf:
                return CHANNEL_EOF if self._closed else None
            item = self._buf.popleft()
            self._dequeued += 1
            wm_ev = self._check_watermark_locked()
            self._not_full.notify()
        self._fire_watermark(wm_ev)
        return item

    def get_blocking(
        self,
        *,
        timeout_s: float | None = None,
        eof_sentinel: bool = False,
    ) -> TickEnvelope | _ChannelEOF | None:
        """Block until an item arrives, channel closes, or timeout_s elapses."""
        if timeout_s is not None:
            t_val = float(timeout_s)
            if not math.isfinite(t_val):
                raise ValueError("timeout_s must be finite")
            deadline: float | None = time.monotonic() + max(0.0, t_val)
        else:
            deadline = None

        wm_ev: tuple[int, str, int, int] | None = None
        with self._not_empty:
            while not self._buf and not self._closed:
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        self._get_timeouts += 1
                        return None
                else:
                    rem = None
                self._waiters_get += 1
                try:
                    self._not_empty.wait(timeout=rem)
                finally:
                    self._waiters_get -= 1
            if not self._buf:
                return CHANNEL_EOF if eof_sentinel else None
            item = self._buf.popleft()
            self._dequeued += 1
            wm_ev = self._check_watermark_locked()
            self._not_full.notify()
        self._fire_watermark(wm_ev)
        return item

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._not_full.notify_all()
            self._not_empty.notify_all()

    def clear(self) -> int:
        wm_ev: tuple[int, str, int, int] | None = None
        with self._lock:
            n = len(self._buf)
            self._buf.clear()
            self._dropped += n
            wm_ev = self._check_watermark_locked()
            self._not_full.notify_all()
        self._fire_watermark(wm_ev)
        return n

    def stats(self) -> dict[str, int | float | bool]:
        with self._lock:
            return {
                "capacity": self._cap,
                "depth": len(self._buf),
                "enqueued": self._enqueued,
                "dequeued": self._dequeued,
                "rejected": self._rejected,
                "dropped": self._dropped,
                "high_water_mark": self._high_water,
                "closed": self._closed,
                "put_timeouts": self._put_timeouts,
                "get_timeouts": self._get_timeouts,
                "high_water_events": self._high_water_events,
                "high_water_active": self._high_water_active,
                "waiters_put": self._waiters_put,
                "waiters_get": self._waiters_get,
            }


_SUPPORTED_PAUSE_STATES = frozenset({"WAIT_GO", "COMPACTING", "PACER_WAIT", "INTERACTIVE_YIELD"})
DEFAULT_INTERACTIVE_YIELD_CAP_S = 300.0


class QuorumWaveBarrier:
    """Thread-safe active-time wave barrier with atomic pause leases and quorum policies."""

    def __init__(
        self,
        *,
        wave_id: str,
        generation: int,
        quorum: int,
        active_budget_s: float = 90.0,
        wait_go_cap_s: float = 600.0,
        compacting_cap_s: float = 120.0,
        pacer_wait_cap_s: float = 600.0,
        lease_ttl_s: float = 25.0,
        quorum_policy: QuorumPolicy = QuorumPolicy.ALL,
        allow_overwrite: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(quorum, bool) or int(quorum) < 1:
            raise ValueError("quorum must be >= 1")
        if isinstance(active_budget_s, bool) or not math.isfinite(float(active_budget_s)) or float(active_budget_s) <= 0.0:
            raise ValueError("active_budget_s must be finite and > 0")
        if isinstance(lease_ttl_s, bool) or not math.isfinite(float(lease_ttl_s)) or float(lease_ttl_s) <= 0.0:
            raise ValueError("lease_ttl_s must be finite and > 0")
        for cap_name, cap_val in (
            ("wait_go_cap_s", wait_go_cap_s),
            ("compacting_cap_s", compacting_cap_s),
            ("pacer_wait_cap_s", pacer_wait_cap_s),
        ):
            if isinstance(cap_val, bool) or not math.isfinite(float(cap_val)) or float(cap_val) < 0.0:
                raise ValueError(f"{cap_name} must be finite and >= 0")
        self.wave_id = str(wave_id)
        self.generation = int(generation)
        self.quorum = int(quorum)
        self.active_budget_s = float(active_budget_s)
        self.wait_go_cap_s = float(wait_go_cap_s)
        self.compacting_cap_s = float(compacting_cap_s)
        self.pacer_wait_cap_s = float(pacer_wait_cap_s)
        self.interactive_yield_cap_s = float(DEFAULT_INTERACTIVE_YIELD_CAP_S)
        self.lease_ttl_s = float(lease_ttl_s)
        self.quorum_policy = (
            quorum_policy if isinstance(quorum_policy, QuorumPolicy) else QuorumPolicy(str(quorum_policy))
        )
        self.allow_overwrite = bool(allow_overwrite)
        self._clock = clock
        self._lock = threading.RLock()
        self._last_ts = float(clock())
        self._active_elapsed = 0.0
        self._pause_state: str | None = None
        self._pause_started = 0.0
        self._lease_renewed = 0.0
        self._paused_total_by_state: dict[str, float] = {}
        self._completed: dict[str, dict[str, Any]] = {}

    def _cap_for_state(self, state: str) -> float:
        if state == "WAIT_GO":
            return self.wait_go_cap_s
        if state == "PACER_WAIT":
            return self.pacer_wait_cap_s
        if state == "INTERACTIVE_YIELD":
            return self.interactive_yield_cap_s
        return self.compacting_cap_s

    def _advance_locked(self, now: float | None = None) -> float:
        cur = float(self._clock()) if now is None else float(now)
        dt = max(0.0, cur - self._last_ts)
        self._last_ts = cur
        if self._pause_state is None:
            self._active_elapsed += dt
            return cur
        st = self._pause_state
        lease_exp = self._lease_renewed + self.lease_ttl_s
        cap = self._cap_for_state(st)
        prior_paused = self._paused_total_by_state.get(st, 0.0)
        rem_cap = max(0.0, cap - prior_paused)
        cap_exp = self._pause_started + rem_cap
        interval_elapsed = max(0.0, cur - self._pause_started)
        if max(0.0, cur - self._lease_renewed) > self.lease_ttl_s:
            self._paused_total_by_state[st] = prior_paused + min(
                interval_elapsed, max(0.0, min(lease_exp, cap_exp) - self._pause_started)
            )
            self._pause_state = None
            self._active_elapsed += max(0.0, cur - min(lease_exp, cap_exp))
            raise BarrierPauseLeaseExpired(f"Pause lease expired in state {st}")
        if (prior_paused + interval_elapsed) > cap:
            self._paused_total_by_state[st] = cap
            self._pause_state = None
            self._active_elapsed += max(0.0, cur - cap_exp)
            raise BarrierPauseLeaseExpired(f"Pause cap ({cap}s) exceeded in state {st}")
        return cur

    def enter_pause(self, state: str) -> None:
        if state not in _SUPPORTED_PAUSE_STATES:
            raise ValueError(f"Unsupported pause state: {state}")
        with self._lock:
            now = float(self._clock())
            self._advance_locked(now)
            if self._pause_state is not None:
                if self._pause_state == state:
                    self._lease_renewed = now
                    return
                raise RuntimeError(f"Barrier already paused in state {self._pause_state}")
            cap = self._cap_for_state(state)
            if self._paused_total_by_state.get(state, 0.0) >= cap:
                raise BarrierPauseLeaseExpired(f"Cumulative pause cap ({cap}s) already exhausted in state {state}")
            self._pause_state = state
            self._pause_started = now
            self._lease_renewed = now

    def renew_pause_lease(self) -> None:
        with self._lock:
            if self._pause_state is not None:
                now = float(self._clock())
                self._advance_locked(now)
                self._lease_renewed = now

    def exit_pause(self) -> float:
        """Exit active pause and return elapsed pause duration (0.0 if not paused)."""
        with self._lock:
            now = float(self._clock())
            if self._pause_state is None:
                self._advance_locked(now)
                return 0.0
            st = self._pause_state
            self._advance_locked(now)
            paused_for = max(0.0, now - self._pause_started)
            self._paused_total_by_state[st] = self._paused_total_by_state.get(st, 0.0) + paused_for
            self._pause_state = None
            return paused_for

    def record_result(self, env: TickEnvelope) -> None:
        with self._lock:
            now = float(self._clock())
            # Atomic check: validate pause lease/cap BEFORE mutating _completed so callers can cleanly retry
            self._advance_locked(now)
            if env.generation < self.generation:
                raise StaleGenerationError(
                    f"Rejected stale generation {env.generation} < {self.generation}"
                )
            if env.generation > self.generation:
                raise WaveSupersededError(
                    f"Rejected future generation {env.generation} > {self.generation}"
                )
            if env.wave_id != self.wave_id:
                raise WaveSupersededError(f"Wave mismatch {env.wave_id} != {self.wave_id}")
            if not self.allow_overwrite and env.node_id in self._completed:
                raise DuplicateNodeResultError(
                    f"Duplicate node_id result rejected in wave {self.wave_id}: {env.node_id}"
                )
            self._completed[env.node_id] = copy.deepcopy(dict(env.payload))

    @property
    def active_elapsed_s(self) -> float:
        with self._lock:
            self._advance_locked(float(self._clock()))
            return self._active_elapsed

    @property
    def completed_count(self) -> int:
        with self._lock:
            return len(self._completed)

    @property
    def ok_count(self) -> int:
        with self._lock:
            return sum(1 for v in self._completed.values() if bool(v.get("ok", True)))

    @property
    def failed_count(self) -> int:
        with self._lock:
            return sum(1 for v in self._completed.values() if not bool(v.get("ok", True)))

    def is_quorum_reached(self) -> bool:
        with self._lock:
            self._advance_locked(float(self._clock()))
            if self.quorum_policy == QuorumPolicy.ALL:
                return len(self._completed) >= self.quorum
            if self.quorum_policy == QuorumPolicy.MAJORITY:
                return self.ok_count >= ((self.quorum // 2) + 1)
            if self.quorum_policy == QuorumPolicy.AT_LEAST:
                return self.ok_count >= self.quorum
            if self.quorum_policy == QuorumPolicy.FAIL_FAST:
                return self.failed_count == 0 and len(self._completed) >= self.quorum
            return len(self._completed) >= self.quorum

    def is_quorum_impossible(self, total_nodes: int) -> bool:
        """Return True if remaining uncompleted nodes can no longer satisfy quorum_policy."""
        with self._lock:
            remaining = max(0, int(total_nodes) - len(self._completed))
            if self.quorum_policy == QuorumPolicy.ALL:
                return (len(self._completed) + remaining) < self.quorum
            if self.quorum_policy == QuorumPolicy.FAIL_FAST:
                return self.failed_count > 0 or (len(self._completed) + remaining) < self.quorum
            if self.quorum_policy == QuorumPolicy.MAJORITY:
                need = (self.quorum // 2) + 1
                return (self.ok_count + remaining) < need
            if self.quorum_policy == QuorumPolicy.AT_LEAST:
                return (self.ok_count + remaining) < self.quorum
            return False

    def is_active_budget_exceeded(self) -> bool:
        with self._lock:
            self._advance_locked(float(self._clock()))
            return self._active_elapsed > self.active_budget_s

    def ordered_results(self) -> list[tuple[str, dict[str, Any]]]:
        """Deterministic control-plane ordering by node_id (confluent regardless of jitter)."""
        with self._lock:
            return [(k, copy.deepcopy(self._completed[k])) for k in sorted(self._completed.keys())]


class DelayFby:
    """Bounded, session-isolated synchronous `fby` state carrier (LEAKS=0)."""

    def __init__(
        self,
        ttl_s: float = 120.0,
        clock: Callable[[], float] = time.monotonic,
        *,
        max_entries: int = 10_000,
    ) -> None:
        if not math.isfinite(float(ttl_s)) or float(ttl_s) <= 0.0:
            raise ValueError("ttl_s must be finite and > 0")
        if isinstance(max_entries, bool) or int(max_entries) < 1:
            raise ValueError("max_entries must be >= 1")
        self.ttl_s = float(ttl_s)
        self._clock = clock
        self._max_entries = int(max_entries)
        self._lock = threading.RLock()
        self._slots: OrderedDict[tuple[str, str], tuple[dict[str, Any], float]] = OrderedDict()

    def prune_expired(self) -> int:
        """Evict all expired entries and return count removed."""
        with self._lock:
            now = float(self._clock())
            dead = [k for k, (_, ts) in self._slots.items() if (now - ts) > self.ttl_s]
            for k in dead:
                del self._slots[k]
            return len(dead)

    def put(self, session_id: str, value: dict[str, Any], *, key: str = "default") -> None:
        with self._lock:
            now = float(self._clock())
            while self._slots:
                oldest_k, (_, oldest_ts) = next(iter(self._slots.items()))
                if (now - oldest_ts) > self.ttl_s:
                    self._slots.popitem(last=False)
                else:
                    break
            slot_key = (str(session_id), str(key))
            if slot_key in self._slots:
                self._slots.move_to_end(slot_key)
            self._slots[slot_key] = (copy.deepcopy(dict(value)), now)
            while len(self._slots) > self._max_entries:
                self._slots.popitem(last=False)

    def get(self, session_id: str, *, key: str = "default") -> tuple[dict[str, Any] | None, bool]:
        """Return (value, needs_rehydrate=False) if fresh for session_id, else (None, True); never wipes other sessions."""
        with self._lock:
            slot_key = (str(session_id), str(key))
            slot = self._slots.get(slot_key)
            if slot is None:
                return None, True
            val, ts = slot
            if (float(self._clock()) - ts) > self.ttl_s:
                del self._slots[slot_key]
                return None, True
            return copy.deepcopy(val), False

    def clear(self) -> None:
        with self._lock:
            self._slots.clear()


class SubgraphAutomaton:
    """Thread-safe hierarchical mode automaton: RUNNING -> RESET_PENDING -> RUNNING (gen+1)."""

    def __init__(self, generation: int = 0, *, max_events: int = 1000, max_superseded: int = 10000) -> None:
        self._lock = threading.RLock()
        self.generation = int(generation)
        self.state = "RUNNING"
        self.reset_pending = False
        self._pending_wave_id: str | None = None
        self._events: deque[tuple[str, int, str]] = deque(maxlen=max(16, int(max_events)))
        self._superseded_waves: OrderedDict[str, None] = OrderedDict()
        self._max_superseded = max(64, int(max_superseded))

    @property
    def events(self) -> list[tuple[str, int, str]]:
        with self._lock:
            return list(self._events)

    def can_dispatch(self, generation: int) -> bool:
        with self._lock:
            return self.state == "RUNNING" and not self.reset_pending and int(generation) == self.generation

    def _commit_reset_locked(self, wid: str) -> str | None:
        if wid in self._superseded_waves:
            if self._pending_wave_id == wid:
                self.reset_pending = False
                self.state = "RUNNING"
                self._pending_wave_id = None
            return None
        self.generation += 1
        self.reset_pending = False
        self.state = "RUNNING"
        self._pending_wave_id = None
        self._superseded_waves[wid] = None
        while len(self._superseded_waves) > self._max_superseded:
            self._superseded_waves.popitem(last=False)
        self._events.append(("WAVE_SUPERSEDED", self.generation, wid))
        return "WAVE_SUPERSEDED"

    def request_graceful_reset(self, *, active_go: bool, wave_id: str) -> str | None:
        with self._lock:
            wid = str(wave_id)
            if wid in self._superseded_waves:
                return None
            if active_go or (self.reset_pending and wid != self._pending_wave_id):
                self.reset_pending = True
                self.state = "RESET_PENDING"
                if self._pending_wave_id is None:
                    self._pending_wave_id = wid
                return None
            return self._commit_reset_locked(wid)

    def complete_reset(self, *, wave_id: str) -> str | None:
        with self._lock:
            wid = str(wave_id)
            if wid in self._superseded_waves:
                if self._pending_wave_id == wid:
                    self.reset_pending = False
                    self.state = "RUNNING"
                    self._pending_wave_id = None
                return None
            if not self.reset_pending or self._pending_wave_id != wid:
                return None
            return self._commit_reset_locked(wid)


class DupGuard:
    """Thread-safe LRU deduplication guard rejecting stale/future generations & replay nonces."""

    def __init__(self, *, max_entries: int = 50000) -> None:
        self._max = max(16, int(max_entries))
        self._lock = threading.RLock()
        self._seen: OrderedDict[tuple[str, int, str], None] = OrderedDict()
        self.legacy_fallback_total = 0

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._seen)

    def check_and_record(self, env: TickEnvelope, *, current_generation: int) -> None:
        with self._lock:
            cur_gen = int(current_generation)
            if env.generation < cur_gen:
                raise StaleGenerationError(
                    f"DupGuard rejected stale generation {env.generation} < {cur_gen}"
                )
            if env.generation > cur_gen:
                raise WaveSupersededError(
                    f"DupGuard rejected future generation {env.generation} > {cur_gen}"
                )
            nonce = str(env.dispatch_nonce or "").strip()
            used_legacy = False
            if not nonce:
                if env.is_mutating:
                    raise DupGuardRejectedError("Mutating envelope requires explicit non-empty dispatch_nonce")
                used_legacy = True
                legacy_body = {
                    "wave_id": env.wave_id,
                    "node_id": env.node_id,
                    "payload": env.payload,
                }
                token = f"legacy:{hashlib.sha256(canonical_json_bytes(legacy_body)).hexdigest()}"
            else:
                token = f"nonce:{nonce}"
            key = (env.session_id, env.generation, token)
            if key in self._seen:
                raise DupGuardRejectedError(f"Duplicate dispatch rejected: {key[0]}:{key[1]}:{token[:24]}")
            if used_legacy:
                self.legacy_fallback_total += 1
            self._seen[key] = None
            if len(self._seen) > self._max:
                self._seen.popitem(last=False)

    def prune_below_generation(self, min_generation: int) -> int:
        with self._lock:
            dead = [k for k in self._seen if k[1] < int(min_generation)]
            for k in dead:
                del self._seen[k]
            return len(dead)


@dataclass(frozen=True, slots=True)
class ExecutionPlan:
    """Immutable topological execution plan with critical path, transitive closures & plan_sha256."""

    nodes: tuple[str, ...]
    edges: tuple[tuple[str, str], ...]
    delay_edges: tuple[tuple[str, str], ...]
    delay_nodes: frozenset[str]
    waves: tuple[tuple[str, ...], ...]
    node_weights: MappingProxyType[str, float]
    critical_path: tuple[str, ...]
    critical_path_weight: float
    transitive_deps: MappingProxyType[str, frozenset[str]]
    transitive_dependents: MappingProxyType[str, frozenset[str]]
    plan_sha256: str


class GraphValidator:
    """Strict Kahn DAG validator, wave planner, and ExecutionPlan compiler."""

    @staticmethod
    def validate(edges: list[tuple[str, str]], delay_nodes: set[str] | None = None) -> None:
        delays = set(delay_nodes or ())
        adj: dict[str, list[str]] = {}
        nodes: set[str] = set()
        for src, dst in edges:
            s, d = str(src), str(dst)
            nodes.add(s)
            nodes.add(d)
            if s in delays:
                continue
            adj.setdefault(s, []).append(d)
        for s in adj:
            adj[s] = sorted(set(adj[s]))

        state: dict[str, int] = {n: 0 for n in nodes}
        for start in sorted(nodes):
            if state[start] != 0:
                continue
            path: list[str] = [start]
            pos: dict[str, int] = {start: 0}
            state[start] = 1
            stack: list[tuple[str, int]] = [(start, 0)]
            while stack:
                u, idx = stack[-1]
                nbrs = adj.get(u, [])
                if idx < len(nbrs):
                    stack[-1] = (u, idx + 1)
                    v = nbrs[idx]
                    st_v = state.get(v, 0)
                    if st_v == 1:
                        cyc = tuple(path[pos[v] :] + [v])
                        raise GraphCycleError(
                            f"Cycle detected without DelayFby: {' -> '.join(cyc)}",
                            cycle_path=cyc,
                        )
                    if st_v == 0:
                        state[v] = 1
                        pos[v] = len(path)
                        path.append(v)
                        stack.append((v, 0))
                else:
                    stack.pop()
                    state[u] = 2
                    path.pop()
                    del pos[u]

    @staticmethod
    def build_plan(
        nodes: list[str],
        edges: list[tuple[str, str]],
        *,
        delay_nodes: set[str] | None = None,
        node_weights: dict[str, float] | None = None,
        strict_nodes: bool = True,
    ) -> ExecutionPlan:
        """Compile a verified, deterministic ExecutionPlan with critical path & transitive closures."""
        delays = frozenset(str(x).strip() for x in (delay_nodes or ()) if str(x).strip())
        node_set: set[str] = set()
        for raw_n in nodes:
            if isinstance(raw_n, bool):
                raise GraphValidationError(f"Boolean node id not allowed: {raw_n!r}")
            n = str(raw_n).strip()
            if not n:
                raise GraphValidationError("Empty node id in graph")
            if n in node_set:
                raise GraphValidationError(f"Duplicate node id in graph: {n}")
            node_set.add(n)

        active_edges: list[tuple[str, str]] = []
        delay_edges: list[tuple[str, str]] = []
        seen_edges: set[tuple[str, str]] = set()
        for src, dst in edges:
            s, d = str(src).strip(), str(dst).strip()
            if not s or not d:
                raise GraphValidationError(f"Empty endpoint in edge ({src!r}, {dst!r})")
            if strict_nodes and (s not in node_set or d not in node_set):
                raise GraphValidationError(f"Edge ({s!r}, {d!r}) references unknown node")
            node_set.add(s)
            node_set.add(d)
            pair = (s, d)
            if pair in seen_edges:
                continue
            seen_edges.add(pair)
            if s in delays:
                delay_edges.append(pair)
            else:
                active_edges.append(pair)

        GraphValidator.validate(active_edges, delay_nodes=set(delays))

        sorted_nodes = tuple(sorted(node_set))
        sorted_active = tuple(sorted(active_edges))
        sorted_delay = tuple(sorted(delay_edges))

        weights: dict[str, float] = {}
        raw_w: dict[str, Any] = {}
        for rk, rv in (node_weights or {}).items():
            sk = str(rk).strip()
            if not sk:
                raise GraphValidationError("Empty node id in node_weights")
            if sk in raw_w:
                raise GraphValidationError(f"Duplicate stripped node id in node_weights: {sk!r}")
            if strict_nodes and sk not in node_set:
                raise GraphValidationError(f"Unknown node id in node_weights: {sk!r}")
            raw_w[sk] = rv
        for n in sorted_nodes:
            v = raw_w.get(n, 1.0)
            if isinstance(v, bool):
                raise GraphValidationError(f"Node weight for {n!r} must be a non-negative finite float")
            try:
                fv = float(v)
            except Exception as exc:
                raise GraphValidationError(f"Node weight for {n!r} invalid: {v!r}") from exc
            if not math.isfinite(fv) or fv < 0.0:
                raise GraphValidationError(f"Node weight for {n!r} must be finite and >= 0: {fv}")
            weights[n] = fv

        indeg: dict[str, int] = {n: 0 for n in sorted_nodes}
        preds: dict[str, list[str]] = {n: [] for n in sorted_nodes}
        succs: dict[str, list[str]] = {n: [] for n in sorted_nodes}
        for s, d in sorted_active:
            succs[s].append(d)
            preds[d].append(s)
            indeg[d] += 1

        waves_list: list[tuple[str, ...]] = []
        ready = sorted(n for n, deg in indeg.items() if deg == 0)
        visited = 0
        while ready:
            waves_list.append(tuple(ready))
            visited += len(ready)
            nxt: list[str] = []
            for u in ready:
                for v in succs[u]:
                    indeg[v] -= 1
                    if indeg[v] == 0:
                        nxt.append(v)
            ready = sorted(nxt)

        if visited != len(sorted_nodes):
            raise GraphCycleError("Cycle detected during topological wave planning")

        waves = tuple(waves_list)

        dist: dict[str, float] = {}
        parent: dict[str, str | None] = {}
        for w in waves:
            for v in w:
                if not preds[v]:
                    dist[v] = weights[v]
                    parent[v] = None
                else:
                    best_u = min(preds[v], key=lambda u: (-dist[u], u))
                    dist[v] = weights[v] + dist[best_u]
                    parent[v] = best_u

        if sorted_nodes:
            end_node = min(sorted_nodes, key=lambda n: (-dist[n], n))
            cp_rev: list[str] = []
            cur: str | None = end_node
            while cur is not None:
                cp_rev.append(cur)
                cur = parent[cur]
            critical_path = tuple(reversed(cp_rev))
            critical_path_weight = dist[end_node]
        else:
            critical_path = ()
            critical_path_weight = 0.0

        t_deps: dict[str, frozenset[str]] = {}
        for w in waves:
            for v in w:
                acc: set[str] = set()
                for u in preds[v]:
                    acc.add(u)
                    acc.update(t_deps[u])
                t_deps[v] = frozenset(acc)

        t_dependents: dict[str, frozenset[str]] = {}
        for w in reversed(waves):
            for u in w:
                acc_d: set[str] = set()
                for v in succs[u]:
                    acc_d.add(v)
                    acc_d.update(t_dependents[v])
                t_dependents[u] = frozenset(acc_d)

        plan_payload = {
            "nodes": list(sorted_nodes),
            "edges": [list(e) for e in sorted_active],
            "delay_edges": [list(e) for e in sorted_delay],
            "waves": [list(w) for w in waves],
            "node_weights": {n: weights[n] for n in sorted_nodes},
            "critical_path": list(critical_path),
        }
        plan_sha = hashlib.sha256(canonical_json_bytes(plan_payload)).hexdigest()

        return ExecutionPlan(
            nodes=sorted_nodes,
            edges=sorted_active,
            delay_edges=sorted_delay,
            delay_nodes=delays,
            waves=waves,
            node_weights=MappingProxyType(weights),
            critical_path=critical_path,
            critical_path_weight=critical_path_weight,
            transitive_deps=MappingProxyType(t_deps),
            transitive_dependents=MappingProxyType(t_dependents),
            plan_sha256=plan_sha,
        )

    @staticmethod
    def plan_waves(
        nodes: list[str],
        edges: list[tuple[str, str]],
        *,
        delay_nodes: set[str] | None = None,
        strict_nodes: bool = True,
    ) -> list[list[str]]:
        plan = GraphValidator.build_plan(
            nodes,
            edges,
            delay_nodes=delay_nodes,
            strict_nodes=strict_nodes,
        )
        return [list(w) for w in plan.waves]

    @staticmethod
    def _extract_task_graph(
        tasks: list[dict[str, Any]],
    ) -> tuple[list[str], list[tuple[str, str]], dict[str, float]]:
        nodes: list[str] = []
        edges: list[tuple[str, str]] = []
        weights: dict[str, float] = {}
        for idx, t in enumerate(tasks, 1):
            if not isinstance(t, dict):
                raise GraphValidationError(f"Task #{idx} must be a dict")
            raw_id = t.get("id")
            if isinstance(raw_id, bool):
                raise GraphValidationError(f"Task #{idx} id cannot be bool")
            raw_s = "" if raw_id is None else str(raw_id).strip()
            nid = raw_s or f"w{idx}"
            nodes.append(nid)
            if "weight" in t and t["weight"] is not None:
                w_val = t["weight"]
                if isinstance(w_val, bool):
                    raise GraphValidationError(f"Task {nid!r} weight cannot be bool")
                try:
                    fw = float(w_val)
                except Exception as exc:
                    raise GraphValidationError(f"Task {nid!r} invalid weight {w_val!r}") from exc
                if not math.isfinite(fw) or fw < 0.0:
                    raise GraphValidationError(f"Task {nid!r} weight must be finite >= 0")
                weights[nid] = fw
            else:
                weights[nid] = 1.0
            deps = t.get("depends_on")
            if deps is None:
                continue
            if isinstance(deps, bool):
                raise GraphValidationError(f"Task {nid!r} has invalid boolean depends_on")
            if not isinstance(deps, (list, tuple, set)):
                raise GraphValidationError(
                    f"Task {nid!r} has invalid depends_on type: {type(deps).__name__}"
                )
            for d in deps:
                if isinstance(d, bool) or d in (None, ""):
                    raise GraphValidationError(f"Task {nid!r} has invalid dependency id {d!r}")
                ds = str(d).strip()
                if not ds:
                    raise GraphValidationError(f"Task {nid!r} has empty dependency id")
                edges.append((ds, nid))
        return nodes, edges, weights

    @staticmethod
    def plan_from_tasks(
        tasks: list[dict[str, Any]],
        *,
        delay_nodes: set[str] | None = None,
    ) -> ExecutionPlan:
        nodes, edges, weights = GraphValidator._extract_task_graph(tasks)
        return GraphValidator.build_plan(
            nodes,
            edges,
            delay_nodes=delay_nodes,
            node_weights=weights,
            strict_nodes=True,
        )

    @staticmethod
    def validate_tasks(
        tasks: list[dict[str, Any]],
        *,
        delay_nodes: set[str] | None = None,
    ) -> list[list[str]]:
        plan = GraphValidator.plan_from_tasks(tasks, delay_nodes=delay_nodes)
        return [list(w) for w in plan.waves]


def merkle_root_hex(leaves: list[bytes]) -> str:
    """Domain-separated binary Merkle root over byte leaves (second-preimage resistant)."""
    if not leaves:
        return hashlib.sha256(b"ks:merkle:empty").hexdigest()
    layer: list[bytes] = [hashlib.sha256(b"ks:leaf:" + bytes(leaf)).digest() for leaf in leaves]
    while len(layer) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(layer), 2):
            if i + 1 < len(layer):
                nxt.append(hashlib.sha256(b"ks:branch:" + layer[i] + layer[i + 1]).digest())
            else:
                nxt.append(layer[i])
        layer = nxt
    return hashlib.sha256(b"ks:root:" + len(leaves).to_bytes(8, "big") + layer[0]).hexdigest()


@dataclass(frozen=True, slots=True)
class NodeDigest:
    node_id: str
    wave_index: int
    payload_sha256: str
    edge_merkle_sha256: str
    node_sha256: str


@dataclass(frozen=True, slots=True)
class ReductionReceipt:
    plan_sha256: str
    session_id: str
    generation: int
    root_sha256: str
    wave_digests: tuple[str, ...]
    node_digests: MappingProxyType[str, NodeDigest]
    ordered_outputs: tuple[tuple[str, dict[str, Any]], ...]


class DeterministicReducer:
    """Order-independent DAG reducer with Merkle parent-edge provenance chaining."""

    def __init__(self, plan: ExecutionPlan, *, session_id: str, generation: int) -> None:
        self._plan = plan
        self._session_id = str(session_id)
        self._generation = int(generation)
        self._lock = threading.RLock()
        self._node_set = frozenset(plan.nodes)
        self._wave_of: dict[str, int] = {}
        for w_idx, wave in enumerate(plan.waves):
            for nid in wave:
                self._wave_of[nid] = w_idx
        self._preds: dict[str, tuple[str, ...]] = {n: () for n in plan.nodes}
        tmp_preds: dict[str, list[str]] = {n: [] for n in plan.nodes}
        for u, v in plan.edges:
            tmp_preds[v].append(u)
        for n, ps in tmp_preds.items():
            self._preds[n] = tuple(sorted(ps))
        self._digests: dict[str, NodeDigest] = {}
        self._outputs: dict[str, dict[str, Any]] = {}

    def record(
        self,
        node_id: str,
        payload: dict[str, Any],
        *,
        allow_overwrite: bool = False,
    ) -> NodeDigest:
        with self._lock:
            nid = str(node_id)
            if nid not in self._node_set:
                raise GraphValidationError(f"Unknown node_id for reducer: {nid!r}")
            if not allow_overwrite and nid in self._digests:
                raise DuplicateNodeResultError(f"Duplicate reducer record for node_id: {nid!r}")
            missing = [u for u in self._preds[nid] if u not in self._digests]
            if missing:
                raise GraphValidationError(
                    f"Predecessor(s) not yet recorded for node {nid!r}: {missing}"
                )
            clean_payload = copy.deepcopy(dict(payload))
            edge_leaves = [
                f"{u}->{nid}:{self._digests[u].node_sha256}".encode("utf-8")
                for u in self._preds[nid]
            ]
            edge_merkle = merkle_root_hex(edge_leaves)
            payload_sha = hashlib.sha256(canonical_json_bytes(clean_payload)).hexdigest()
            node_body = {
                "plan_sha256": self._plan.plan_sha256,
                "session_id": self._session_id,
                "generation": self._generation,
                "node_id": nid,
                "payload_sha256": payload_sha,
                "edge_merkle_sha256": edge_merkle,
            }
            node_sha = hashlib.sha256(canonical_json_bytes(node_body)).hexdigest()
            nd = NodeDigest(
                node_id=nid,
                wave_index=self._wave_of[nid],
                payload_sha256=payload_sha,
                edge_merkle_sha256=edge_merkle,
                node_sha256=node_sha,
            )
            existed = nid in self._digests
            self._digests[nid] = nd
            self._outputs[nid] = clean_payload
            if existed:
                dep_set = self._plan.transitive_dependents.get(nid, frozenset())
                if dep_set:
                    for wave in self._plan.waves:
                        for dn in wave:
                            if dn not in dep_set or dn not in self._digests:
                                continue
                            d_edges = [
                                f"{u}->{dn}:{self._digests[u].node_sha256}".encode("utf-8")
                                for u in self._preds[dn]
                            ]
                            d_edge_merkle = merkle_root_hex(d_edges)
                            prev_d = self._digests[dn]
                            d_body = {
                                "plan_sha256": self._plan.plan_sha256,
                                "session_id": self._session_id,
                                "generation": self._generation,
                                "node_id": dn,
                                "payload_sha256": prev_d.payload_sha256,
                                "edge_merkle_sha256": d_edge_merkle,
                            }
                            d_sha = hashlib.sha256(canonical_json_bytes(d_body)).hexdigest()
                            self._digests[dn] = NodeDigest(
                                node_id=dn,
                                wave_index=prev_d.wave_index,
                                payload_sha256=prev_d.payload_sha256,
                                edge_merkle_sha256=d_edge_merkle,
                                node_sha256=d_sha,
                            )
            return nd

    def wave_digest(self, wave_index: int) -> str:
        with self._lock:
            if not (0 <= int(wave_index) < len(self._plan.waves)):
                raise IndexError(f"wave_index out of range: {wave_index}")
            wave = self._plan.waves[int(wave_index)]
            missing = [n for n in wave if n not in self._digests]
            if missing:
                raise GraphValidationError(f"Wave {wave_index} incomplete; missing nodes: {missing}")
            leaves = [self._digests[n].node_sha256.encode("utf-8") for n in wave]
            return merkle_root_hex(leaves)

    def finalize(self) -> ReductionReceipt:
        with self._lock:
            missing = [n for n in self._plan.nodes if n not in self._digests]
            if missing:
                raise GraphValidationError(f"Cannot finalize reduction; missing nodes: {missing}")
            w_digests = tuple(self.wave_digest(i) for i in range(len(self._plan.waves)))
            root_sha = merkle_root_hex([d.encode("utf-8") for d in w_digests])
            ordered_out = tuple((n, copy.deepcopy(self._outputs[n])) for n in self._plan.nodes)
            return ReductionReceipt(
                plan_sha256=self._plan.plan_sha256,
                session_id=self._session_id,
                generation=self._generation,
                root_sha256=root_sha,
                wave_digests=w_digests,
                node_digests=MappingProxyType(dict(self._digests)),
                ordered_outputs=ordered_out,
            )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "plan_sha256": self._plan.plan_sha256,
                "session_id": self._session_id,
                "generation": self._generation,
                "recorded_count": len(self._digests),
                "total_nodes": len(self._plan.nodes),
            }
