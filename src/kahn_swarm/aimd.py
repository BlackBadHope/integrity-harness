"""Adaptive Concurrency Controller (AIMD) for Kahn Swarm v3.0.0.

100% stdlib. Reacts to PACER_BACKPRESSURE, PACER_QUEUE_TIMEOUT, and TRANSIENT
faults via multiplicative decrease + cooldown without cancelling healthy
in-flight sibling workers or latching .kahn_kill.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import threading
import time
from typing import Any, Callable

from kahn_swarm.contracts import FaultClass


@dataclass(frozen=True)
class AIMDConfig:
    """Configuration for AdaptiveConcurrencyController."""

    min_limit: int = 1
    max_limit: int = 8
    initial_limit: int | None = None
    additive_step: float = 1.0
    beta_backpressure: float = 0.50
    beta_queue_timeout: float = 0.70
    beta_transient: float = 0.85
    cooldown_backpressure_s: float = 2.0
    cooldown_queue_timeout_s: float = 1.0
    success_window_for_increase: int = 2
    queue_timeout_abort_threshold: int = 6

    def __post_init__(self) -> None:
        if not isinstance(self.min_limit, int) or isinstance(self.min_limit, bool) or self.min_limit < 1:
            raise ValueError("min_limit must be an int >= 1")
        if not isinstance(self.max_limit, int) or isinstance(self.max_limit, bool) or self.max_limit < self.min_limit:
            raise ValueError("max_limit must be an int >= min_limit")
        if self.initial_limit is not None:
            if (
                not isinstance(self.initial_limit, int)
                or isinstance(self.initial_limit, bool)
                or not (self.min_limit <= self.initial_limit <= self.max_limit)
            ):
                raise ValueError("initial_limit must be an int in [min_limit, max_limit]")
        if isinstance(self.additive_step, bool) or not isinstance(self.additive_step, (int, float)):
            raise ValueError("additive_step must be int or float")
        try:
            add_val = float(self.additive_step)
        except OverflowError as exc:
            raise ValueError("additive_step must be finite and > 0") from exc
        if not math.isfinite(add_val) or add_val <= 0.0:
            raise ValueError("additive_step must be finite and > 0")
        object.__setattr__(self, "additive_step", add_val)
        for name in ("beta_backpressure", "beta_queue_timeout", "beta_transient"):
            raw_v = getattr(self, name)
            if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)):
                raise ValueError(f"{name} must be int or float")
            try:
                val = float(raw_v)
            except OverflowError as exc:
                raise ValueError(f"{name} must be in (0.0, 1.0]") from exc
            if not math.isfinite(val) or not (0.0 < val <= 1.0):
                raise ValueError(f"{name} must be in (0.0, 1.0]")
            object.__setattr__(self, name, val)
        for name in ("cooldown_backpressure_s", "cooldown_queue_timeout_s"):
            raw_v = getattr(self, name)
            if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)):
                raise ValueError(f"{name} must be int or float")
            try:
                val = float(raw_v)
            except OverflowError as exc:
                raise ValueError(f"{name} must be finite and >= 0") from exc
            if not math.isfinite(val) or val < 0.0:
                raise ValueError(f"{name} must be finite and >= 0")
            object.__setattr__(self, name, val)
        if (
            not isinstance(self.success_window_for_increase, int)
            or isinstance(self.success_window_for_increase, bool)
            or self.success_window_for_increase < 1
        ):
            raise ValueError("success_window_for_increase must be an int >= 1")
        if (
            not isinstance(self.queue_timeout_abort_threshold, int)
            or isinstance(self.queue_timeout_abort_threshold, bool)
            or self.queue_timeout_abort_threshold < 1
        ):
            raise ValueError("queue_timeout_abort_threshold must be an int >= 1")


@dataclass(frozen=True)
class ConcurrencyDecision:
    """Result of an AIMD state transition."""

    effective_limit: int
    cooldown_until_mono: float
    trip_non_latching_abort: bool
    reason: str


class AdaptiveConcurrencyController:
    """Thread-safe AIMD concurrency controller (never cancels running siblings)."""

    def __init__(
        self,
        config: AIMDConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cfg = config
        self._clock = clock
        self._lock = threading.RLock()
        init = config.max_limit if config.initial_limit is None else config.initial_limit
        self._cwnd: float = float(max(config.min_limit, min(config.max_limit, int(init))))
        self._cooldown_until: float = -math.inf
        self._clean_streak: int = 0
        self._consec_queue_timeouts: int = 0
        self._total_successes: int = 0
        self._total_decreases: int = 0
        self._total_increases: int = 0
        self._fault_counts: dict[str, int] = {}
        self._min_observed_limit: int = self.effective_limit
        self._max_observed_limit: int = self.effective_limit

    @property
    def config(self) -> AIMDConfig:
        return self._cfg

    @property
    def effective_limit(self) -> int:
        with self._lock:
            return self._limit_locked()

    def _limit_locked(self) -> int:
        val = int(math.floor(self._cwnd + 1e-9))
        return max(self._cfg.min_limit, min(self._cfg.max_limit, val))

    @property
    def cooldown_until_mono(self) -> float:
        with self._lock:
            return 0.0 if math.isinf(self._cooldown_until) else self._cooldown_until

    def can_dispatch(self, inflight: int) -> tuple[bool, float]:
        """Return (allowed, wait_s). Never cancels running siblings."""
        with self._lock:
            limit = self._limit_locked()
            if int(inflight) >= limit:
                return False, 0.0
            now = float(self._clock())
            rem = self._cooldown_until - now
            if rem > 0.0:
                return False, rem
            return True, 0.0

    def on_success(self, node_id: str) -> ConcurrencyDecision:
        """Reset consec_queue_timeouts; additive increase only after active cooldown expires."""
        with self._lock:
            now = float(self._clock())
            in_cooldown = now < self._cooldown_until
            self._total_successes += 1
            self._consec_queue_timeouts = 0
            reason = f"success:{node_id}"
            if in_cooldown:
                reason = f"success_during_cooldown:{node_id}"
            else:
                self._clean_streak += 1
                if self._clean_streak >= self._cfg.success_window_for_increase:
                    self._clean_streak = 0
                    prev_lim = self._limit_locked()
                    self._cwnd = min(float(self._cfg.max_limit), self._cwnd + self._cfg.additive_step)
                    new_lim = self._limit_locked()
                    if new_lim > prev_lim:
                        self._total_increases += 1
                        self._max_observed_limit = max(self._max_observed_limit, new_lim)
                        reason = f"aimd_increase:{prev_lim}->{new_lim}"
            cd = 0.0 if math.isinf(self._cooldown_until) else self._cooldown_until
            return ConcurrencyDecision(
                effective_limit=self._limit_locked(),
                cooldown_until_mono=cd,
                trip_non_latching_abort=False,
                reason=reason,
            )

    def on_fault(self, node_id: str, fault_class: FaultClass) -> ConcurrencyDecision:
        """Epoch-coalesced multiplicative decrease + cooldown; never cancels healthy siblings."""
        with self._lock:
            fc = fault_class if isinstance(fault_class, FaultClass) else FaultClass(str(fault_class))
            self._fault_counts[fc.value] = self._fault_counts.get(fc.value, 0) + 1
            now = float(self._clock())
            in_cooldown = now < self._cooldown_until
            prev_lim = self._limit_locked()
            trip_abort = False
            reason = f"fault:{fc.value}:{node_id}"

            if fc == FaultClass.PACER_BACKPRESSURE:
                self._clean_streak = 0
                self._consec_queue_timeouts = 0
                if not in_cooldown:
                    self._cwnd = max(float(self._cfg.min_limit), self._cwnd * self._cfg.beta_backpressure)
                    self._cooldown_until = max(self._cooldown_until, now + self._cfg.cooldown_backpressure_s)
                    if self._limit_locked() < prev_lim:
                        self._total_decreases += 1
                    reason = f"aimd_backpressure:{prev_lim}->{self._limit_locked()}"
                else:
                    reason = f"aimd_backpressure_coalesced:{prev_lim}"
            elif fc == FaultClass.PACER_QUEUE_TIMEOUT:
                self._clean_streak = 0
                if not in_cooldown:
                    self._consec_queue_timeouts += 1
                    self._cwnd = max(float(self._cfg.min_limit), self._cwnd * self._cfg.beta_queue_timeout)
                    self._cooldown_until = max(self._cooldown_until, now + self._cfg.cooldown_queue_timeout_s)
                    if self._limit_locked() < prev_lim:
                        self._total_decreases += 1
                    if self._consec_queue_timeouts >= self._cfg.queue_timeout_abort_threshold:
                        trip_abort = True
                        reason = (
                            f"kahn_pacer_queue_timeout_abort:{self._consec_queue_timeouts}_consec:"
                            f"{node_id}"
                        )
                    else:
                        reason = f"aimd_queue_timeout:{prev_lim}->{self._limit_locked()}"
                else:
                    reason = f"aimd_queue_timeout_coalesced:{prev_lim}"
            elif fc == FaultClass.TRANSIENT:
                self._clean_streak = 0
                if not in_cooldown:
                    self._cwnd = max(float(self._cfg.min_limit), self._cwnd * self._cfg.beta_transient)
                    if self._limit_locked() < prev_lim:
                        self._total_decreases += 1
                    reason = f"aimd_transient:{prev_lim}->{self._limit_locked()}"
                else:
                    reason = f"aimd_transient_coalesced:{prev_lim}"
            else:
                # AUTH_CONFIG / FATAL / NONE: handled by hard breaker, no cwnd decay
                self._clean_streak = 0

            cur_lim = self._limit_locked()
            self._min_observed_limit = min(self._min_observed_limit, cur_lim)
            self._max_observed_limit = max(self._max_observed_limit, cur_lim)
            cd = 0.0 if math.isinf(self._cooldown_until) else self._cooldown_until
            return ConcurrencyDecision(
                effective_limit=cur_lim,
                cooldown_until_mono=cd,
                trip_non_latching_abort=trip_abort,
                reason=reason,
            )

    def snapshot(self) -> dict[str, Any]:
        """Return deterministic telemetry dict for KahnRunReport.metrics['aimd']."""
        with self._lock:
            return {
                "effective_limit": self._limit_locked(),
                "cwnd": round(self._cwnd, 4),
                "min_limit": self._cfg.min_limit,
                "max_limit": self._cfg.max_limit,
                "min_observed_limit": self._min_observed_limit,
                "max_observed_limit": self._max_observed_limit,
                "clean_streak": self._clean_streak,
                "consec_queue_timeouts": self._consec_queue_timeouts,
                "total_successes": self._total_successes,
                "total_decreases": self._total_decreases,
                "total_increases": self._total_increases,
                "fault_counts": dict(sorted(self._fault_counts.items())),
            }
