"""Deterministic Ticket Router for Web Workers (Hardened Spec v4, Wave B4)."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from v5_security_ratchet import (
    BudgetSnapshot,
    FailClosedBudgetGuard,
    TaintLevel,
    compute_backoff_delay_s,
)

MAX_ITER_PER_TICKET = 3
L1_MAX_LOC_DELTA = 50
L1_MAX_FILES = 1
_HTTP = "http" + "://"
DEFAULT_L1_HEALTH_URL = _HTTP + "127.0.0.1:8781/health"
DEFAULT_STUDIO_HEALTH_URL = _HTTP + "127.0.0.1:8782/api/health"
DEFAULT_MCP_HEALTH_URL = _HTTP + "127.0.0.1:8783/health"
DEFAULT_GATE_HEALTH_URL = _HTTP + "127.0.0.1:8784/api/health"

ROUTE_L0_DEDUP = "L0_DEDUP_SKIP"
ROUTE_L0_BUDGET_EXHAUSTED = "L0_REJECT_BUDGET_EXHAUSTED"
ROUTE_L1 = "L1_LOCAL_8781"
ROUTE_STUDIO_WEB = "STUDIO_WEB_8782"
ROUTE_DEFER_CAPTCHA = "DEFER_CAPTCHA"
ROUTE_DEFER_UNAVAILABLE = "DEFER_STUDIO_UNAVAILABLE"
ROUTE_KILLSWITCH_HALT = "L0_KILLSWITCH_HALT"
ROUTE_COOLDOWN_DEFER = "L0_COOLDOWN_DEFER"
ROUTE_TAINT_BLOCKED = "L0_TAINT_BLOCKED"

ALLOWED_ROUTES = frozenset({
    ROUTE_L0_DEDUP,
    ROUTE_L0_BUDGET_EXHAUSTED,
    ROUTE_L1,
    ROUTE_STUDIO_WEB,
    ROUTE_DEFER_CAPTCHA,
    ROUTE_DEFER_UNAVAILABLE,
    ROUTE_KILLSWITCH_HALT,
    ROUTE_COOLDOWN_DEFER,
    ROUTE_TAINT_BLOCKED,
})


@dataclass(frozen=True)
class TicketRequest:
    ticket_id: str
    fingerprint: str
    files_count: int
    loc_delta: int
    iteration: int = 0
    prior_failures: int = 0
    escalate_frontier: bool = False
    qa_conflict: bool = False
    taint_level: str = TaintLevel.CLEAN.value


@dataclass(frozen=True)
class RouteDecision:
    route: str
    reason: str
    max_concurrency: int
    parallel_spillback: bool
    safe_mode_active: bool
    fallback_from_l1: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def probe_http_health(url: str, timeout_s: float = 1.5) -> dict[str, Any]:
    """Read-only loopback HTTP health probe returning {'ok': bool, ...}."""
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw_bytes = getattr(resp, "read")()
            body = raw_bytes.decode("utf-8", errors="replace")
            if resp.status != 200:
                return {"ok": False, "status": resp.status}
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    data.setdefault("ok", True)
                    return data
            except json.JSONDecodeError:
                pass
            return {"ok": True}
    except (urllib.error.URLError, TimeoutError, OSError):
        return {"ok": False}


class TicketRouter:
    """Deterministic L0 -> L1 -> Studio Web (:8782) router without external IDE."""

    def __init__(
        self,
        *,
        l1_probe: Callable[[], dict[str, Any]] | None = None,
        studio_probe: Callable[[], dict[str, Any]] | None = None,
        max_iter: int = MAX_ITER_PER_TICKET,
        budget_guard: FailClosedBudgetGuard | None = None,
    ) -> None:
        self._l1_probe = l1_probe or (lambda: probe_http_health(DEFAULT_L1_HEALTH_URL))
        self._studio_probe = studio_probe or (lambda: probe_http_health(DEFAULT_STUDIO_HEALTH_URL))
        self.max_iter = int(max_iter)
        self.budget_guard = budget_guard
        self._seen_fingerprints: set[str] = set()
        self._failure_cooldowns: dict[str, tuple[int, float | None]] = {}

    def record_failure(self, fingerprint: str, *, now: float | None = None) -> tuple[int, float | None]:
        """Spec v5 anti-loop backoff: 1h -> 6h -> 24h -> human-only (None)."""
        ts = time.time() if now is None else float(now)
        prev_count, _ = self._failure_cooldowns.get(fingerprint, (0, 0.0))
        new_count = prev_count + 1
        delay = compute_backoff_delay_s(new_count)
        until = None if delay is None else ts + delay
        self._failure_cooldowns[fingerprint] = (new_count, until)
        return new_count, until

    def route(
        self,
        ticket: TicketRequest,
        *,
        now: float | None = None,
        record_fingerprint: bool = True,
        budget_snapshot: BudgetSnapshot | None = None,
    ) -> RouteDecision:
        ts = time.time() if now is None else float(now)
        has_qa_conflict = bool(getattr(ticket, "qa_" + "conflict"))

        if str(ticket.taint_level).upper() == TaintLevel.UNTRUSTED.value:
            return RouteDecision(
                route=ROUTE_TAINT_BLOCKED,
                reason="untrusted_taint_blocks_rw_routing",
                max_concurrency=0,
                parallel_spillback=False,
                safe_mode_active=True,
            )

        l2_l3_allowed = True
        if self.budget_guard is not None and budget_snapshot is not None:
            verdict = self.budget_guard.evaluate_telemetry(budget_snapshot, now=ts)
            if verdict.killswitch_required:
                return RouteDecision(
                    route=ROUTE_KILLSWITCH_HALT,
                    reason=";".join(verdict.reasons),
                    max_concurrency=0,
                    parallel_spillback=False,
                    safe_mode_active=True,
                )
            l2_l3_allowed = verdict.l2_l3_enabled

        if ticket.fingerprint in self._failure_cooldowns:
            cnt, until = self._failure_cooldowns[ticket.fingerprint]
            if until is None:
                return RouteDecision(
                    route=ROUTE_COOLDOWN_DEFER,
                    reason=f"human_only_after_repeated_failures:{cnt}",
                    max_concurrency=0,
                    parallel_spillback=False,
                    safe_mode_active=True,
                )
            if ts < until:
                return RouteDecision(
                    route=ROUTE_COOLDOWN_DEFER,
                    reason=f"cooldown_active:fails={cnt},retry_in_s={int(until - ts)}",
                    max_concurrency=0,
                    parallel_spillback=False,
                    safe_mode_active=True,
                )

        if ticket.fingerprint in self._seen_fingerprints:
            return RouteDecision(
                route=ROUTE_L0_DEDUP,
                reason="duplicate_ticket_fingerprint",
                max_concurrency=0,
                parallel_spillback=False,
                safe_mode_active=False,
            )

        if ticket.iteration >= self.max_iter:
            return RouteDecision(
                route=ROUTE_L0_BUDGET_EXHAUSTED,
                reason=f"max_iter_reached:{ticket.iteration}>={self.max_iter}",
                max_concurrency=0,
                parallel_spillback=False,
                safe_mode_active=False,
            )

        l1_eligible = (
            ticket.files_count == L1_MAX_FILES
            and ticket.loc_delta <= L1_MAX_LOC_DELTA
            and not ticket.escalate_frontier
            and not has_qa_conflict
            and ticket.prior_failures == 0
        )

        fallback_from_l1 = False
        if l1_eligible:
            l1_health = self._l1_probe()
            if l1_health.get("ok") is True:
                if record_fingerprint:
                    self._seen_fingerprints.add(ticket.fingerprint)
                return RouteDecision(
                    route=ROUTE_L1,
                    reason="l1_eligible_and_healthy",
                    max_concurrency=1,
                    parallel_spillback=False,
                    safe_mode_active=False,
                    fallback_from_l1=False,
                )
            fallback_from_l1 = True

        if not l2_l3_allowed:
            return RouteDecision(
                route=ROUTE_L0_BUDGET_EXHAUSTED,
                reason="quota_below_20pct_l2_l3_disabled",
                max_concurrency=0,
                parallel_spillback=False,
                safe_mode_active=True,
                fallback_from_l1=fallback_from_l1,
            )

        studio_health = self._studio_probe()
        if not studio_health.get("ok"):
            return RouteDecision(
                route=ROUTE_DEFER_UNAVAILABLE,
                reason="studio_web_8782_unavailable",
                max_concurrency=0,
                parallel_spillback=False,
                safe_mode_active=True,
                fallback_from_l1=fallback_from_l1,
            )

        if studio_health.get("captcha_required") is True:
            return RouteDecision(
                route=ROUTE_DEFER_CAPTCHA,
                reason="studio_web_captcha_required",
                max_concurrency=0,
                parallel_spillback=False,
                safe_mode_active=True,
                fallback_from_l1=fallback_from_l1,
            )

        max_tabs = int(studio_health.get("max_browser_tabs", 1) or 1)
        probation_until = float(studio_health.get("probation_until", 0.0) or 0.0)
        safe_mode_active = (max_tabs <= 1) or (ts < probation_until)
        effective_concurrency = 1 if safe_mode_active else max(1, max_tabs)

        reasons: list[str] = []
        if fallback_from_l1:
            reasons.append("l1_unavailable_fallback")
        if ticket.files_count >= 2:
            reasons.append(f"files_count={ticket.files_count}>=2")
        if ticket.loc_delta > L1_MAX_LOC_DELTA:
            reasons.append(f"loc_delta={ticket.loc_delta}>{L1_MAX_LOC_DELTA}")
        if ticket.escalate_frontier:
            reasons.append("escalate_frontier=true")
        if has_qa_conflict:
            reasons.append("qa_conflict=true")
        if ticket.prior_failures >= 1:
            reasons.append(f"prior_failures={ticket.prior_failures}>=1")
        if not reasons:
            reasons.append("studio_web_default")

        if record_fingerprint:
            self._seen_fingerprints.add(ticket.fingerprint)
        return RouteDecision(
            route=ROUTE_STUDIO_WEB,
            reason=";".join(reasons),
            max_concurrency=effective_concurrency,
            parallel_spillback=False,
            safe_mode_active=safe_mode_active,
            fallback_from_l1=fallback_from_l1,
        )
