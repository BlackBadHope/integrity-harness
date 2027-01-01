"""Stage 3 x_api_v2 budget-capped ledger reservation & DPAPI credential stub (spec v4.3 §3.1, C.3)."""

from __future__ import annotations

import datetime
import secrets
import sqlite3
import time
from typing import Any

from constants import (
    X_API_DAILY_CAP_MICRO_USD,
    X_API_POST_MICRO_USD,
    X_API_PROFILE_MICRO_USD,
)
from storage import query_daily_spend_micro_usd


class BudgetExceededError(RuntimeError):
    """Raised fail-closed when worst-case micro-USD spend would exceed daily cap."""


def compute_worst_case_micro_usd(max_posts: int, max_profiles: int) -> int:
    if isinstance(max_posts, bool) or not isinstance(max_posts, int) or isinstance(max_profiles, bool) or not isinstance(max_profiles, int):
        raise ValueError("invalid_x_api_units")
    if max_posts < 0 or max_profiles < 0:
        raise ValueError("negative_x_api_units")
    return max_posts * X_API_POST_MICRO_USD + max_profiles * X_API_PROFILE_MICRO_USD


def reserve_x_api_budget(
    *,
    state_conn: sqlite3.Connection,
    run_id: str,
    max_posts: int,
    max_profiles: int,
    daily_cap_micro_usd: int = X_API_DAILY_CAP_MICRO_USD,
    ttl_ms: int = 300_000,
    now_utc: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Atomically reserve worst-case micro-USD in api_spend_ledger (units_owned=0 always)."""
    worst = compute_worst_case_micro_usd(max_posts, max_profiles)
    if now_utc is not None:
        if now_utc.tzinfo is None or now_utc.utcoffset() is None:
            raise ValueError("naive_now_utc_forbidden")
        now_dt = now_utc.astimezone(datetime.timezone.utc)
    else:
        now_dt = datetime.datetime.now(datetime.timezone.utc)
    day_utc = now_dt.strftime("%Y-%m-%d")
    tx_id = f"tx-{secrets.token_hex(8)}"
    exp_ms = int(now_dt.timestamp() * 1000) + max(1000, int(ttl_ms))

    state_conn.execute("BEGIN IMMEDIATE")
    try:
        spent = query_daily_spend_micro_usd(state_conn, day_utc, "x_api_v2")
        if spent + worst > daily_cap_micro_usd:
            state_conn.execute("ROLLBACK")
            raise BudgetExceededError(f"daily_cap_exceeded:{spent}+{worst}>{daily_cap_micro_usd}")
        state_conn.execute(
            "INSERT INTO api_spend_ledger(tx_id, day_utc, adapter, phase, run_id, units_posts, units_profiles, "
            "units_owned, reserved_micro_usd, actual_micro_usd, expires_epoch_ms) "
            "VALUES(?, ?, 'x_api_v2', 'RESERVED', ?, ?, ?, 0, ?, NULL, ?)",
            (tx_id, day_utc, run_id, int(max_posts), int(max_profiles), worst, exp_ms),
        )
        state_conn.execute("COMMIT")
    except Exception:
        try:
            state_conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    return {"tx_id": tx_id, "day_utc": day_utc, "reserved_micro_usd": worst, "expires_epoch_ms": exp_ms}


def settle_x_api_budget(
    *,
    state_conn: sqlite3.Connection,
    tx_id: str,
    phase: str,
    actual_micro_usd: int | None = None,
) -> None:
    """Transition RESERVED->(COMMITTED|REFUNDED|EXPIRED) or EXPIRED->(RECONCILED_LATE|REFUNDED) strictly."""
    if phase not in ("COMMITTED", "REFUNDED", "EXPIRED", "RECONCILED_LATE"):
        raise ValueError(f"invalid_settle_phase:{phase}")
    if phase in ("COMMITTED", "RECONCILED_LATE"):
        if isinstance(actual_micro_usd, bool) or not isinstance(actual_micro_usd, int) or actual_micro_usd < 0:
            raise ValueError("committed_requires_nonneg_int_actual_micro_usd")
    elif actual_micro_usd is not None:
        raise ValueError("non_committed_phase_must_have_null_actual")

    allowed_from = ("EXPIRED",) if phase == "RECONCILED_LATE" else (("RESERVED", "EXPIRED") if phase == "REFUNDED" else ("RESERVED",))
    state_conn.execute("BEGIN IMMEDIATE")
    try:
        row = state_conn.execute(
            "SELECT phase, reserved_micro_usd FROM api_spend_ledger WHERE tx_id=?",
            (tx_id,),
        ).fetchone()
        if row is None or row[0] not in allowed_from:
            state_conn.execute("ROLLBACK")
            raise RuntimeError(f"tx_transition_failed:{tx_id}")
        if phase in ("COMMITTED", "RECONCILED_LATE") and actual_micro_usd is not None and actual_micro_usd > int(row[1]):
            state_conn.execute("ROLLBACK")
            raise BudgetExceededError(f"actual_exceeds_reserved:{actual_micro_usd}>{row[1]}")
        cur = state_conn.execute(
            "UPDATE api_spend_ledger SET phase=?, actual_micro_usd=? WHERE tx_id=? AND phase=?",
            (phase, actual_micro_usd, tx_id, row[0]),
        )
        if cur.rowcount != 1:
            state_conn.execute("ROLLBACK")
            raise RuntimeError(f"tx_transition_failed:{tx_id}")
        state_conn.execute("COMMIT")
    except Exception:
        if state_conn.in_transaction:
            try:
                state_conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise


def build_x_api_v2_unconfigured_status(reason: str = "no_go_receipt") -> dict[str, Any]:
    return {
        "adapter": "x_api_v2",
        "source_tier": None,
        "status": "OPTIONAL_UNCONFIGURED",
        "status_detail": None,
        "elapsed_ms": 0,
        "http_status": None,
        "robots_status": "NA",
        "error_code": reason,
    }
