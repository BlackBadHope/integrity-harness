"""RSI v7 6-rung Strategy Shift ladder with composite tabu keys and atomic JSON persistence.

Replaces abrupt halting on oscillation/plateau with structured, deterministic escalation:
1. ROLLBACK_OSCILLATING_PATCH
2. ROTATE_LENS_ARCHETYPE
3. DECOMPOSE_TICKET
4. WIDEN_SCOPE
5. SPAWN_ZERO_CTX_CRITIC
6. BISECT_REGRESSION
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rsi.strategy_shift.v1"

STRATEGY_LADDER: tuple[str, ...] = (
    "ROLLBACK_OSCILLATING_PATCH",
    "ROTATE_LENS_ARCHETYPE",
    "DECOMPOSE_TICKET",
    "WIDEN_SCOPE",
    "SPAWN_ZERO_CTX_CRITIC",
    "BISECT_REGRESSION",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_tabu_key(
    canonical_fp: str,
    patch_diff_sha256: str,
    target_tree_sha256: str,
) -> str:
    """Build deterministic composite tabu key `(canonical_fp, patch_diff_sha256, target_tree_sha256)`."""
    fp = str(canonical_fp or "").strip().lower()
    dsha = str(patch_diff_sha256 or "").strip().lower()
    tsha = str(target_tree_sha256 or "").strip().lower()
    return f"{fp}|{dsha}|{tsha}"


def default_strategy_state(*, run_id: str = "") -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "run_id": str(run_id or ""),
        "rung_index": -1,
        "current_strategy": None,
        "exhausted": False,
        "best_blockers": None,
        "tabu_keys": [],
        "history": [],
        "updated_utc": _utc_now_iso(),
    }


def load_strategy_state(path: str | Path, *, run_id: str = "") -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return default_strategy_state(run_id=run_id)
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"strategy_state_corrupt:{p}:{exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"strategy_state_not_object:{p}")
    data.setdefault("schema", SCHEMA_VERSION)
    data.setdefault("run_id", str(run_id or ""))
    data.setdefault("rung_index", -1)
    data.setdefault("current_strategy", None)
    data.setdefault("exhausted", False)
    data.setdefault("best_blockers", None)
    data.setdefault("tabu_keys", [])
    data.setdefault("history", [])
    return data


def save_strategy_state(path: str | Path, state: dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(state)
    payload["updated_utc"] = _utc_now_iso()
    raw = (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    tmp = p.parent / f".{p.name}.tmp.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}"
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def is_tabu(
    state: dict[str, Any],
    canonical_fp: str,
    patch_diff_sha256: str,
    target_tree_sha256: str,
) -> bool:
    """Return True if the exact `(canonical_fp, patch_diff_sha256, target_tree_sha256)` tuple was already tried."""
    key = make_tabu_key(canonical_fp, patch_diff_sha256, target_tree_sha256)
    return key in set(state.get("tabu_keys") or [])


def is_strategy_exhausted(state: dict[str, Any]) -> bool:
    return bool(state.get("exhausted")) or int(state.get("rung_index", -1)) >= len(STRATEGY_LADDER)


def advance_strategy(
    state: dict[str, Any],
    *,
    reason: str,
    canonical_fp: str = "",
    patch_diff_sha256: str = "",
    target_tree_sha256: str = "",
) -> dict[str, Any]:
    """Advance to the next Strategy Shift rung and record the composite tabu key.

    When all 6 rungs are exhausted, marks `exhausted=True`, `recommended_strategy=None`,
    and `next_action="SAFE_HALT"`.
    """
    st = dict(state)
    tabu_list = list(st.get("tabu_keys") or [])
    fp_clean = str(canonical_fp or "").strip()
    diff_clean = str(patch_diff_sha256 or "").strip()
    tree_clean = str(target_tree_sha256 or "").strip()
    if fp_clean or diff_clean or tree_clean:
        tkey = make_tabu_key(fp_clean, diff_clean, tree_clean)
        if tkey not in tabu_list:
            tabu_list.append(tkey)
    st["tabu_keys"] = tabu_list

    already_exhausted = is_strategy_exhausted(st)
    cur_idx = max(-1, int(st.get("rung_index", -1)))
    next_idx = len(STRATEGY_LADDER) if already_exhausted else (cur_idx + 1)
    history = list(st.get("history") or [])
    now_iso = _utc_now_iso()

    if already_exhausted or next_idx >= len(STRATEGY_LADDER):
        st["rung_index"] = len(STRATEGY_LADDER)
        st["current_strategy"] = None
        st["exhausted"] = True
        st["next_action"] = "SAFE_HALT"
        st["recommended_strategy"] = None
        history.append({
            "ts_utc": now_iso,
            "event": "exhausted",
            "rung_index": len(STRATEGY_LADDER),
            "strategy": None,
            "reason": str(reason or "oscillation_or_plateau"),
        })
    else:
        strat = STRATEGY_LADDER[next_idx]
        st["rung_index"] = next_idx
        st["current_strategy"] = strat
        st["exhausted"] = False
        st["next_action"] = "STRATEGY_SHIFT"
        st["recommended_strategy"] = strat
        history.append({
            "ts_utc": now_iso,
            "event": "shift",
            "rung_index": next_idx,
            "strategy": strat,
            "reason": str(reason or "oscillation_or_plateau"),
        })

    st["history"] = history[-100:]
    st["updated_utc"] = now_iso
    return st


def reset_strategy_state(
    state: dict[str, Any],
    *,
    reason: str = "verified_progress",
) -> dict[str, Any]:
    """Reset the ladder position after verified defect reduction while preserving tabu keys."""
    st = dict(state)
    st["rung_index"] = -1
    st["current_strategy"] = None
    st["exhausted"] = False
    st["next_action"] = "CONTINUE"
    st["recommended_strategy"] = None
    history = list(st.get("history") or [])
    now_iso = _utc_now_iso()
    history.append({
        "ts_utc": now_iso,
        "event": "reset",
        "rung_index": -1,
        "strategy": None,
        "reason": str(reason or "verified_progress"),
    })
    st["history"] = history[-100:]
    st["updated_utc"] = now_iso
    return st
