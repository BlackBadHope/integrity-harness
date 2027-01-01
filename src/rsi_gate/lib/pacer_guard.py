"""Read-only Anti-CAPTCHA v7.2 shared account pacer + :18923 Kahn Priority Queue budget guard."""
from __future__ import annotations

import json
import math
import os
import time
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_PACER_STATE_PATH = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd())) / "artifacts" / "kahn-bridge" / "account_pacer_state.json"
DEFAULT_KAHN_QUEUE_STATUS_URL = "http://127.0.0.1:18923/api/kahn-queue/status"


def _probe_kahn_queue_status(url: str, *, timeout_s: float = 1.0) -> dict[str, Any] | None:
    """Fast loopback read-only query of active Kahn Priority Queue window (fail-safe None on error)."""
    if not url:
        return None
    try:
        _opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with _opener.open(url, timeout=timeout_s) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            obj = json.loads(resp.read().decode("utf-8", errors="replace"))
            return obj if isinstance(obj, dict) and obj.get("ok") else None
    except Exception:
        return None


def inspect_pacer_budget(
    requested_workers: int,
    *,
    pacer_state_path: Path | None = None,
    safety_reserve: int = 2,
    max_60m_fallback: int = 44,
    kahn_queue_url: str | None = None,
) -> dict[str, Any]:
    """Read-only check of shared Anti-CAPTCHA v7.2 budget across file pacer + active :18923 Kahn queue."""
    path = pacer_state_path or DEFAULT_PACER_STATE_PATH
    # Query live :18923 queue ONLY when inspecting default live pacer or when caller explicitly passed kahn_queue_url
    is_default_live = pacer_state_path is None or path.resolve() == DEFAULT_PACER_STATE_PATH.resolve()
    eff_q_url = kahn_queue_url if kahn_queue_url is not None else (
        DEFAULT_KAHN_QUEUE_STATUS_URL if is_default_live else ""
    )
    q_snap = _probe_kahn_queue_status(eff_q_url) if eff_q_url else None
    q_win = (q_snap.get("window") or {}) if isinstance(q_snap, dict) else {}
    q_tasks = (q_snap.get("tasks_by_state") or {}) if isinstance(q_snap, dict) else {}
    def _safe_nonneg_int(val: Any, default: int = 0) -> int:
        if isinstance(val, bool) or val is None:
            return default
        if isinstance(val, float) and not math.isfinite(val):
            return default
        try:
            n = int(val)
            return n if n >= 0 else default
        except (TypeError, ValueError, OverflowError):
            return default

    q_s60m = _safe_nonneg_int(q_win.get("s60m"), 0) if isinstance(q_win, dict) else 0
    q_max60m = _safe_nonneg_int(q_win.get("max_60m"), max_60m_fallback) if isinstance(q_win, dict) else 0
    q_queued = _safe_nonneg_int(q_tasks.get("QUEUED"), 0) if isinstance(q_tasks, dict) else 0
    q_mode = str(q_snap.get("admission_mode") or "") if isinstance(q_snap, dict) else ""
    try:
        q_captcha_heat = float((q_snap or {}).get("captcha_heat") or 0.0) if isinstance(q_snap, dict) else 0.0
        if not math.isfinite(q_captcha_heat):
            q_captcha_heat = 0.0
    except Exception:
        q_captcha_heat = 0.0
    q_defensive_clamped = bool(q_win.get("defensive_clamped")) if isinstance(q_win, dict) else False
    try:
        q_ext_cooldown_s = float((q_snap or {}).get("external_cooldown_remaining_s") or 0.0) if isinstance(q_snap, dict) else 0.0
        if not math.isfinite(q_ext_cooldown_s) or q_ext_cooldown_s < 0.0:
            q_ext_cooldown_s = 0.0
    except Exception:
        q_ext_cooldown_s = 0.0
    q_mode_blocked = bool(q_snap is not None and q_mode and q_mode.upper() not in ("ACTIVE", "SHADOW", "OK"))

    file_checked = False
    file_submits_60m = 0
    max_60m = q_max60m if (q_snap is not None and "max_60m" in q_win) else max_60m_fallback
    breaker_open = False
    aimd_penalty = 0
    file_aimd_penalty = 0
    file_global_cd_until = 0.0
    file_updated_epoch = 0.0
    file_err: str | None = None

    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
            if not isinstance(data, dict):
                raise ValueError("pacer_state_not_dict")
            file_checked = True
            now = time.time()
            file_max = _safe_nonneg_int(data.get("max_60m"), max_60m_fallback)
            max_60m = q_max60m if (q_snap is not None and isinstance(q_win, dict) and "max_60m" in q_win and q_mode.upper() == "ACTIVE") else file_max
            breaker_open = bool(data.get("pacer_breaker_open") or data.get("breaker_open"))
            file_aimd_penalty = _safe_nonneg_int(data.get("aimd_penalty_level"), 0)
            aimd_penalty = file_aimd_penalty
            try:
                file_global_cd_until = float(data.get("global_cooldown_until") or 0.0)
                if not math.isfinite(file_global_cd_until):
                    file_global_cd_until = 0.0
            except Exception:
                file_global_cd_until = 0.0
            try:
                file_updated_epoch = float(data.get("updated_epoch") or 0.0)
                if not math.isfinite(file_updated_epoch):
                    file_updated_epoch = 0.0
            except Exception:
                file_updated_epoch = 0.0
            # When :18923 Kahn Queue is ACTIVE and healthy (captcha_heat==0, not defensive-clamped),
            # ns_dispatch does not touch the legacy file pacer on clean turns, so an old expired
            # aimd_penalty_level in account_pacer_state.json would otherwise deadlock forever.
            _cd_expired = (file_global_cd_until > 0.0 and (now - file_global_cd_until) >= 60.0)
            _upd_stale = (file_global_cd_until <= 0.0 and file_updated_epoch > 0.0 and (now - file_updated_epoch) >= 300.0)
            if (
                q_snap is not None
                and q_mode.upper() == "ACTIVE"
                and q_captcha_heat <= 0.0
                and not q_defensive_clamped
                and not breaker_open
                and file_aimd_penalty > 0
                and (_cd_expired or _upd_stale)
            ):
                aimd_penalty = 0

            ts_list = data.get("submits") or data.get("submit_timestamps") or data.get("timestamps")
            if isinstance(ts_list, list):
                recent = []
                for item in ts_list:
                    ts_val = None
                    if isinstance(item, (int, float)):
                        ts_val = float(item)
                    elif isinstance(item, dict):
                        for k in ("ts", "timestamp", "time"):
                            if isinstance(item.get(k), (int, float)):
                                ts_val = float(item[k])
                                break
                    if ts_val is not None and (now - ts_val) <= 3600.0:
                        recent.append(ts_val)
                file_submits_60m = len(recent)
            elif isinstance(data.get("submits_60m"), int):
                file_submits_60m = int(data["submits_60m"])
        except Exception as exc:
            file_err = f"pacer_state_unreadable:{type(exc).__name__}"

    if not file_checked and q_snap is None:
        return {
            "checked": False,
            "path": str(path),
            "allow": True,
            "reason": file_err or "pacer_state_missing_allow_default",
            "submits_60m": 0,
            "max_60m": max_60m_fallback,
            "headroom_60m": max_60m_fallback,
            "breaker_open": False,
            "kahn_queue_checked": False,
        }

    # Compute each governor's own headroom (never mix q_s60m numerator with file_max denominator!)
    req_workers = max(1, int(requested_workers))
    eff_reserve = max(0, int(safety_reserve))
    if q_snap is not None and isinstance(q_win, dict) and "max_60m" in q_win:
        q_headroom = max(0, q_max60m - q_s60m)
        if file_checked:
            f_max = _safe_nonneg_int(data.get("max_60m"), max_60m_fallback)
            f_headroom = max(0, f_max - file_submits_60m)
            headroom = min(q_headroom, f_headroom) if q_mode.upper() != "ACTIVE" else q_headroom
        else:
            headroom = q_headroom
        submits_60m = q_s60m
        max_60m = q_max60m
    else:
        submits_60m = file_submits_60m
        headroom = max(0, max_60m - submits_60m)
    allow = True
    reason = "OK"
    budget_low = headroom < (req_workers + eff_reserve)
    file_global_cd_active = bool(file_global_cd_until and float(file_global_cd_until) > time.time())
    hard_captcha_stop = bool(breaker_open or file_global_cd_active or q_captcha_heat >= 1.0 or q_ext_cooldown_s > 0.0 or q_mode_blocked)
    if hard_captcha_stop:
        allow = False
        reason = "CAPTCHA_BLOCKED"
    elif aimd_penalty >= 3:
        allow = False
        reason = "PACER_AIMD_PENALTY_HIGH"
    elif budget_low:
        allow = False
        reason = "PACER_BUDGET_EXHAUSTED"

    return {
        "checked": True,
        "path": str(path),
        "allow": allow,
        "budget_low": budget_low,
        "reason": reason,
        "submits_60m": submits_60m,
        "file_submits_60m": file_submits_60m,
        "kahn_queue_checked": q_snap is not None,
        "kahn_queue_mode": q_mode or None,
        "kahn_queue_s60m": q_s60m if q_snap is not None else None,
        "kahn_queue_queued_tasks": q_queued if q_snap is not None else None,
        "max_60m": max_60m,
        "headroom_60m": headroom,
        "requested_workers": req_workers,
        "safety_reserve": eff_reserve,
        "breaker_open": hard_captcha_stop,
        "kahn_captcha_heat": q_captcha_heat if q_snap is not None else None,
        "kahn_defensive_clamped": q_defensive_clamped if q_snap is not None else None,
        "kahn_external_cooldown_remaining_s": q_ext_cooldown_s if q_snap is not None else None,
        "aimd_penalty_level": aimd_penalty,
        "file_aimd_penalty_level": file_aimd_penalty,
    }
