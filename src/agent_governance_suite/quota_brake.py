"""Concurrency-safe fail-closed quota reservation & burn-rate brake.

Stdlib-only. Supports UTC, fixed UTC offsets, or any IANA timezone (via zoneinfo).
Uses cross-platform exclusive file locking (msvcrt on Windows, fcntl on POSIX)
to serialize parallel agent reservations.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import time
from collections.abc import Callable
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_DAILY_LIMIT_PP = 15.0
TASK_CLASSES = ("development", "incident")


class QuotaError(Exception):
    """Raised when quota data is invalid or the ledger lock times out."""


def now_utc() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def budget_day(
    at_utc: _dt.datetime | None = None,
    tz_name: str = "UTC",
    utc_offset_hours: float | None = None,
) -> str:
    """Return ISO date string (YYYY-MM-DD) for the configured budget day boundary."""
    current = at_utc or now_utc()
    if current.tzinfo is None:
        current = current.replace(tzinfo=_dt.timezone.utc)
    else:
        current = current.astimezone(_dt.timezone.utc)
    if utc_offset_hours is not None:
        tz = _dt.timezone(_dt.timedelta(hours=float(utc_offset_hours)))
        return current.astimezone(tz).date().isoformat()
    if tz_name.upper() == "UTC":
        return current.date().isoformat()
    try:
        return current.astimezone(ZoneInfo(tz_name)).date().isoformat()
    except ZoneInfoNotFoundError as exc:
        raise QuotaError(f"unknown timezone: {tz_name}") from exc


def validate_sample(sample: dict[str, Any] | None) -> dict[str, Any]:
    """Validate a quota sample dict carrying weekly_remaining in [0.0, 1.0]."""
    if not isinstance(sample, dict):
        raise QuotaError("quota sample must be a JSON object")
    weekly = sample.get("weekly_remaining")
    if not isinstance(weekly, (int, float)) or isinstance(weekly, bool) or not (0.0 <= float(weekly) <= 1.0):
        raise QuotaError("weekly_remaining missing or out of range [0.0, 1.0]")
    out: dict[str, Any] = {
        "weekly_remaining": float(weekly),
        "weekly_reset": sample.get("weekly_reset"),
    }
    short_window = sample.get("five_hour_remaining")
    if isinstance(short_window, (int, float)) and not isinstance(short_window, bool):
        out["five_hour_remaining"] = float(short_window)
    return out


def spend_between(before: dict[str, Any], after: dict[str, Any]) -> tuple[float, str | None]:
    """Compute percentage-point spend between two quota samples across optional resets."""
    wb = float(before["weekly_remaining"])
    wa = float(after["weekly_remaining"])
    reset_moved = bool(
        before.get("weekly_reset")
        and after.get("weekly_reset")
        and before.get("weekly_reset") != after.get("weekly_reset")
    )
    if reset_moved or wa > wb + 1e-9:
        return max(0.0, (1.0 - wa) * 100.0), "weekly reset between samples (lower bound)"
    return max(0.0, (wb - wa) * 100.0), None


class _FileLock:
    """Cross-platform exclusive advisory file lock (msvcrt on Windows, fcntl on POSIX)."""

    def __init__(self, path: str, timeout: float = 30.0) -> None:
        self.path = path
        self.timeout = timeout
        self._handle: Any = None

    def __enter__(self) -> _FileLock:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._handle = open(self.path, "a+b")
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    self._handle.seek(0)
                    msvcrt.locking(self._handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError as exc:
                if time.monotonic() >= deadline:
                    self._handle.close()
                    self._handle = None
                    raise QuotaError("ledger lock timeout") from exc
                time.sleep(0.05)

    def __exit__(self, *_exc: object) -> bool:
        if self._handle is not None:
            try:
                if os.name == "nt":
                    import msvcrt

                    self._handle.seek(0)
                    msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            self._handle.close()
            self._handle = None
        return False


class QuotaLedger:
    """Append-only fail-closed quota budget ledger."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        daily_limit_pp: float = DEFAULT_DAILY_LIMIT_PP,
        tz_name: str = "UTC",
        utc_offset_hours: float | None = None,
        sample_provider: Callable[[], dict[str, Any]] | None = None,
        clock: Callable[[], _dt.datetime] | None = None,
    ) -> None:
        self.path = os.fspath(path)
        self.daily_limit_pp = float(daily_limit_pp)
        self.tz_name = tz_name
        self.utc_offset_hours = utc_offset_hours
        self.sample_provider = sample_provider
        self.clock = clock or now_utc

    def current_day(self) -> str:
        return budget_day(self.clock(), tz_name=self.tz_name, utc_offset_hours=self.utc_offset_hours)

    def _append(self, record: dict[str, Any]) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    def records(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        try:
            with open(self.path, encoding="utf-8") as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        parsed = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(parsed, dict):
                        out.append(parsed)
        except FileNotFoundError:
            pass
        return out

    def spent_today(
        self,
        task_class: str,
        day: str | None = None,
        exclude_task_id: str | None = None,
    ) -> float:
        """Measured spend plus pessimistic reservation for every open development 'before'."""
        target_day = day or self.current_day()
        total = 0.0
        open_befores: dict[str, list[dict[str, Any]]] = {}
        for rec in self.records():
            if rec.get("task_class") != task_class:
                continue
            tid = str(rec.get("task_id") or "")
            phase = rec.get("phase")
            if phase == "before":
                open_befores.setdefault(tid, []).append(rec)
            elif phase == "after":
                if open_befores.get(tid):
                    open_befores[tid].pop()
                if rec.get("budget_day") == target_day and tid != exclude_task_id:
                    total += float(rec.get("spend_pp") or 0.0)
        if task_class == "development":
            for tid, recs in open_befores.items():
                if tid == exclude_task_id:
                    continue
                total += self.daily_limit_pp * sum(1 for item in recs if item.get("budget_day") == target_day)
        return round(total, 4)

    def in_flight(self, task_class: str, day: str | None = None) -> list[str]:
        target_day = day or self.current_day()
        open_befores: dict[str, list[dict[str, Any]]] = {}
        for rec in self.records():
            if rec.get("task_class") != task_class:
                continue
            tid = str(rec.get("task_id") or "")
            phase = rec.get("phase")
            if phase == "before":
                open_befores.setdefault(tid, []).append(rec)
            elif phase == "after" and open_befores.get(tid):
                open_befores[tid].pop()
        return sorted(
            tid for tid, recs in open_befores.items() if any(item.get("budget_day") == target_day for item in recs)
        )

    def allowance_pp(self, task_id: str, day: str | None = None) -> float:
        """Remaining development percentage points this task may consume today."""
        return max(0.0, round(self.daily_limit_pp - self.spent_today("development", day, exclude_task_id=task_id), 4))

    def _resolve_sample(self, sample: dict[str, Any] | None) -> tuple[dict[str, Any] | None, str | None]:
        raw = sample
        if raw is None and self.sample_provider is not None:
            try:
                raw = self.sample_provider()
            except QuotaError as exc:
                return None, str(exc)
        if raw is None:
            return None, "no quota sample provided"
        try:
            return validate_sample(raw), None
        except QuotaError as exc:
            return None, str(exc)

    def gate(
        self,
        task_class: str,
        task_id: str = "",
        sample: dict[str, Any] | None = None,
        record: bool = True,
        incident_approval: str | None = None,
    ) -> dict[str, Any]:
        """Evaluate whether a task may start. Development fails closed; incident requires explicit approval."""
        if task_class not in TASK_CLASSES:
            return {"allowed": False, "reason": f"unknown task class: {task_class}"}
        day = self.current_day()
        resolved, error = self._resolve_sample(sample)
        result: dict[str, Any] = {
            "task_class": task_class,
            "budget_day": day,
            "limit_pp": self.daily_limit_pp,
        }
        if resolved is not None:
            result["quota"] = resolved
        if error is not None:
            result["reader_error"] = error

        approval = str(incident_approval or "").strip()
        if task_class == "incident":
            if not approval:
                result["allowed"] = False
                result["reason"] = (
                    "incident: requires explicit non-empty --incident-approval / --incident-token reference "
                    "(fail closed)"
                )
            else:
                suffix = "; quota sample unavailable" if resolved is None else ""
                result["allowed"] = True
                result["incident_approval"] = approval
                result["reason"] = f"incident: approved ({approval}) unlimited (logged){suffix}"
        else:
            spent = self.spent_today("development", day)
            result["spent_today_pp"] = spent
            if resolved is None:
                result["allowed"] = False
                result["reason"] = "development: quota sample unavailable (fail closed)"
            elif spent >= self.daily_limit_pp:
                result["allowed"] = False
                result["reason"] = (
                    f"development: {spent:.2f} pp spent/reserved today >= {self.daily_limit_pp:.2f} pp limit"
                )
            elif resolved["weekly_remaining"] <= 0.0:
                result["allowed"] = False
                result["reason"] = "development: weekly quota exhausted"
            else:
                result["allowed"] = True
                result["reason"] = f"development: {spent:.2f} pp of {self.daily_limit_pp:.2f} pp used today"

        if record:
            gate_rec: dict[str, Any] = {
                "ts_utc": self.clock().isoformat(),
                "budget_day": day,
                "phase": "gate",
                "task_id": task_id,
                "task_class": task_class,
                "allowed": result["allowed"],
                "reason": result["reason"],
            }
            if approval:
                gate_rec["incident_approval"] = approval
            self._append(gate_rec)
        return result

    def record_before(
        self,
        task_id: str,
        task_class: str,
        sample: dict[str, Any] | None = None,
        incident_approval: str | None = None,
    ) -> dict[str, Any]:
        resolved, error = self._resolve_sample(sample)
        rec: dict[str, Any] = {
            "ts_utc": self.clock().isoformat(),
            "budget_day": self.current_day(),
            "phase": "before",
            "task_id": task_id,
            "task_class": task_class,
            "weekly_remaining": resolved.get("weekly_remaining") if resolved else None,
            "weekly_reset": resolved.get("weekly_reset") if resolved else None,
            "error": error,
        }
        approval = str(incident_approval or "").strip()
        if approval:
            rec["incident_approval"] = approval
        self._append(rec)
        return rec

    def _last_before(self, task_id: str) -> dict[str, Any] | None:
        for rec in reversed(self.records()):
            if rec.get("phase") == "before" and rec.get("task_id") == task_id:
                return rec
        return None

    def record_after(
        self,
        task_id: str,
        task_class: str,
        sample: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resolved, error = self._resolve_sample(sample)
        before = self._last_before(task_id) or {}
        wb = before.get("weekly_remaining")
        wa = resolved.get("weekly_remaining") if resolved else None
        spend: float | None = None
        note: str | None = None
        if isinstance(wb, (int, float)) and isinstance(wa, (int, float)) and resolved is not None:
            spend, note = spend_between(before, resolved)
        else:
            note = "spend unknown (missing sample)"
            if task_class == "development":
                spend = self.daily_limit_pp
                note = f"{note}; development charged full daily limit"
        rec = {
            "ts_utc": self.clock().isoformat(),
            "budget_day": self.current_day(),
            "phase": "after",
            "task_id": task_id,
            "task_class": task_class,
            "weekly_before": wb,
            "weekly_after": wa,
            "weekly_reset": resolved.get("weekly_reset") if resolved else None,
            "spend_pp": round(spend, 4) if spend is not None else 0.0,
            "note": note,
            "error": error,
        }
        self._append(rec)
        return rec

    def reserve(
        self,
        task_class: str,
        task_id: str,
        sample: dict[str, Any] | None = None,
        incident_approval: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Atomic lock-protected gate + before reservation."""
        with _FileLock(f"{self.path}.lock"):
            gate_res = self.gate(
                task_class,
                task_id,
                sample=sample,
                record=True,
                incident_approval=incident_approval,
            )
            if not gate_res["allowed"]:
                return gate_res, None
            before_rec = self.record_before(
                task_id,
                task_class,
                sample=gate_res.get("quota"),
                incident_approval=incident_approval,
            )
            return gate_res, before_rec

    def commit(
        self,
        task_class: str,
        task_id: str,
        sample: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Atomic lock-protected after record releasing the pessimistic reservation."""
        with _FileLock(f"{self.path}.lock"):
            return self.record_after(task_id, task_class, sample=sample)

    def status(self, sample: dict[str, Any] | None = None) -> dict[str, Any]:
        day = self.current_day()
        out: dict[str, Any] = {
            "budget_day": day,
            "tz_name": self.tz_name,
            "ledger": self.path,
            "limit_pp": self.daily_limit_pp,
            "spent_today_pp": {cls: self.spent_today(cls, day) for cls in TASK_CLASSES},
            "development_in_flight": self.in_flight("development", day),
        }
        resolved, error = self._resolve_sample(sample)
        if resolved is not None:
            out["quota"] = resolved
        elif error is not None:
            out["reader_error"] = error
        return out
