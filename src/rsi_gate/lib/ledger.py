"""Append-only hash-chained RSI convergence ledger with velocity, TTND, Rule-of-Three, and oscillation detection."""
from __future__ import annotations

import contextlib
import json
import hashlib
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Iterator

from .crypto_bind import sha256_canonical, utc_now_iso

GENESIS_HASH = "0" * 64
_INPROC_LOCK_GUARD = threading.Lock()
_INPROC_RLOCKS: dict[str, threading.RLock] = {}
_INPROC_HELD_COUNTS: dict[tuple[str, int], int] = {}


@contextlib.contextmanager
def ledger_lock(ledger_path: Path, *, timeout_s: float = 10.0) -> Iterator[None]:
    """Cross-platform intra-process + cross-process re-entrant exclusive lock for ledger transactions."""
    lock_path = ledger_path.with_name(ledger_path.name + ".lock")
    lock_key = str(lock_path.resolve()).lower() if os.name == "nt" else str(lock_path.resolve())
    tid = threading.get_ident()
    with _INPROC_LOCK_GUARD:
        tlock = _INPROC_RLOCKS.get(lock_key)
        if tlock is None:
            tlock = threading.RLock()
            _INPROC_RLOCKS[lock_key] = tlock

    deadline = time.monotonic() + max(0.5, float(timeout_s))
    # Enforce true intra-process mutual exclusion across threads while permitting same-thread re-entrancy
    acquired_tlock = tlock.acquire(timeout=max(0.1, deadline - time.monotonic()))
    if not acquired_tlock:
        raise TimeoutError(f"ledger_lock_thread_timeout:{lock_path}")

    held_key = (lock_key, tid)
    try:
        with _INPROC_LOCK_GUARD:
            cur_cnt = _INPROC_HELD_COUNTS.get(held_key, 0)
            if cur_cnt > 0:
                _INPROC_HELD_COUNTS[held_key] = cur_cnt + 1
        if cur_cnt > 0:
            try:
                yield
            finally:
                with _INPROC_LOCK_GUARD:
                    rem = max(0, _INPROC_HELD_COUNTS.get(held_key, 1) - 1)
                    if rem == 0:
                        _INPROC_HELD_COUNTS.pop(held_key, None)
                    else:
                        _INPROC_HELD_COUNTS[held_key] = rem
            return

        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(lock_path, "a+b")
        locked = False
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"0")
                fh.flush()
            while True:
                try:
                    fh.seek(0)
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"ledger_lock_timeout:{lock_path}")
                    time.sleep(0.03)
            with _INPROC_LOCK_GUARD:
                _INPROC_HELD_COUNTS[held_key] = 1
            try:
                yield
            finally:
                with _INPROC_LOCK_GUARD:
                    _INPROC_HELD_COUNTS.pop(held_key, None)
        finally:
            if locked:
                try:
                    fh.seek(0)
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            fh.close()
    finally:
        tlock.release()


def read_ledger_entries(
    ledger_path: Path,
    *,
    run_id: str | None = None,
    strict: bool = False,
) -> list[dict[str, Any]]:
    if not ledger_path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for lineno, line in enumerate(ledger_path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            if strict:
                raise ValueError(f"ledger_corrupt_json_line:{lineno}:{exc}") from exc
            continue
        if not isinstance(obj, dict):
            if strict:
                raise ValueError(f"ledger_non_object_line:{lineno}")
            continue
        if run_id is None or obj.get("run_id") == run_id:
            entries.append(obj)
    return entries


def verify_ledger_chain(ledger_path: Path) -> tuple[bool, list[str]]:
    """Verify hash-chain continuity and JSON integrity of the convergence ledger."""
    if not ledger_path.exists():
        return True, []
    errors: list[str] = []
    expected_prev = GENESIS_HASH
    for lineno, line in enumerate(ledger_path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"corrupt_json_line:{lineno}")
            continue
        if not isinstance(obj, dict):
            errors.append(f"non_object_line:{lineno}")
            continue
        got_prev = str(obj.get("prev_entry_sha256") or "")
        if got_prev != expected_prev:
            errors.append(f"broken_prev_hash_line:{lineno}")
        body = {k: v for k, v in obj.items() if k != "entry_sha256"}
        calc_sha = sha256_canonical(body)
        got_sha = str(obj.get("entry_sha256") or "")
        if got_sha != calc_sha:
            errors.append(f"tampered_entry_sha_line:{lineno}")
        expected_prev = got_sha or calc_sha
    return len(errors) == 0, errors


_NORM_NOISE_RE = re.compile(r"(?:\bline\s+\d+\b|\bL\d+(?:-L?\d+)?\b|\bD\d+\b|0x[0-9a-fA-F]+)", re.IGNORECASE)


def defect_fingerprints(defects: list[dict[str, Any]]) -> list[str]:
    fps: set[str] = set()
    for d in defects:
        if not isinstance(d, dict):
            continue
        sev = str(d.get("severity") or "").upper()
        if sev not in ("P0", "P1"):
            continue
        f = str(d.get("file") or "").strip().lower().replace("\\", "/")
        ln = str(d.get("line") or "")
        did = str(d.get("id") or "")
        imp = str(d.get("impact") or d.get("repro") or "")[:40].strip().lower()
        fps.add(f"{sev}|{f}|{ln}|{did or imp}")
    return sorted(fps)


def canonical_defect_fingerprints(defects: list[dict[str, Any]]) -> list[str]:
    """Stable worker-independent fingerprints using 10-line buckets and normalized impact (drops worker-local D1/D2)."""
    fps: set[str] = set()
    for d in defects:
        if not isinstance(d, dict):
            continue
        sev = str(d.get("severity") or "").upper()
        if sev not in ("P0", "P1"):
            continue
        f = str(d.get("file") or "").strip().lower().replace("\\", "/").lstrip("./")
        raw_ln = d.get("line")
        if isinstance(raw_ln, int) and not isinstance(raw_ln, bool) and raw_ln > 0:
            bucket = f"L{(raw_ln // 10) * 10}"
        else:
            bucket = "L0"
        raw_imp = str(d.get("impact") or d.get("repro") or d.get("id") or "").strip().lower()
        norm_imp = re.sub(r"\s+", " ", _NORM_NOISE_RE.sub("", raw_imp)).strip()[:80]
        digest = hashlib.sha256(f"{sev}|{f}|{bucket}|{norm_imp}".encode("utf-8")).hexdigest()[:12]
        fps.add(f"{sev}|{f}|{bucket}|{digest}")
    return sorted(fps)


def p2_canonical_fingerprints(defects: list[dict[str, Any]]) -> list[str]:
    """Stable worker-independent fingerprints strictly for P2 defects (never pollutes P0/P1 sets)."""
    fps: set[str] = set()
    for d in defects:
        if not isinstance(d, dict):
            continue
        sev = str(d.get("severity") or "").strip().upper()
        if sev not in ("P2", "P2_ADVISORY"):
            continue
        sev = "P2"
        f = str(d.get("file") or "").strip().lower().replace("\\", "/").lstrip("./")
        raw_ln = d.get("line")
        if isinstance(raw_ln, int) and not isinstance(raw_ln, bool) and raw_ln > 0:
            bucket = f"L{(raw_ln // 10) * 10}"
        else:
            bucket = "L0"
        raw_imp = str(d.get("impact") or d.get("repro") or d.get("id") or "").strip().lower()
        norm_imp = re.sub(r"\s+", " ", _NORM_NOISE_RE.sub("", raw_imp)).strip()[:80]
        digest = hashlib.sha256(f"{sev}|{f}|{bucket}|{norm_imp}".encode("utf-8")).hexdigest()[:12]
        fps.add(f"{sev}|{f}|{bucket}|{digest}")
    return sorted(fps)


def _compute_p2_defect_delta(
    prior_run_entries: list[dict[str, Any]],
    current_p2_fingerprints: list[str],
) -> dict[str, list[str]]:
    """Compute resolved, persisting, new, and reintroduced P2 canonical fingerprints across waves."""
    cur = set(current_p2_fingerprints)
    if not prior_run_entries:
        return {"resolved": [], "persisting": [], "new": sorted(cur), "reintroduced": []}
    prior_sets: list[set[str]] = []
    for e in prior_run_entries:
        raw = e.get("p2_canonical_fingerprints")
        if not isinstance(raw, list):
            raw = []
        prior_sets.append({str(x) for x in raw if isinstance(x, str) and x})
    prev_set = prior_sets[-1]
    hist_set: set[str] = set()
    for s in prior_sets:
        hist_set.update(s)
    prior_resolved = hist_set - prev_set
    return {
        "resolved": sorted(prev_set - cur),
        "persisting": sorted(prev_set & cur),
        "new": sorted(cur - hist_set),
        "reintroduced": sorted(cur & prior_resolved),
    }


def count_unique_defects(defects: list[dict[str, Any]]) -> dict[str, int]:
    """Count unique P0/P1 defects across workers via canonical fingerprints (advisory; never masks raw open_p0/p1)."""
    fps = canonical_defect_fingerprints(defects)
    return {
        "unique_open_p0": sum(1 for fp in fps if fp.startswith("P0|")),
        "unique_open_p1": sum(1 for fp in fps if fp.startswith("P1|")),
    }


def compute_defect_delta(
    prior_run_entries: list[dict[str, Any]],
    current_fingerprints: list[str],
) -> dict[str, list[str]]:
    """Compute resolved, persisting, new, and reintroduced defect fingerprints across waves."""
    cur = set(current_fingerprints)
    if not prior_run_entries:
        return {"resolved": [], "persisting": [], "new": sorted(cur), "reintroduced": []}
    prior_sets: list[set[str]] = []
    for e in prior_run_entries:
        raw = e.get("canonical_fingerprints")
        if not isinstance(raw, list):
            raw = e.get("defect_fingerprints") or []
        prior_sets.append({str(x) for x in raw if isinstance(x, str) and x})
    prev_set = prior_sets[-1]
    hist_set: set[str] = set()
    for s in prior_sets:
        hist_set.update(s)
    prior_resolved = hist_set - prev_set
    return {
        "resolved": sorted(prev_set - cur),
        "persisting": sorted(prev_set & cur),
        "new": sorted(cur - hist_set),
        "reintroduced": sorted(cur & prior_resolved),
    }


def compute_convergence_metrics(
    prior_run_entries: list[dict[str, Any]],
    *,
    wave_n: int,
    duration_s: float,
    p0: int,
    p1: int,
    p2: int,
    mutated: bool,
    current_fingerprints: list[str],
    probe_effort_units: float,
    clean_eligible: bool = True,
    current_tree_sha: str | None = None,
    tree_changed_since_prior_wave: bool = False,
    current_canonical_fingerprints: list[str] | None = None,
    current_p2_canonical_fingerprints: list[str] | None = None,
) -> dict[str, Any]:
    """Compute convergence trajectory: defect_velocity, estimated_ttnd_s, Rule-of-Three lambda_95, defect_delta, oscillation."""
    def _cnt(e: dict[str, Any], key: str) -> int:
        val = e.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"invalid_ledger_count:{key}={val!r}")
        return val

    def _cnt_opt(e: dict[str, Any], key: str) -> int | None:
        if key not in e:
            return None
        return _cnt(e, key)

    cur_blockers = p0 + p1
    cur_total = p0 + p1 + p2
    prev = prior_run_entries[-1] if prior_run_entries else None

    if prev is not None:
        _prev_p0 = _cnt_opt(prev, "p0")
        _prev_p1 = _cnt_opt(prev, "p1")
        _prev_p2 = _cnt_opt(prev, "p2")
        if _prev_p0 is not None and _prev_p1 is not None and _prev_p2 is not None:
            prev_total = _prev_p0 + _prev_p1 + _prev_p2
            defect_velocity: float | None = float(cur_total - prev_total)
        else:
            defect_velocity = None
    else:
        defect_velocity = None

    if defect_velocity is not None and defect_velocity < 0 and duration_s > 0:
        estimated_ttnd_s: float | None = round(duration_s * (cur_total / abs(defect_velocity)), 2)
    else:
        estimated_ttnd_s = None

    def _entry_is_clean(e: dict[str, Any]) -> bool:
        if e.get("mutated"):
            return False
        for _k in ("p0", "p1", "p2"):
            if _k not in e:
                return False
            _v = e.get(_k)
            if isinstance(_v, bool) or not isinstance(_v, int) or _v != 0:
                return False
        if "clean_eligible" in e:
            return bool(e.get("clean_eligible"))
        dec = e.get("decision")
        if dec is not None and dec != "SATURATED_PASS":
            return False
        return True

    clean_streak = 0
    clean_effort = 0.0
    if clean_eligible and not mutated and cur_total == 0:
        clean_streak = 1
        clean_effort = max(1.0, probe_effort_units)
        if not tree_changed_since_prior_wave:
            for e in reversed(prior_run_entries):
                if current_tree_sha is not None and str(e.get("target_tree_sha256") or "") != current_tree_sha:
                    break
                if _entry_is_clean(e):
                    clean_streak += 1
                    clean_effort += max(1.0, float(e.get("probe_effort_units") or 1.0))
                else:
                    break

    lambda_95 = round(3.0 / clean_effort, 4) if clean_effort > 0 else None
    etnd_95_units = round(clean_effort / 3.0, 2) if clean_effort > 0 else None

    delta_fps = current_canonical_fingerprints if current_canonical_fingerprints is not None else current_fingerprints
    defect_delta = compute_defect_delta(prior_run_entries, delta_fps)

    oscillation_detected = False
    oscillation_reason: str | None = None
    if cur_blockers > 0:
        _blk_entries = [e for e in prior_run_entries if "p0" in e and "p1" in e]
        if len(_blk_entries) >= 2:
            b_m1 = _cnt(_blk_entries[-1], "p0") + _cnt(_blk_entries[-1], "p1")
            b_m2 = _cnt(_blk_entries[-2], "p0") + _cnt(_blk_entries[-2], "p1")
            if (b_m2 > 0 or b_m1 > 0) and b_m1 >= b_m2 and cur_blockers >= b_m1:
                oscillation_detected = True
                oscillation_reason = f"non_decreasing_blockers:{b_m2}->{b_m1}->{cur_blockers}"

    # Dual-key oscillation check: v2 canonical fingerprints first, then v1 legacy fingerprints
    if not oscillation_detected and current_canonical_fingerprints and len(prior_run_entries) >= 2:
        prev_cfps = set(prior_run_entries[-1].get("canonical_fingerprints") or [])
        older_cfps: set[str] = set()
        for e in prior_run_entries[:-1]:
            older_cfps.update(e.get("canonical_fingerprints") or [])
        reintro_v2 = sorted((set(current_canonical_fingerprints) & older_cfps) - prev_cfps)
        if reintro_v2:
            oscillation_detected = True
            oscillation_reason = f"reintroduced_canonical_defects:{','.join(reintro_v2[:3])}"

    if not oscillation_detected and current_fingerprints and len(prior_run_entries) >= 2:
        prev_fps = set(prior_run_entries[-1].get("defect_fingerprints") or [])
        older_fps: set[str] = set()
        for e in prior_run_entries[:-1]:
            older_fps.update(e.get("defect_fingerprints") or [])
        reintroduced = sorted((set(current_fingerprints) & older_fps) - prev_fps)
        if reintroduced:
            oscillation_detected = True
            oscillation_reason = f"reintroduced_defects:{','.join(reintroduced[:3])}"

    p2_cfps = sorted(set(current_p2_canonical_fingerprints or ()))
    p2_delta = _compute_p2_defect_delta(prior_run_entries, p2_cfps)
    p2_oscillation_detected = False
    p2_oscillation_reason: str | None = None
    if p2_cfps and len(prior_run_entries) >= 2:
        reintro_p2 = p2_delta["reintroduced"]
        if reintro_p2:
            p2_oscillation_detected = True
            p2_oscillation_reason = f"reintroduced_p2_defects:{','.join(reintro_p2[:3])}"
    if not p2_oscillation_detected and p2 > 0:
        _p2_entries = [e for e in prior_run_entries if "p2" in e]
        if len(_p2_entries) >= 2:
            p2_m1 = _cnt(_p2_entries[-1], "p2")
            p2_m2 = _cnt(_p2_entries[-2], "p2")
            if (p2_m2 > 0 or p2_m1 > 0) and p2_m1 >= p2_m2 and p2 >= p2_m1:
                p2_oscillation_detected = True
                p2_oscillation_reason = f"non_decreasing_p2:{p2_m2}->{p2_m1}->{p2}"

    return {
        "wave_n": wave_n,
        "p0": p0,
        "p1": p1,
        "p2": p2,
        "mutated": mutated,
        "tree_changed_since_prior_wave": tree_changed_since_prior_wave,
        "defect_velocity": defect_velocity,
        "estimated_ttnd_s": estimated_ttnd_s,
        "consecutive_clean_waves": clean_streak,
        "cumulative_clean_effort": round(clean_effort, 2),
        "lambda_95_upper": lambda_95,
        "etnd_95_effort_units": etnd_95_units,
        "defect_delta": defect_delta,
        "oscillation_detected": oscillation_detected,
        "oscillation_reason": oscillation_reason,
        "p2_canonical_fingerprints": p2_cfps,
        "p2_delta": p2_delta,
        "p2_oscillation_detected": p2_oscillation_detected,
        "p2_oscillation_reason": p2_oscillation_reason,
    }


def append_ledger_entry(ledger_path: Path, entry_body: dict[str, Any]) -> dict[str, Any]:
    """Append one hash-chained JSONL entry atomically under exclusive file lock."""
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_lock(ledger_path):
        all_entries = read_ledger_entries(ledger_path)
        prev_sha = str(all_entries[-1].get("entry_sha256") or GENESIS_HASH) if all_entries else GENESIS_HASH

        record = {
            "schema": "rsi.convergence_ledger.v1",
            "ts_utc": utc_now_iso(),
            **entry_body,
            "prev_entry_sha256": prev_sha,
        }
        record["entry_sha256"] = sha256_canonical(record)
        line = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        with open(ledger_path, "ab") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        return record


def verify_ledger_full(ledger_path: Path) -> dict[str, Any]:
    """Verify entire convergence_ledger.jsonl under exclusive lock and summarize v1/v2 entries."""
    lp = Path(ledger_path)
    if not lp.exists():
        return {
            "ok": True,
            "ledger_path": str(lp),
            "exists": False,
            "total_entries": 0,
            "v1_entries": 0,
            "v2_entries": 0,
            "unique_runs": 0,
            "head_entry_sha256": None,
            "errors": [],
        }
    with ledger_lock(lp):
        ok, errs = verify_ledger_chain(lp)
        entries = read_ledger_entries(lp)
    v2_cnt = sum(1 for e in entries if "canonical_fingerprints" in e or "tree_changed_since_prior_wave" in e)
    runs = {str(e.get("run_id") or "") for e in entries if e.get("run_id")}
    head_sha = str(entries[-1].get("entry_sha256") or "") if entries else None
    return {
        "ok": ok,
        "ledger_path": str(lp),
        "exists": True,
        "total_entries": len(entries),
        "v1_entries": len(entries) - v2_cnt,
        "v2_entries": v2_cnt,
        "unique_runs": len(runs),
        "head_entry_sha256": head_sha or None,
        "errors": errs,
    }


def summarize_run_lineage(ledger_path: Path, run_id: str, *, limit: int = 50) -> dict[str, Any]:
    """Return verified wave-by-wave lineage trajectory for a single run_id."""
    lp = Path(ledger_path)
    with ledger_lock(lp):
        chain_ok, chain_errs = verify_ledger_chain(lp)
        entries = read_ledger_entries(lp, run_id=run_id)
    cap = max(1, int(limit))
    sliced = entries[-cap:]
    waves: list[dict[str, Any]] = []
    for e in sliced:
        waves.append({
            "wave_n": e.get("wave_n"),
            "ts_utc": e.get("ts_utc"),
            "decision": e.get("decision"),
            "exit_code": e.get("exit_code"),
            "target_tree_sha256": e.get("target_tree_sha256"),
            "p0": e.get("p0"),
            "p1": e.get("p1"),
            "p2": e.get("p2"),
            "unique_p0": e.get("unique_p0"),
            "unique_p1": e.get("unique_p1"),
            "mutated": e.get("mutated"),
            "tree_changed_since_prior_wave": e.get("tree_changed_since_prior_wave"),
            "defect_velocity": e.get("defect_velocity"),
            "duration_s": e.get("duration_s"),
            "entry_sha256": e.get("entry_sha256"),
            "prev_run_entry_sha256": e.get("prev_run_entry_sha256"),
        })
    return {
        "ok": chain_ok and len(entries) > 0,
        "chain_valid": chain_ok,
        "chain_errors": chain_errs[:10],
        "run_id": run_id,
        "total_waves": len(entries),
        "latest_decision": entries[-1].get("decision") if entries else None,
        "latest_tree_sha256": entries[-1].get("target_tree_sha256") if entries else None,
        "waves": waves,
    }
