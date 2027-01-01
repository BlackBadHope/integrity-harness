"""Append-only SHA-256 hash-chained JSONL integrity logs (`ledger.jsonl` & `waves.jsonl`).

Features:
- Canonical JSON SHA-256 chain (`prev_sha256` -> `row_sha256`, genesis `"0"*64`) catching accidental
  corruption, truncation, or partial writes (not cryptographic protection against a local user who
  intentionally rewrites the file).
- Explicit provenance tags (`LIVE_DIRECT`, `GROUNDED_MODEL`, `ERROR`) — no placeholder metrics on error.
- OS-level advisory lock file + fsync on every append.
- Idempotent resume index (`verified_run_hashes`) + rolling 60-minute rate pacer counter.
"""
from __future__ import annotations

import contextlib
import json
import os
import time
from pathlib import Path
from typing import Any, Iterator

from .security import (
    HardWallError,
    assert_no_reparse_in_chain,
    assert_no_secrets_in_obj,
    assert_safe_write_path,
    parse_utc_iso,
    sha256_canonical,
    utc_now_iso,
)

GENESIS_SHA256 = "0" * 64
VALID_PROVENANCES = frozenset({"LIVE_DIRECT", "GROUNDED_MODEL", "ERROR"})


@contextlib.contextmanager
def ledger_file_lock(target_path: Path, *, timeout_s: float = 10.0) -> Iterator[None]:
    """OS-level advisory exclusive lock on a persistent lock file (kernel auto-released on crash; zero stale-unlink TOCTOU)."""
    assert_no_reparse_in_chain(target_path, label="ledger_lock_target")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target_path.with_name(target_path.name + ".lock")
    assert_no_reparse_in_chain(lock_path, label="ledger_lock_file")
    deadline = time.monotonic() + max(0.5, float(timeout_s))
    fh = open(lock_path, "a+b")
    locked = False
    try:
        fh.seek(0)
        if fh.tell() == 0 and lock_path.stat().st_size == 0:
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
                    raise TimeoutError(f"Timed out acquiring ledger lock: {lock_path}")
                time.sleep(0.02)
        yield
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


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant disallowed in ledger: {token!r}")


def read_jsonl_rows(path: Path) -> list[dict[str, Any]]:
    assert_no_reparse_in_chain(path, label="jsonl_read")
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s, parse_constant=_reject_non_finite)
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"Corrupt JSONL line {line_no} in {path}: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Non-object JSONL line {line_no} in {path}")
            rows.append(obj)
    return rows


def verify_hash_chain(path: Path, *, require_non_empty: bool = False) -> dict[str, Any]:
    """Fail-closed verification of a hash-chained JSONL file."""
    try:
        assert_no_reparse_in_chain(path, label="hash_chain")
    except Exception as exc:
        return {"ok": False, "rows": 0, "tail_sha256": GENESIS_SHA256, "errors": [str(exc)]}
    if not path.exists():
        if require_non_empty:
            return {"ok": False, "rows": 0, "tail_sha256": GENESIS_SHA256, "errors": [f"missing:{path.name}"]}
        return {"ok": True, "rows": 0, "tail_sha256": GENESIS_SHA256, "errors": []}
    errors: list[str] = []
    try:
        rows = read_jsonl_rows(path)
    except Exception as exc:
        return {"ok": False, "rows": 0, "tail_sha256": GENESIS_SHA256, "errors": [str(exc)]}
    if require_non_empty and not rows:
        return {"ok": False, "rows": 0, "tail_sha256": GENESIS_SHA256, "errors": [f"empty:{path.name}"]}

    expected_prev = GENESIS_SHA256
    for idx, row in enumerate(rows):
        seq = row.get("seq")
        if seq != idx:
            errors.append(f"row[{idx}]: seq mismatch (got {seq!r}, expected {idx})")
        prev = row.get("prev_sha256")
        if prev != expected_prev:
            errors.append(f"row[{idx}]: prev_sha256 broken")
        stored_hash = row.get("row_sha256")
        body = {k: v for k, v in row.items() if k != "row_sha256"}
        computed = sha256_canonical(body)
        if stored_hash != computed:
            errors.append(f"row[{idx}]: row_sha256 tamper detected")
        if row.get("provenance") not in VALID_PROVENANCES:
            errors.append(f"row[{idx}]: missing or invalid provenance {row.get('provenance')!r}")
        expected_prev = stored_hash if isinstance(stored_hash, str) else computed
    return {
        "ok": len(errors) == 0,
        "rows": len(rows),
        "tail_sha256": expected_prev,
        "errors": errors,
    }


def append_chained_row(
    path: Path,
    payload: dict[str, Any],
    *,
    allowed_root: Path | None = None,
    _lock_already_held: bool = False,
) -> dict[str, Any]:
    """Atomically append one canonical SHA-256 hash-chained row with fsync and secret scanning."""
    target = assert_safe_write_path(path, allowed_root=allowed_root)
    assert_no_secrets_in_obj(payload, context=f"ledger:{target.name}")
    if payload.get("provenance") not in VALID_PROVENANCES:
        raise HardWallError("WALL_3_PROVENANCE", f"Missing or invalid provenance: {payload.get('provenance')!r}")

    def _do_append() -> dict[str, Any]:
        ver = verify_hash_chain(target, require_non_empty=False)
        if not ver["ok"]:
            raise HardWallError("WALL_3_LEDGER_CORRUPT", f"Cannot append to corrupted ledger {target.name}: {ver['errors'][:3]}")
        row = dict(payload)
        row["seq"] = int(ver["rows"])
        row["ts_utc"] = str(row.get("ts_utc") or utc_now_iso())
        if "ts_epoch" not in row:
            row["ts_epoch"] = round(time.time(), 3)
        row["prev_sha256"] = ver["tail_sha256"]
        row.pop("row_sha256", None)
        row["row_sha256"] = sha256_canonical(row)

        line = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n"
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "ab") as fh:
            fh.write(line.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        return row

    if _lock_already_held:
        return _do_append()
    with ledger_file_lock(target):
        return _do_append()


def collect_quarantined_filter(rows: list[dict[str, Any]]) -> tuple[set[int], list[tuple[int, int]]]:
    """Collect explicit quarantined seq IDs (preferred) and legacy contiguous ranges from drift rows."""
    q_seqs: set[int] = set()
    q_ranges: list[tuple[int, int]] = []
    for r in rows:
        qs = r.get("quarantined_seqs")
        if isinstance(qs, list) and len(qs) > 0:
            added = False
            for item in qs:
                if isinstance(item, int) and not isinstance(item, bool):
                    q_seqs.add(item)
                    added = True
            if added:
                continue
        qr = r.get("quarantined_seq_range")
        if isinstance(qr, list) and len(qr) == 2:
            try:
                if not isinstance(qr[0], bool) and not isinstance(qr[1], bool):
                    q_ranges.append((int(qr[0]), int(qr[1])))
            except (TypeError, ValueError):
                pass
    return q_seqs, q_ranges


def is_row_quarantined(row: dict[str, Any], q_seqs: set[int], q_ranges: list[tuple[int, int]]) -> bool:
    """Return True if a ledger row is explicitly quarantined or falls within a legacy quarantined range."""
    if row.get("drift_quarantined"):
        return True
    seq_v = row.get("seq")
    if isinstance(seq_v, int) and not isinstance(seq_v, bool):
        if seq_v in q_seqs:
            return True
        if any(lo <= seq_v <= hi for lo, hi in q_ranges):
            return True
    return False


def index_verified_runs(ledger_path: Path) -> dict[str, dict[str, Any]]:
    """Return map {run_hash: ledger_row} for non-quarantined rows with status=='ok' (supports idempotent resume + RTB hydration)."""
    assert_no_reparse_in_chain(ledger_path, label="ledger_index")
    if not ledger_path.exists():
        return {}
    rows = read_jsonl_rows(ledger_path)
    q_seqs, q_ranges = collect_quarantined_filter(rows)
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r.get("status") != "ok" or not r.get("run_hash"):
            continue
        if is_row_quarantined(r, q_seqs, q_ranges):
            continue
        # Never cache S2_RTB_CONFIRM across resumes so persistent drift recovery always re-probes live state
        if str(r.get("stage") or "").startswith("S2_RTB_CONFIRM"):
            continue
        out[str(r["run_hash"])] = r
    return out


def count_recent_submits(ledger_path: Path, *, window_s: float = 3600.0, adapter: str = "") -> int:
    """Count rolling submits over the last `window_s` seconds persisted in ledger.jsonl (restart-safe, ts_utc fallback)."""
    assert_no_reparse_in_chain(ledger_path, label="ledger_pacer")
    if not ledger_path.exists():
        return 0
    cutoff = time.time() - float(window_s)
    total = 0
    for r in read_jsonl_rows(ledger_path):
        if r.get("status") == "drift":
            continue
        if adapter and r.get("adapter") != adapter:
            continue
        ts_val: float | None = None
        ts_epoch = r.get("ts_epoch")
        if isinstance(ts_epoch, (int, float)) and not isinstance(ts_epoch, bool):
            ts_val = float(ts_epoch)
        else:
            dt = parse_utc_iso(r.get("ts_utc"))
            if dt is not None:
                ts_val = dt.timestamp()
        if ts_val is not None and ts_val >= cutoff:
            du = r.get("dispatch_units", 1)
            units = max(0, int(du)) if isinstance(du, (int, float)) and not isinstance(du, bool) else 1
            total += units
    return total
