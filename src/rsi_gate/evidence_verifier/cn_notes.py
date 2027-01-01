"""Community Notes streaming ZIP/TSV importer, retention pruner, safe swap, and lookup (spec v4.3 §3.1, C.2)."""

from __future__ import annotations

import csv
import datetime
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from typing import Any

from constants import (
    CN_DB_MAX_BYTES,
    CN_FIELD_MAX_BYTES,
    CN_LINE_MAX_BYTES,
    CN_MAX_COMPRESSED,
    CN_MAX_DECOMPRESSED_DUMP,
    CN_MAX_DECOMPRESSED_FILE,
    CN_MAX_SHARDS,
    FUTURE_SKEW_CLAMP_S,
    INDEX_STALE_SECONDS,
)
from parsers import format_utc_iso
from safe_http import AllowRule, SafeHttpClient, SafeHttpError, iter_single_entry_zip_lines
from sanitize import neutralize_tsv_formula, sanitize_and_frame_untrusted
from storage import CN_NOTES_SCHEMA_SQL, open_sqlite_wal
from win_paths import (
    assert_no_reparse_ancestors,
    ensure_owner_acl_dir,
    file_lock,
    verify_sqlite_sidecars_no_reparse,
)

csv.field_size_limit(CN_FIELD_MAX_BYTES)

_ID_RE = re.compile(r"^\d{1,22}$")
_VALID_CLASSIFICATIONS = frozenset({"MISINFORMED_OR_POTENTIALLY_MISLEADING", "NOT_MISLEADING"})
_VALID_STATUSES = frozenset({"CURRENTLY_RATED_HELPFUL", "CURRENTLY_RATED_NOT_HELPFUL", "NEEDS_MORE_RATINGS"})
_VALID_NON_NMR = frozenset({"CURRENTLY_RATED_HELPFUL", "CURRENTLY_RATED_NOT_HELPFUL"})

CN_ALLOWLIST = (AllowRule(host="ton.twimg.com", path_prefix="/birdwatch-public-data/"),)

_DAY_MS = 86_400_000


def _parse_pos_millis(raw: str, now_ms: int) -> tuple[int | None, int | None]:
    """Return (stored_ms, clamped_ms_for_lag). Reject empty/non-ASCII/<=0/>now+300s."""
    s = (raw or "").strip()
    if not s or not (s.isascii() and s.isdigit()):
        return None, None
    val = int(s)
    if val <= 0:
        return None, None
    max_skew_ms = FUTURE_SKEW_CLAMP_S * 1000
    if val > now_ms + max_skew_ms:
        return None, None
    clamped = min(val, now_ms)
    return val, clamped


def _iter_tsv_file_lines(tsv_path: Path):
    with open(tsv_path, "rb") as fh:
        total = 0
        for raw_line in fh:
            if len(raw_line) > CN_LINE_MAX_BYTES:
                raise SafeHttpError("bomb_guard", "tsv_line_too_long")
            total += len(raw_line)
            if total > CN_MAX_DECOMPRESSED_FILE:
                raise SafeHttpError("bomb_guard", "tsv_file_too_large")
            yield raw_line.rstrip(b"\n")


def _ingest_notes_lines(
    conn: sqlite3.Connection,
    lines_iter,
    *,
    dump_date: str,
    now_ms: int,
    max_created_ms: int,
) -> tuple[int, int, int, int]:
    """Parse notes TSV shard lines strictly. Returns (inserted, skipped, rejected_ts, new_max_created_ms)."""
    header: list[str] | None = None
    col_idx: dict[str, int] = {}
    inserted = 0
    skipped = 0
    rejected_ts = 0
    batch: list[tuple[Any, ...]] = []
    req_cols = ("noteId", "tweetId", "createdAtMillis", "classification", "isMediaNote", "noteAuthorParticipantId", "summary")

    for raw_line in lines_iter:
        if not raw_line:
            continue
        text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
        try:
            row = next(csv.reader([text], delimiter="\t", quoting=csv.QUOTE_NONE))
        except (csv.Error, StopIteration):
            skipped += 1
            continue
        if header is None:
            header = row
            col_idx = {name: i for i, name in enumerate(header)}
            if not all(c in col_idx for c in req_cols):
                raise SafeHttpError("parse_error", "cn_notes_header_mismatch")
            continue
        if len(row) != len(header):
            skipped += 1
            continue
        note_id = row[col_idx["noteId"]].strip()
        tweet_id = row[col_idx["tweetId"]].strip()
        if not _ID_RE.match(note_id) or not _ID_RE.match(tweet_id):
            skipped += 1
            continue
        created_ms, lag_ms = _parse_pos_millis(row[col_idx["createdAtMillis"]], now_ms)
        if created_ms is None or lag_ms is None:
            rejected_ts += 1
            skipped += 1
            continue
        cls_raw = row[col_idx["classification"]].strip()
        classification = cls_raw if cls_raw in _VALID_CLASSIFICATIONS else None
        if cls_raw and classification is None:
            skipped += 1
            continue
        # Advance max_created_ms ONLY after row passes all validation checks!
        if lag_ms > max_created_ms:
            max_created_ms = lag_ms
        media_raw = row[col_idx["isMediaNote"]].strip()
        is_media = 1 if media_raw == "1" else 0
        author_raw = row[col_idx["noteAuthorParticipantId"]].strip()
        author_hash = hashlib.sha256(author_raw.encode("utf-8")).hexdigest()[:16] if author_raw else None
        summary_raw = row[col_idx["summary"]]
        framed_info = sanitize_and_frame_untrusted(summary_raw, source_label="cn_note")
        safe_summary = neutralize_tsv_formula(framed_info["framed_text"])

        batch.append((note_id, tweet_id, created_ms, classification, is_media, author_hash, safe_summary, dump_date))
        if len(batch) >= 1000:
            conn.executemany(
                "INSERT INTO cn_notes(note_id, tweet_id, created_at_millis, classification, is_media_note, "
                "author_participant_sha256_16, summary_text_framed, dump_date) VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(note_id) DO UPDATE SET tweet_id=excluded.tweet_id, created_at_millis=excluded.created_at_millis, "
                "classification=excluded.classification, is_media_note=excluded.is_media_note, "
                "author_participant_sha256_16=excluded.author_participant_sha256_16, "
                "summary_text_framed=excluded.summary_text_framed, dump_date=excluded.dump_date",
                batch,
            )
            inserted += len(batch)
            batch.clear()
    if batch:
        conn.executemany(
            "INSERT INTO cn_notes(note_id, tweet_id, created_at_millis, classification, is_media_note, "
            "author_participant_sha256_16, summary_text_framed, dump_date) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(note_id) DO UPDATE SET tweet_id=excluded.tweet_id, created_at_millis=excluded.created_at_millis, "
            "classification=excluded.classification, is_media_note=excluded.is_media_note, "
            "author_participant_sha256_16=excluded.author_participant_sha256_16, "
            "summary_text_framed=excluded.summary_text_framed, dump_date=excluded.dump_date",
            batch,
        )
        inserted += len(batch)
    return inserted, skipped, rejected_ts, max_created_ms


def _ingest_history_lines(
    conn: sqlite3.Connection,
    lines_iter,
    *,
    now_ms: int,
    max_status_ms: int,
) -> tuple[int, int, int, int, int]:
    """Parse noteStatusHistory TSV shard lines. Returns (inserted, orphans, unknown_status, rejected_ts, new_max_ms)."""
    header: list[str] | None = None
    col_idx: dict[str, int] = {}
    inserted = 0
    orphans = 0
    unknown_status = 0
    rejected_ts = 0
    req_cols = ("noteId", "currentStatus", "mostRecentNonNMRStatus", "timestampMillisOfCurrentStatus")
    batch: list[tuple[Any, ...]] = []

    for raw_line in lines_iter:
        if not raw_line:
            continue
        text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
        try:
            row = next(csv.reader([text], delimiter="\t", quoting=csv.QUOTE_NONE))
        except (csv.Error, StopIteration):
            continue
        if header is None:
            header = row
            col_idx = {name: i for i, name in enumerate(header)}
            if not all(c in col_idx for c in req_cols):
                raise SafeHttpError("parse_error", "cn_history_header_mismatch")
            continue
        if len(row) != len(header):
            continue
        note_id = row[col_idx["noteId"]].strip()
        if not _ID_RE.match(note_id):
            continue
        status_raw = row[col_idx["currentStatus"]].strip()
        if status_raw not in _VALID_STATUSES:
            unknown_status += 1
            continue
        non_nmr_raw = row[col_idx["mostRecentNonNMRStatus"]].strip()
        non_nmr = non_nmr_raw if non_nmr_raw in _VALID_NON_NMR else None
        if non_nmr_raw and non_nmr is None:
            unknown_status += 1
            continue
        ts_ms, lag_ms = _parse_pos_millis(row[col_idx["timestampMillisOfCurrentStatus"]], now_ms)
        if ts_ms is None or lag_ms is None:
            rejected_ts += 1
            continue
        exists = conn.execute("SELECT 1 FROM cn_notes WHERE note_id=?", (note_id,)).fetchone()
        if not exists:
            orphans += 1
            continue
        # Advance max_status_ms ONLY after parent exists and row is accepted!
        if lag_ms > max_status_ms:
            max_status_ms = lag_ms
        active = 1 if status_raw == "CURRENTLY_RATED_HELPFUL" else 0
        batch.append((note_id, status_raw, non_nmr, ts_ms, active))
        if len(batch) >= 1000:
            conn.executemany(
                "INSERT INTO cn_note_status_history(note_id, current_status, most_recent_non_nmr_status, "
                "timestamp_millis_of_current_status, status_active) VALUES(?,?,?,?,?) "
                "ON CONFLICT(note_id) DO UPDATE SET current_status=excluded.current_status, "
                "most_recent_non_nmr_status=excluded.most_recent_non_nmr_status, "
                "timestamp_millis_of_current_status=excluded.timestamp_millis_of_current_status, "
                "status_active=excluded.status_active",
                batch,
            )
            inserted += len(batch)
            batch.clear()
    if batch:
        conn.executemany(
            "INSERT INTO cn_note_status_history(note_id, current_status, most_recent_non_nmr_status, "
            "timestamp_millis_of_current_status, status_active) VALUES(?,?,?,?,?) "
            "ON CONFLICT(note_id) DO UPDATE SET current_status=excluded.current_status, "
            "most_recent_non_nmr_status=excluded.most_recent_non_nmr_status, "
            "timestamp_millis_of_current_status=excluded.timestamp_millis_of_current_status, "
            "status_active=excluded.status_active",
            batch,
        )
        inserted += len(batch)
    return inserted, orphans, unknown_status, rejected_ts, max_status_ms


def _prune_retention(conn: sqlite3.Connection, now_ms: int) -> int:
    cutoff_30 = now_ms - 30 * _DAY_MS
    cutoff_90 = now_ms - 90 * _DAY_MS
    cur1 = conn.execute(
        "DELETE FROM cn_notes WHERE note_id IN ("
        "SELECT note_id FROM cn_note_status_history WHERE status_active=0 AND ("
        "(current_status='NEEDS_MORE_RATINGS' AND timestamp_millis_of_current_status < ?) OR "
        "(current_status='CURRENTLY_RATED_NOT_HELPFUL' AND timestamp_millis_of_current_status < ?)))",
        (cutoff_30, cutoff_90),
    )
    cur2 = conn.execute(
        "DELETE FROM cn_notes WHERE created_at_millis < ? AND NOT EXISTS "
        "(SELECT 1 FROM cn_note_status_history h WHERE h.note_id=cn_notes.note_id)",
        (cutoff_30,),
    )
    conn.execute("PRAGMA incremental_vacuum;")
    return (cur1.rowcount or 0) + (cur2.rowcount or 0)


def _safe_windows_swap(staging_path: Path, live_path: Path) -> None:
    """Safe swap: truncate live WAL -> DELETE mode -> verify no sidecars -> os.replace (WAL restored on any err)."""
    had_live = live_path.exists()
    if had_live:
        verify_sqlite_sidecars_no_reparse(live_path)
        live_conn = sqlite3.connect(str(live_path), timeout=5.0, isolation_level=None)
        try:
            row = live_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
            if row is not None and int(row[0]) != 0:
                raise RuntimeError(f"cn_live_wal_busy:{row}")
            live_conn.execute("PRAGMA journal_mode=DELETE;")
        finally:
            live_conn.close()
    try:
        if had_live:
            for sfx in ("-wal", "-shm"):
                side = Path(f"{live_path}{sfx}")
                if side.exists():
                    raise RuntimeError(f"cn_sidecar_remained:{side.name}")
        os.replace(staging_path, live_path)
    except Exception:
        if had_live and live_path.exists():
            reconn = sqlite3.connect(str(live_path), timeout=5.0, isolation_level=None)
            try:
                reconn.execute("PRAGMA journal_mode=WAL;")
            finally:
                reconn.close()
        raise
    reconn = open_sqlite_wal(live_path, schema_sql=CN_NOTES_SCHEMA_SQL, max_bytes=CN_DB_MAX_BYTES)
    reconn.close()


def _download_shards(
    client: SafeHttpClient,
    base_url_prefix: str,
    prefix_name: str,
    tmp_dir: Path,
    deadline_mono: float,
) -> tuple[list[tuple[Path, str]], str]:
    """Download sequential shards -00000..-(CN_MAX_SHARDS-1) preferring .zip with .tsv fallback."""
    shards: list[tuple[Path, str]] = []
    manifest_hash = hashlib.sha256()
    for idx in range(CN_MAX_SHARDS):
        if time.monotonic() >= deadline_mono:
            raise SafeHttpError("timeout", "cn_shard_deadline", coverage_status="TIMEOUT")
        stem = f"{prefix_name}-{idx:05d}"
        picked: tuple[Path, str] | None = None
        for ext in (".zip", ".tsv"):
            url = f"{base_url_prefix}/{stem}{ext}"
            dest = tmp_dir / f"{stem}{ext}"
            try:
                status, _hdrs, _final = client.stream_download_to_file(
                    url,
                    str(dest),
                    allowlist=CN_ALLOWLIST,
                    deadline_mono=deadline_mono,
                    max_compressed=CN_MAX_COMPRESSED,
                )
            except SafeHttpError:
                dest.unlink(missing_ok=True)
                raise
            if status == 200 and dest.exists() and dest.stat().st_size > 0:
                h = hashlib.sha256()
                with open(dest, "rb") as fh:
                    while True:
                        blk = fh.read(65536)
                        if not blk:
                            break
                        h.update(blk)
                manifest_hash.update(f"{stem}{ext}:{h.hexdigest()}\n".encode("ascii"))
                picked = (dest, ext)
                break
            dest.unlink(missing_ok=True)
            if status in (403, 404):
                # Try .tsv fallback on shard 0..N if .zip returned 404/403
                continue
            raise SafeHttpError("parse_error", f"cn_shard_http_{status}", http_status=status)
        if picked is None:
            break
        shards.append(picked)
    return shards, manifest_hash.hexdigest()


def import_cn_notes_from_local_shards(
    *,
    db_dir: Path,
    notes_paths: list[Path],
    history_paths: list[Path],
    dump_date: str,
    now_utc: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Import local Community Notes .zip/.tsv shards into cn_notes.sqlite3 via staging + safe swap."""
    ensure_owner_acl_dir(db_dir)
    now_dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    now_ms = int(now_dt.timestamp() * 1000)
    lock_path = db_dir / "cn_notes.lock"
    staging_path = db_dir / "cn_notes.staging.sqlite3"
    live_path = db_dir / "cn_notes.sqlite3"

    with file_lock(lock_path, exclusive=True):
        if staging_path.exists():
            staging_path.unlink()
        conn = sqlite3.connect(str(staging_path), timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA auto_vacuum=INCREMENTAL;")
            conn.execute("PRAGMA journal_mode=DELETE;")
            conn.execute("PRAGMA recursive_triggers=ON;")
            conn.execute("PRAGMA trusted_schema=OFF;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA secure_delete=ON;")
            conn.executescript(CN_NOTES_SCHEMA_SQL)

            notes_inserted = 0
            notes_skipped = 0
            notes_rej_ts = 0
            max_created_ms = 0
            notes_hash = hashlib.sha256()
            total_decomp = 0

            def _count_decomp(it_src):
                nonlocal total_decomp
                for ln in it_src:
                    total_decomp += len(ln) + 1
                    if total_decomp > CN_MAX_DECOMPRESSED_DUMP:
                        raise SafeHttpError("bomb_guard", "cn_dump_size_exceeded")
                    yield ln

            for p in notes_paths:
                assert_no_reparse_ancestors(p, allow_missing_leaf=False, check_single_link=True)
                notes_hash.update(p.name.encode("utf-8"))
                fh_hash = hashlib.sha256()
                with open(p, "rb") as _hf:
                    while True:
                        _blk = _hf.read(65536)
                        if not _blk:
                            break
                        fh_hash.update(_blk)
                notes_hash.update(fh_hash.digest())
                it = (
                    iter_single_entry_zip_lines(str(p), max_decompressed=CN_MAX_DECOMPRESSED_FILE, line_max_bytes=CN_LINE_MAX_BYTES)
                    if p.suffix.lower() == ".zip"
                    else _iter_tsv_file_lines(p)
                )
                conn.execute("BEGIN IMMEDIATE")
                ins, skp, rts, max_created_ms = _ingest_notes_lines(
                    conn, _count_decomp(it), dump_date=dump_date, now_ms=now_ms, max_created_ms=max_created_ms
                )
                conn.execute("COMMIT")
                notes_inserted += ins
                notes_skipped += skp
                notes_rej_ts += rts

            hist_inserted = 0
            orphans = 0
            unknown_status = 0
            hist_rej_ts = 0
            max_status_ms = 0
            hist_hash = hashlib.sha256()
            for p in history_paths:
                assert_no_reparse_ancestors(p, allow_missing_leaf=False, check_single_link=True)
                hist_hash.update(p.name.encode("utf-8"))
                hf_hash = hashlib.sha256()
                with open(p, "rb") as _hf2:
                    while True:
                        _blk2 = _hf2.read(65536)
                        if not _blk2:
                            break
                        hf_hash.update(_blk2)
                hist_hash.update(hf_hash.digest())
                it = (
                    iter_single_entry_zip_lines(str(p), max_decompressed=CN_MAX_DECOMPRESSED_FILE, line_max_bytes=CN_LINE_MAX_BYTES)
                    if p.suffix.lower() == ".zip"
                    else _iter_tsv_file_lines(p)
                )
                conn.execute("BEGIN IMMEDIATE")
                ins, orp, unk, rts, max_status_ms = _ingest_history_lines(
                    conn, _count_decomp(it), now_ms=now_ms, max_status_ms=max_status_ms
                )
                conn.execute("COMMIT")
                hist_inserted += ins
                orphans += orp
                unknown_status += unk
                hist_rej_ts += rts

            if notes_inserted == 0 and notes_rej_ts > 0:
                raise SafeHttpError("parse_error", "all_notes_timestamps_rejected")
            if hist_inserted == 0 and hist_rej_ts > 0:
                raise SafeHttpError("parse_error", "all_history_timestamps_rejected")
            if not max_created_ms or not max_status_ms:
                raise SafeHttpError("parse_error", "missing_snapshot_max_timestamps")

            # Prevent silently downgrading live DB to an older dump_date!
            try:
                new_dump_dt = datetime.date.fromisoformat(dump_date)
                if len(dump_date) != 10:
                    raise ValueError("non_iso_len")
            except ValueError as exc:
                raise SafeHttpError("parse_error", f"invalid_dump_date:{dump_date}") from exc
            if live_path.exists():
                verify_sqlite_sidecars_no_reparse(live_path)
                cur_conn = sqlite3.connect(str(live_path), timeout=5.0)
                try:
                    cur_meta = dict(cur_conn.execute("SELECT key, value FROM cn_meta").fetchall())
                except sqlite3.Error:
                    cur_meta = {}
                finally:
                    cur_conn.close()
                cur_dump = cur_meta.get("dump_date", "")
                if cur_dump:
                    try:
                        cur_dump_dt = datetime.date.fromisoformat(cur_dump)
                    except ValueError as exc:
                        raise SafeHttpError("parse_error", f"invalid_existing_dump_date:{cur_dump}") from exc
                    if new_dump_dt < cur_dump_dt:
                        raise SafeHttpError("parse_error", f"cn_dump_downgrade_forbidden:{dump_date}<{cur_dump}")

            pruned = _prune_retention(conn, now_ms)
            raw_max_iso = format_utc_iso(datetime.datetime.fromtimestamp(max_created_ms / 1000.0, tz=datetime.timezone.utc)) if max_created_ms else ""
            hist_max_iso = format_utc_iso(datetime.datetime.fromtimestamp(max_status_ms / 1000.0, tz=datetime.timezone.utc)) if max_status_ms else ""
            meta = {
                "dump_date": dump_date,
                "raw_snapshot_max_created_utc": raw_max_iso,
                "history_max_status_utc": hist_max_iso,
                "notes_shard_manifest_sha256": notes_hash.hexdigest(),
                "history_shard_manifest_sha256": hist_hash.hexdigest(),
                "orphan_history_skipped": str(orphans),
                "unknown_status_skipped": str(unknown_status),
            }
            conn.executemany(
                "INSERT INTO cn_meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                list(meta.items()),
            )
            conn.close()
            if staging_path.stat().st_size > CN_DB_MAX_BYTES:
                staging_path.unlink(missing_ok=True)
                raise SafeHttpError("bomb_guard", "cn_db_exceeded_1_5_gib")
            _safe_windows_swap(staging_path, live_path)
            return {
                "status": "OK",
                "dump_date": dump_date,
                "notes_inserted": notes_inserted,
                "notes_skipped": notes_skipped,
                "history_inserted": hist_inserted,
                "orphan_history_skipped": orphans,
                "unknown_status_skipped": unknown_status,
                "pruned_rows": pruned,
                "raw_snapshot_max_created_utc": raw_max_iso,
                "history_max_status_utc": hist_max_iso,
            }
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            staging_path.unlink(missing_ok=True)
            raise


def update_cn_notes_live(*, db_dir: Path, client: SafeHttpClient, deadline_s: float = 300.0) -> dict[str, Any]:
    """Download newest available daily Community Notes snapshot (up to 3 days back) and swap safely."""
    ensure_owner_acl_dir(db_dir)
    deadline = time.monotonic() + deadline_s
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    with tempfile.TemporaryDirectory(prefix="cn_notes_") as td:
        tdir = Path(td)
        for delta in (0, 1, 2, 3):
            day = (now_dt - datetime.timedelta(days=delta)).date()
            ds_url = day.strftime("%Y/%m/%d")
            dump_date = day.strftime("%Y-%m-%d")
            notes_shards, _ = _download_shards(
                client,
                f"https://ton.twimg.com/birdwatch-public-data/{ds_url}/notes",
                "notes",
                tdir,
                deadline,
            )
            if not notes_shards:
                continue
            hist_shards, _ = _download_shards(
                client,
                f"https://ton.twimg.com/birdwatch-public-data/{ds_url}/noteStatusHistory",
                "noteStatusHistory",
                tdir,
                deadline,
            )
            if not hist_shards:
                continue
            return import_cn_notes_from_local_shards(
                db_dir=db_dir,
                notes_paths=[p for p, _ in notes_shards],
                history_paths=[p for p, _ in hist_shards],
                dump_date=dump_date,
                now_utc=now_dt,
            )
    return {"status": "ERROR", "reason": "no_recent_cn_dump_available"}


def lookup_tweet_notes(
    *,
    db_dir: Path,
    tweet_id: str | None,
    now_utc: datetime.datetime,
) -> dict[str, Any]:
    """Query local cn_notes.sqlite3 under shared lock and compute monotonic snapshot lag."""
    db_path = db_dir / "cn_notes.sqlite3"
    lock_path = db_dir / "cn_notes.lock"
    base: dict[str, Any] = {
        "adapter": "community_notes_tsv",
        "x_tier": 3,
        "source_tier": None,
        "contributor_mode": "dump_only",
        "ratings_status": "EXCLUDED_MVP",
        "channel_is_snapshot": True,
        "status": "OPTIONAL_UNCONFIGURED",
        "status_detail": None,
        "raw_snapshot_max_created_utc": None,
        "history_max_status_utc": None,
        "snapshot_lag_seconds": None,
        "matched_notes": [],
    }
    if not db_path.exists():
        base["reason"] = "cn_notes_index_not_built"
        return base

    with file_lock(lock_path, exclusive=False):
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            meta = dict(conn.execute("SELECT key, value FROM cn_meta").fetchall())
            raw_iso = meta.get("raw_snapshot_max_created_utc") or ""
            hist_iso = meta.get("history_max_status_utc") or ""
            base["raw_snapshot_max_created_utc"] = raw_iso or None
            base["history_max_status_utc"] = hist_iso or None
            if not raw_iso or not hist_iso:
                base["status"] = "ERROR"
                base["reason"] = "missing_snapshot_timestamps"
                return base
            lags: list[int] = []
            for iso in (raw_iso, hist_iso):
                dt = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))
                lags.append(max(0, int((now_utc - dt).total_seconds())))
            lag = max(lags)
            base["snapshot_lag_seconds"] = lag
            base["status"] = "INDEX_STALE" if lag > INDEX_STALE_SECONDS else "OBSERVED_SNAPSHOT_LAGGED"

            if tweet_id and _ID_RE.match(tweet_id):
                rows = conn.execute(
                    "SELECT n.note_id, n.classification, n.is_media_note, n.author_participant_sha256_16, "
                    "n.summary_text_framed, h.current_status, h.most_recent_non_nmr_status, h.status_active "
                    "FROM cn_notes n LEFT JOIN cn_note_status_history h ON h.note_id=n.note_id "
                    "WHERE n.tweet_id=? ORDER BY n.created_at_millis DESC LIMIT 20",
                    (tweet_id,),
                ).fetchall()
                base["matched_notes"] = [
                    {
                        "note_id": r[0],
                        "classification": r[1],
                        "is_media_note": bool(r[2]),
                        "author_participant_sha256_16": r[3],
                        "summary_text_framed": r[4],
                        "current_status": r[5],
                        "most_recent_non_nmr_status": r[6],
                        "status_active": bool(r[7]) if r[7] is not None else False,
                    }
                    for r in rows
                ]
            return base
        finally:
            conn.close()
