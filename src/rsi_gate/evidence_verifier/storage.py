"""Three SQLite WAL databases, manifest chaining, and offline purge-run (spec v4.3 §4, Appendix C)."""

from __future__ import annotations

import datetime
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import zlib
from typing import Any

from constants import (
    CN_DB_MAX_BYTES,
    EVIDENCE_DB_MAX_BYTES,
    NON_TSV_MAX_DECOMPRESSED,
    NON_TSV_RATIO_FLOOR,
    RATIO_LIMIT,
)
from parsers import format_utc_iso
from strict_json import pretty_json_text
from win_paths import (
    PathSecurityError,
    ensure_owner_acl_dir,
    file_lock,
    get_known_local_appdata,
    open_verified_read_bytes,
    verify_confined_path,
    verify_sqlite_sidecars_no_reparse,
    write_verified_bytes_atomic,
)

# Exact Appendix C.1 schema (evidence.sqlite3)
EVIDENCE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY, topic_slug TEXT NOT NULL,
  input_mode TEXT NOT NULL CHECK(input_mode IN ('url','screenshot','text_phrase','handle')),
  target_url TEXT, mode TEXT NOT NULL CHECK(mode IN ('fast','full','replay')),
  status TEXT NOT NULL CHECK(status IN ('OK','PARTIAL','BLOCKED','ERROR','PURGED_BY_REQUEST')),
  exit_code INTEGER CHECK(exit_code IS NULL OR exit_code IN (0,1,2,3,4)),
  overall_confidence TEXT NOT NULL CHECK(overall_confidence IN ('HIGH','MEDIUM','LOW_UNVERIFIED')),
  egress_profile TEXT NOT NULL CHECK(egress_profile IN ('disabled_for_sensitive_regions','vpn_verified','public_direct')),
  created_at_utc TEXT NOT NULL, completed_at_utc TEXT, purged_at_utc TEXT,
  CHECK(status!='OK' OR exit_code IS NULL OR exit_code=0),
  CHECK(status!='ERROR' OR exit_code IS NULL OR exit_code IN (1,2,3,4)),
  CHECK(status!='PURGED_BY_REQUEST' OR (target_url IS NULL AND purged_at_utc IS NOT NULL))
);
CREATE TRIGGER IF NOT EXISTS trg_runs_no_delete BEFORE DELETE ON runs BEGIN SELECT RAISE(ABORT,'runs undeletable'); END;
CREATE TRIGGER IF NOT EXISTS trg_runs_guarded_update BEFORE UPDATE ON runs WHEN NOT (
  (OLD.completed_at_utc IS NULL AND NEW.completed_at_utc IS NOT NULL AND OLD.purged_at_utc IS NULL AND NEW.purged_at_utc IS NULL
   AND NEW.status IN ('OK','PARTIAL','BLOCKED','ERROR') AND NEW.exit_code IS NOT NULL
   AND NEW.run_id IS OLD.run_id AND NEW.topic_slug IS OLD.topic_slug AND NEW.input_mode IS OLD.input_mode
   AND NEW.target_url IS OLD.target_url AND NEW.mode IS OLD.mode AND NEW.egress_profile IS OLD.egress_profile
   AND NEW.created_at_utc IS OLD.created_at_utc)
  OR (OLD.purged_at_utc IS NULL AND NEW.purged_at_utc IS NOT NULL AND NEW.status='PURGED_BY_REQUEST' AND NEW.target_url IS NULL
   AND NEW.run_id IS OLD.run_id AND NEW.topic_slug IS OLD.topic_slug AND NEW.input_mode IS OLD.input_mode
   AND NEW.mode IS OLD.mode AND NEW.exit_code IS OLD.exit_code AND NEW.overall_confidence IS OLD.overall_confidence
   AND NEW.egress_profile IS OLD.egress_profile AND NEW.created_at_utc IS OLD.created_at_utc AND NEW.completed_at_utc IS OLD.completed_at_utc)
) BEGIN SELECT RAISE(ABORT,'runs immutable except finalize or purge'); END;

CREATE TABLE IF NOT EXISTS run_go_receipts (
  run_id TEXT NOT NULL REFERENCES runs(run_id), go_receipt_id TEXT NOT NULL,
  scope TEXT NOT NULL CHECK(scope IN ('x_api_v2','x_browser_inspect','public_direct','t_me_public','cn_social_opt')),
  go_expiry_utc TEXT NOT NULL, PRIMARY KEY(run_id, go_receipt_id)
);
CREATE TRIGGER IF NOT EXISTS trg_run_go_no_upd BEFORE UPDATE ON run_go_receipts BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_run_go_no_del BEFORE DELETE ON run_go_receipts BEGIN SELECT RAISE(ABORT,'append-only'); END;

CREATE TABLE IF NOT EXISTS claims (
  claim_id TEXT NOT NULL, run_id TEXT NOT NULL REFERENCES runs(run_id),
  claim_role TEXT NOT NULL DEFAULT 'substantive' CHECK(claim_role IN ('registry_identity','substantive','context')),
  verdict TEXT NOT NULL CHECK(verdict IN ('SUPPORTED','REFUTED','UNVERIFIED','CONFLICTED','REGISTRY_NOT_LISTED')),
  statement TEXT NOT NULL, claim_source_channel TEXT NOT NULL, verification_primary_channel TEXT NOT NULL,
  coverage_status TEXT NOT NULL CHECK(coverage_status IN (
    'OBSERVED_LIVE','OBSERVED_SNAPSHOT_LAGGED','PARTIAL_COVERAGE','TIMEOUT','ERROR','RATE_LIMITED',
    'BLOCKED_AUTH','BLOCKED_CHALLENGE','BLOCKED_PAYWALL','BLOCKED_ROBOTS','BLOCKED_EGRESS_POLICY',
    'BUDGET_EXCEEDED','OPTIONAL_UNCONFIGURED','SKIPPED_INSUFFICIENT_SAMPLE','UNVERIFIED_OCR',
    'DELETED_OR_NOT_FOUND','REMOVED_AFTER_PUBLICATION','SUSPENDED','PROTECTED','INDEX_STALE','PRIVATE_UNOBSERVABLE')),
  status_detail TEXT CHECK(status_detail IS NULL OR status_detail IN ('OBSERVED_EMPTY_IN_WINDOW','NO_ACTORS','PARTIAL_OEMBED')),
  confidence TEXT NOT NULL CHECK(confidence IN ('HIGH','MEDIUM','LOW_UNVERIFIED')),
  confidence_rule TEXT NOT NULL,
  support_clusters INTEGER NOT NULL DEFAULT 0, refute_clusters INTEGER NOT NULL DEFAULT 0, context_clusters INTEGER NOT NULL DEFAULT 0,
  claim_reference_utc TEXT, claim_reference_tz TEXT, claim_age_seconds INTEGER,
  snapshot_lag_seconds INTEGER, expected_publish_latency_s INTEGER, auxiliary_max_snapshot_lag_seconds INTEGER,
  upstream_root TEXT, purged_at_utc TEXT, PRIMARY KEY(run_id, claim_id)
);
CREATE TRIGGER IF NOT EXISTS trg_claims_no_del BEFORE DELETE ON claims BEGIN SELECT RAISE(ABORT,'undeletable'); END;
CREATE TRIGGER IF NOT EXISTS trg_claims_upd BEFORE UPDATE ON claims WHEN NOT (
  OLD.purged_at_utc IS NULL AND NEW.purged_at_utc IS NOT NULL AND NEW.statement='[PURGED]'
  AND NEW.claim_id IS OLD.claim_id AND NEW.run_id IS OLD.run_id AND NEW.claim_role IS OLD.claim_role
  AND NEW.verdict IS OLD.verdict AND NEW.claim_source_channel IS OLD.claim_source_channel
  AND NEW.verification_primary_channel IS OLD.verification_primary_channel
  AND NEW.coverage_status IS OLD.coverage_status AND NEW.status_detail IS OLD.status_detail
  AND NEW.confidence IS OLD.confidence AND NEW.confidence_rule IS OLD.confidence_rule
  AND NEW.support_clusters IS OLD.support_clusters AND NEW.refute_clusters IS OLD.refute_clusters
  AND NEW.context_clusters IS OLD.context_clusters AND NEW.claim_reference_utc IS OLD.claim_reference_utc
  AND NEW.claim_reference_tz IS OLD.claim_reference_tz AND NEW.claim_age_seconds IS OLD.claim_age_seconds
  AND NEW.snapshot_lag_seconds IS OLD.snapshot_lag_seconds AND NEW.expected_publish_latency_s IS OLD.expected_publish_latency_s
  AND NEW.auxiliary_max_snapshot_lag_seconds IS OLD.auxiliary_max_snapshot_lag_seconds AND NEW.upstream_root IS OLD.upstream_root
) BEGIN SELECT RAISE(ABORT,'claims immutable except purge'); END;

CREATE TABLE IF NOT EXISTS evidence_items (
  evidence_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id),
  adapter TEXT NOT NULL, adapter_tier INTEGER, source_tier INTEGER CHECK(source_tier IS NULL OR source_tier IN (1,2)),
  source_url TEXT, final_url TEXT, redirect_chain_domains TEXT, canonical_etld1 TEXT,
  language TEXT, source_timezone TEXT, published_at_utc TEXT, fetched_at_utc TEXT NOT NULL,
  snapshot_lag_seconds INTEGER, http_status INTEGER, content_type TEXT, robots_status TEXT,
  egress_check_passed INTEGER NOT NULL DEFAULT 0 CHECK(egress_check_passed IN (0,1)),
  coverage_status TEXT NOT NULL CHECK(coverage_status IN (
    'OBSERVED_LIVE','OBSERVED_SNAPSHOT_LAGGED','PARTIAL_COVERAGE','TIMEOUT','ERROR','RATE_LIMITED',
    'BLOCKED_AUTH','BLOCKED_CHALLENGE','BLOCKED_PAYWALL','BLOCKED_ROBOTS','BLOCKED_EGRESS_POLICY',
    'BUDGET_EXCEEDED','OPTIONAL_UNCONFIGURED','SKIPPED_INSUFFICIENT_SAMPLE','UNVERIFIED_OCR',
    'DELETED_OR_NOT_FOUND','REMOVED_AFTER_PUBLICATION','SUSPENDED','PROTECTED','INDEX_STALE','PRIVATE_UNOBSERVABLE')),
  status_detail TEXT CHECK(status_detail IS NULL OR status_detail IN ('OBSERVED_EMPTY_IN_WINDOW','NO_ACTORS','PARTIAL_OEMBED')),
  error_code TEXT CHECK(error_code IS NULL OR error_code IN ('WAF_403','no_go_receipt','disabled_by_default','egress_disabled_pre_dns','robots_denied','timeout','bomb_guard','xxe_guard','parse_error','rate_limited')),
  content_sha256 TEXT, delimiter_sha256 TEXT,
  injection_flags TEXT CHECK(injection_flags IS NULL OR injection_flags IN ('[]','["bidi"]','["zw"]','["ansi"]','["md_img"]','["html_beacon"]','["multi"]')),
  decompressed_bytes INTEGER NOT NULL DEFAULT 0 CHECK(decompressed_bytes BETWEEN 0 AND 2097152),
  compressed_excerpt BLOB CHECK(compressed_excerpt IS NULL OR length(compressed_excerpt)<=2097152),
  upstream_source_ids TEXT, cited_urls TEXT, cluster_id TEXT, purged_at_utc TEXT,
  UNIQUE(run_id, evidence_id)
);
CREATE INDEX IF NOT EXISTS idx_ev_run_id ON evidence_items(run_id);
CREATE INDEX IF NOT EXISTS idx_ev_cluster_id ON evidence_items(cluster_id);
CREATE TRIGGER IF NOT EXISTS trg_ev_upd BEFORE UPDATE ON evidence_items WHEN NOT (
  OLD.purged_at_utc IS NULL AND NEW.purged_at_utc IS NOT NULL
  AND NEW.source_url IS NULL AND NEW.final_url IS NULL AND NEW.redirect_chain_domains IS NULL
  AND NEW.canonical_etld1 IS NULL AND NEW.cited_urls IS NULL AND NEW.upstream_source_ids IS NULL
  AND NEW.compressed_excerpt IS NULL AND NEW.cluster_id IS NULL
  AND NEW.evidence_id IS OLD.evidence_id AND NEW.run_id IS OLD.run_id
  AND NEW.adapter IS OLD.adapter AND NEW.adapter_tier IS OLD.adapter_tier AND NEW.source_tier IS OLD.source_tier
  AND NEW.language IS OLD.language AND NEW.source_timezone IS OLD.source_timezone
  AND NEW.published_at_utc IS OLD.published_at_utc AND NEW.fetched_at_utc IS OLD.fetched_at_utc
  AND NEW.snapshot_lag_seconds IS OLD.snapshot_lag_seconds AND NEW.http_status IS OLD.http_status
  AND NEW.content_type IS OLD.content_type AND NEW.robots_status IS OLD.robots_status
  AND NEW.egress_check_passed IS OLD.egress_check_passed AND NEW.coverage_status IS OLD.coverage_status
  AND NEW.status_detail IS OLD.status_detail AND NEW.error_code IS OLD.error_code
  AND NEW.content_sha256 IS OLD.content_sha256 AND NEW.delimiter_sha256 IS OLD.delimiter_sha256
  AND NEW.injection_flags IS OLD.injection_flags AND NEW.decompressed_bytes IS OLD.decompressed_bytes
) BEGIN SELECT RAISE(ABORT,'evidence_items immutable except purge'); END;
CREATE TRIGGER IF NOT EXISTS trg_ev_no_del BEFORE DELETE ON evidence_items BEGIN SELECT RAISE(ABORT,'use purge-run'); END;

CREATE TABLE IF NOT EXISTS claim_evidence (
  run_id TEXT NOT NULL, claim_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
  stance TEXT NOT NULL CHECK(stance IN ('SUPPORT','REFUTE','CONTEXT','UNSTABLE_MATCH')),
  PRIMARY KEY(run_id, claim_id, evidence_id),
  FOREIGN KEY(run_id, claim_id) REFERENCES claims(run_id, claim_id),
  FOREIGN KEY(run_id, evidence_id) REFERENCES evidence_items(run_id, evidence_id)
);
CREATE TRIGGER IF NOT EXISTS trg_ce_no_upd BEFORE UPDATE ON claim_evidence BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_ce_no_del BEFORE DELETE ON claim_evidence BEGIN SELECT RAISE(ABORT,'append-only'); END;

CREATE TABLE IF NOT EXISTS recheck_events (
  recheck_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs(run_id),
  evidence_id TEXT, checked_at_utc TEXT NOT NULL,
  recheck_status TEXT NOT NULL CHECK(recheck_status IN (
    'STILL_LIVE','MODIFIED','DELETED_OR_NOT_FOUND','REMOVED_AFTER_PUBLICATION','SUSPENDED','PROTECTED',
    'BLOCKED_AUTH','BLOCKED_CHALLENGE','BLOCKED_PAYWALL','BLOCKED_ROBOTS','BLOCKED_EGRESS_POLICY',
    'OPTIONAL_UNCONFIGURED','BUDGET_EXCEEDED','TIMEOUT','RATE_LIMITED','ERROR','PURGED_BY_REQUEST')),
  observed_sha256 TEXT, prev_manifest_sha256 TEXT,
  FOREIGN KEY(run_id, evidence_id) REFERENCES evidence_items(run_id, evidence_id)
);
CREATE INDEX IF NOT EXISTS idx_recheck_ev_id ON recheck_events(evidence_id);
CREATE TRIGGER IF NOT EXISTS trg_rc_no_upd BEFORE UPDATE ON recheck_events BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_rc_no_del BEFORE DELETE ON recheck_events BEGIN SELECT RAISE(ABORT,'append-only'); END;
"""

# Exact Appendix C.2 schema (cn_notes.sqlite3)
CN_NOTES_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cn_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cn_notes (
  note_id TEXT PRIMARY KEY CHECK(length(note_id) BETWEEN 1 AND 22 AND note_id NOT GLOB '*[^0-9]*'),
  tweet_id TEXT NOT NULL CHECK(length(tweet_id) BETWEEN 1 AND 22 AND tweet_id NOT GLOB '*[^0-9]*'),
  created_at_millis INTEGER NOT NULL CHECK(created_at_millis>0),
  classification TEXT CHECK(classification IN ('MISINFORMED_OR_POTENTIALLY_MISLEADING','NOT_MISLEADING') OR classification IS NULL),
  is_media_note INTEGER NOT NULL DEFAULT 0 CHECK(is_media_note IN (0,1)),
  author_participant_sha256_16 TEXT,
  summary_text_framed TEXT, dump_date TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cn_tweet ON cn_notes(tweet_id);
CREATE TABLE IF NOT EXISTS cn_note_status_history (
  note_id TEXT PRIMARY KEY REFERENCES cn_notes(note_id) ON DELETE CASCADE,
  current_status TEXT NOT NULL CHECK(current_status IN ('CURRENTLY_RATED_HELPFUL','CURRENTLY_RATED_NOT_HELPFUL','NEEDS_MORE_RATINGS')),
  most_recent_non_nmr_status TEXT CHECK(most_recent_non_nmr_status IS NULL OR most_recent_non_nmr_status IN ('CURRENTLY_RATED_HELPFUL','CURRENTLY_RATED_NOT_HELPFUL')),
  timestamp_millis_of_current_status INTEGER NOT NULL CHECK(timestamp_millis_of_current_status>0),
  status_active INTEGER NOT NULL CHECK(status_active IN (0,1)),
  CHECK(status_active = CASE WHEN current_status='CURRENTLY_RATED_HELPFUL' THEN 1 ELSE 0 END)
);
CREATE INDEX IF NOT EXISTS idx_cn_hist_active ON cn_note_status_history(status_active, timestamp_millis_of_current_status);
"""

# Exact Appendix C.3 schema (state.sqlite3)
STATE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS used_go_receipts (
  go_receipt_id TEXT PRIMARY KEY CHECK(length(go_receipt_id) BETWEEN 1 AND 64),
  run_id TEXT NOT NULL, scope TEXT NOT NULL CHECK(scope IN ('x_api_v2','x_browser_inspect','public_direct','t_me_public','cn_social_opt')),
  consumed_at_utc TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS trg_ugo_no_upd BEFORE UPDATE ON used_go_receipts BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER IF NOT EXISTS trg_ugo_no_del BEFORE DELETE ON used_go_receipts BEGIN SELECT RAISE(ABORT,'undeletable'); END;

CREATE TABLE IF NOT EXISTS issued_plans (
  plan_nonce TEXT PRIMARY KEY CHECK(length(plan_nonce)=32 AND plan_nonce NOT GLOB '*[^0-9a-f]*'),
  run_id TEXT NOT NULL, plan_sha256 TEXT NOT NULL, tool_name TEXT NOT NULL,
  tool_args_sha256 TEXT NOT NULL, egress_profile TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('ISSUED','CONSUMED','EXPIRED')),
  expires_epoch_ms INTEGER NOT NULL, consumed_at_utc TEXT
);
CREATE INDEX IF NOT EXISTS idx_plans_exp ON issued_plans(expires_epoch_ms);
CREATE TRIGGER IF NOT EXISTS trg_ip_no_del BEFORE DELETE ON issued_plans BEGIN SELECT RAISE(ABORT,'undeletable'); END;
CREATE TRIGGER IF NOT EXISTS trg_ip_upd BEFORE UPDATE ON issued_plans WHEN NOT (
  OLD.state='ISSUED' AND NEW.state IN ('CONSUMED','EXPIRED')
  AND NEW.plan_nonce IS OLD.plan_nonce AND NEW.run_id IS OLD.run_id AND NEW.plan_sha256 IS OLD.plan_sha256
  AND NEW.tool_name IS OLD.tool_name AND NEW.tool_args_sha256 IS OLD.tool_args_sha256 AND NEW.egress_profile IS OLD.egress_profile
  AND NEW.expires_epoch_ms IS OLD.expires_epoch_ms AND (NEW.state!='CONSUMED' OR NEW.consumed_at_utc IS NOT NULL)
) BEGIN SELECT RAISE(ABORT,'invalid transition'); END;

CREATE TABLE IF NOT EXISTS api_spend_ledger (
  tx_id TEXT PRIMARY KEY,
  day_utc TEXT NOT NULL CHECK(length(day_utc)=10 AND day_utc GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
  adapter TEXT NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('RESERVED','COMMITTED','REFUNDED','EXPIRED','RECONCILED_LATE')),
  run_id TEXT NOT NULL, units_posts INTEGER NOT NULL DEFAULT 0 CHECK(units_posts>=0),
  units_profiles INTEGER NOT NULL DEFAULT 0 CHECK(units_profiles>=0),
  units_owned INTEGER NOT NULL DEFAULT 0 CHECK(units_owned=0),
  reserved_micro_usd INTEGER NOT NULL CHECK(reserved_micro_usd BETWEEN 0 AND 100000000),
  actual_micro_usd INTEGER CHECK(actual_micro_usd IS NULL OR actual_micro_usd BETWEEN 0 AND 100000000),
  expires_epoch_ms INTEGER NOT NULL,
  CHECK(phase NOT IN ('COMMITTED','RECONCILED_LATE') OR actual_micro_usd IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_spend_dap ON api_spend_ledger(day_utc, adapter, phase);
CREATE TRIGGER IF NOT EXISTS trg_sp_no_del BEFORE DELETE ON api_spend_ledger BEGIN SELECT RAISE(ABORT,'undeletable'); END;
CREATE TRIGGER IF NOT EXISTS trg_sp_upd BEFORE UPDATE ON api_spend_ledger WHEN NOT (
  ((OLD.phase='RESERVED' AND NEW.phase IN ('COMMITTED','REFUNDED','EXPIRED')) OR (OLD.phase='EXPIRED' AND NEW.phase IN ('RECONCILED_LATE','REFUNDED')))
  AND NEW.tx_id IS OLD.tx_id AND NEW.day_utc IS OLD.day_utc AND NEW.adapter IS OLD.adapter AND NEW.run_id IS OLD.run_id
  AND NEW.units_posts IS OLD.units_posts AND NEW.units_profiles IS OLD.units_profiles AND NEW.units_owned IS OLD.units_owned
  AND NEW.reserved_micro_usd IS OLD.reserved_micro_usd AND NEW.expires_epoch_ms IS OLD.expires_epoch_ms
  AND (NEW.phase NOT IN ('COMMITTED','RECONCILED_LATE') OR NEW.actual_micro_usd IS NOT NULL)
) BEGIN SELECT RAISE(ABORT,'invalid phase'); END;

CREATE TABLE IF NOT EXISTS adapter_rate_state (
  adapter TEXT NOT NULL, host TEXT NOT NULL,
  window_start_epoch_ms INTEGER NOT NULL,
  window_duration_ms INTEGER NOT NULL CHECK(window_duration_ms>=1000),
  calls_in_window INTEGER NOT NULL DEFAULT 0 CHECK(calls_in_window>=0),
  last_call_epoch_ms INTEGER NOT NULL DEFAULT 0, retry_after_epoch_ms INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(adapter, host)
);
CREATE TRIGGER IF NOT EXISTS trg_rt_no_del BEFORE DELETE ON adapter_rate_state BEGIN SELECT RAISE(ABORT,'undeletable'); END;
CREATE TRIGGER IF NOT EXISTS trg_rt_upd BEFORE UPDATE ON adapter_rate_state WHEN NOT (
  NEW.adapter IS OLD.adapter AND NEW.host IS OLD.host
  AND NEW.window_duration_ms IS OLD.window_duration_ms
  AND NEW.window_start_epoch_ms >= OLD.window_start_epoch_ms
  AND NEW.last_call_epoch_ms >= OLD.last_call_epoch_ms
  AND NEW.retry_after_epoch_ms >= OLD.retry_after_epoch_ms
  AND (NEW.calls_in_window >= OLD.calls_in_window OR NEW.window_start_epoch_ms >= OLD.window_start_epoch_ms + OLD.window_duration_ms)
) BEGIN SELECT RAISE(ABORT,'rate rollback forbidden'); END;

CREATE TABLE IF NOT EXISTS x_read_cache (
  resource_type TEXT NOT NULL CHECK(resource_type IN ('post','profile')), resource_id TEXT NOT NULL,
  run_id TEXT NOT NULL, day_utc TEXT NOT NULL, response_sha256 TEXT NOT NULL,
  payload_gz BLOB NOT NULL CHECK(length(payload_gz)<=2097152), expires_at_utc TEXT NOT NULL,
  PRIMARY KEY(resource_type, resource_id, day_utc)
);
CREATE INDEX IF NOT EXISTS idx_xc_exp ON x_read_cache(expires_at_utc);
CREATE INDEX IF NOT EXISTS idx_xc_run ON x_read_cache(run_id);

CREATE TABLE IF NOT EXISTS manifest_chain_head (
  id INTEGER PRIMARY KEY CHECK(id=1),
  last_run_id TEXT NOT NULL,
  last_manifest_sha256 TEXT NOT NULL CHECK(length(last_manifest_sha256)=64 AND last_manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
  updated_epoch_ms INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS trg_mch_no_del BEFORE DELETE ON manifest_chain_head BEGIN SELECT RAISE(ABORT,'undeletable'); END;
CREATE TRIGGER IF NOT EXISTS trg_mch_upd BEFORE UPDATE ON manifest_chain_head WHEN NOT (
  NEW.id IS OLD.id AND NEW.last_run_id IS NOT NULL AND NEW.last_run_id IS NOT OLD.last_run_id
  AND NEW.last_manifest_sha256 IS NOT NULL AND NEW.updated_epoch_ms >= OLD.updated_epoch_ms
) BEGIN SELECT RAISE(ABORT,'manifest head rollback forbidden'); END;
"""


def get_state_dir() -> Path:
    return get_known_local_appdata() / "live-evidence-verifier"


def open_sqlite_wal(db_path: Path, *, schema_sql: str | None = None, max_bytes: int | None = None) -> sqlite3.Connection:
    """Open SQLite with mandatory v4.3 PRAGMAs (auto_vacuum=INCREMENTAL before WAL)."""
    ensure_owner_acl_dir(db_path.parent)
    verify_sqlite_sidecars_no_reparse(db_path)
    if max_bytes is not None and db_path.exists():
        wal_path = Path(f"{db_path}-wal")
        shm_path = Path(f"{db_path}-shm")
        total_bytes = (
            db_path.stat().st_size
            + (wal_path.stat().st_size if wal_path.exists() else 0)
            + (shm_path.stat().st_size if shm_path.exists() else 0)
        )
        if total_bytes > max_bytes:
            raise PathSecurityError(f"db_size_limit_exceeded:{db_path.name}")
    conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
    # Apply auto_vacuum=INCREMENTAL BEFORE enabling WAL on a fresh DB
    conn.execute("PRAGMA auto_vacuum=INCREMENTAL;")
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA recursive_triggers=ON;")
    conn.execute("PRAGMA trusted_schema=OFF;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA secure_delete=ON;")
    if schema_sql:
        conn.executescript(schema_sql)
    return conn


def compress_excerpt(text: str) -> tuple[bytes | None, int]:
    raw = text.encode("utf-8")
    if len(raw) > NON_TSV_MAX_DECOMPRESSED:
        raw = raw[:NON_TSV_MAX_DECOMPRESSED]
    comp = zlib.compress(raw, level=6)
    if len(comp) > NON_TSV_MAX_DECOMPRESSED:
        return None, 0
    return comp, len(raw)


def decompress_excerpt_safe(blob: bytes) -> bytes:
    dec = zlib.decompressobj()
    out = dec.decompress(blob, NON_TSV_MAX_DECOMPRESSED + 1)
    if dec.unconsumed_tail:
        raise ValueError("db_inflate_limit_exceeded")
    out += dec.flush()
    if len(out) > NON_TSV_MAX_DECOMPRESSED:
        raise ValueError("db_inflate_limit_exceeded")
    if len(out) > NON_TSV_RATIO_FLOOR and len(blob) > 0 and (len(out) / len(blob)) > RATIO_LIMIT:
        raise ValueError("db_inflate_ratio_exceeded")
    if dec.unused_data:
        raise ValueError("db_inflate_trailing_garbage")
    return out


def reap_expired_x_cache(state_conn: sqlite3.Connection, now_utc: datetime.datetime) -> int:
    now_iso = format_utc_iso(now_utc)
    cur = state_conn.execute("DELETE FROM x_read_cache WHERE expires_at_utc < ?", (now_iso,))
    return cur.rowcount


def query_daily_spend_micro_usd(state_conn: sqlite3.Connection, day_utc: str, adapter: str) -> int:
    row = state_conn.execute(
        "SELECT COALESCE(SUM(CASE WHEN phase IN ('COMMITTED','RECONCILED_LATE') THEN actual_micro_usd "
        "WHEN phase IN ('RESERVED','EXPIRED') THEN reserved_micro_usd ELSE 0 END), 0) "
        "FROM api_spend_ledger WHERE day_utc=? AND adapter=?",
        (day_utc, adapter),
    ).fetchone()
    return int(row[0] or 0) if row else 0


def get_manifest_head(state_conn: sqlite3.Connection) -> str | None:
    row = state_conn.execute("SELECT last_manifest_sha256 FROM manifest_chain_head WHERE id=1").fetchone()
    return str(row[0]) if row else None


def advance_manifest_head(state_conn: sqlite3.Connection, run_id: str, manifest_sha256: str, epoch_ms: int) -> None:
    state_conn.execute("BEGIN IMMEDIATE")
    try:
        row = state_conn.execute("SELECT last_run_id, updated_epoch_ms FROM manifest_chain_head WHERE id=1").fetchone()
        if row is None:
            state_conn.execute(
                "INSERT INTO manifest_chain_head(id, last_run_id, last_manifest_sha256, updated_epoch_ms) VALUES(1, ?, ?, ?)",
                (run_id, manifest_sha256, epoch_ms),
            )
        else:
            ts = max(epoch_ms, int(row[1]))
            state_conn.execute(
                "UPDATE manifest_chain_head SET last_run_id=?, last_manifest_sha256=?, updated_epoch_ms=? WHERE id=1",
                (run_id, manifest_sha256, ts),
            )
        state_conn.execute("COMMIT")
    except Exception:
        if state_conn.in_transaction:
            try:
                state_conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise


def open_evidence_db(db_dir: Path) -> sqlite3.Connection:
    return open_sqlite_wal(db_dir / "evidence.sqlite3", schema_sql=EVIDENCE_SCHEMA_SQL, max_bytes=EVIDENCE_DB_MAX_BYTES)


def open_state_db() -> tuple[sqlite3.Connection, Path]:
    sdir = ensure_owner_acl_dir(get_state_dir())
    db_path = sdir / "state.sqlite3"
    return open_sqlite_wal(db_path, schema_sql=STATE_SCHEMA_SQL), sdir / "state.lock"


def open_cn_notes_db(db_dir: Path) -> sqlite3.Connection:
    return open_sqlite_wal(db_dir / "cn_notes.sqlite3", schema_sql=CN_NOTES_SCHEMA_SQL, max_bytes=CN_DB_MAX_BYTES)


def _vacuum_and_truncate(conn: sqlite3.Connection) -> None:
    conn.execute("VACUUM;")
    row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
    if row is not None and int(row[0]) != 0:
        raise RuntimeError(f"wal_checkpoint_busy:{row}")


def purge_run(*, run_id: str, db_dir: Path, runs_root: Path) -> dict[str, Any]:
    """Offline idempotent purge-run keeping manifest.json immutable and writing purge_tombstone.json."""
    run_dir = verify_confined_path(runs_root / run_id, (runs_root,), allow_missing_leaf=False, expect_dir=True)
    state_dir = ensure_owner_acl_dir(get_state_dir())
    lock_path = state_dir / "state.lock"
    now_iso = format_utc_iso(datetime.datetime.now(datetime.timezone.utc))

    manifest_path = run_dir / "manifest.json"
    orig_manifest_sha256: str | None = None

    with file_lock(lock_path, exclusive=True):
        if manifest_path.exists():
            mbytes = open_verified_read_bytes(manifest_path, allowed_roots=(runs_root,), max_bytes=1024 * 1024)
            orig_manifest_sha256 = hashlib.sha256(mbytes).hexdigest()
        ev_conn = open_evidence_db(db_dir)
        st_conn = open_sqlite_wal(state_dir / "state.sqlite3", schema_sql=STATE_SCHEMA_SQL)
        try:
            row = ev_conn.execute("SELECT purged_at_utc FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None:
                raise ValueError(f"run_not_found:{run_id}")
            already_purged = row[0] is not None
            stored_purged_at = str(row[0]) if already_purged else now_iso
            if not already_purged:
                ev_conn.execute("BEGIN IMMEDIATE")
                try:
                    ev_conn.execute(
                        "UPDATE claims SET statement='[PURGED]', purged_at_utc=? WHERE run_id=? AND purged_at_utc IS NULL",
                        (now_iso, run_id),
                    )
                    ev_conn.execute(
                        "UPDATE evidence_items SET source_url=NULL, final_url=NULL, redirect_chain_domains=NULL, "
                        "canonical_etld1=NULL, cited_urls=NULL, upstream_source_ids=NULL, compressed_excerpt=NULL, "
                        "cluster_id=NULL, purged_at_utc=? WHERE run_id=? AND purged_at_utc IS NULL",
                        (now_iso, run_id),
                    )
                    ev_conn.execute(
                        "UPDATE runs SET target_url=NULL, status='PURGED_BY_REQUEST', purged_at_utc=? "
                        "WHERE run_id=? AND purged_at_utc IS NULL",
                        (now_iso, run_id),
                    )
                    ev_conn.execute(
                        "INSERT INTO recheck_events(run_id, evidence_id, checked_at_utc, recheck_status, observed_sha256, prev_manifest_sha256) "
                        "VALUES(?, NULL, ?, 'PURGED_BY_REQUEST', NULL, ?)",
                        (run_id, now_iso, orig_manifest_sha256),
                    )
                    ev_conn.execute("COMMIT")
                except Exception:
                    if ev_conn.in_transaction:
                        try:
                            ev_conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                    raise
            # Always clean x_read_cache even on retry after partial crash!
            st_conn.execute("DELETE FROM x_read_cache WHERE run_id=?", (run_id,))

            # Remove all artifacts inside run_dir except top-level immutable manifest.json and write-once purge_tombstone.json
            tombstone_path = run_dir / "purge_tombstone.json"
            removed_files: list[str] = []
            for entry in sorted(run_dir.rglob("*"), reverse=True):
                if entry == manifest_path or entry == tombstone_path:
                    continue
                if entry.is_symlink():
                    # Unlink symlink itself without following target outside run_dir
                    entry.unlink()
                    removed_files.append(str(entry.relative_to(run_dir)))
                    continue
                try:
                    lst = os.lstat(entry)
                except FileNotFoundError:
                    continue
                if getattr(lst, "st_file_attributes", 0) & 0x400:
                    entry.unlink()
                    removed_files.append(str(entry.relative_to(run_dir)))
                    continue
                if stat.S_ISREG(lst.st_mode):
                    verify_confined_path(entry, (run_dir,), allow_missing_leaf=False, expect_dir=False)
                    entry.unlink()
                    removed_files.append(str(entry.relative_to(run_dir)))
                elif stat.S_ISDIR(lst.st_mode):
                    try:
                        entry.rmdir()
                    except OSError:
                        pass

            tombstone_path = run_dir / "purge_tombstone.json"
            if not tombstone_path.exists():
                tombstone = {
                    "run_id": run_id,
                    "original_manifest_sha256": orig_manifest_sha256,
                    "purged_at_utc": stored_purged_at,
                    "retained_metadata": ["topic_slug", "upstream_root", "content_sha256", "opsec_gate_cmd"],
                }
                write_verified_bytes_atomic(
                    tombstone_path,
                    pretty_json_text(tombstone).encode("utf-8"),
                    allowed_roots=(run_dir,),
                    create_new_only=True,
                )

            _vacuum_and_truncate(ev_conn)
            _vacuum_and_truncate(st_conn)
            return {
                "run_id": run_id,
                "already_purged": already_purged,
                "purged_at_utc": stored_purged_at,
                "original_manifest_sha256": orig_manifest_sha256,
                "removed_files_count": len(removed_files),
            }
        finally:
            ev_conn.close()
            st_conn.close()
