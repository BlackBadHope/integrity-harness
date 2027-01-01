"""memory.py — Canonical Integrity Memory, Hash-Chain Ledger, Admission Lifecycle, Contradictions & Leases.

Zero-dependency Python 3.12 stdlib SQLite-WAL (`STRICT`, `synchronous=FULL`, `foreign_keys=ON`,
`BEGIN IMMEDIATE` serialization, append-only SQL triggers blocking UPDATE/DELETE on canonical_events).
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from integrity_mcp import __version__
from integrity_mcp.crypto_utils import (
    GENESIS_HASH,
    ExternalKeyring,
    canonical_json,
    scrub_nested,
    sha256_hex,
    utc_ms,
)

MAX_PAYLOAD_BYTES = 65_536
VALID_VENDORS = frozenset({"claude", "gemini", "codex", "ide_host", "browser", "system"})
VALID_CLOSE_REASONS = frozenset(
    {"EVENTS_RECORDED", "READ_ONLY", "NO_DURABLE_STATE_CHANGE", "SOCIAL_RESPONSE", "CONTEXT_GAP", "TOOL_BLOCKED", "ABORTED"}
)
DEBT_CLOSE_REASONS = frozenset({"CONTEXT_GAP", "TOOL_BLOCKED", "ABORTED"})


class IntegrityMemoryStore:
    """Tamper-evident canonical memory & coordination store for all vendors."""

    def __init__(self, db_path: Path, keyring: ExternalKeyring) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.keyring = keyring
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _connect(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA temp_store=MEMORY")
            if write:
                for attempt in range(4):
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        break
                    except sqlite3.OperationalError as exc:
                        if "locked" not in str(exc).lower() or attempt == 3:
                            raise
                        time.sleep(0.03 * (attempt + 1))
            yield conn
            if write and conn.in_transaction:
                conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect(write=True) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS integrity_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                ) STRICT;

                CREATE TABLE IF NOT EXISTS signing_keys (
                    key_id TEXT PRIMARY KEY,
                    sig_alg TEXT NOT NULL CHECK (sig_alg IN ('hmac-sha256', 'ed25519')),
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
                    created_at_ms INTEGER NOT NULL
                ) STRICT;

                CREATE TABLE IF NOT EXISTS canonical_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    ts_utc_ms INTEGER NOT NULL,
                    session_id TEXT NOT NULL,
                    vendor TEXT NOT NULL CHECK (vendor IN ('claude', 'gemini', 'codex', 'ide_host', 'browser', 'system')),
                    actor_id TEXT NOT NULL,
                    context_admission_id TEXT,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL CHECK (length(payload_json) <= 65536),
                    payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
                    prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64),
                    event_hash TEXT NOT NULL UNIQUE CHECK (length(event_hash) = 64),
                    sig_alg TEXT NOT NULL CHECK (sig_alg IN ('hmac-sha256', 'ed25519')),
                    key_id TEXT NOT NULL REFERENCES signing_keys(key_id),
                    receipt_sig_b64 TEXT NOT NULL
                ) STRICT;

                CREATE INDEX IF NOT EXISTS idx_events_admission ON canonical_events(context_admission_id, seq);
                CREATE INDEX IF NOT EXISTS idx_events_session_ts ON canonical_events(session_id, ts_utc_ms);
                CREATE INDEX IF NOT EXISTS idx_events_type ON canonical_events(event_type, seq);

                CREATE TRIGGER IF NOT EXISTS trg_canonical_events_no_update
                BEFORE UPDATE ON canonical_events
                BEGIN
                    SELECT RAISE(ABORT, 'INVARIANT_VIOLATION: canonical_events is append-only');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_canonical_events_no_delete
                BEFORE DELETE ON canonical_events
                BEGIN
                    SELECT RAISE(ABORT, 'INVARIANT_VIOLATION: canonical_events is append-only');
                END;

                CREATE TABLE IF NOT EXISTS context_admissions (
                    context_admission_id TEXT PRIMARY KEY,
                    registration_id TEXT NOT NULL UNIQUE,
                    snapshot_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    turn_index INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('OPEN', 'CLOSED', 'EXPIRED')),
                    close_reason_code TEXT,
                    close_reason_detail TEXT,
                    max_events_budget INTEGER NOT NULL DEFAULT 16,
                    events_written INTEGER NOT NULL DEFAULT 0,
                    opened_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    closed_at_ms INTEGER
                ) STRICT;

                CREATE TABLE IF NOT EXISTS coverage_debt_ledger (
                    debt_id TEXT PRIMARY KEY,
                    context_admission_id TEXT NOT NULL REFERENCES context_admissions(context_admission_id),
                    session_id TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    resolved_at_ms INTEGER
                ) STRICT;

                CREATE TABLE IF NOT EXISTS memory_claims (
                    claim_id TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    predicate TEXT NOT NULL,
                    object_json TEXT NOT NULL,
                    scope TEXT NOT NULL DEFAULT 'global',
                    confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'CONTESTED', 'SUPERSEDED')),
                    vendor TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    source_event_id TEXT NOT NULL REFERENCES canonical_events(event_id),
                    supersedes_claim_id TEXT,
                    rationale TEXT NOT NULL DEFAULT '',
                    created_at_ms INTEGER NOT NULL
                ) STRICT;

                CREATE INDEX IF NOT EXISTS idx_claims_sp ON memory_claims(subject, predicate, scope, status);

                CREATE TABLE IF NOT EXISTS memory_contradictions (
                    contradiction_id TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    predicate TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    claim_a_id TEXT NOT NULL REFERENCES memory_claims(claim_id),
                    claim_b_id TEXT NOT NULL REFERENCES memory_claims(claim_id),
                    status TEXT NOT NULL CHECK (status IN ('OPEN', 'RESOLVED')),
                    resolution_rationale TEXT,
                    created_at_ms INTEGER NOT NULL,
                    resolved_at_ms INTEGER
                ) STRICT;

                CREATE TABLE IF NOT EXISTS lease_fencing_seq (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    next_token INTEGER NOT NULL DEFAULT 1
                ) STRICT;
                INSERT OR IGNORE INTO lease_fencing_seq (id, next_token) VALUES (1, 1);

                CREATE TABLE IF NOT EXISTS resource_leases (
                    lease_id TEXT PRIMARY KEY,
                    resource_key TEXT NOT NULL,
                    lease_mode TEXT NOT NULL CHECK (lease_mode IN ('SOFT', 'HARD')),
                    fencing_token INTEGER NOT NULL UNIQUE,
                    holder_vendor TEXT NOT NULL,
                    holder_actor TEXT NOT NULL,
                    context_admission_id TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RELEASED', 'EXPIRED', 'PREEMPTED')),
                    acquired_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL
                ) STRICT;

                CREATE INDEX IF NOT EXISTS idx_leases_res ON resource_leases(resource_key, status);
                """
            )
            now = utc_ms()
            conn.execute(
                "INSERT OR IGNORE INTO signing_keys (key_id, sig_alg, status, created_at_ms) VALUES (?, 'hmac-sha256', 'ACTIVE', ?)",
                (self.keyring.active_key_id, now),
            )
            conn.execute(
                "INSERT OR REPLACE INTO integrity_meta (key, value, updated_at_ms) VALUES ('schema_version', '1.0.0', ?), ('server_semver', ?, ?)",
                (now, __version__, now),
            )

    def _sweep_expired_locked(self, conn: sqlite3.Connection, now_ms: int) -> dict[str, int]:
        expired_adm = conn.execute(
            "SELECT context_admission_id, session_id, vendor FROM context_admissions WHERE status='OPEN' AND expires_at_ms < ?",
            (now_ms,),
        ).fetchall()
        for row in expired_adm:
            conn.execute(
                "UPDATE context_admissions SET status='EXPIRED', close_reason_code='CONTEXT_GAP', closed_at_ms=? WHERE context_admission_id=?",
                (now_ms, row["context_admission_id"]),
            )
            conn.execute(
                "INSERT OR IGNORE INTO coverage_debt_ledger (debt_id, context_admission_id, session_id, vendor, reason_code, detail, created_at_ms) VALUES (?, ?, ?, ?, 'EXPIRED_UNCLOSED', 'Admission expired without explicit turn_close', ?)",
                (f"debt:{secrets.token_hex(8)}", row["context_admission_id"], row["session_id"], row["vendor"], now_ms),
            )
        cur_leases = conn.execute(
            "UPDATE resource_leases SET status='EXPIRED' WHERE status='ACTIVE' AND expires_at_ms < ?",
            (now_ms,),
        )
        return {"expired_admissions": len(expired_adm), "expired_leases": cur_leases.rowcount}

    def _append_event_locked(
        self,
        conn: sqlite3.Connection,
        *,
        session_id: str,
        vendor: str,
        actor_id: str,
        context_admission_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        if vendor not in VALID_VENDORS:
            raise ValueError(f"Unsupported vendor: {vendor!r}")
        safe_payload = scrub_nested(payload)
        payload_json = canonical_json(safe_payload)
        if len(payload_json.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes limit")
        payload_sha = sha256_hex(payload_json)
        now = utc_ms()
        event_id = f"ev:{secrets.token_hex(10)}"

        prev_row = conn.execute("SELECT seq, event_hash FROM canonical_events ORDER BY seq DESC LIMIT 1").fetchone()
        next_seq = (int(prev_row["seq"]) + 1) if prev_row else 1
        prev_hash = str(prev_row["event_hash"]) if prev_row else GENESIS_HASH

        kid = self.keyring.active_key_id
        conn.execute(
            "INSERT OR IGNORE INTO signing_keys (key_id, sig_alg, status, created_at_ms) VALUES (?, 'hmac-sha256', 'ACTIVE', ?)",
            (kid, now),
        )
        preimage = {
            "v": 1,
            "seq": next_seq,
            "event_id": event_id,
            "ts_utc_ms": now,
            "session_id": session_id,
            "vendor": vendor,
            "actor_id": actor_id,
            "context_admission_id": context_admission_id,
            "event_type": event_type,
            "payload_sha256": payload_sha,
            "prev_hash": prev_hash,
        }
        event_hash = sha256_hex(canonical_json(preimage))
        sig_env = self.keyring.sign("integrity.event.v1", {"event_hash": event_hash, "seq": next_seq, "event_id": event_id}, key_id=kid)

        conn.execute(
            """
            INSERT INTO canonical_events (
                seq, event_id, ts_utc_ms, session_id, vendor, actor_id,
                context_admission_id, event_type, payload_json, payload_sha256,
                prev_hash, event_hash, sig_alg, key_id, receipt_sig_b64
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                event_id,
                now,
                session_id,
                vendor,
                actor_id,
                context_admission_id,
                event_type,
                payload_json,
                payload_sha,
                prev_hash,
                event_hash,
                sig_env["sig_alg"],
                sig_env["key_id"],
                sig_env["sig_b64"],
            ),
        )
        return {
            "seq": next_seq,
            "event_id": event_id,
            "ts_utc_ms": now,
            "event_hash": event_hash,
            "prev_hash": prev_hash,
            "payload_sha256": payload_sha,
            "receipt": sig_env,
        }

    def admission_open(
        self,
        *,
        session_id: str,
        vendor: str,
        actor_id: str,
        turn_index: int = 1,
        ttl_s: int = 1800,
        scope_filter: str | None = None,
    ) -> dict[str, Any]:
        if vendor not in VALID_VENDORS:
            raise ValueError(f"Unsupported vendor: {vendor!r}")
        now = utc_ms()
        ttl_clamped = max(60, min(int(ttl_s), 7200))
        with self._lock, self._connect(write=True) as conn:
            swept = self._sweep_expired_locked(conn, now)
            last_ev = conn.execute("SELECT seq, event_hash FROM canonical_events ORDER BY seq DESC LIMIT 1").fetchone()
            head_seq = int(last_ev["seq"]) if last_ev else 0
            head_hash = str(last_ev["event_hash"]) if last_ev else GENESIS_HASH
            snapshot_id = f"sha256:{sha256_hex(f'{head_seq}:{head_hash}:{now}')}"
            admission_id = f"adm:{secrets.token_hex(12)}"
            reg_id = f"reg:{secrets.token_hex(12)}"
            conn.execute(
                """
                INSERT INTO context_admissions (
                    context_admission_id, registration_id, snapshot_id, session_id, vendor,
                    actor_id, turn_index, status, opened_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (admission_id, reg_id, snapshot_id, session_id, vendor, actor_id, int(turn_index), now, now + ttl_clamped * 1000),
            )
            claims_sql = "SELECT claim_id, subject, predicate, object_json, scope, confidence, status, vendor FROM memory_claims WHERE status IN ('ACTIVE', 'CONTESTED')"
            c_params: list[Any] = []
            if scope_filter:
                claims_sql += " AND scope = ?"
                c_params.append(scope_filter)
            claims_sql += " ORDER BY created_at_ms DESC LIMIT 25"
            claims = [dict(r) for r in conn.execute(claims_sql, c_params).fetchall()]
            open_contras = [
                dict(r)
                for r in conn.execute(
                    "SELECT contradiction_id, subject, predicate, scope, claim_a_id, claim_b_id FROM memory_contradictions WHERE status='OPEN' LIMIT 20"
                ).fetchall()
            ]
            active_leases = [
                dict(r)
                for r in conn.execute(
                    "SELECT lease_id, resource_key, lease_mode, holder_vendor, holder_actor, expires_at_ms FROM resource_leases WHERE status='ACTIVE' LIMIT 25"
                ).fetchall()
            ]
            debt_cnt = int(conn.execute("SELECT COUNT(*) FROM coverage_debt_ledger WHERE resolved_at_ms IS NULL").fetchone()[0])
            receipt = self.keyring.sign(
                "integrity.admission.v1",
                {"context_admission_id": admission_id, "registration_id": reg_id, "snapshot_id": snapshot_id, "head_seq": head_seq},
            )
            return {
                "context_admission_id": admission_id,
                "registration_id": reg_id,
                "snapshot_id": snapshot_id,
                "head_seq": head_seq,
                "head_hash": head_hash,
                "swept": swept,
                "open_coverage_debt": debt_cnt,
                "active_claims": claims,
                "open_contradictions": open_contras,
                "active_leases": active_leases,
                "receipt": receipt,
            }

    def append_event(
        self,
        *,
        context_admission_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        now = utc_ms()
        with self._lock, self._connect(write=True) as conn:
            adm = conn.execute(
                "SELECT * FROM context_admissions WHERE context_admission_id = ?",
                (context_admission_id,),
            ).fetchone()
            if adm is None:
                raise PermissionError(f"Unknown context_admission_id: {context_admission_id}")
            if adm["status"] != "OPEN":
                raise PermissionError(f"Admission is not OPEN (status={adm['status']})")
            if now > int(adm["expires_at_ms"]):
                self._sweep_expired_locked(conn, now)
                raise PermissionError("Admission expired")
            if int(adm["events_written"]) >= int(adm["max_events_budget"]):
                raise PermissionError("Admission max_events_budget exhausted")

            rec = self._append_event_locked(
                conn,
                session_id=str(adm["session_id"]),
                vendor=str(adm["vendor"]),
                actor_id=str(adm["actor_id"]),
                context_admission_id=context_admission_id,
                event_type=event_type,
                payload=payload,
            )
            conn.execute(
                "UPDATE context_admissions SET events_written = events_written + 1 WHERE context_admission_id = ?",
                (context_admission_id,),
            )
            return rec

    def append_system_event(self, *, event_type: str, payload: dict[str, Any], actor_id: str = "integrity-mcp") -> dict[str, Any]:
        with self._lock, self._connect(write=True) as conn:
            return self._append_event_locked(
                conn,
                session_id="system",
                vendor="system",
                actor_id=actor_id,
                context_admission_id=None,
                event_type=event_type,
                payload=payload,
            )

    def turn_close(
        self,
        *,
        context_admission_id: str,
        event_ids: list[str] | None = None,
        close_reason_code: str = "EVENTS_RECORDED",
        close_reason_detail: str = "",
    ) -> dict[str, Any]:
        if close_reason_code not in VALID_CLOSE_REASONS:
            raise ValueError(f"Invalid close_reason_code: {close_reason_code!r}")
        now = utc_ms()
        eids = list(event_ids or [])
        with self._lock, self._connect(write=True) as conn:
            adm = conn.execute(
                "SELECT * FROM context_admissions WHERE context_admission_id = ?",
                (context_admission_id,),
            ).fetchone()
            if adm is None:
                raise PermissionError(f"Unknown context_admission_id: {context_admission_id}")
            if adm["status"] != "OPEN":
                raise ValueError(f"Admission already closed/expired (status={adm['status']})")
            if close_reason_code == "EVENTS_RECORDED":
                if not eids:
                    raise ValueError("EVENTS_RECORDED requires at least one verified event_id")
                for eid in eids:
                    row = conn.execute(
                        "SELECT event_id FROM canonical_events WHERE event_id = ? AND context_admission_id = ?",
                        (eid, context_admission_id),
                    ).fetchone()
                    if row is None:
                        raise PermissionError(f"Event {eid!r} does not belong to admission {context_admission_id}")
            if close_reason_code in DEBT_CLOSE_REASONS:
                conn.execute(
                    "INSERT INTO coverage_debt_ledger (debt_id, context_admission_id, session_id, vendor, reason_code, detail, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        f"debt:{secrets.token_hex(8)}",
                        context_admission_id,
                        str(adm["session_id"]),
                        str(adm["vendor"]),
                        close_reason_code,
                        str(close_reason_detail or close_reason_code)[:500],
                        now,
                    ),
                )
            conn.execute(
                "UPDATE context_admissions SET status='CLOSED', close_reason_code=?, close_reason_detail=?, closed_at_ms=? WHERE context_admission_id=?",
                (close_reason_code, str(close_reason_detail)[:500], now, context_admission_id),
            )
            receipt = self.keyring.sign(
                "integrity.turn_close.v1",
                {
                    "context_admission_id": context_admission_id,
                    "registration_id": str(adm["registration_id"]),
                    "close_reason_code": close_reason_code,
                    "event_ids": eids,
                    "closed_at_ms": now,
                },
            )
            return {
                "closed": True,
                "context_admission_id": context_admission_id,
                "registration_id": str(adm["registration_id"]),
                "close_reason_code": close_reason_code,
                "verified_event_ids": eids,
                "debt_recorded": close_reason_code in DEBT_CLOSE_REASONS,
                "receipt": receipt,
            }

    def query_events(
        self,
        *,
        session_id: str | None = None,
        context_admission_id: str | None = None,
        event_type: str | None = None,
        since_seq: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        lim = max(1, min(int(limit), 200))
        clauses = ["seq > ?"]
        params: list[Any] = [max(0, int(since_seq))]
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if context_admission_id:
            clauses.append("context_admission_id = ?")
            params.append(context_admission_id)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        sql = f"SELECT seq, event_id, ts_utc_ms, session_id, vendor, actor_id, context_admission_id, event_type, payload_json, event_hash, prev_hash, key_id FROM canonical_events WHERE {' AND '.join(clauses)} ORDER BY seq ASC LIMIT ?"
        params.append(lim)
        with self._connect() as conn:
            rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        for r in rows:
            r["payload"] = json.loads(r.pop("payload_json"))
        return {"count": len(rows), "events": rows}

    def verify_chain(self, *, verify_signatures: bool = True) -> dict[str, Any]:
        """Full streaming SHA-256 hash-chain, contiguity, payload digest & HMAC signature check."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM canonical_events ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        expected_seq = 1
        errors: list[dict[str, Any]] = []
        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                errors.append({"seq": seq, "code": "SEQ_GAP", "expected": expected_seq})
            if str(row["prev_hash"]) != expected_prev:
                errors.append({"seq": seq, "code": "PREV_HASH_MISMATCH"})
            recomp_payload_sha = sha256_hex(str(row["payload_json"]))
            if recomp_payload_sha != str(row["payload_sha256"]):
                errors.append({"seq": seq, "code": "PAYLOAD_TAMPERED"})
            preimage = {
                "v": 1,
                "seq": seq,
                "event_id": str(row["event_id"]),
                "ts_utc_ms": int(row["ts_utc_ms"]),
                "session_id": str(row["session_id"]),
                "vendor": str(row["vendor"]),
                "actor_id": str(row["actor_id"]),
                "context_admission_id": row["context_admission_id"],
                "event_type": str(row["event_type"]),
                "payload_sha256": str(row["payload_sha256"]),
                "prev_hash": str(row["prev_hash"]),
            }
            recomp_hash = sha256_hex(canonical_json(preimage))
            if recomp_hash != str(row["event_hash"]):
                errors.append({"seq": seq, "code": "EVENT_HASH_MISMATCH"})
            if verify_signatures:
                sig_ok = self.keyring.verify(
                    "integrity.event.v1",
                    {"event_hash": str(row["event_hash"]), "seq": seq, "event_id": str(row["event_id"])},
                    key_id=str(row["key_id"]),
                    sig_b64=str(row["receipt_sig_b64"]),
                )
                if not sig_ok:
                    errors.append({"seq": seq, "code": "INVALID_RECEIPT_SIGNATURE"})
            expected_prev = str(row["event_hash"])
            expected_seq = seq + 1
        return {
            "ok": len(errors) == 0,
            "checked_events": len(rows),
            "head_hash": expected_prev,
            "errors": errors,
        }

    def memory_assert(
        self,
        *,
        context_admission_id: str,
        subject: str,
        predicate: str,
        obj: Any,
        scope: str = "global",
        confidence: float = 0.9,
        supersedes_claim_id: str | None = None,
        rationale: str = "",
    ) -> dict[str, Any]:
        """Assert a cross-vendor factual claim; detects conflicts or applies explicit supersession."""
        now = utc_ms()
        obj_json = canonical_json(scrub_nested(obj))
        with self._lock, self._connect(write=True) as conn:
            adm = conn.execute(
                "SELECT * FROM context_admissions WHERE context_admission_id = ? AND status = 'OPEN'",
                (context_admission_id,),
            ).fetchone()
            if adm is None:
                raise PermissionError("memory_assert requires an OPEN context_admission_id")
            ev = self._append_event_locked(
                conn,
                session_id=str(adm["session_id"]),
                vendor=str(adm["vendor"]),
                actor_id=str(adm["actor_id"]),
                context_admission_id=context_admission_id,
                event_type="memory_claim_asserted",
                payload={"subject": subject, "predicate": predicate, "scope": scope, "object": obj, "supersedes": supersedes_claim_id},
            )
            conn.execute(
                "UPDATE context_admissions SET events_written = events_written + 1 WHERE context_admission_id = ?",
                (context_admission_id,),
            )
            existing = conn.execute(
                "SELECT * FROM memory_claims WHERE subject=? AND predicate=? AND scope=? AND status IN ('ACTIVE', 'CONTESTED')",
                (subject, predicate, scope),
            ).fetchall()

            claim_id = f"clm:{secrets.token_hex(8)}"
            contradiction_id: str | None = None
            new_status = "ACTIVE"

            if supersedes_claim_id:
                target = conn.execute("SELECT * FROM memory_claims WHERE claim_id=?", (supersedes_claim_id,)).fetchone()
                if target is None:
                    raise ValueError(f"Unknown supersedes_claim_id: {supersedes_claim_id}")
                conn.execute("UPDATE memory_claims SET status='SUPERSEDED' WHERE claim_id=?", (supersedes_claim_id,))
                conn.execute(
                    "UPDATE memory_contradictions SET status='RESOLVED', resolution_rationale=?, resolved_at_ms=? WHERE (claim_a_id=? OR claim_b_id=?) AND status='OPEN'",
                    (rationale or f"Superseded by {claim_id}", now, supersedes_claim_id, supersedes_claim_id),
                )
            else:
                conflicts = [r for r in existing if str(r["object_json"]) != obj_json]
                if conflicts:
                    new_status = "CONTESTED"
                    contradiction_id = f"contra:{secrets.token_hex(8)}"

            conn.execute(
                """
                INSERT INTO memory_claims (
                    claim_id, subject, predicate, object_json, scope, confidence, status,
                    vendor, actor_id, source_event_id, supersedes_claim_id, rationale, created_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    claim_id,
                    subject,
                    predicate,
                    obj_json,
                    scope,
                    max(0.0, min(1.0, float(confidence))),
                    new_status,
                    str(adm["vendor"]),
                    str(adm["actor_id"]),
                    ev["event_id"],
                    supersedes_claim_id,
                    rationale[:500],
                    now,
                ),
            )
            if contradiction_id and existing:
                old_id = str(existing[0]["claim_id"])
                conn.execute("UPDATE memory_claims SET status='CONTESTED' WHERE claim_id=?", (old_id,))
                conn.execute(
                    "INSERT INTO memory_contradictions (contradiction_id, subject, predicate, scope, claim_a_id, claim_b_id, status, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?)",
                    (contradiction_id, subject, predicate, scope, old_id, claim_id, now),
                )
            return {
                "claim_id": claim_id,
                "status": new_status,
                "contradiction_id": contradiction_id,
                "event_id": ev["event_id"],
                "seq": ev["seq"],
            }

    def memory_query(
        self,
        *,
        subject: str | None = None,
        predicate: str | None = None,
        scope: str | None = None,
        include_history: bool = False,
    ) -> dict[str, Any]:
        clauses = ["1=1"] if include_history else ["status IN ('ACTIVE', 'CONTESTED')"]
        params: list[Any] = []
        if subject:
            clauses.append("subject = ?")
            params.append(subject)
        if predicate:
            clauses.append("predicate = ?")
            params.append(predicate)
        if scope:
            clauses.append("scope = ?")
            params.append(scope)
        with self._connect() as conn:
            claims = [
                dict(r)
                for r in conn.execute(
                    f"SELECT claim_id, subject, predicate, object_json, scope, confidence, status, vendor, actor_id, source_event_id, created_at_ms FROM memory_claims WHERE {' AND '.join(clauses)} ORDER BY created_at_ms DESC LIMIT 100",
                    params,
                ).fetchall()
            ]
            contras = [
                dict(r)
                for r in conn.execute(
                    "SELECT contradiction_id, subject, predicate, scope, claim_a_id, claim_b_id, status FROM memory_contradictions WHERE status='OPEN' LIMIT 50"
                ).fetchall()
            ]
        for c in claims:
            c["object"] = json.loads(c.pop("object_json"))
        return {"claims": claims, "open_contradictions": contras}

    def lease_manage(
        self,
        *,
        action: str,
        context_admission_id: str | None = None,
        resource_key: str | None = None,
        lease_mode: str = "HARD",
        intent: str = "",
        ttl_s: int = 300,
        lease_id: str | None = None,
        fencing_token: int | None = None,
    ) -> dict[str, Any]:
        now = utc_ms()
        with self._lock, self._connect(write=True) as conn:
            self._sweep_expired_locked(conn, now)
            if action == "list":
                rows = [dict(r) for r in conn.execute("SELECT * FROM resource_leases WHERE status='ACTIVE' ORDER BY acquired_at_ms DESC LIMIT 50").fetchall()]
                return {"active_leases": rows}
            if action == "acquire":
                if not context_admission_id or not resource_key:
                    raise ValueError("acquire requires context_admission_id and resource_key")
                adm = conn.execute(
                    "SELECT * FROM context_admissions WHERE context_admission_id = ? AND status = 'OPEN'",
                    (context_admission_id,),
                ).fetchone()
                if adm is None:
                    raise PermissionError("acquire requires an OPEN context_admission_id")
                existing = conn.execute(
                    "SELECT * FROM resource_leases WHERE resource_key=? AND status='ACTIVE'",
                    (resource_key,),
                ).fetchone()
                if existing is not None:
                    if existing["lease_mode"] == "HARD" or lease_mode == "HARD":
                        return {
                            "granted": False,
                            "reason": "LEASE_CONFLICT",
                            "holder": {
                                "lease_id": existing["lease_id"],
                                "vendor": existing["holder_vendor"],
                                "actor": existing["holder_actor"],
                                "expires_at_ms": existing["expires_at_ms"],
                            },
                        }
                tok = int(conn.execute("SELECT next_token FROM lease_fencing_seq WHERE id=1").fetchone()[0])
                conn.execute("UPDATE lease_fencing_seq SET next_token = next_token + 1 WHERE id=1")
                lid = f"lease:{secrets.token_hex(8)}"
                ttl_clamped = max(30, min(int(ttl_s), 1800))
                conn.execute(
                    """
                    INSERT INTO resource_leases (
                        lease_id, resource_key, lease_mode, fencing_token, holder_vendor,
                        holder_actor, context_admission_id, intent, status, acquired_at_ms, expires_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                    """,
                    (
                        lid,
                        resource_key,
                        lease_mode if lease_mode in ("SOFT", "HARD") else "HARD",
                        tok,
                        str(adm["vendor"]),
                        str(adm["actor_id"]),
                        context_admission_id,
                        intent[:300],
                        now,
                        now + ttl_clamped * 1000,
                    ),
                )
                return {"granted": True, "lease_id": lid, "fencing_token": tok, "expires_at_ms": now + ttl_clamped * 1000}
            if action == "renew":
                if not lease_id or fencing_token is None:
                    raise ValueError("renew requires lease_id and fencing_token")
                row = conn.execute("SELECT * FROM resource_leases WHERE lease_id=? AND status='ACTIVE'", (lease_id,)).fetchone()
                if row is None or int(row["fencing_token"]) != int(fencing_token):
                    raise PermissionError("Invalid or expired lease/fencing_token")
                new_exp = now + max(30, min(int(ttl_s), 1800)) * 1000
                conn.execute("UPDATE resource_leases SET expires_at_ms=? WHERE lease_id=?", (new_exp, lease_id))
                return {"renewed": True, "lease_id": lease_id, "expires_at_ms": new_exp}
            if action == "release":
                if not lease_id or fencing_token is None:
                    raise ValueError("release requires lease_id and fencing_token")
                row = conn.execute("SELECT * FROM resource_leases WHERE lease_id=? AND status='ACTIVE'", (lease_id,)).fetchone()
                if row is None or int(row["fencing_token"]) != int(fencing_token):
                    raise PermissionError("Invalid or expired lease/fencing_token")
                conn.execute("UPDATE resource_leases SET status='RELEASED' WHERE lease_id=?", (lease_id,))
                return {"released": True, "lease_id": lease_id}
            raise ValueError(f"Unsupported lease action: {action!r}")

    def debt_status(self) -> dict[str, Any]:
        now = utc_ms()
        with self._lock, self._connect(write=True) as conn:
            swept = self._sweep_expired_locked(conn, now)
            open_debt = [
                dict(r)
                for r in conn.execute(
                    "SELECT debt_id, context_admission_id, session_id, vendor, reason_code, detail, created_at_ms FROM coverage_debt_ledger WHERE resolved_at_ms IS NULL ORDER BY created_at_ms DESC LIMIT 50"
                ).fetchall()
            ]
            open_adm = int(conn.execute("SELECT COUNT(*) FROM context_admissions WHERE status='OPEN'").fetchone()[0])
        return {"open_debt_count": len(open_debt), "open_admissions": open_adm, "swept": swept, "items": open_debt}
