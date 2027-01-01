"""Single SQLite WAL state store for integrityd.

Replaces the fragmented file-based state layout:
  admission-state/, routes/, turn-envelopes/, locks/, broker-live.json, swarm-leases/
with ONE atomic SQLite WAL database (`integrityd.sqlite3`, `busy_timeout=5000`,
`synchronous=NORMAL`) containing tables:
  turns, routes, leases, pending_appends, op_status, telemetry
plus bounded TTL garbage collection that never touches active/unclosed custody state.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

DEFAULT_TURN_TTL_S = 7 * 24 * 3600       # 7 days after terminal close/stop
DEFAULT_ROUTE_TTL_S = 180                # 3 minutes single-use route window
DEFAULT_LEASE_TTL_S = 3600               # 1 hour default swarm lease
DEFAULT_PENDING_TTL_S = 24 * 3600        # 24 hours undrained pending retention
DEFAULT_OP_TTL_S = 7 * 24 * 3600         # 7 days operation reconciliation ledger
DEFAULT_TELEMETRY_TTL_S = 7 * 24 * 3600  # 7 days structured telemetry
DEFAULT_TELEMETRY_MAX_ROWS = 10000       # hard retention cap to bound DB/WAL growth
_TELEMETRY_TRIM_EVERY = 256              # amortized cap check interval in record_telemetry

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS turns (
    vendor TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    turn_id TEXT NOT NULL UNIQUE,
    model_name TEXT NOT NULL,
    prompt_sha256 TEXT NOT NULL,
    prompt_sealed TEXT NOT NULL,
    message_fingerprint TEXT NOT NULL,
    turn_ref TEXT NOT NULL,
    status TEXT NOT NULL,
    admission_verified INTEGER NOT NULL DEFAULT 0,
    admission_attempted INTEGER NOT NULL DEFAULT 0,
    admission_tries INTEGER NOT NULL DEFAULT 0,
    admission_id TEXT,
    snapshot_id TEXT,
    registration_id TEXT,
    replay_id TEXT,
    control_json TEXT,
    admitted_capsule_json TEXT,
    write_count INTEGER NOT NULL DEFAULT 0,
    write_tools_json TEXT NOT NULL DEFAULT '[]',
    appended_events_json TEXT NOT NULL DEFAULT '[]',
    append_outcome TEXT NOT NULL DEFAULT 'none',
    append_failed_reason TEXT,
    append_failed_uid TEXT,
    post_commit_fault INTEGER NOT NULL DEFAULT 0,
    close_outcome TEXT,
    terminal_receipt_json TEXT,
    gap_receipt_id TEXT,
    close_reminded INTEGER NOT NULL DEFAULT 0,
    lease_expires_at REAL NOT NULL,
    lease_extensions INTEGER NOT NULL DEFAULT 0,
    last_card_id TEXT,
    swarm_pause_count INTEGER NOT NULL DEFAULT 0,
    swarm_pause_deadline REAL,
    binding_epoch INTEGER NOT NULL DEFAULT 1,
    binding_sig TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (vendor, conversation_id, generation)
);

CREATE INDEX IF NOT EXISTS idx_turns_lookup
    ON turns (vendor, conversation_id, generation DESC);
CREATE INDEX IF NOT EXISTS idx_turns_expires
    ON turns (status, expires_at);

CREATE TABLE IF NOT EXISTS routes (
    route_token TEXT PRIMARY KEY,
    vendor TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    arguments_sha256 TEXT NOT NULL,
    model_name TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    consumed_at REAL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_routes_expires
    ON routes (expires_at);
CREATE INDEX IF NOT EXISTS idx_routes_consumed
    ON routes (consumed, consumed_at);

CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    parent_vendor TEXT NOT NULL,
    parent_conversation_id TEXT NOT NULL,
    parent_generation INTEGER NOT NULL,
    parent_registration_id TEXT NOT NULL,
    parent_admission_id TEXT NOT NULL,
    worker_conversation_id TEXT NOT NULL,
    worker_name TEXT NOT NULL,
    go_ref TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    max_appends INTEGER NOT NULL,
    used_appends INTEGER NOT NULL DEFAULT 0,
    key_epoch INTEGER NOT NULL,
    signature TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_leases_parent
    ON leases (parent_conversation_id, status);
CREATE INDEX IF NOT EXISTS idx_leases_worker
    ON leases (worker_conversation_id, status);
CREATE INDEX IF NOT EXISTS idx_leases_expires
    ON leases (expires_at);
CREATE INDEX IF NOT EXISTS idx_leases_status_expires
    ON leases (status, expires_at);

CREATE TABLE IF NOT EXISTS pending_appends (
    pending_id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL,
    parent_conversation_id TEXT NOT NULL,
    worker_conversation_id TEXT NOT NULL,
    worker_name TEXT NOT NULL,
    event_uid TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    key_epoch INTEGER NOT NULL,
    signature TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    receipt_json TEXT,
    error_code TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pending_parent
    ON pending_appends (parent_conversation_id, status);
CREATE INDEX IF NOT EXISTS idx_pending_expires
    ON pending_appends (status, expires_at);

CREATE TABLE IF NOT EXISTS op_status (
    op_key TEXT PRIMARY KEY,
    registration_id TEXT NOT NULL,
    vendor TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    request_sent INTEGER NOT NULL DEFAULT 0,
    receipt_json TEXT,
    error_code TEXT,
    error_detail TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_op_status_reg
    ON op_status (registration_id, state);
CREATE INDEX IF NOT EXISTS idx_op_status_expires
    ON op_status (state, expires_at);

CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc REAL NOT NULL,
    vendor TEXT NOT NULL,
    conversation_id TEXT,
    rpc_method TEXT NOT NULL,
    tool_name TEXT,
    outcome TEXT NOT NULL,
    error_type TEXT,
    error_code TEXT,
    duration_ms REAL NOT NULL,
    meta_json TEXT,
    expires_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_telemetry_ts
    ON telemetry (ts_utc);
CREATE INDEX IF NOT EXISTS idx_telemetry_expires
    ON telemetry (expires_at);
CREATE INDEX IF NOT EXISTS idx_telemetry_outcome
    ON telemetry (outcome, error_code);
"""


def _jload(raw: str | None, default: Any = None) -> Any:
    if raw is None or raw == "":
        return default
    return json.loads(raw)


def _jdump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class StateStore:
    """Thread-safe SQLite WAL state store for integrityd."""

    def __init__(self, db_path: Path | str, *, busy_timeout_ms: int = 5000) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.busy_timeout_ms = int(busy_timeout_ms)
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._write_lock = threading.RLock()
        self._telemetry_writes = 0
        self._init_schema()

    def _get_conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=self.busy_timeout_ms / 1000.0,
            isolation_level=None,  # explicit BEGIN / COMMIT
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA wal_autocheckpoint=500")
        conn.execute("PRAGMA cache_size=-16000")
        conn.execute("PRAGMA mmap_size=67108864")
        self._local.conn = conn
        with self._conns_lock:
            self._conns.append(conn)
        return conn

    def _init_schema(self) -> None:
        with self._write_lock:
            conn = self._get_conn()
            conn.executescript(SCHEMA_SQL)
        with self._tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '5.0.0-p1')"
            )

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        """Short atomic SQLite write transaction (never held across network IO)."""
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def close(self) -> None:
        local_conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if local_conn is not None:
            try:
                local_conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
            except sqlite3.Error:
                pass
        with self._conns_lock:
            for conn in self._conns:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._conns.clear()
        if hasattr(self._local, "conn"):
            delattr(self._local, "conn")

    def pragma_info(self) -> dict[str, Any]:
        conn = self._get_conn()
        jm = conn.execute("PRAGMA journal_mode").fetchone()[0]
        sync = conn.execute("PRAGMA synchronous").fetchone()[0]
        bt = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        return {"journal_mode": str(jm).lower(), "synchronous": int(sync), "busy_timeout": int(bt)}

    # ------------------------------------------------------------------
    # Turns
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_turn(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["admission_verified"] = bool(d["admission_verified"])
        d["admission_attempted"] = bool(d["admission_attempted"])
        d["post_commit_fault"] = bool(d["post_commit_fault"])
        d["close_reminded"] = bool(d["close_reminded"])
        d["control"] = _jload(d.pop("control_json"), None)
        d["admitted_capsule"] = _jload(d.pop("admitted_capsule_json"), None)
        d["write_tools"] = _jload(d.pop("write_tools_json"), [])
        d["appended_events"] = _jload(d.pop("appended_events_json"), [])
        d["terminal_receipt"] = _jload(d.pop("terminal_receipt_json"), None)
        return d

    def get_latest_turn(self, vendor: str, conversation_id: str) -> dict[str, Any] | None:
        conn = self._get_conn()
        row = conn.execute(
            """
            SELECT * FROM turns
            WHERE vendor = ? AND conversation_id = ?
            ORDER BY generation DESC
            LIMIT 1
            """,
            (vendor, conversation_id),
        ).fetchone()
        return self._row_to_turn(row)

    def get_turn(self, vendor: str, conversation_id: str, generation: int) -> dict[str, Any] | None:
        conn = self._get_conn()
        row = conn.execute(
            """
            SELECT * FROM turns
            WHERE vendor = ? AND conversation_id = ? AND generation = ?
            """,
            (vendor, conversation_id, int(generation)),
        ).fetchone()
        return self._row_to_turn(row)

    def create_turn(
        self,
        *,
        vendor: str,
        conversation_id: str,
        generation: int,
        turn_id: str,
        model_name: str,
        prompt_sha256: str,
        prompt_sealed: str,
        message_fingerprint: str,
        turn_ref: str,
        lease_ttl_s: float = 600.0,
        binding_epoch: int = 1,
        binding_sig: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO turns (
                    vendor, conversation_id, generation, turn_id, model_name,
                    prompt_sha256, prompt_sealed, message_fingerprint, turn_ref,
                    status, lease_expires_at, binding_epoch, binding_sig,
                    created_at, updated_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', ?, ?, ?, ?, ?, ?)
                """,
                (
                    vendor,
                    conversation_id,
                    int(generation),
                    turn_id,
                    model_name,
                    prompt_sha256,
                    prompt_sealed,
                    message_fingerprint,
                    turn_ref,
                    ts + float(lease_ttl_s),
                    int(binding_epoch),
                    binding_sig,
                    ts,
                    ts,
                    ts + DEFAULT_TURN_TTL_S,
                ),
            )
            row = conn.execute(
                "SELECT * FROM turns WHERE vendor = ? AND conversation_id = ? AND generation = ?",
                (vendor, conversation_id, int(generation)),
            ).fetchone()
        return self._row_to_turn(row)  # type: ignore[return-value]

    _ALLOWED_TURN_FIELDS = frozenset({
        "status",
        "admission_verified",
        "admission_attempted",
        "admission_tries",
        "admission_id",
        "snapshot_id",
        "registration_id",
        "replay_id",
        "control",
        "admitted_capsule",
        "write_count",
        "write_tools",
        "appended_events",
        "append_outcome",
        "append_failed_reason",
        "append_failed_uid",
        "post_commit_fault",
        "close_outcome",
        "terminal_receipt",
        "gap_receipt_id",
        "close_reminded",
        "lease_expires_at",
        "lease_extensions",
        "last_card_id",
        "swarm_pause_count",
        "swarm_pause_deadline",
        "binding_epoch",
        "binding_sig",
        "expires_at",
    })

    _JSON_TURN_FIELDS = {
        "control": "control_json",
        "admitted_capsule": "admitted_capsule_json",
        "write_tools": "write_tools_json",
        "appended_events": "appended_events_json",
        "terminal_receipt": "terminal_receipt_json",
    }

    _BOOL_TURN_FIELDS = frozenset({
        "admission_verified",
        "admission_attempted",
        "post_commit_fault",
        "close_reminded",
    })

    def update_turn(
        self,
        vendor: str,
        conversation_id: str,
        generation: int,
        *,
        now: float | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        if not fields:
            turn = self.get_turn(vendor, conversation_id, generation)
            if turn is None:
                raise KeyError("turn-not-found")
            return turn
        unknown = set(fields) - self._ALLOWED_TURN_FIELDS
        if unknown:
            raise ValueError(f"Unsupported turn update fields: {sorted(unknown)}")
        ts = time.time() if now is None else float(now)
        sets: list[str] = ["updated_at = ?"]
        params: list[Any] = [ts]
        for key, val in fields.items():
            if key in self._JSON_TURN_FIELDS:
                col = self._JSON_TURN_FIELDS[key]
                sets.append(f"{col} = ?")
                params.append(None if val is None else _jdump(val))
            elif key in self._BOOL_TURN_FIELDS:
                sets.append(f"{key} = ?")
                params.append(1 if val else 0)
            else:
                sets.append(f"{key} = ?")
                params.append(val)
        params.extend([vendor, conversation_id, int(generation)])
        with self._tx() as conn:
            cur = conn.execute(
                f"UPDATE turns SET {', '.join(sets)} WHERE vendor = ? AND conversation_id = ? AND generation = ?",
                params,
            )
            if cur.rowcount == 0:
                raise KeyError("turn-not-found")
            row = conn.execute(
                "SELECT * FROM turns WHERE vendor = ? AND conversation_id = ? AND generation = ?",
                (vendor, conversation_id, int(generation)),
            ).fetchone()
        return self._row_to_turn(row)  # type: ignore[return-value]

    def record_write_tool(
        self,
        vendor: str,
        conversation_id: str,
        generation: int,
        tool_name: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            row = conn.execute(
                "SELECT write_count, write_tools_json FROM turns WHERE vendor = ? AND conversation_id = ? AND generation = ?",
                (vendor, conversation_id, int(generation)),
            ).fetchone()
            if row is None:
                raise KeyError("turn-not-found")
            tools = _jload(row["write_tools_json"], [])
            tools.append({"tool": tool_name, "ts": ts})
            conn.execute(
                """
                UPDATE turns
                SET write_count = ?, write_tools_json = ?, updated_at = ?
                WHERE vendor = ? AND conversation_id = ? AND generation = ?
                """,
                (int(row["write_count"]) + 1, _jdump(tools), ts, vendor, conversation_id, int(generation)),
            )
            updated = conn.execute(
                "SELECT * FROM turns WHERE vendor = ? AND conversation_id = ? AND generation = ?",
                (vendor, conversation_id, int(generation)),
            ).fetchone()
        return self._row_to_turn(updated)  # type: ignore[return-value]

    def record_appended_event(
        self,
        vendor: str,
        conversation_id: str,
        generation: int,
        event_record: dict[str, Any],
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            row = conn.execute(
                "SELECT appended_events_json FROM turns WHERE vendor = ? AND conversation_id = ? AND generation = ?",
                (vendor, conversation_id, int(generation)),
            ).fetchone()
            if row is None:
                raise KeyError("turn-not-found")
            events = _jload(row["appended_events_json"], [])
            uid = event_record.get("event_uid")
            if not any(e.get("event_uid") == uid for e in events):
                events.append(event_record)
            conn.execute(
                """
                UPDATE turns
                SET appended_events_json = ?, append_outcome = 'confirmed',
                    append_failed_reason = NULL, append_failed_uid = NULL, updated_at = ?
                WHERE vendor = ? AND conversation_id = ? AND generation = ?
                """,
                (_jdump(events), ts, vendor, conversation_id, int(generation)),
            )
            updated = conn.execute(
                "SELECT * FROM turns WHERE vendor = ? AND conversation_id = ? AND generation = ?",
                (vendor, conversation_id, int(generation)),
            ).fetchone()
        return self._row_to_turn(updated)  # type: ignore[return-value]

    # ------------------------------------------------------------------
    # Single-use Routes (replaces routes/*.json -> .used)
    # ------------------------------------------------------------------

    def stage_route(
        self,
        *,
        vendor: str,
        conversation_id: str,
        generation: int,
        tool_name: str,
        arguments_sha256: str,
        model_name: str,
        ttl_s: float = DEFAULT_ROUTE_TTL_S,
        now: float | None = None,
    ) -> str:
        ts = time.time() if now is None else float(now)
        token = secrets.token_hex(32)
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO routes (
                    route_token, vendor, conversation_id, generation,
                    tool_name, arguments_sha256, model_name,
                    consumed, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    token,
                    vendor,
                    conversation_id,
                    int(generation),
                    tool_name,
                    arguments_sha256,
                    model_name,
                    ts,
                    ts + float(ttl_s),
                ),
            )
        return token

    def consume_route(
        self,
        route_token: str,
        *,
        vendor: str | None = None,
        conversation_id: str | None = None,
        generation: int | None = None,
        tool_name: str | None = None,
        arguments_sha256: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Atomically consume a single-use route token bound to conversation/turn/tool/args."""
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM routes WHERE route_token = ?",
                (route_token,),
            ).fetchone()
            if row is None:
                return None
            if int(row["consumed"]) != 0 or float(row["expires_at"]) < ts:
                return None
            if vendor is not None and row["vendor"] != vendor:
                return None
            if conversation_id is not None and row["conversation_id"] != conversation_id:
                return None
            if generation is not None and int(row["generation"]) != int(generation):
                return None
            if tool_name is not None and row["tool_name"] != tool_name:
                return None
            if arguments_sha256 is not None and row["arguments_sha256"] != arguments_sha256:
                return None
            where_clauses = ["route_token = ?", "consumed = 0", "expires_at >= ?"]
            sql_params: list[Any] = [ts, route_token, ts]
            if vendor is not None:
                where_clauses.append("vendor = ?")
                sql_params.append(vendor)
            if conversation_id is not None:
                where_clauses.append("conversation_id = ?")
                sql_params.append(conversation_id)
            if generation is not None:
                where_clauses.append("generation = ?")
                sql_params.append(int(generation))
            if tool_name is not None:
                where_clauses.append("tool_name = ?")
                sql_params.append(tool_name)
            if arguments_sha256 is not None:
                where_clauses.append("arguments_sha256 = ?")
                sql_params.append(arguments_sha256)
            cur = conn.execute(
                f"UPDATE routes SET consumed = 1, consumed_at = ? WHERE {' AND '.join(where_clauses)}",
                tuple(sql_params),
            )
            if cur.rowcount != 1:
                return None
            return dict(row)

    # ------------------------------------------------------------------
    # Swarm Leases & Pending Appends
    # ------------------------------------------------------------------

    def insert_lease(
        self,
        *,
        lease_id: str,
        parent_vendor: str,
        parent_conversation_id: str,
        parent_generation: int,
        parent_registration_id: str,
        parent_admission_id: str,
        worker_conversation_id: str,
        worker_name: str,
        go_ref: str,
        scope: dict[str, Any],
        max_appends: int,
        key_epoch: int,
        signature: str,
        ttl_s: float = DEFAULT_LEASE_TTL_S,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO leases (
                    lease_id, parent_vendor, parent_conversation_id, parent_generation,
                    parent_registration_id, parent_admission_id,
                    worker_conversation_id, worker_name, go_ref, scope_json,
                    max_appends, used_appends, key_epoch, signature, status,
                    created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', ?, ?)
                """,
                (
                    lease_id,
                    parent_vendor,
                    parent_conversation_id,
                    int(parent_generation),
                    parent_registration_id,
                    parent_admission_id,
                    worker_conversation_id,
                    worker_name,
                    go_ref,
                    _jdump(scope),
                    int(max_appends),
                    int(key_epoch),
                    signature,
                    ts,
                    ts + float(ttl_s),
                ),
            )
            row = conn.execute("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)).fetchone()
        return self._row_to_lease(row)  # type: ignore[return-value]

    @staticmethod
    def _row_to_lease(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["scope"] = _jload(d.pop("scope_json"), {})
        return d

    def get_lease(self, lease_id: str) -> dict[str, Any] | None:
        conn = self._get_conn()
        row = conn.execute("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)).fetchone()
        return self._row_to_lease(row)

    def consume_lease_slot(self, lease_id: str, *, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)).fetchone()
            if row is None:
                raise KeyError("lease-not-found")
            if row["status"] != "active" or float(row["expires_at"]) < ts:
                raise ValueError("lease-inactive-or-expired")
            used = int(row["used_appends"])
            max_a = int(row["max_appends"])
            if used >= max_a:
                raise ValueError("lease-budget-exhausted")
            new_used = used + 1
            new_status = "exhausted" if new_used >= max_a else "active"
            conn.execute(
                "UPDATE leases SET used_appends = ?, status = ? WHERE lease_id = ?",
                (new_used, new_status, lease_id),
            )
            updated = conn.execute("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)).fetchone()
        return self._row_to_lease(updated)  # type: ignore[return-value]

    def enqueue_pending_append(
        self,
        *,
        pending_id: str,
        lease_id: str,
        parent_conversation_id: str,
        worker_conversation_id: str,
        worker_name: str,
        event_uid: str,
        payload: dict[str, Any],
        key_epoch: int,
        signature: str,
        ttl_s: float = DEFAULT_PENDING_TTL_S,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO pending_appends (
                    pending_id, lease_id, parent_conversation_id, worker_conversation_id,
                    worker_name, event_uid, payload_json, key_epoch, signature,
                    status, created_at, updated_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
                """,
                (
                    pending_id,
                    lease_id,
                    parent_conversation_id,
                    worker_conversation_id,
                    worker_name,
                    event_uid,
                    _jdump(payload),
                    int(key_epoch),
                    signature,
                    ts,
                    ts,
                    ts + float(ttl_s),
                ),
            )
            row = conn.execute(
                "SELECT * FROM pending_appends WHERE pending_id = ?", (pending_id,)
            ).fetchone()
        return self._row_to_pending(row)  # type: ignore[return-value]

    @staticmethod
    def _row_to_pending(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["payload"] = _jload(d.pop("payload_json"), {})
        d["receipt"] = _jload(d.pop("receipt_json"), None)
        return d

    def list_pending_appends(
        self,
        parent_conversation_id: str,
        *,
        status: str = "pending",
        parent_vendor: str | None = None,
        parent_generation: int | None = None,
        exclude_expired: bool = False,
        active_leases_only: bool = False,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        conn = self._get_conn()
        ts = time.time() if now is None else float(now)
        where = ["p.parent_conversation_id = ?", "p.status = ?"]
        params: list[Any] = [parent_conversation_id, status]
        if parent_vendor is not None:
            where.append("l.parent_vendor = ?")
            params.append(parent_vendor)
        if parent_generation is not None:
            where.append("l.parent_generation = ?")
            params.append(int(parent_generation))
        if active_leases_only:
            where.append("l.status = 'active'")
        if exclude_expired:
            where.append("p.expires_at >= ?")
            params.append(ts)
            where.append("l.expires_at >= ?")
            params.append(ts)
        rows = conn.execute(
            f"""
            SELECT p.* FROM pending_appends p
            JOIN leases l ON p.lease_id = l.lease_id
            WHERE {' AND '.join(where)}
            ORDER BY p.created_at ASC
            """,
            tuple(params),
        ).fetchall()
        return [self._row_to_pending(r) for r in rows]  # type: ignore[misc]

    def mark_pending_append(
        self,
        pending_id: str,
        status: str,
        *,
        receipt: dict[str, Any] | None = None,
        error_code: str | None = None,
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            conn.execute(
                """
                UPDATE pending_appends
                SET status = ?, receipt_json = ?, error_code = ?, updated_at = ?
                WHERE pending_id = ?
                """,
                (status, None if receipt is None else _jdump(receipt), error_code, ts, pending_id),
            )

    # ------------------------------------------------------------------
    # ISS-109 Operation Status Ledger (`op_status`)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_op(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["request_sent"] = bool(d["request_sent"])
        d["arguments"] = _jload(d.pop("arguments_json"), {})
        d["receipt"] = _jload(d.pop("receipt_json"), None)
        return d

    def get_op(self, op_key: str) -> dict[str, Any] | None:
        conn = self._get_conn()
        row = conn.execute("SELECT * FROM op_status WHERE op_key = ?", (op_key,)).fetchone()
        return self._row_to_op(row)

    def prepare_op(
        self,
        *,
        op_key: str,
        registration_id: str,
        vendor: str,
        conversation_id: str,
        generation: int,
        tool_name: str,
        request_sha256: str,
        arguments: dict[str, Any],
        now: float | None = None,
    ) -> dict[str, Any]:
        """Idempotently prepare an operation record; refuses conflicting request_sha256."""
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            existing = conn.execute(
                "SELECT * FROM op_status WHERE op_key = ?", (op_key,)
            ).fetchone()
            if existing is not None:
                if existing["request_sha256"] != request_sha256:
                    raise ValueError("op-key-digest-conflict")
                return self._row_to_op(existing)  # type: ignore[return-value]
            conn.execute(
                """
                INSERT INTO op_status (
                    op_key, registration_id, vendor, conversation_id, generation,
                    tool_name, request_sha256, arguments_json, state,
                    attempts, request_sent, created_at, updated_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'prepared', 0, 0, ?, ?, ?)
                """,
                (
                    op_key,
                    registration_id,
                    vendor,
                    conversation_id,
                    int(generation),
                    tool_name,
                    request_sha256,
                    _jdump(arguments),
                    ts,
                    ts,
                    ts + DEFAULT_OP_TTL_S,
                ),
            )
            row = conn.execute("SELECT * FROM op_status WHERE op_key = ?", (op_key,)).fetchone()
        return self._row_to_op(row)  # type: ignore[return-value]

    def claim_op_send(
        self,
        op_key: str,
        *,
        max_attempts: int = 2,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Atomically transition op to `sending` if eligible (enforces ISS-109 no blind retry)."""
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM op_status WHERE op_key = ?", (op_key,)).fetchone()
            if row is None:
                raise KeyError("op-not-found")
            state = row["state"]
            attempts = int(row["attempts"])
            if state == "committed":
                raise ValueError("op-already-committed")
            if state in {"sending", "unknown", "blocked"}:
                raise ValueError(f"op-requires-reconciliation:{state}")
            if state not in {"prepared", "known-unsent", "reconciled-absent"}:
                raise ValueError(f"op-invalid-state:{state}")
            if attempts >= max_attempts:
                raise ValueError("op-max-attempts-exceeded")
            conn.execute(
                """
                UPDATE op_status
                SET state = 'sending', attempts = ?, request_sent = 1, updated_at = ?
                WHERE op_key = ?
                """,
                (attempts + 1, ts, op_key),
            )
            updated = conn.execute("SELECT * FROM op_status WHERE op_key = ?", (op_key,)).fetchone()
        return self._row_to_op(updated)  # type: ignore[return-value]

    def mark_op(
        self,
        op_key: str,
        state: str,
        *,
        receipt: dict[str, Any] | None = None,
        error_code: str | None = None,
        error_detail: str | None = None,
        request_sent: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM op_status WHERE op_key = ?", (op_key,)).fetchone()
            if row is None:
                raise KeyError("op-not-found")
            sent_val = int(row["request_sent"]) if request_sent is None else (1 if request_sent else 0)
            receipt_str = row["receipt_json"] if receipt is None else _jdump(receipt)
            conn.execute(
                """
                UPDATE op_status
                SET state = ?, receipt_json = ?, error_code = ?, error_detail = ?,
                    request_sent = ?, updated_at = ?
                WHERE op_key = ?
                """,
                (state, receipt_str, error_code, error_detail, sent_val, ts, op_key),
            )
            updated = conn.execute("SELECT * FROM op_status WHERE op_key = ?", (op_key,)).fetchone()
        return self._row_to_op(updated)  # type: ignore[return-value]

    def list_unresolved_ops(self, registration_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._get_conn()
        if registration_id:
            rows = conn.execute(
                """
                SELECT * FROM op_status
                WHERE registration_id = ? AND state IN ('sending', 'unknown', 'blocked')
                ORDER BY created_at ASC
                """,
                (registration_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM op_status
                WHERE state IN ('sending', 'unknown', 'blocked')
                ORDER BY created_at ASC
                """
            ).fetchall()
        return [self._row_to_op(r) for r in rows]  # type: ignore[misc]

    # ------------------------------------------------------------------
    # Structured Telemetry (100% error_code coverage)
    # ------------------------------------------------------------------

    def record_telemetry(
        self,
        *,
        vendor: str,
        rpc_method: str,
        outcome: str,
        duration_ms: float,
        conversation_id: str | None = None,
        tool_name: str | None = None,
        error_type: str | None = None,
        error_code: str | None = None,
        meta: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else float(now)
        if outcome == "error" and not error_code:
            error_code = "unspecified-error"
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO telemetry (
                    ts_utc, vendor, conversation_id, rpc_method, tool_name,
                    outcome, error_type, error_code, duration_ms, meta_json, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    vendor,
                    conversation_id,
                    rpc_method,
                    tool_name,
                    outcome,
                    error_type,
                    error_code,
                    round(float(duration_ms), 3),
                    None if meta is None else _jdump(meta),
                    ts + DEFAULT_TELEMETRY_TTL_S,
                ),
            )
            self._telemetry_writes += 1
            if self._telemetry_writes >= _TELEMETRY_TRIM_EVERY:
                self._telemetry_writes = 0
                conn.execute(
                    """
                    DELETE FROM telemetry
                    WHERE id <= (
                        SELECT id FROM telemetry
                        ORDER BY id DESC
                        LIMIT 1 OFFSET ?
                    )
                    """,
                    (DEFAULT_TELEMETRY_MAX_ROWS,),
                )

    def telemetry_stats(self) -> dict[str, Any]:
        conn = self._get_conn()
        total = conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0]
        err_row = conn.execute(
            """
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN error_code IS NOT NULL AND error_code != '' THEN 1 ELSE 0 END), 0)
            FROM telemetry
            WHERE outcome = 'error'
            """
        ).fetchone()
        errs = int(err_row[0])
        coded_errs = int(err_row[1])
        active_turns = conn.execute(
            "SELECT COUNT(*) FROM turns WHERE status IN ('staged', 'prewarming', 'admitted')"
        ).fetchone()[0]
        active_leases = conn.execute(
            "SELECT COUNT(*) FROM leases WHERE status = 'active'"
        ).fetchone()[0]
        pending = conn.execute(
            "SELECT COUNT(*) FROM pending_appends WHERE status = 'pending'"
        ).fetchone()[0]
        unresolved_ops = conn.execute(
            "SELECT COUNT(*) FROM op_status WHERE state IN ('sending', 'unknown', 'blocked')"
        ).fetchone()[0]
        return {
            "telemetry_rows": int(total),
            "error_rows": int(errs),
            "error_code_coverage": 1.0 if errs == 0 else round(coded_errs / errs, 4),
            "active_turns": int(active_turns),
            "active_leases": int(active_leases),
            "pending_appends": int(pending),
            "unresolved_ops": int(unresolved_ops),
        }

    # ------------------------------------------------------------------
    # Automatic Bounded TTL Garbage Collection
    # ------------------------------------------------------------------

    def gc_expired(self, *, now: float | None = None) -> dict[str, int]:
        """Reap expired terminal rows across all tables without touching live custody state."""
        ts = time.time() if now is None else float(now)
        counts: dict[str, int] = {}
        with self._tx() as conn:
            # Routes: delete expired or already-consumed routes older than expiry
            counts["routes"] = conn.execute(
                "DELETE FROM routes WHERE expires_at < ? OR (consumed = 1 AND consumed_at < ?)",
                (ts, ts - 300),
            ).rowcount
            # Turns: ONLY delete terminal turns (closed/gapped/stopped) past expires_at
            counts["turns"] = conn.execute(
                "DELETE FROM turns WHERE status IN ('closed', 'gapped', 'stopped') AND expires_at < ?",
                (ts,),
            ).rowcount
            # Leases: mark expired active leases, delete old inactive leases
            conn.execute(
                "UPDATE leases SET status = 'expired' WHERE status = 'active' AND expires_at < ?",
                (ts,),
            )
            counts["leases"] = conn.execute(
                "DELETE FROM leases WHERE status != 'active' AND expires_at < ?",
                (ts - 3600,),
            ).rowcount
            # Pending appends: only delete drained/rejected past expires_at (never drop undrained pending!)
            counts["pending_appends"] = conn.execute(
                "DELETE FROM pending_appends WHERE status IN ('drained', 'rejected') AND expires_at < ?",
                (ts,),
            ).rowcount
            # Op status: only delete committed/reconciled-absent/failed past expires_at
            counts["op_status"] = conn.execute(
                "DELETE FROM op_status WHERE state IN ('committed', 'reconciled-absent', 'failed') AND expires_at < ?",
                (ts,),
            ).rowcount
            # Telemetry: delete expired telemetry rows and enforce retention cap
            tel_deleted = conn.execute(
                "DELETE FROM telemetry WHERE expires_at < ?",
                (ts,),
            ).rowcount
            tel_deleted += conn.execute(
                """
                DELETE FROM telemetry
                WHERE id <= (
                    SELECT id FROM telemetry
                    ORDER BY id DESC
                    LIMIT 1 OFFSET ?
                )
                """,
                (DEFAULT_TELEMETRY_MAX_ROWS,),
            ).rowcount
            counts["telemetry"] = tel_deleted
        with self._write_lock:
            try:
                self._get_conn().execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
            except sqlite3.Error:
                pass
        return counts
