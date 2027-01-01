"""governance.py — 4-Level Tighten-Only Killswitch, Scoped Single-Use GO-Tokens & Token Forensics.

Zero-dependency Python 3.12 stdlib SQLite-WAL (`STRICT`, `synchronous=FULL`, `BEGIN IMMEDIATE`).
- Killswitch: OPEN(0) < READ_ONLY(1) < LOCKDOWN(2) < KILL(3).
  MCP agents may ONLY tighten; loosening requires explicit local owner ceremony + CAS version.
  Vendor/support backdoor roles are explicitly rejected (`VENDOR_BACKDOOR_FORBIDDEN`).
- GO-Tokens: HMAC-SHA256 bound to (target_path, before_sha256, after_sha256, nonce, exp_ms)
  with persistent SQLite single-use nonce replay table (`go_nonces`).
"""
from __future__ import annotations

import base64
import json
import secrets
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from integrity_mcp.crypto_utils import ExternalKeyring, canonical_json, sha256_hex, utc_ms

POSTURE_LEVEL: dict[str, int] = {
    "OPEN": 0,
    "READ_ONLY": 1,
    "LOCKDOWN": 2,
    "KILL": 3,
}
DISALLOWED_ROLE_SET = frozenset(
    {"vendor_admin", "platform_support", "superadmin", "god_mode", "break_glass_vendor"}
)


class KillswitchBlockedError(PermissionError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class GoTokenError(PermissionError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class GovernanceEngine:
    """Persistent fail-closed Killswitch, Single-Use Scoped GO-Tokens, Evidence Cache & Forensics."""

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
            if write:
                conn.execute("BEGIN IMMEDIATE")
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
        now = utc_ms()
        with self._lock, self._connect(write=True) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS killswitch_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    posture TEXT NOT NULL CHECK (posture IN ('OPEN', 'READ_ONLY', 'LOCKDOWN', 'KILL')),
                    version INTEGER NOT NULL DEFAULT 1,
                    reason TEXT NOT NULL DEFAULT 'initial',
                    updated_by TEXT NOT NULL DEFAULT 'system',
                    updated_at_ms INTEGER NOT NULL
                ) STRICT;

                CREATE TABLE IF NOT EXISTS go_nonces (
                    nonce TEXT PRIMARY KEY,
                    target_path TEXT NOT NULL,
                    before_sha256 TEXT NOT NULL,
                    after_sha256 TEXT NOT NULL,
                    consumed_at_ms INTEGER NOT NULL,
                    actor_id TEXT NOT NULL
                ) STRICT;

                CREATE TABLE IF NOT EXISTS evidence_cache (
                    workspace_fp TEXT NOT NULL,
                    gate_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL')),
                    exit_code INTEGER NOT NULL,
                    stdout_sha256 TEXT NOT NULL,
                    verified_at_ms INTEGER NOT NULL,
                    ttl_s INTEGER NOT NULL,
                    PRIMARY KEY (workspace_fp, gate_id)
                ) STRICT;

                CREATE TABLE IF NOT EXISTS tool_forensics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc_ms INTEGER NOT NULL,
                    session_id TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    response_bytes INTEGER NOT NULL
                ) STRICT;

                CREATE INDEX IF NOT EXISTS idx_forensics_recent ON tool_forensics(session_id, ts_utc_ms);
                """
            )
            conn.execute(
                "INSERT OR IGNORE INTO killswitch_state (id, posture, version, reason, updated_by, updated_at_ms) VALUES (1, 'OPEN', 1, 'initial', 'system', ?)",
                (now,),
            )

    # ---------------- Killswitch ----------------

    def killswitch_status(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT posture, version, reason, updated_by, updated_at_ms FROM killswitch_state WHERE id=1").fetchone()
        if row is None:
            return {"posture": "KILL", "severity": 3, "version": 0, "reason": "FAIL_CLOSED_MISSING_STATE"}
        d = dict(row)
        d["severity"] = POSTURE_LEVEL[d["posture"]]
        return d

    def killswitch_tighten(self, *, target_posture: str, reason: str, actor: str = "mcp") -> dict[str, Any]:
        norm = str(target_posture or "").strip().upper()
        if norm not in POSTURE_LEVEL:
            raise ValueError(f"Invalid posture: {target_posture!r}")
        if actor.strip().lower() in DISALLOWED_ROLE_SET:
            raise KillswitchBlockedError("VENDOR_BACKDOOR_FORBIDDEN", "Vendor/support roles cannot alter killswitch")
        now = utc_ms()
        with self._lock, self._connect(write=True) as conn:
            cur = conn.execute("SELECT posture, version FROM killswitch_state WHERE id=1").fetchone()
            cur_posture = str(cur["posture"]) if cur else "KILL"
            cur_ver = int(cur["version"]) if cur else 0
            if POSTURE_LEVEL[norm] < POSTURE_LEVEL[cur_posture]:
                raise KillswitchBlockedError(
                    "TIGHTEN_ONLY_VIOLATION",
                    f"MCP killswitch is tighten-only ({cur_posture} -> {norm} denied); use owner CLI reopen.",
                )
            if norm == "OPEN":
                raise KillswitchBlockedError(
                    "TIGHTEN_ONLY_VIOLATION",
                    "MCP cannot set OPEN; use owner CLI `integrity-mcp killswitch reopen`.",
                )
            new_ver = cur_ver + 1
            conn.execute(
                "UPDATE killswitch_state SET posture=?, version=?, reason=?, updated_by=?, updated_at_ms=? WHERE id=1",
                (norm, new_ver, str(reason or "tightened")[:300], str(actor)[:100], now),
            )
            return {
                "posture": norm,
                "severity": POSTURE_LEVEL[norm],
                "version": new_ver,
                "reason": str(reason or "tightened")[:300],
                "updated_by": actor,
                "updated_at_ms": now,
            }

    def killswitch_reopen_owner(
        self,
        *,
        target_posture: str,
        expected_version: int,
        owner_role: str = "local_owner",
        reason: str = "owner_reopen",
    ) -> dict[str, Any]:
        """Local owner-only ceremony with optimistic CAS version check (never exposed as an MCP tool)."""
        norm = str(target_posture or "").strip().upper()
        if norm not in POSTURE_LEVEL:
            raise ValueError(f"Invalid posture: {target_posture!r}")
        if owner_role.strip().lower() in DISALLOWED_ROLE_SET:
            raise KillswitchBlockedError("VENDOR_BACKDOOR_FORBIDDEN", f"Role {owner_role!r} is forbidden")
        if owner_role.strip().lower() not in ("local_owner", "tenant_owner"):
            raise KillswitchBlockedError("OWNER_AUTHORITY_REQUIRED", "Only local_owner/tenant_owner may reopen killswitch")
        now = utc_ms()
        with self._lock, self._connect(write=True) as conn:
            cur = conn.execute("SELECT posture, version FROM killswitch_state WHERE id=1").fetchone()
            cur_ver = int(cur["version"]) if cur else 0
            if cur_ver != int(expected_version):
                raise KillswitchBlockedError(
                    "VERSION_CONFLICT",
                    f"Expected killswitch version {expected_version}, found {cur_ver}",
                )
            new_ver = cur_ver + 1
            conn.execute(
                "UPDATE killswitch_state SET posture=?, version=?, reason=?, updated_by=?, updated_at_ms=? WHERE id=1",
                (norm, new_ver, str(reason)[:300], owner_role, now),
            )
            return {"posture": norm, "severity": POSTURE_LEVEL[norm], "version": new_ver, "updated_by": owner_role}

    def check_tool_allowed(self, *, tool_name: str, is_read_only: bool, is_safety_tool: bool = False) -> None:
        st = self.killswitch_status()
        posture = st["posture"]
        if posture == "OPEN":
            return
        if posture == "KILL":
            if tool_name == "integrity_killswitch":
                return
            raise KillswitchBlockedError("KILLSWITCH_ENGAGED", f"Killswitch is KILL ({st['reason']}); tool {tool_name} denied")
        if posture == "LOCKDOWN":
            if is_safety_tool or tool_name in ("integrity_killswitch", "integrity_verify_chain", "integrity_audit"):
                return
            raise KillswitchBlockedError("LOCKDOWN_ACTIVE", f"Killswitch is LOCKDOWN ({st['reason']}); tool {tool_name} denied")
        if posture == "READ_ONLY":
            if is_read_only or is_safety_tool or tool_name in ("integrity_killswitch", "integrity_ws_propose_patch"):
                return
            raise KillswitchBlockedError("READ_ONLY_ACTIVE", f"Killswitch is READ_ONLY ({st['reason']}); mutation {tool_name} denied")

    # ---------------- Scoped Single-Use GO-Tokens ----------------

    def mint_go_token(
        self,
        *,
        target_path: str,
        before_sha256: str,
        after_sha256: str,
        ttl_s: int = 300,
        issued_by: str = "local_owner",
    ) -> str:
        """Mint an HMAC-SHA256 compact single-use GO-token bound to exact patch digests."""
        if issued_by.strip().lower() in DISALLOWED_ROLE_SET:
            raise GoTokenError("VENDOR_BACKDOOR_FORBIDDEN", "Vendor roles cannot mint GO-tokens")
        now = utc_ms()
        ttl_clamped = max(15, min(int(ttl_s), 900))
        claims = {
            "typ": "IGOT/v1",
            "nonce": secrets.token_urlsafe(18),
            "target_path": target_path.replace("\\", "/"),
            "before_sha256": before_sha256,
            "after_sha256": after_sha256,
            "issued_by": issued_by,
            "iat_ms": now,
            "exp_ms": now + ttl_clamped * 1000,
        }
        sig = self.keyring.sign("integrity.gotoken.v1", claims)
        envelope = {"claims": claims, "sig": sig}
        raw = canonical_json(envelope).encode("utf-8")
        return "IGOT1." + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    def verify_and_consume_go_token(
        self,
        *,
        token: str,
        target_path: str,
        before_sha256: str,
        after_sha256: str,
        actor_id: str = "mcp",
    ) -> dict[str, Any]:
        """Atomically verify HMAC signature, TTL, target digest binding, and consume single-use nonce."""
        if not isinstance(token, str) or not token.startswith("IGOT1."):
            raise GoTokenError("TOKEN_MALFORMED", "GO-token must start with IGOT1.")
        b64 = token[6:]
        pad = "=" * (-len(b64) % 4)
        try:
            env = json.loads(base64.urlsafe_b64decode((b64 + pad).encode("ascii")).decode("utf-8"))
            claims = env["claims"]
            sig = env["sig"]
        except Exception as exc:
            raise GoTokenError("TOKEN_MALFORMED", f"Invalid GO-token encoding: {exc}") from exc

        if not self.keyring.verify(
            "integrity.gotoken.v1",
            claims,
            key_id=str(sig.get("key_id", "")),
            sig_b64=str(sig.get("sig_b64", "")),
        ):
            raise GoTokenError("TOKEN_INVALID_SIGNATURE", "GO-token signature verification failed")

        now = utc_ms()
        if now > int(claims.get("exp_ms", 0)):
            raise GoTokenError("TOKEN_EXPIRED", "GO-token has expired")

        norm_target = target_path.replace("\\", "/")
        if str(claims.get("target_path")) != norm_target:
            raise GoTokenError("TARGET_PATH_MISMATCH", "GO-token target_path does not match")
        if str(claims.get("before_sha256")) != before_sha256 or str(claims.get("after_sha256")) != after_sha256:
            raise GoTokenError("TARGET_DIGEST_MISMATCH", "GO-token before/after SHA-256 mismatch")

        nonce = str(claims.get("nonce", ""))
        if not nonce:
            raise GoTokenError("TOKEN_MALFORMED", "Missing nonce in GO-token")

        with self._lock, self._connect(write=True) as conn:
            try:
                conn.execute(
                    "INSERT INTO go_nonces (nonce, target_path, before_sha256, after_sha256, consumed_at_ms, actor_id) VALUES (?, ?, ?, ?, ?, ?)",
                    (nonce, norm_target, before_sha256, after_sha256, now, actor_id[:100]),
                )
            except sqlite3.IntegrityError as exc:
                raise GoTokenError("NONCE_REPLAY_DETECTED", "GO-token nonce already consumed (replay blocked)") from exc
        return {"verified": True, "nonce": nonce, "issued_by": claims.get("issued_by"), "consumed_at_ms": now}

    # ---------------- Evidence Cache & Forensics ----------------

    def record_evidence(self, *, workspace_fp: str, gate_id: str, status: str, exit_code: int, stdout_text: str, ttl_s: int = 3600) -> dict[str, Any]:
        now = utc_ms()
        st = "PASS" if status == "PASS" and exit_code == 0 else "FAIL"
        out_sha = sha256_hex(stdout_text)
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO evidence_cache (workspace_fp, gate_id, status, exit_code, stdout_sha256, verified_at_ms, ttl_s) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (workspace_fp, gate_id, st, int(exit_code), out_sha, now, max(60, int(ttl_s))),
            )
        return {"workspace_fp": workspace_fp, "gate_id": gate_id, "status": st, "stdout_sha256": out_sha, "verified_at_ms": now}

    def evidence_status(self, *, workspace_fp: str | None = None, limit: int = 20) -> dict[str, Any]:
        now = utc_ms()
        with self._connect() as conn:
            if workspace_fp:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM evidence_cache WHERE workspace_fp=? ORDER BY verified_at_ms DESC LIMIT ?",
                        (workspace_fp, max(1, min(limit, 100))),
                    ).fetchall()
                ]
            else:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM evidence_cache ORDER BY verified_at_ms DESC LIMIT ?",
                        (max(1, min(limit, 100)),),
                    ).fetchall()
                ]
        for r in rows:
            r["fresh"] = (now - int(r["verified_at_ms"])) <= int(r["ttl_s"]) * 1000
        return {"count": len(rows), "records": rows}

    def record_tool_call(
        self,
        *,
        session_id: str,
        vendor: str,
        tool_name: str,
        args: dict[str, Any],
        outcome: str,
        duration_ms: int,
        response_bytes: int,
    ) -> dict[str, Any]:
        now = utc_ms()
        args_sha = sha256_hex(canonical_json(args))[:24]
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "INSERT INTO tool_forensics (ts_utc_ms, session_id, vendor, tool_name, args_sha256, outcome, duration_ms, response_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (now, session_id[:100], vendor[:40], tool_name[:80], args_sha, outcome[:40], max(0, int(duration_ms)), max(0, int(response_bytes))),
            )
            cutoff = now - 60_000
            dup_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM tool_forensics WHERE session_id=? AND tool_name=? AND args_sha256=? AND ts_utc_ms >= ?",
                    (session_id[:100], tool_name[:80], args_sha, cutoff),
                ).fetchone()[0]
            )
            deny_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM tool_forensics WHERE session_id=? AND outcome LIKE 'DENIED%' AND ts_utc_ms >= ?",
                    (session_id[:100], cutoff),
                ).fetchone()[0]
            )
        return {"retry_storm": dup_cnt >= 3 or deny_cnt >= 5, "dup_60s": dup_cnt, "denials_60s": deny_cnt}

    def forensics_summary(self, *, limit: int = 100) -> dict[str, Any]:
        with self._connect() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT ts_utc_ms, session_id, vendor, tool_name, outcome, duration_ms, response_bytes FROM tool_forensics ORDER BY id DESC LIMIT ?",
                    (max(1, min(limit, 500)),),
                ).fetchall()
            ]
        total = len(rows)
        errors = sum(1 for r in rows if r["outcome"] != "OK")
        total_bytes = sum(int(r["response_bytes"]) for r in rows)
        avg_ms = round(sum(int(r["duration_ms"]) for r in rows) / max(1, total), 2)
        return {
            "sample_calls": total,
            "non_ok_calls": errors,
            "total_response_bytes": total_bytes,
            "avg_duration_ms": avg_ms,
            "recent": rows[:20],
        }
