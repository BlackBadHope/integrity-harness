"""Stage 2 HMAC-SHA256 tool_plan issuance, atomic nonce consumption, and ingest verifier (spec v4.3 §2)."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import secrets
import sqlite3
import time
from typing import Any

from constants import EGRESS_PROFILES
from parsers import format_utc_iso, parse_timestamp_utc
from strict_json import canonical_json_bytes

HMAC_SCHEMA = "live_evidence.ingest_hmac.v1"
PLAN_TTL_MS = 300_000
MAX_RESULT_AGE_SECONDS = 300
MIN_HMAC_KEY_BYTES = 32
_NULL_TAG = b"LEV_HMAC_V1\x00"

REQUIRED_HMAC_FIELDS = (
    "schema",
    "run_id",
    "plan_sha256",
    "plan_nonce",
    "expires_epoch_ms",
    "tool_name",
    "tool_args_sha256",
    "egress_profile",
    "final_url",
    "redirect_chain_domains",
    "http_status",
    "content_type",
    "robots_status",
    "fetched_at_utc",
    "egress_check_passed",
    "result_body_sha256",
)


REQUIRED_PLAN_KEYS = frozenset({
    "schema",
    "run_id",
    "plan_nonce",
    "expires_epoch_ms",
    "tool_name",
    "tool_args_sha256",
    "egress_profile",
    "plan_sha256",
})
REQUIRED_SIDECAR_KEYS = frozenset({
    "key_id",
    "alg",
    "payload",
    "hmac_sha256",
})


class IngestHmacError(PermissionError):
    """Raised fail-closed on invalid/replayed/expired plan_nonce or HMAC sidecar."""


def _recompute_plan_sha256(plan_obj: dict[str, Any]) -> str:
    if plan_obj.get("schema") != "live_evidence.tool_plan.v2":
        raise IngestHmacError("bad_plan_schema")
    for skey in ("run_id", "plan_nonce", "tool_name", "tool_args_sha256", "egress_profile"):
        if not isinstance(plan_obj.get(skey), str):
            raise IngestHmacError(f"invalid_plan_field_type:{skey}")
    plan_core = {
        "schema": "live_evidence.tool_plan.v2",
        "run_id": plan_obj["run_id"],
        "plan_nonce": plan_obj["plan_nonce"],
        "expires_epoch_ms": plan_obj["expires_epoch_ms"],
        "tool_name": plan_obj["tool_name"],
        "tool_args_sha256": plan_obj["tool_args_sha256"],
        "egress_profile": plan_obj["egress_profile"],
    }
    if isinstance(plan_core["expires_epoch_ms"], bool) or not isinstance(plan_core["expires_epoch_ms"], int):
        raise IngestHmacError("invalid_plan_expires_epoch_ms")
    return hashlib.sha256(canonical_json_bytes(plan_core)).hexdigest()


def _is_ascii_hex(val: Any, length: int | None = None) -> bool:
    if not isinstance(val, str) or not val.isascii():
        return False
    if length is not None and len(val) != length:
        return False
    return all(ch in "0123456789abcdef" for ch in val)


def _validate_hmac_payload_types(payload: dict[str, Any]) -> None:
    if set(payload.keys()) != set(REQUIRED_HMAC_FIELDS):
        raise IngestHmacError("unexpected_or_missing_hmac_fields")
    if payload["schema"] != HMAC_SCHEMA:
        raise IngestHmacError("bad_hmac_schema")
    for sfield in ("run_id", "tool_name", "egress_profile", "final_url", "content_type", "robots_status", "fetched_at_utc"):
        if not isinstance(payload[sfield], str):
            raise IngestHmacError(f"bad_type:{sfield}")
    for hfield, hlen in (("plan_sha256", 64), ("plan_nonce", 32), ("tool_args_sha256", 64), ("result_body_sha256", 64)):
        if not _is_ascii_hex(payload[hfield], hlen):
            raise IngestHmacError(f"bad_hex:{hfield}")
    if isinstance(payload["expires_epoch_ms"], bool) or not isinstance(payload["expires_epoch_ms"], int):
        raise IngestHmacError("bad_type:expires_epoch_ms")
    if isinstance(payload["http_status"], bool) or not isinstance(payload["http_status"], int):
        raise IngestHmacError("bad_type:http_status")
    if not isinstance(payload["egress_check_passed"], bool):
        raise IngestHmacError("bad_type:egress_check_passed")
    rcd = payload["redirect_chain_domains"]
    if not isinstance(rcd, list) or not all(isinstance(x, str) for x in rcd):
        raise IngestHmacError("bad_type:redirect_chain_domains")
def _compute_hmac_hex(key: bytes, payload: dict[str, Any]) -> str:
    if len(key) < MIN_HMAC_KEY_BYTES:
        raise IngestHmacError("hmac_key_too_short")
    filtered = {k: payload[k] for k in REQUIRED_HMAC_FIELDS}
    msg = _NULL_TAG + canonical_json_bytes(filtered)
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def issue_plan(
    *,
    state_conn: sqlite3.Connection,
    run_id: str,
    tool_name: str,
    tool_args: dict[str, Any],
    egress_profile: str,
    ttl_ms: int = PLAN_TTL_MS,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Persist a fresh issued_plans entry with CSPRNG 32-hex nonce and return plan object."""
    if egress_profile not in EGRESS_PROFILES:
        raise IngestHmacError("invalid_egress_profile")
    cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    exp_ms = cur_ms + min(PLAN_TTL_MS, max(1000, int(ttl_ms)))
    nonce = secrets.token_hex(16)
    args_sha = hashlib.sha256(canonical_json_bytes(tool_args)).hexdigest()
    plan_core = {
        "schema": "live_evidence.tool_plan.v2",
        "run_id": run_id,
        "plan_nonce": nonce,
        "expires_epoch_ms": exp_ms,
        "tool_name": tool_name,
        "tool_args_sha256": args_sha,
        "egress_profile": egress_profile,
    }
    plan_sha = hashlib.sha256(canonical_json_bytes(plan_core)).hexdigest()
    state_conn.execute("BEGIN IMMEDIATE")
    try:
        state_conn.execute(
            "INSERT INTO issued_plans(plan_nonce, run_id, plan_sha256, tool_name, tool_args_sha256, egress_profile, state, expires_epoch_ms, consumed_at_utc) "
            "VALUES(?,?,?,?,?,?,'ISSUED',?,NULL)",
            (nonce, run_id, plan_sha, tool_name, args_sha, egress_profile, exp_ms),
        )
        state_conn.execute("COMMIT")
    except Exception:
        state_conn.execute("ROLLBACK")
        raise
    return {**plan_core, "plan_sha256": plan_sha}


def sign_ingest_sidecar(
    *,
    hmac_key: bytes,
    key_id: str,
    plan: dict[str, Any],
    result_raw_bytes: bytes,
    final_url: str,
    redirect_chain_domains: list[str],
    http_status: int,
    content_type: str,
    robots_status: str,
    fetched_at_utc: str,
    egress_check_passed: bool,
) -> dict[str, Any]:
    """Create canonical HMAC-SHA256 sidecar bound to recomputed plan_sha256 and raw res.json bytes."""
    recomputed_plan_sha = _recompute_plan_sha256(plan)
    if not _is_ascii_hex(plan.get("plan_sha256"), 64) or not hmac.compare_digest(recomputed_plan_sha, str(plan["plan_sha256"])):
        raise IngestHmacError("plan_sha256_integrity_mismatch")
    payload = {
        "schema": HMAC_SCHEMA,
        "run_id": str(plan["run_id"]),
        "plan_sha256": recomputed_plan_sha,
        "plan_nonce": str(plan["plan_nonce"]),
        "expires_epoch_ms": int(plan["expires_epoch_ms"]),
        "tool_name": str(plan["tool_name"]),
        "tool_args_sha256": str(plan["tool_args_sha256"]),
        "egress_profile": str(plan["egress_profile"]),
        "final_url": final_url,
        "redirect_chain_domains": list(redirect_chain_domains),
        "http_status": int(http_status),
        "content_type": content_type,
        "robots_status": robots_status,
        "fetched_at_utc": fetched_at_utc,
        "egress_check_passed": bool(egress_check_passed),
        "result_body_sha256": hashlib.sha256(result_raw_bytes).hexdigest(),
    }
    return {
        "key_id": key_id,
        "alg": "HMAC-SHA256",
        "payload": payload,
        "hmac_sha256": _compute_hmac_hex(hmac_key, payload),
    }


def verify_and_consume_ingest(
    *,
    state_conn: sqlite3.Connection,
    hmac_key: bytes,
    expected_run_id: str,
    expected_egress_profile: str,
    plan_obj: dict[str, Any],
    result_raw_bytes: bytes,
    sidecar_obj: dict[str, Any],
    expected_key_id: str | None = None,
    now_utc: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Verify HMAC, exact plan_sha256 & fields, raw SHA-256, egress/robots/freshness, and consume nonce atomically."""
    if not isinstance(plan_obj, dict) or not isinstance(sidecar_obj, dict):
        raise IngestHmacError("invalid_plan_or_sidecar")
    if set(sidecar_obj.keys()) != REQUIRED_SIDECAR_KEYS:
        raise IngestHmacError("unexpected_or_missing_sidecar_fields")
    if set(plan_obj.keys()) != REQUIRED_PLAN_KEYS:
        raise IngestHmacError("unexpected_or_missing_plan_fields")
    if sidecar_obj.get("alg") != "HMAC-SHA256":
        raise IngestHmacError("bad_hmac_alg")
    if expected_key_id is not None and sidecar_obj.get("key_id") != expected_key_id:
        raise IngestHmacError("hmac_key_id_mismatch")
    if not isinstance(sidecar_obj.get("key_id"), str) or not sidecar_obj["key_id"]:
        raise IngestHmacError("missing_hmac_key_id")
    payload = sidecar_obj.get("payload")
    mac_hex = sidecar_obj.get("hmac_sha256")
    if not isinstance(payload, dict) or not _is_ascii_hex(mac_hex, 64):
        raise IngestHmacError("missing_or_bad_hmac_payload_or_mac")
    _validate_hmac_payload_types(payload)

    # Recompute plan_sha256 from canonical core fields (blocks tampered plan.json!)
    try:
        recomputed_plan_sha = _recompute_plan_sha256(plan_obj)
    except KeyError as exc:
        raise IngestHmacError(f"missing_plan_field:{exc}") from exc
    if not _is_ascii_hex(plan_obj.get("plan_sha256"), 64) or not hmac.compare_digest(recomputed_plan_sha, str(plan_obj["plan_sha256"])):
        raise IngestHmacError("plan_sha256_integrity_mismatch")

    # Constant-time HMAC verification
    expected_mac = _compute_hmac_hex(hmac_key, payload)
    if not hmac.compare_digest(expected_mac, mac_hex):
        raise IngestHmacError("hmac_mismatch")

    # Raw-byte digest binding
    raw_sha = hashlib.sha256(result_raw_bytes).hexdigest()
    if not hmac.compare_digest(raw_sha, str(payload["result_body_sha256"])):
        raise IngestHmacError("result_body_sha256_mismatch")

    # Exact binding across CLI, plan_obj, and HMAC payload for ALL core fields
    if not (expected_egress_profile == str(plan_obj["egress_profile"]) == str(payload["egress_profile"])):
        raise IngestHmacError("egress_profile_mismatch")
    if not (expected_run_id == str(plan_obj["run_id"]) == str(payload["run_id"])):
        raise IngestHmacError("run_id_mismatch")
    if str(payload["plan_nonce"]) != str(plan_obj["plan_nonce"]):
        raise IngestHmacError("plan_nonce_mismatch")
    if not hmac.compare_digest(str(payload["plan_sha256"]), recomputed_plan_sha):
        raise IngestHmacError("plan_sha256_mismatch")
    if str(payload["tool_name"]) != str(plan_obj["tool_name"]):
        raise IngestHmacError("tool_name_mismatch")
    if not hmac.compare_digest(str(payload["tool_args_sha256"]), str(plan_obj["tool_args_sha256"])):
        raise IngestHmacError("tool_args_sha256_mismatch")
    if int(payload["expires_epoch_ms"]) != int(plan_obj["expires_epoch_ms"]):
        raise IngestHmacError("expires_epoch_ms_mismatch")

    # Mandatory security assertions on relayed result
    if payload["egress_check_passed"] is not True:
        raise IngestHmacError("egress_check_not_passed")
    if str(payload["robots_status"]) != "ALLOWED":
        raise IngestHmacError("robots_not_allowed")

    now_dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    fetched_dt, _ = parse_timestamp_utc(str(payload["fetched_at_utc"]))
    if fetched_dt is None:
        raise IngestHmacError("invalid_fetched_at_utc")
    age_s = (now_dt - fetched_dt).total_seconds()
    if age_s < -30 or age_s > MAX_RESULT_AGE_SECONDS:
        raise IngestHmacError("stale_or_future_fetched_at")

    # Atomic single-use nonce transition binding ALL core columns in WHERE clause
    now_ms = int(now_dt.timestamp() * 1000)
    state_conn.execute("BEGIN IMMEDIATE")
    try:
        cur = state_conn.execute(
            "UPDATE issued_plans SET state='CONSUMED', consumed_at_utc=? "
            "WHERE plan_nonce=? AND plan_sha256=? AND run_id=? AND egress_profile=? "
            "AND tool_name=? AND tool_args_sha256=? AND expires_epoch_ms=? "
            "AND state='ISSUED' AND expires_epoch_ms>=?",
            (
                format_utc_iso(now_dt),
                str(payload["plan_nonce"]),
                recomputed_plan_sha,
                expected_run_id,
                expected_egress_profile,
                str(payload["tool_name"]),
                str(payload["tool_args_sha256"]),
                int(payload["expires_epoch_ms"]),
                now_ms,
            ),
        )
        if cur.rowcount != 1:
            state_conn.execute("ROLLBACK")
            raise IngestHmacError("plan_nonce_invalid_expired_or_replayed")
        state_conn.execute("COMMIT")
    except Exception:
        if state_conn.in_transaction:
            try:
                state_conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise

    return {**{k: payload[k] for k in REQUIRED_HMAC_FIELDS}, "relayed_via_ingest": True}
