"""Domain-separated Ed25519 pin guard, high-water witness, crash-resumable rollback & policy verifier.

Implements Pillar 3 of architecture_v12.md.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import pathlib
import re
import sys
import tempfile
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .posix_sandbox import (
    DEFAULT_UID_MAX,
    DEFAULT_UID_MIN,
    ExclusiveFileLock,
    REQUIRED_SANDBOX_FLAGS,
)

DOMAIN_OWNER_ANCHOR = b"op2-owner-anchor-v1\x00"
DOMAIN_ROLLBACK = b"op2-rollback-v1\x00"

PUBKEY_MAP_SCHEMA = "op2.pubkey_map.v1"
PINS_SCHEMA = "op2.release_pins.v1"
ANCHOR_SCHEMA = "op2.owner_anchor_pin.v1"
ROLLBACK_SCHEMA = "op2.rollback_record.v1"
INTENT_SCHEMA = "op2.pin_rotation_intent.v1"
WITNESS_SCHEMA = "op2.high_water_witness.v1"

POSIX_POLICY_KEYS = frozenset({
    "active_manifest_sha256",
    "manifest_sha256",
    "base_manifest_sha256",
    "prod_py_mm",
    "prod_crypto_ver",
    "prod_openssl_ver",
    "prod_tz",
    "prod_lc_all",
    "sandbox_uid_range",
})

SHARED_SSOT_ANCHOR_FIELDS = (
    "active_manifest_sha256",
    "base_manifest_sha256",
    "sandbox_uid_range",
    "prod_py_mm",
    "prod_crypto_ver",
    "prod_openssl_ver",
    "prod_tz",
    "prod_lc_all",
    "target_os",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class PinGuardError(RuntimeError):
    """Fail-closed error carrying a canonical machine-readable reason code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}:{detail}" if detail else code)


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_canonical(obj: Any) -> str:
    return _sha256_bytes(_canonical_bytes(obj))


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val))


def _fsync_atomic_write_json(path: pathlib.Path, obj: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return _sha256_bytes(raw)


def _decode_ed25519_pubkey(raw_val: str) -> Ed25519PublicKey:
    s = str(raw_val or "").strip()
    try:
        if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
            b = bytes.fromhex(s)
        else:
            b = base64.b64decode(s, validate=True)
        if len(b) != 32:
            raise ValueError(f"bad_len:{len(b)}")
        return Ed25519PublicKey.from_public_bytes(b)
    except Exception as exc:
        raise PinGuardError("invalid_pubkey_encoding", str(exc))


def _decode_sig(raw_sig: str) -> bytes:
    s = str(raw_sig or "").strip()
    try:
        if len(s) == 128 and all(c in "0123456789abcdefABCDEF" for c in s):
            b = bytes.fromhex(s)
        else:
            b = base64.b64decode(s, validate=True)
        if len(b) != 64:
            raise ValueError(f"bad_sig_len:{len(b)}")
        return b
    except Exception as exc:
        raise PinGuardError("invalid_signature_encoding", str(exc))


def load_pubkey_map(path: pathlib.Path, *, expected_sha256: str | None = None) -> dict[str, dict[str, Any]]:
    """Load verifier-owned read-only Ed25519 pubkey map with optional SHA-256 code-pin check."""
    p = pathlib.Path(path)
    if not p.is_file():
        raise PinGuardError("pubkey_map_missing", str(p))
    raw = p.read_bytes()
    actual_sha = _sha256_bytes(raw)
    if expected_sha256 is not None:
        if not _is_hex64(expected_sha256):
            raise PinGuardError("invalid_expected_pubkey_map_sha256", repr(expected_sha256))
        if not hmac.compare_digest(actual_sha, expected_sha256):
            raise PinGuardError("pubkey_map_sha256_mismatch", f"{actual_sha}!={expected_sha256}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise PinGuardError("pubkey_map_invalid_json", str(exc))
    if not isinstance(data, dict) or data.get("schema") != PUBKEY_MAP_SCHEMA:
        raise PinGuardError("pubkey_map_bad_schema", repr(data.get("schema") if isinstance(data, dict) else None))
    keys = data.get("keys")
    if not isinstance(keys, dict) or not keys:
        raise PinGuardError("pubkey_map_empty")
    out: dict[str, dict[str, Any]] = {}
    for kid, entry in keys.items():
        if not isinstance(kid, str) or not kid.strip() or not isinstance(entry, dict):
            raise PinGuardError("pubkey_map_bad_entry", repr(kid))
        status = entry.get("status")
        if status not in ("active", "revoked"):
            raise PinGuardError("pubkey_map_bad_status", f"{kid}:{status!r}")
        pub = _decode_ed25519_pubkey(entry.get("pubkey_ed25519", ""))
        out[kid] = {"pubkey": pub, "status": status}
    return out


def sign_domain_object(private_key: Ed25519PrivateKey, key_id: str, domain: bytes, body: dict[str, Any]) -> dict[str, Any]:
    """Attach domain-separated Ed25519 signature over canonical JSON body."""
    signed_body = {k: v for k, v in body.items() if k not in ("key_id", "signature_hex")}
    signed_body["key_id"] = key_id
    sig = private_key.sign(domain + _canonical_bytes(signed_body))
    signed_body["signature_hex"] = sig.hex()
    return signed_body


def verify_domain_signature(obj: dict[str, Any], pubkey_map: dict[str, dict[str, Any]], domain: bytes) -> str:
    """Verify active key_id and domain-separated Ed25519 signature. Returns key_id."""
    if not isinstance(obj, dict):
        raise PinGuardError("signed_object_not_dict")
    kid = obj.get("key_id")
    if not isinstance(kid, str) or not kid.strip():
        raise PinGuardError("missing_key_id")
    if kid not in pubkey_map:
        raise PinGuardError("unknown_key_id", kid)
    entry = pubkey_map[kid]
    if entry["status"] != "active":
        raise PinGuardError("revoked_key_id", kid)
    sig_hex = obj.get("signature_hex")
    if not isinstance(sig_hex, str) or not sig_hex.strip():
        raise PinGuardError("missing_signature")
    sig = _decode_sig(sig_hex)
    unsigned_view = {k: v for k, v in obj.items() if k != "signature_hex"}
    msg = domain + _canonical_bytes(unsigned_view)
    try:
        entry["pubkey"].verify(sig, msg)
    except InvalidSignature:
        raise PinGuardError("invalid_ed25519_signature", f"{kid}")
    return kid


def read_pins_file(pins_path: pathlib.Path) -> tuple[dict[str, Any], str]:
    p = pathlib.Path(pins_path)
    if not p.is_file():
        raise PinGuardError("pins_file_missing", str(p))
    raw = p.read_bytes()
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise PinGuardError("pins_file_invalid_json", str(exc))
    if not isinstance(data, dict):
        raise PinGuardError("pins_file_not_dict")
    if "active_manifest_sha256" in data and "manifest_sha256" in data:
        if data["active_manifest_sha256"] != data["manifest_sha256"]:
            raise PinGuardError(
                "manifest_pin_alias_conflict",
                f"{data['active_manifest_sha256']}!={data['manifest_sha256']}",
            )
    if not _is_strict_int(data.get("pin_version")) or data["pin_version"] < 1:
        raise PinGuardError("invalid_pin_version", repr(data.get("pin_version")))
    return data, _sha256_bytes(raw)


def write_pins_file(pins_path: pathlib.Path, pins: dict[str, Any]) -> str:
    if not _is_strict_int(pins.get("pin_version")) or pins["pin_version"] < 1:
        raise PinGuardError("invalid_pin_version", repr(pins.get("pin_version")))
    if "active_manifest_sha256" in pins and "manifest_sha256" in pins:
        if pins["active_manifest_sha256"] != pins["manifest_sha256"]:
            raise PinGuardError("manifest_pin_alias_conflict")
    return _fsync_atomic_write_json(pathlib.Path(pins_path), pins)


def read_high_water_witness(witness_path: pathlib.Path) -> int:
    """Read monotonic attested_floor_epoch from append-only witness JSONL (latest valid entry)."""
    p = pathlib.Path(witness_path)
    if not p.is_file():
        raise PinGuardError("witness_missing", str(p))
    floor: int | None = None
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except Exception as exc:
            raise PinGuardError("witness_corrupt_json", str(exc))
        if not isinstance(rec, dict) or rec.get("schema") != WITNESS_SCHEMA:
            raise PinGuardError("witness_bad_schema")
        ep = rec.get("attested_floor_epoch")
        if not _is_strict_int(ep) or ep < 0:
            raise PinGuardError("witness_bad_epoch", repr(ep))
        if floor is not None and ep < floor:
            raise PinGuardError("witness_non_monotonic", f"{ep}<{floor}")
        floor = ep
    if floor is None:
        raise PinGuardError("witness_empty")
    return floor


def append_high_water_witness(witness_path: pathlib.Path, new_epoch: int, reason: str = "rotation") -> int:
    """Append monotonic high-water epoch record with fsync."""
    if not _is_strict_int(new_epoch) or new_epoch < 0:
        raise PinGuardError("invalid_witness_epoch", repr(new_epoch))
    p = pathlib.Path(witness_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    current = read_high_water_witness(p) if p.is_file() and p.stat().st_size > 0 else -1
    if new_epoch < current:
        raise PinGuardError("pin_epoch_replay", f"witness_refuses_downgrade:{new_epoch}<{current}")
    if new_epoch == current:
        return current
    rec = {
        "schema": WITNESS_SCHEMA,
        "attested_floor_epoch": new_epoch,
        "reason": reason,
        "recorded_at": int(time.time()),
    }
    line = (json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    with open(p, "ab") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    return new_epoch


def _read_used_nonces(nonce_ledger_path: pathlib.Path) -> set[str]:
    p = pathlib.Path(nonce_ledger_path)
    if not p.is_file():
        return set()
    used: set[str] = set()
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        rec = json.loads(s)
        if isinstance(rec, dict) and isinstance(rec.get("nonce"), str):
            used.add(rec["nonce"])
    return used


def _append_nonce(nonce_ledger_path: pathlib.Path, nonce: str, record_sha256: str, target_epoch: int) -> None:
    p = pathlib.Path(nonce_ledger_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "nonce": nonce,
        "record_sha256": record_sha256,
        "target_epoch": target_epoch,
        "burned_at": int(time.time()),
    }
    line = (json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    with open(p, "ab") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def _validate_owner_anchor_fields(anchor: dict[str, Any]) -> None:
    if anchor.get("schema") != ANCHOR_SCHEMA:
        raise PinGuardError("owner_anchor_bad_schema", repr(anchor.get("schema")))
    for field in ("min_pin_version", "rollback_epoch"):
        if not _is_strict_int(anchor.get(field)) or anchor[field] < 0:
            raise PinGuardError(f"invalid_{field}", repr(anchor.get(field)))
    if anchor["min_pin_version"] < 1:
        raise PinGuardError("invalid_min_pin_version", repr(anchor["min_pin_version"]))
    if not _is_hex64(anchor.get("active_manifest_sha256")):
        raise PinGuardError("invalid_anchor_active_manifest_sha256")
    if "base_manifest_sha256" in anchor and not _is_hex64(anchor.get("base_manifest_sha256")):
        raise PinGuardError("invalid_anchor_base_manifest_sha256")


def _assert_ssot_matches_anchor(pins: dict[str, Any], anchor: dict[str, Any]) -> None:
    for field in SHARED_SSOT_ANCHOR_FIELDS:
        if field in pins or field in anchor:
            if pins.get(field) != anchor.get(field):
                raise PinGuardError("ssot_anchor_mismatch", f"{field}:{pins.get(field)!r}!={anchor.get(field)!r}")


def execute_rollback(
    *,
    pins_path: pathlib.Path,
    anchor_path: pathlib.Path,
    witness_path: pathlib.Path,
    nonce_ledger_path: pathlib.Path,
    intent_path: pathlib.Path,
    pubkey_map_path: pathlib.Path,
    rollback_record: dict[str, Any],
    new_owner_anchor_pin: dict[str, Any],
    new_pins: dict[str, Any],
    expected_pubkey_map_sha256: str | None = None,
    now_epoch_s: int | None = None,
    _inject_crash_after: str | None = None,
) -> dict[str, Any]:
    """Crash-resumable mutate-once rollback CLI implementation (strictly validates before mutating)."""
    now = int(time.time()) if now_epoch_s is None else now_epoch_s
    if not _is_strict_int(now):
        raise PinGuardError("invalid_now_epoch", repr(now))

    lock_path = pathlib.Path(nonce_ledger_path).with_suffix(".lock")
    with ExclusiveFileLock(lock_path):
        pubkey_map = load_pubkey_map(pubkey_map_path, expected_sha256=expected_pubkey_map_sha256)

        # Validate rollback record signature & schema strictly BEFORE mutating state
        if not isinstance(rollback_record, dict) or rollback_record.get("schema") != ROLLBACK_SCHEMA:
            raise PinGuardError("rollback_record_bad_schema")
        verify_domain_signature(rollback_record, pubkey_map, DOMAIN_ROLLBACK)

        for field in ("from_pin_version", "to_pin_version", "rollback_epoch", "issued_at", "expires_at"):
            if not _is_strict_int(rollback_record.get(field)):
                raise PinGuardError(f"rollback_invalid_{field}", repr(rollback_record.get(field)))
        nonce = rollback_record.get("nonce")
        if not isinstance(nonce, str) or len(nonce) < 12:
            raise PinGuardError("rollback_invalid_nonce")
        if not (rollback_record["issued_at"] <= now < rollback_record["expires_at"]):
            raise PinGuardError("rollback_record_expired_or_future")

        # Validate new_owner_anchor_pin signature & schema strictly BEFORE mutating state
        _validate_owner_anchor_fields(new_owner_anchor_pin)
        verify_domain_signature(new_owner_anchor_pin, pubkey_map, DOMAIN_OWNER_ANCHOR)

        # Validate new_pins match new_owner_anchor_pin
        if "active_manifest_sha256" in new_pins and "manifest_sha256" in new_pins:
            if new_pins["active_manifest_sha256"] != new_pins["manifest_sha256"]:
                raise PinGuardError("manifest_pin_alias_conflict")
        if not _is_strict_int(new_pins.get("pin_version")) or new_pins["pin_version"] != new_owner_anchor_pin["min_pin_version"]:
            raise PinGuardError("new_pins_version_mismatch")
        _assert_ssot_matches_anchor(new_pins, new_owner_anchor_pin)

        if new_owner_anchor_pin["min_pin_version"] != rollback_record["to_pin_version"]:
            raise PinGuardError("rollback_to_pin_version_mismatch")
        if new_owner_anchor_pin["active_manifest_sha256"] != rollback_record.get("to_active_manifest_sha256"):
            raise PinGuardError("rollback_to_manifest_mismatch")

        record_sha256 = _sha256_canonical(rollback_record)
        target_epoch = new_owner_anchor_pin["rollback_epoch"]

        intent_p = pathlib.Path(intent_path)
        resuming = False
        if intent_p.is_file():
            intent = json.loads(intent_p.read_text(encoding="utf-8"))
            if (
                not isinstance(intent, dict)
                or intent.get("schema") != INTENT_SCHEMA
                or intent.get("record_sha256") != record_sha256
                or intent.get("nonce") != nonce
                or intent.get("target_epoch") != target_epoch
            ):
                raise PinGuardError("pin_rotation_intent_conflict", "existing_intent_does_not_match_record")
            resuming = True
        else:
            current_pins, _ = read_pins_file(pins_path)
            cur_anchor = json.loads(pathlib.Path(anchor_path).read_text(encoding="utf-8"))
            _validate_owner_anchor_fields(cur_anchor)
            verify_domain_signature(cur_anchor, pubkey_map, DOMAIN_OWNER_ANCHOR)

            if rollback_record["from_pin_version"] != current_pins["pin_version"]:
                raise PinGuardError(
                    "rollback_from_pin_version_mismatch",
                    f"{rollback_record['from_pin_version']}!={current_pins['pin_version']}",
                )
            expected_epoch = cur_anchor["rollback_epoch"] + 1
            if rollback_record["rollback_epoch"] != expected_epoch:
                raise PinGuardError(
                    "rollback_epoch_not_incremented",
                    f"{rollback_record['rollback_epoch']}!={expected_epoch}",
                )
            if new_owner_anchor_pin["rollback_epoch"] != expected_epoch:
                raise PinGuardError(
                    "new_anchor_epoch_not_incremented",
                    f"{new_owner_anchor_pin['rollback_epoch']}!={expected_epoch}",
                )
            used_nonces = _read_used_nonces(nonce_ledger_path)
            if nonce in used_nonces:
                raise PinGuardError("rollback_nonce_replayed", nonce)

            # Atomically write intent + fsync, then append nonce + fsync
            _fsync_atomic_write_json(intent_p, {
                "schema": INTENT_SCHEMA,
                "record_sha256": record_sha256,
                "nonce": nonce,
                "target_epoch": target_epoch,
                "started_at": now,
            })
            _append_nonce(nonce_ledger_path, nonce, record_sha256, target_epoch)
            if _inject_crash_after == "nonce_burn":
                raise RuntimeError("injected_crash_after_nonce_burn")

        # Swap op2_release_pins.json & new_owner_anchor_pin atomically
        pins_sha = write_pins_file(pins_path, new_pins)
        anchor_sha = _fsync_atomic_write_json(pathlib.Path(anchor_path), new_owner_anchor_pin)
        if _inject_crash_after == "files_swapped":
            raise RuntimeError("injected_crash_after_files_swapped")

        # Advance external high-water witness to target_epoch
        witness_epoch = append_high_water_witness(witness_path, target_epoch, reason="authorized_rollback")

        # Verify both files AND witness agree on target_epoch before clearing intent
        chk_pins, _ = read_pins_file(pins_path)
        chk_anchor = json.loads(pathlib.Path(anchor_path).read_text(encoding="utf-8"))
        if (
            chk_pins["pin_version"] == new_owner_anchor_pin["min_pin_version"]
            and chk_anchor["rollback_epoch"] == target_epoch
            and witness_epoch == target_epoch
        ):
            intent_p.unlink(missing_ok=True)
        else:
            raise PinGuardError("pin_rotation_incomplete", "post_swap_epoch_disagreement")

        return {
            "ok": True,
            "resumed": resuming,
            "pin_version": chk_pins["pin_version"],
            "rollback_epoch": target_epoch,
            "attested_floor_epoch": witness_epoch,
            "pin_file_sha256": pins_sha,
            "owner_anchor_sha256": anchor_sha,
            "record_sha256": record_sha256,
        }


def verify_op2_policy_and_pins(
    cert: dict[str, Any],
    *,
    pins_path: pathlib.Path | None = None,
    anchor_path: pathlib.Path | None = None,
    witness_path: pathlib.Path | None = None,
    intent_path: pathlib.Path | None = None,
    pubkey_map_path: pathlib.Path | None = None,
    expected_pubkey_map_sha256: str | None = None,
) -> dict[str, Any]:
    """Read-only two-state policy & pin verifier (never mutates nonces or witness)."""
    errors: list[dict[str, str]] = []

    def _err(code: str, detail: str = "") -> None:
        errors.append({"code": code, "detail": detail})

    if not isinstance(cert, dict):
        return {"ok": False, "errors": [{"code": "invalid_sandbox_policy_pin", "detail": "cert_not_dict"}], "error_codes": ["invalid_sandbox_policy_pin"]}

    verdict = str(cert.get("verdict") or "").upper()
    target_os = cert.get("target_os")
    raw_flag = cert.get("require_posix_cold_start_sandbox")
    has_posix_keys = sorted(k for k in POSIX_POLICY_KEYS if k in cert)
    has_alias_conflict = False
    if "active_manifest_sha256" in cert and "manifest_sha256" in cert:
        if cert.get("active_manifest_sha256") != cert.get("manifest_sha256"):
            has_alias_conflict = True
            _err("manifest_pin_alias_conflict", f"{cert.get('active_manifest_sha256')!r}!={cert.get('manifest_sha256')!r}")

    # Strict two-state policy allowlist
    if target_os == "windows":
        if type(raw_flag) is not bool or raw_flag is not False:
            _err("invalid_sandbox_policy_pin", f"windows_requires_bool_false:{raw_flag!r}")
        if has_posix_keys:
            _err("invalid_sandbox_policy_pin", f"windows_forbids_posix_pin_keys:{','.join(has_posix_keys)}")
        return {
            "ok": len(errors) == 0,
            "policy_state": "legacy_windows",
            "errors": errors,
            "error_codes": sorted({e["code"] for e in errors}),
        }

    if target_os != "posix":
        _err("invalid_sandbox_policy_pin", f"invalid_or_missing_target_os:{target_os!r}")
        return {"ok": False, "policy_state": "invalid", "errors": errors, "error_codes": sorted({e["code"] for e in errors})}

    if type(raw_flag) is not bool or raw_flag is not True:
        _err("invalid_sandbox_policy_pin", f"posix_requires_bool_true:{raw_flag!r}")

    # Check POSIX cold-start runtime invariants on SATURATED_PASS (or whenever cold_start_runtime present)
    rt = cert.get("cold_start_runtime")
    if verdict == "SATURATED_PASS" or rt is not None:
        if not isinstance(rt, dict):
            _err("invalid_cold_start_runtime", "missing_cold_start_runtime")
        else:
            uid = rt.get("uid")
            gid = rt.get("gid")
            uid_range = cert.get("sandbox_uid_range") or [DEFAULT_UID_MIN, DEFAULT_UID_MAX]
            uid_min = uid_range[0] if isinstance(uid_range, list) and len(uid_range) == 2 and _is_strict_int(uid_range[0]) else DEFAULT_UID_MIN
            uid_max = uid_range[1] if isinstance(uid_range, list) and len(uid_range) == 2 and _is_strict_int(uid_range[1]) else DEFAULT_UID_MAX
            if not (_is_strict_int(uid) and _is_strict_int(gid) and uid == gid and uid_min <= uid <= uid_max):
                _err("invalid_sandbox_uid_gid", f"uid={uid!r},gid={gid!r},range=[{uid_min},{uid_max}]")
            for fk in REQUIRED_SANDBOX_FLAGS:
                if rt.get(fk) is not True:
                    _err("sandbox_flag_not_true", f"{fk}={rt.get(fk)!r}")
            if rt.get("truncated") is not False:
                _err("cold_start_truncated", repr(rt.get("truncated")))
            if rt.get("fallback_error") not in (None, ""):
                _err("cold_start_fallback_error", repr(rt.get("fallback_error")))
            if not _is_hex64(rt.get("stage_tree_sha256")):
                _err("invalid_stage_tree_sha256", repr(rt.get("stage_tree_sha256")))

    # Optional external SSOT + Ed25519 anchor + high-water witness + intent verification
    if intent_path is not None and pathlib.Path(intent_path).is_file():
        _err("pin_rotation_incomplete", str(intent_path))

    # Inline numeric strict int checks if present on cert
    for nf in ("pin_version", "min_pin_version", "rollback_epoch", "attested_floor_epoch"):
        if nf in cert and cert[nf] is not None and not _is_strict_int(cert[nf]):
            _err(f"invalid_{nf}", f"non_int_or_bool:{cert[nf]!r}")

    if (
        "pin_version" in cert and "min_pin_version" in cert
        and _is_strict_int(cert["pin_version"]) and _is_strict_int(cert["min_pin_version"])
    ):
        if cert["pin_version"] < cert["min_pin_version"]:
            _err("pin_version_below_min", f"{cert['pin_version']}<{cert['min_pin_version']}")
        elif cert["pin_version"] != cert["min_pin_version"]:
            _err("pin_rotation_incomplete", f"pin_version={cert['pin_version']}!=min_pin_version={cert['min_pin_version']}")

    if (
        "rollback_epoch" in cert and "attested_floor_epoch" in cert
        and _is_strict_int(cert["rollback_epoch"]) and _is_strict_int(cert["attested_floor_epoch"])
        and cert["rollback_epoch"] < cert["attested_floor_epoch"]
    ):
        _err("pin_epoch_replay", f"{cert['rollback_epoch']}<{cert['attested_floor_epoch']}")

    loaded_pins: dict[str, Any] | None = None
    if pins_path is not None:
        try:
            loaded_pins, _ = read_pins_file(pins_path)
            if not has_alias_conflict:
                for field in SHARED_SSOT_ANCHOR_FIELDS:
                    if field in cert and field in loaded_pins and cert[field] != loaded_pins[field]:
                        _err("ssot_cert_mismatch", f"{field}:{cert[field]!r}!={loaded_pins[field]!r}")
        except PinGuardError as exc:
            _err(exc.code, exc.detail)

    loaded_anchor: dict[str, Any] | None = None
    if anchor_path is not None:
        try:
            loaded_anchor = json.loads(pathlib.Path(anchor_path).read_text(encoding="utf-8"))
            _validate_owner_anchor_fields(loaded_anchor)
            if pubkey_map_path is not None:
                pm = load_pubkey_map(pubkey_map_path, expected_sha256=expected_pubkey_map_sha256)
                verify_domain_signature(loaded_anchor, pm, DOMAIN_OWNER_ANCHOR)
        except PinGuardError as exc:
            _err(exc.code, exc.detail)
        except Exception as exc:
            _err("owner_anchor_invalid", str(exc))

    if loaded_pins is not None and loaded_anchor is not None:
        if loaded_pins["pin_version"] != loaded_anchor["min_pin_version"]:
            _err("pin_rotation_incomplete", f"ssot={loaded_pins['pin_version']}!=anchor={loaded_anchor['min_pin_version']}")
        try:
            _assert_ssot_matches_anchor(loaded_pins, loaded_anchor)
        except PinGuardError as exc:
            _err(exc.code, exc.detail)

    if witness_path is not None:
        try:
            floor = read_high_water_witness(witness_path)
            ep_check = loaded_anchor["rollback_epoch"] if loaded_anchor is not None else cert.get("rollback_epoch")
            if _is_strict_int(ep_check) and ep_check < floor:
                _err("pin_epoch_replay", f"{ep_check}<{floor}")
        except PinGuardError as exc:
            _err(exc.code, exc.detail)

    return {
        "ok": len(errors) == 0,
        "policy_state": "posix",
        "errors": errors,
        "error_codes": sorted({e["code"] for e in errors}),
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="op2_pin_guard", description="Operator 2.0 Ed25519 Pin & Rollback Guard")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rb = sub.add_parser("rollback", help="Crash-resumable mutate-once rollback")
    p_rb.add_argument("--pins", required=True)
    p_rb.add_argument("--anchor", required=True)
    p_rb.add_argument("--witness", required=True)
    p_rb.add_argument("--nonce-ledger", required=True)
    p_rb.add_argument("--intent", required=True)
    p_rb.add_argument("--pubkey-map", required=True)
    p_rb.add_argument("--expected-pubkey-map-sha256", default=None)
    p_rb.add_argument("--rollback-record", required=True)
    p_rb.add_argument("--new-anchor", required=True)
    p_rb.add_argument("--new-pins", required=True)

    args = parser.parse_args(argv)
    try:
        res = execute_rollback(
            pins_path=pathlib.Path(args.pins),
            anchor_path=pathlib.Path(args.anchor),
            witness_path=pathlib.Path(args.witness),
            nonce_ledger_path=pathlib.Path(args.nonce_ledger),
            intent_path=pathlib.Path(args.intent),
            pubkey_map_path=pathlib.Path(args.pubkey_map),
            expected_pubkey_map_sha256=args.expected_pubkey_map_sha256,
            rollback_record=json.loads(pathlib.Path(args.rollback_record).read_text(encoding="utf-8")),
            new_owner_anchor_pin=json.loads(pathlib.Path(args.new_anchor).read_text(encoding="utf-8")),
            new_pins=json.loads(pathlib.Path(args.new_pins).read_text(encoding="utf-8")),
        )
    except PinGuardError as exc:
        print(json.dumps({"ok": False, "error_code": exc.code, "detail": exc.detail}, ensure_ascii=True))
        return 1
    print(json.dumps(res, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
