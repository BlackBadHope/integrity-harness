"""Stage 2 Ed25519 GO receipt issuer & fail-closed verifier (spec v4.3 §2, C.3)."""

from __future__ import annotations

import base64
import datetime
import hashlib
import os
from pathlib import Path
import re
import sqlite3
from typing import Any
import urllib.parse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from constants import CONFIG_DIR, EGRESS_PROFILES, GATED_SCOPES
from parsers import format_utc_iso
from strict_json import StrictJsonError, canonical_json_bytes, loads_strict
from win_paths import PathSecurityError, assert_no_reparse_ancestors, get_known_local_appdata, open_verified_read_bytes

GO_SCHEMA = "live_evidence.go_receipt.v1"
DOMAIN_TAG = b"LIVE_EVIDENCE_GO_V1\x00"
MAX_TTL_SECONDS = 3600
MAX_SKEW_SECONDS = 30
REVOKED_KEY_IDS_PATH = CONFIG_DIR / "revoked_key_ids.json"
ISSUER_PUBKEY_PATH = CONFIG_DIR / "issuer_pubkey.pem"
KILL_SWITCH_ENV = "LEV_KILL_SWITCH_PATH"
_STRICT_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


class GoReceiptError(PermissionError):
    """Raised fail-closed on any invalid, expired, revoked, mismatched, or replayed GO receipt."""


def _parse_strict_utc_iso(raw: Any) -> datetime.datetime | None:
    if not isinstance(raw, str) or _STRICT_UTC_ISO_RE.fullmatch(raw) is None:
        return None
    try:
        return datetime.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def canonical_url_sha256(url: str) -> str:
    raw = url.strip()
    if not raw or any(ord(ch) < 0x20 for ch in raw):
        raise GoReceiptError("invalid_target_url")
    p = urllib.parse.urlsplit(raw)
    scheme = p.scheme.lower()
    if scheme != "https":
        raise GoReceiptError("target_url_must_be_https")
    if p.username is not None or p.password is not None or "@" in p.netloc or "#" in raw or p.fragment:
        raise GoReceiptError("target_url_userinfo_or_fragment_forbidden")
    try:
        port = p.port
    except ValueError as exc:
        raise GoReceiptError("target_url_bad_port") from exc
    if port not in (None, 443):
        raise GoReceiptError("target_url_port_443_only")
    raw_host = (p.hostname or "").lower().rstrip(".")
    if not raw_host:
        raise GoReceiptError("target_url_missing_host")
    try:
        host = raw_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise GoReceiptError("target_url_bad_host") from exc
    path = p.path or "/"
    norm = f"https://{host}{path}" + (f"?{p.query}" if p.query else "")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def canonical_target_sha256(target_kind: str, raw_target: str) -> str:
    if target_kind in ("tweet_url", "url"):
        return canonical_url_sha256(raw_target)
    return hashlib.sha256(f"{target_kind}:{raw_target.strip()}".encode("utf-8")).hexdigest()


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def compute_key_id(pub_pem: bytes) -> str:
    """Compute stable key_id from canonical DER SubjectPublicKeyInfo (immune to CRLF/LF)."""
    pub = serialization.load_pem_public_key(pub_pem)
    der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()[:16]


def sign_go_receipt(
    *,
    private_key_pem: bytes,
    go_receipt_id: str,
    scope: str,
    egress_profile: str,
    run_id: str,
    target_kind: str,
    target_url_sha256: str,
    allowed_hosts_sha256: str | None = None,
    locale_pack_sha256: str | None = None,
    x_max_posts: int = 0,
    x_max_profiles: int = 0,
    ttl_seconds: int = 300,
    issued_at_utc: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Issue a signed Ed25519 GO receipt (call only from owner-controlled issuer outside agent shell)."""
    if scope not in GATED_SCOPES:
        raise GoReceiptError(f"invalid_scope:{scope}")
    if egress_profile not in EGRESS_PROFILES:
        raise GoReceiptError(f"invalid_egress_profile:{egress_profile}")
    if not (1 <= ttl_seconds <= MAX_TTL_SECONDS):
        raise GoReceiptError(f"ttl_out_of_bounds:{ttl_seconds}")
    if not (1 <= len(go_receipt_id) <= 64):
        raise GoReceiptError("invalid_go_receipt_id")

    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise GoReceiptError("not_ed25519_private_key")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    now_dt = issued_at_utc or datetime.datetime.now(datetime.timezone.utc)
    exp_dt = now_dt + datetime.timedelta(seconds=ttl_seconds)

    body: dict[str, Any] = {
        "schema": GO_SCHEMA,
        "alg": "Ed25519",
        "key_id": compute_key_id(pub_pem),
        "go_receipt_id": go_receipt_id,
        "scope": scope,
        "egress_profile": egress_profile,
        "allowed_hosts_sha256": allowed_hosts_sha256,
        "locale_pack_sha256": locale_pack_sha256,
        "x_max_posts": int(x_max_posts),
        "x_max_profiles": int(x_max_profiles),
        "run_id": run_id,
        "target_kind": target_kind,
        "target_url_sha256": target_url_sha256,
        "issued_at_utc": format_utc_iso(now_dt),
        "expires_at_utc": format_utc_iso(exp_dt),
    }
    msg = DOMAIN_TAG + canonical_json_bytes(body)
    sig = priv.sign(msg)
    return {
        "payload": body,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def _default_kill_switch_paths() -> tuple[Path, ...]:
    base = get_known_local_appdata() / "live-evidence-verifier"
    return (base / "KILL_SWITCH", base / "REVOKE_ALL")


def _check_kill_switches(kill_switch_files: tuple[Path, ...]) -> None:
    all_paths = _default_kill_switch_paths() + tuple(kill_switch_files)
    for ks in all_paths:
        try:
            if os.path.lexists(ks):
                raise GoReceiptError(f"kill_switch_active:{ks.name}")
        except OSError as exc:
            raise GoReceiptError(f"kill_switch_stat_failed:{ks.name}:{exc}") from exc


def _load_revoked_key_ids(revoked_path: Path) -> frozenset[str]:
    if not revoked_path.exists():
        # Fail-closed when verifying GO receipts if revoked_key_ids.json is missing
        raise GoReceiptError("revoked_key_ids_missing")
    try:
        raw = open_verified_read_bytes(revoked_path, allowed_roots=(revoked_path.parent,), max_bytes=128 * 1024)
        data = loads_strict(raw, max_bytes=128 * 1024)
    except (PathSecurityError, StrictJsonError, OSError) as exc:
        raise GoReceiptError(f"revoked_key_ids_invalid:{exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("revoked_key_ids"), list):
        raise GoReceiptError("revoked_key_ids_bad_schema")
    out: set[str] = set()
    for item in data["revoked_key_ids"]:
        if not isinstance(item, str) or len(item) != 16 or not item.isascii() or not all(ch in "0123456789abcdef" for ch in item):
            raise GoReceiptError("revoked_key_ids_bad_entry")
        out.add(item)
    return frozenset(out)


def verify_and_consume_go_receipt(
    *,
    receipt_obj: dict[str, Any],
    expected_scope: str,
    expected_egress_profile: str,
    expected_run_id: str,
    expected_target_url_sha256: str,
    expected_target_kind: str | None = None,
    pubkey_pem_path: Path = ISSUER_PUBKEY_PATH,
    revoked_path: Path = REVOKED_KEY_IDS_PATH,
    kill_switch_files: tuple[Path, ...] = (),
    state_conn: sqlite3.Connection | None = None,
    now_utc: datetime.datetime | None = None,
    expected_allowed_hosts_sha256: str | None = None,
    expected_locale_pack_sha256: str | None = None,
    requested_x_posts: int = 0,
    requested_x_profiles: int = 0,
    consume: bool = True,
) -> dict[str, Any]:
    """Fail-closed Ed25519 GO verification + optional atomic replay prevention in state.sqlite3."""
    _check_kill_switches(kill_switch_files)
    if not isinstance(receipt_obj, dict):
        raise GoReceiptError("receipt_not_object")
    body = receipt_obj.get("payload")
    sig_b64 = receipt_obj.get("signature_b64")
    if not isinstance(body, dict) or not isinstance(sig_b64, str):
        raise GoReceiptError("receipt_missing_payload_or_sig")

    if body.get("schema") != GO_SCHEMA or body.get("alg") != "Ed25519":
        raise GoReceiptError("bad_schema_or_alg")
    go_id = str(body.get("go_receipt_id", ""))
    if not (1 <= len(go_id) <= 64):
        raise GoReceiptError("bad_go_receipt_id")

    if not pubkey_pem_path.exists():
        raise GoReceiptError("issuer_pubkey_missing")
    try:
        assert_no_reparse_ancestors(pubkey_pem_path, allow_missing_leaf=False, check_single_link=True)
        pub_pem = open_verified_read_bytes(pubkey_pem_path, allowed_roots=(pubkey_pem_path.parent,), max_bytes=16 * 1024)
        pub = serialization.load_pem_public_key(pub_pem)
    except (PathSecurityError, ValueError, OSError) as exc:
        raise GoReceiptError(f"issuer_pubkey_invalid:{exc}") from exc
    if not isinstance(pub, Ed25519PublicKey):
        raise GoReceiptError("issuer_pubkey_not_ed25519")

    expected_kid = compute_key_id(pub_pem)
    kid = str(body.get("key_id", ""))
    if kid != expected_kid:
        raise GoReceiptError("key_id_mismatch")
    revoked = _load_revoked_key_ids(revoked_path)
    if kid in revoked:
        raise GoReceiptError("key_id_revoked")

    try:
        sig = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        pub.verify(sig, DOMAIN_TAG + canonical_json_bytes(body))
    except (InvalidSignature, ValueError) as exc:
        raise GoReceiptError("invalid_ed25519_signature") from exc

    # Semantic field binding (fail closed when receipt binds hosts/locale/kind or limits!)
    if body.get("scope") != expected_scope:
        raise GoReceiptError("scope_mismatch")
    if body.get("egress_profile") != expected_egress_profile:
        raise GoReceiptError("egress_profile_mismatch")
    if body.get("run_id") != expected_run_id:
        raise GoReceiptError("run_id_mismatch")
    if expected_target_kind is not None and body.get("target_kind") != expected_target_kind:
        raise GoReceiptError("target_kind_mismatch")
    if body.get("target_url_sha256") != expected_target_url_sha256:
        raise GoReceiptError("target_url_sha256_mismatch")
    signed_hosts = body.get("allowed_hosts_sha256")
    if signed_hosts is not None and signed_hosts != expected_allowed_hosts_sha256:
        raise GoReceiptError("allowed_hosts_sha256_mismatch")
    if expected_allowed_hosts_sha256 is not None and signed_hosts != expected_allowed_hosts_sha256:
        raise GoReceiptError("allowed_hosts_sha256_mismatch")
    signed_lp = body.get("locale_pack_sha256")
    if signed_lp is not None and signed_lp != expected_locale_pack_sha256:
        raise GoReceiptError("locale_pack_sha256_mismatch")
    if expected_locale_pack_sha256 is not None and signed_lp != expected_locale_pack_sha256:
        raise GoReceiptError("locale_pack_sha256_mismatch")
    max_posts = body.get("x_max_posts")
    max_profiles = body.get("x_max_profiles")
    if isinstance(max_posts, bool) or not isinstance(max_posts, int) or isinstance(max_profiles, bool) or not isinstance(max_profiles, int):
        raise GoReceiptError("invalid_x_limits")
    if requested_x_posts < 0 or requested_x_profiles < 0:
        raise GoReceiptError("negative_x_request")
    if requested_x_posts > max_posts:
        raise GoReceiptError("x_max_posts_exceeded")
    if requested_x_profiles > max_profiles:
        raise GoReceiptError("x_max_profiles_exceeded")

    # Strict UTC ISO TTL & clock skew verification (reject now >= exp)
    now_dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    iat_dt = _parse_strict_utc_iso(body.get("issued_at_utc"))
    exp_dt = _parse_strict_utc_iso(body.get("expires_at_utc"))
    if iat_dt is None or exp_dt is None:
        raise GoReceiptError("invalid_timestamps")
    if (exp_dt - iat_dt).total_seconds() > MAX_TTL_SECONDS or exp_dt <= iat_dt:
        raise GoReceiptError("ttl_violation")
    if (iat_dt - now_dt).total_seconds() > MAX_SKEW_SECONDS:
        raise GoReceiptError("receipt_from_future")
    if now_dt >= exp_dt:
        raise GoReceiptError("receipt_expired")

    if consume:
        if state_conn is None:
            raise GoReceiptError("state_db_required_for_consume")
        state_conn.execute("BEGIN IMMEDIATE")
        try:
            state_conn.execute(
                "INSERT INTO used_go_receipts(go_receipt_id, run_id, scope, consumed_at_utc) VALUES(?,?,?,?)",
                (go_id, expected_run_id, expected_scope, format_utc_iso(now_dt)),
            )
            state_conn.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            state_conn.execute("ROLLBACK")
            raise GoReceiptError("go_receipt_replayed") from exc
        except Exception:
            if state_conn.in_transaction:
                try:
                    state_conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise

    return body
