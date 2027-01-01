#!/usr/bin/env python3
"""Fix #5 (Compact-v3.2 R2): Safe Hook-Routed Delegated Swarm P0 Write Lease.

Protocol: integrity-swarm/delegated-append-lease/v1

Security architecture:
  1. Lease minting is STRICTLY coordinator-only via MCP tool `integrity_swarm_mint_lease`,
     authenticated through IDE-Host PreToolUse (`stage_route`/`consume_route`), bound to
     the coordinator's live verified turn (`generation`, `admission_id`, `registration_id`,
     `broker_instance_id`), verified against `.system_generated/swarm/members.json` when present,
     and verified against `go_ref` (canonical event `#<id>` verified in Integrity canon OR exact
     current turn `owner-turn:<admission_id>`). ZERO loopback mint surface exists.
  2. Signing secret is an ephemeral 32-byte RAM-only key held exclusively inside the running
     ConversationBroker process; never persisted to disk.
  3. Authoritative `max_appends` budget accounting lives in broker RAM (`_ram_usage` under lock),
     so deleting/editing disk audit files can NEVER reset lease budget (P2-A).
  4. Queued pending records under `<root>/swarm-pending-appends/<parent_cid>/` carry the full
     signed `lease` AND a broker-signed HMAC-SHA256 envelope over the entire record body (P1-A).
     Drain cryptographically verifies the envelope & embedded lease against the live broker's
     RAM secret and `broker_instance_id`, moving any forged/unverified/stale files to `rejected/`
     without ever forwarding them upstream!
  5. Upstream errors and post-commit errors strictly preserve ISS-109 parity (setting
     `append_outcome`, `append_failed_reason`, `append_failed_uid`, plus a fail-closed fault
     marker if `save_parent_state` itself fails).
  6. Path helpers reject symlinks, NTFS junctions (`os.path.isjunction`), and root escapes (P3-3).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

PROTOCOL = "integrity-swarm/delegated-append-lease/v1"
PENDING_PROTOCOL = "integrity-swarm/pending-append/v1"
MIN_LEASE_TTL_S = 30
MAX_LEASE_TTL_S = 1800
DEFAULT_LEASE_TTL_S = 900
MAX_PENDING_DRAIN_GRACE_S = 1800
MAX_LEASE_APPENDS = 8
DEFAULT_LEASE_APPENDS = 4
MAX_SUMMARY_CHARS = 2000
MAX_PENDING_FILE_BYTES = 256 * 1024
MAX_RAM_USAGE_ENTRIES = 1024
ALLOWED_KINDS = frozenset({"thought", "task", "concept"})
REQUIRED_P0_DETAIL_FIELDS = ("before", "after", "rollback", "post_check", "who", "when_utc", "go_ref")
EVENT_UID_RE = re.compile(r"^client:[A-Za-z0-9][A-Za-z0-9._:-]{7,154}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
WORKER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")
GO_REF_CANON_RE = re.compile(r"^(?:#|event:|canon:#)(\d{1,9})$")
GO_REF_OWNER_TURN_RE = re.compile(r"^owner-turn:(sha256:[0-9a-f]{64})$")
HMAC_SIG_RE = re.compile(r"^hmac-sha256:[0-9a-f]{64}$")
UTC_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\b\d{8,11}:[A-Za-z0-9_-]{30,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(
        r"(?i)(?:password|passwd|pwd|passphrase|secret|aws_secret_access_key|bearer|cookie|"
        r"api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|"
        r"signing[_-]?key|private[_-]?key|webhook[_-]?secret|authorization|token)"
        r"(?:\\?['\"])?\s*[:=]\s*(?:\\?['\"])?[A-Za-z0-9._/+=-]{12,}"
    ),
    re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._/+=-]{12,}"),
    re.compile(r"[a-z][a-z0-9+.-]{1,20}://[^/\s:@\"']{1,64}:[^/\s@\"']{6,}@[^\s\"']+"),
)


class LeaseError(ValueError):
    """Fail-closed delegated swarm write lease error."""


_CANONICAL_JSON_ENCODER = json.JSONEncoder(
    ensure_ascii=False,
    sort_keys=True,
    separators=(",", ":"),
    allow_nan=False,
)
_JSON_DECODER = json.JSONDecoder()
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def _canonical(value: Any) -> str:
    return _CANONICAL_JSON_ENCODER.encode(value)


def safe_filename(value: str) -> str:
    s = _SAFE_FILENAME_RE.sub("_", str(value or ""))
    s = s.strip("._") or "item"
    return s[:120]


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    isj = getattr(os.path, "isjunction", None)
    if callable(isj):
        try:
            if isj(path):
                return True
        except OSError:
            return True
    return False


def _check_path_within_root(path: Path, stop_at: Path) -> None:
    """Reject symlinks, NTFS junctions, and any resolution escaping stop_at (P3-3)."""
    stop_res = stop_at.resolve(strict=False)
    cur = path
    for _ in range(12):
        if _is_link_or_junction(cur):
            raise LeaseError("lease-path-symlink-refused")
        if cur.resolve(strict=False) == stop_res:
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    try:
        path.resolve(strict=False).relative_to(stop_res)
    except ValueError as exc:
        raise LeaseError("lease-path-escape-refused") from exc


def _atomic_write(path: Path, value: Any, *, mode: int | None = None, stop_at: Path | None = None) -> None:
    if stop_at is not None:
        _check_path_within_root(path, stop_at)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stop_at is not None:
        _check_path_within_root(path, stop_at)
    elif _is_link_or_junction(path):
        raise LeaseError("lease-path-symlink-refused")
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("x", encoding="utf-8", newline="\n") as fh:
            fh.write(_canonical(value))
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _iter_strings(value: Any, depth: int = 0):
    if depth > 16:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield k
            yield from _iter_strings(v, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item, depth + 1)


_FAST_TOKEN_PRECHECK_RE = re.compile(
    r"-----BEGIN |"
    r"(?:gh[pousr]|npm|hf)_|"
    r"(?:sk|glpat|pypi)-|"
    r"(?:sk|pk|rk)_(?:live|test)_|"
    r"xox[baprs]-|"
    r"AIza|"
    r"AKIA|"
    r"eyJ"
)
_TOKEN_SECRET_INDICES_LO = (0, 1, 2, 3, 4, 5, 6, 7, 8)
_TOKEN_SECRET_INDICES_HI = (10, 11, 12)
_SECRET_KV_MARKERS = (
    "pass",
    "pwd",
    "secret",
    "bearer",
    "cookie",
    "key",
    "token",
    "authorization",
)
_JSON_ESCAPED_CHAR_RE = re.compile(r'["\\\x00-\x1f]')


def _match_secret_blob(blob: str) -> str | None:
    if len(blob) < 15:
        return None
    token_hit = _FAST_TOKEN_PRECHECK_RE.search(blob) is not None
    if token_hit:
        for idx in _TOKEN_SECRET_INDICES_LO:
            if SECRET_PATTERNS[idx].search(blob):
                return f"secret-pattern-{idx}"
    has_colon = ":" in blob
    if has_colon and SECRET_PATTERNS[9].search(blob):
        return "secret-pattern-9"
    if token_hit:
        for idx in _TOKEN_SECRET_INDICES_HI:
            if SECRET_PATTERNS[idx].search(blob):
                return f"secret-pattern-{idx}"
    lower = blob.lower() if blob.isascii() else blob.casefold()
    if (has_colon or "=" in blob) and any(marker in lower for marker in _SECRET_KV_MARKERS):
        if SECRET_PATTERNS[13].search(blob):
            return "secret-pattern-13"
    if ("bearer" in lower or "basic" in lower) and SECRET_PATTERNS[14].search(blob):
        return "secret-pattern-14"
    if has_colon and "://" in blob and "@" in blob and SECRET_PATTERNS[15].search(blob):
        return "secret-pattern-15"
    return None


def contains_secret(value: Any) -> str | None:
    """Scan serialized JSON and every unescaped string leaf for private keys, tokens, DSNs, AWS keys, JWTs, or passwords."""
    if isinstance(value, str):
        return _match_secret_blob(value)
    hit = _match_secret_blob(_canonical(value))
    if hit is not None:
        return hit
    for leaf in _iter_strings(value):
        if len(leaf) >= 15 and _JSON_ESCAPED_CHAR_RE.search(leaf) is not None:
            hit = _match_secret_blob(leaf)
            if hit is not None:
                return hit
    return None


def parse_go_ref(go_ref: Any) -> tuple[str, Any]:
    """Parse strict go_ref format: canonical event (#id / event:id / canon:#id) or owner-turn:<sha256>."""
    if not isinstance(go_ref, str):
        raise LeaseError("invalid-go-ref")
    s = go_ref.strip()
    if not s or len(s) > 120:
        raise LeaseError("invalid-go-ref")
    m = GO_REF_CANON_RE.fullmatch(s)
    if m:
        eid = int(m.group(1))
        if eid < 1:
            raise LeaseError("invalid-go-ref")
        return ("canon", eid)
    m = GO_REF_OWNER_TURN_RE.fullmatch(s)
    if m:
        return ("owner_turn", m.group(1))
    raise LeaseError("invalid-go-ref")


def _sign_body(body: dict[str, Any], secret_key: bytes) -> str:
    mac = hmac.new(secret_key, _canonical(body).encode("utf-8"), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{mac}"


def mint_lease(
    *,
    broker_secret: bytes,
    broker_instance_id: str,
    parent_conversation_id: str,
    parent_generation: int,
    parent_admission_id: str,
    parent_registration_id: str,
    worker_name: str,
    worker_conversation_id: str,
    go_ref: str,
    allowed_kinds: list[str] | None = None,
    max_appends: int = DEFAULT_LEASE_APPENDS,
    ttl_seconds: int = DEFAULT_LEASE_TTL_S,
    scope_prefix: str = "",
    now: float | None = None,
) -> dict[str, Any]:
    if not isinstance(broker_secret, (bytes, bytearray)) or len(broker_secret) < 32:
        raise LeaseError("invalid-broker-secret")
    if not isinstance(broker_instance_id, str) or len(broker_instance_id) < 16:
        raise LeaseError("invalid-broker-instance")
    if not isinstance(parent_conversation_id, str) or not UUID_RE.fullmatch(parent_conversation_id):
        raise LeaseError("invalid-conversation-id")
    if not isinstance(worker_conversation_id, str) or not UUID_RE.fullmatch(worker_conversation_id):
        raise LeaseError("invalid-conversation-id")
    if parent_conversation_id == worker_conversation_id:
        raise LeaseError("worker-must-differ-from-parent")
    if not isinstance(parent_generation, int) or isinstance(parent_generation, bool) or parent_generation < 1:
        raise LeaseError("invalid-parent-generation")
    if not isinstance(parent_admission_id, str) or not DIGEST_RE.fullmatch(parent_admission_id):
        raise LeaseError("invalid-parent-binding-digest")
    if not isinstance(parent_registration_id, str) or not DIGEST_RE.fullmatch(parent_registration_id):
        raise LeaseError("invalid-parent-binding-digest")
    if not isinstance(worker_name, str) or not WORKER_NAME_RE.fullmatch(worker_name):
        raise LeaseError("invalid-worker-name")
    parse_go_ref(go_ref)
    if allowed_kinds is None:
        kinds = ["task", "thought"]
    else:
        if not isinstance(allowed_kinds, list) or not all(isinstance(k, str) for k in allowed_kinds):
            raise LeaseError("invalid-allowed-kinds")
        kinds = sorted(set(allowed_kinds))
    if not kinds or not set(kinds) <= ALLOWED_KINDS:
        raise LeaseError("invalid-allowed-kinds")
    if type(max_appends) is not int or not (1 <= max_appends <= MAX_LEASE_APPENDS):
        raise LeaseError("invalid-max-appends")
    if type(ttl_seconds) is not int or not (MIN_LEASE_TTL_S <= ttl_seconds <= MAX_LEASE_TTL_S):
        raise LeaseError("invalid-ttl")
    if not isinstance(scope_prefix, str):
        raise LeaseError("invalid-scope-prefix")
    ts = time.time() if now is None else float(now)
    body = {
        "protocol": PROTOCOL,
        "lease_id": "lease-" + secrets.token_hex(16),
        "broker_instance_id": broker_instance_id,
        "parent_conversation_id": parent_conversation_id,
        "parent_generation": int(parent_generation),
        "parent_admission_id": parent_admission_id,
        "parent_registration_id": parent_registration_id,
        "worker_name": worker_name,
        "worker_conversation_id": worker_conversation_id,
        "go_ref": go_ref.strip()[:120],
        "allowed_kinds": kinds,
        "max_appends": int(max_appends),
        "scope_prefix": scope_prefix.strip()[:120],
        "issued_at": round(ts, 3),
        "expires_at": round(ts + ttl_seconds, 3),
    }
    return {"body": body, "signature": _sign_body(body, bytes(broker_secret))}


def save_issued_lease(root: Path, lease: dict[str, Any]) -> Path:
    root = Path(root)
    body = lease.get("body") if isinstance(lease, dict) else None
    lease_id = body.get("lease_id") if isinstance(body, dict) else None
    if not isinstance(lease_id, str) or not lease_id:
        raise LeaseError("malformed-lease")
    issued_dir = root / "swarm-leases" / "issued"
    path = issued_dir / f"{safe_filename(lease_id)}.json"
    _atomic_write(path, lease, mode=0o600, stop_at=root)
    return path


def validate_p0_payload(payload: dict[str, Any], lease_body: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise LeaseError("payload-must-be-object")
    event_uid = payload.get("event_uid")
    if not isinstance(event_uid, str) or not EVENT_UID_RE.fullmatch(event_uid):
        raise LeaseError("invalid-event-uid")
    kind = payload.get("kind")
    if kind not in lease_body["allowed_kinds"] or kind not in ALLOWED_KINDS:
        raise LeaseError(f"kind-not-allowed-by-lease:{kind}")
    summary = payload.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        raise LeaseError("summary-required")
    if len(summary) > MAX_SUMMARY_CHARS:
        raise LeaseError(f"summary-too-long:{len(summary)}>{MAX_SUMMARY_CHARS}")
    details = payload.get("details")
    if not isinstance(details, dict):
        raise LeaseError("p0-details-object-required")
    missing = [f for f in REQUIRED_P0_DETAIL_FIELDS if not details.get(f)]
    if missing:
        raise LeaseError("p0-details-missing:" + ",".join(missing))
    secret_hit = contains_secret(payload)
    if secret_hit:
        raise LeaseError(f"secret-leak-blocked:{secret_hit}")
    raw_tags = payload.get("tags") or []
    if not isinstance(raw_tags, list) or len(raw_tags) > 16 or not all(isinstance(t, str) and t.strip() for t in raw_tags):
        raise LeaseError("invalid-tags")
    tags = list(dict.fromkeys([t.strip() for t in raw_tags] + ["swarm-worker", f"worker:{lease_body['worker_name']}", "p0-apply"]))[:20]
    enriched_details = dict(details)
    delegation = {
        "protocol": PROTOCOL,
        "lease_id": lease_body["lease_id"],
        "worker_name": lease_body["worker_name"],
        "worker_conversation_id": lease_body["worker_conversation_id"],
        "parent_conversation_id": lease_body["parent_conversation_id"],
        "parent_registration_id": lease_body["parent_registration_id"],
        "go_ref": lease_body["go_ref"],
    }
    if lease_body.get("scope_prefix"):
        delegation["scope_prefix"] = lease_body["scope_prefix"]
    enriched_details["swarm_delegation"] = delegation
    return {
        "event_uid": event_uid,
        "kind": kind,
        "summary": summary.strip(),
        "details": enriched_details,
        "tags": tags,
        "context_admission_id": lease_body["parent_admission_id"],
    }


def validate_pending_record(
    envelope: dict[str, Any],
    *,
    broker_secret: bytes,
    broker_instance_id: str,
    expected_parent_cid: str,
    new_admission_id: str,
    now: float | None = None,
    max_drain_grace_s: float = MAX_PENDING_DRAIN_GRACE_S,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """P1-A fix: cryptographically authenticate a queued pending record & its embedded lease before drain."""
    if not isinstance(envelope, dict) or not isinstance(envelope.get("body"), dict) or not isinstance(envelope.get("signature"), str):
        raise LeaseError("pending-signature-missing")
    body = envelope["body"]
    expected_sig = _sign_body(body, bytes(broker_secret))
    if not hmac.compare_digest(envelope["signature"], expected_sig):
        raise LeaseError("pending-signature-invalid")
    if body.get("protocol") != PENDING_PROTOCOL:
        raise LeaseError("pending-protocol-invalid")
    inst = body.get("broker_instance_id")
    if not isinstance(inst, str) or not hmac.compare_digest(inst, broker_instance_id):
        raise LeaseError("pending-broker-instance-mismatch")
    if body.get("parent_conversation_id") != expected_parent_cid:
        raise LeaseError("pending-parent-mismatch")
    if not isinstance(new_admission_id, str) or not DIGEST_RE.fullmatch(new_admission_id):
        raise LeaseError("invalid-parent-binding-digest")

    # Verify embedded lease signature & consistency with current broker secret & instance
    lease = body.get("lease")
    if not isinstance(lease, dict) or not isinstance(lease.get("body"), dict) or not isinstance(lease.get("signature"), str):
        raise LeaseError("pending-lease-missing")
    lbody = lease["body"]
    if lbody.get("protocol") != PROTOCOL:
        raise LeaseError("unsupported-lease-protocol")
    if not hmac.compare_digest(lease["signature"], _sign_body(lbody, bytes(broker_secret))):
        raise LeaseError("pending-lease-signature-invalid")
    linst = lbody.get("broker_instance_id")
    if not isinstance(linst, str) or not hmac.compare_digest(linst, broker_instance_id):
        raise LeaseError("pending-lease-instance-mismatch")
    if (
        lbody.get("parent_conversation_id") != expected_parent_cid
        or lbody.get("lease_id") != body.get("lease_id")
        or lbody.get("worker_name") != body.get("worker_name")
        or lbody.get("worker_conversation_id") != body.get("worker_conversation_id")
        or lbody.get("go_ref") != body.get("go_ref")
    ):
        raise LeaseError("pending-lease-binding-mismatch")
    parse_go_ref(lbody.get("go_ref"))
    # BRK-06: enforce bounded drain expiry & reject stale owner-turn:<old_aid> re-binding across turns!
    ts = time.time() if now is None else float(now)
    exp = lbody.get("expires_at")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or ts > float(exp) + float(max_drain_grace_s):
        raise LeaseError("pending-lease-drain-expired")
    m_ot = GO_REF_OWNER_TURN_RE.fullmatch(str(lbody.get("go_ref") or "").strip())
    if m_ot and m_ot.group(1) != new_admission_id:
        raise LeaseError("pending-owner-turn-go-ref-stale")

    append_args = body.get("append_arguments")
    if not isinstance(append_args, dict):
        raise LeaseError("pending-arguments-missing")
    worker_name = lbody.get("worker_name")
    if not isinstance(worker_name, str) or not WORKER_NAME_RE.fullmatch(worker_name):
        raise LeaseError("invalid-worker-name")
    event_uid = append_args.get("event_uid")
    if not isinstance(event_uid, str) or not EVENT_UID_RE.fullmatch(event_uid) or event_uid != body.get("event_uid"):
        raise LeaseError("invalid-event-uid")
    kind = append_args.get("kind")
    if kind not in lbody.get("allowed_kinds", []) or kind not in ALLOWED_KINDS:
        raise LeaseError(f"kind-not-allowed-by-lease:{kind}")
    summary = append_args.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        raise LeaseError("summary-required")
    if len(summary) > MAX_SUMMARY_CHARS:
        raise LeaseError(f"summary-too-long:{len(summary)}>{MAX_SUMMARY_CHARS}")
    details = append_args.get("details")
    if not isinstance(details, dict):
        raise LeaseError("p0-details-object-required")
    missing = [f for f in REQUIRED_P0_DETAIL_FIELDS if not details.get(f)]
    if missing:
        raise LeaseError("p0-details-missing:" + ",".join(missing))
    secret_hit = contains_secret(append_args)
    if secret_hit:
        raise LeaseError(f"secret-leak-blocked:{secret_hit}")
    raw_tags = append_args.get("tags") or []
    if not isinstance(raw_tags, list) or len(raw_tags) > 20 or not all(isinstance(t, str) and t.strip() for t in raw_tags):
        raise LeaseError("invalid-tags")
    tags = list(dict.fromkeys([t.strip() for t in raw_tags] + ["swarm-worker", f"worker:{worker_name}", "p0-apply", "swarm-drained"]))[:20]
    new_details = dict(details)
    deleg = {
        "protocol": PROTOCOL,
        "lease_id": lbody["lease_id"],
        "worker_name": lbody["worker_name"],
        "worker_conversation_id": lbody["worker_conversation_id"],
        "parent_conversation_id": lbody["parent_conversation_id"],
        "parent_registration_id": lbody["parent_registration_id"],
        "go_ref": lbody["go_ref"],
        "drained_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "drained_from_pending": True,
    }
    if lbody.get("scope_prefix"):
        deleg["scope_prefix"] = lbody["scope_prefix"]
    new_details["swarm_delegation"] = deleg
    validated_args = {
        "event_uid": event_uid,
        "kind": kind,
        "summary": summary.strip(),
        "details": new_details,
        "tags": tags,
        "context_admission_id": new_admission_id,
    }
    return validated_args, lbody


def _pending_parent_dir(root: Path, parent_cid: str) -> Path | None:
    if not isinstance(parent_cid, str) or not UUID_RE.fullmatch(parent_cid):
        return None
    root_p = Path(root)
    pbase = root_p / "swarm-pending-appends"
    if not pbase.is_dir() or _is_link_or_junction(pbase):
        return None
    pdir = pbase / parent_cid
    if not pdir.is_dir() or _is_link_or_junction(pdir):
        return None
    try:
        _check_path_within_root(pdir, root_p)
    except LeaseError:
        return None
    return pdir


def pending_files(root: Path, parent_cid: str, *, limit: int = 32) -> list[Path]:
    """Return bounded, symlink/junction-safe list of pending JSON files for parent_cid (excluding drained/ and rejected/)."""
    pdir = _pending_parent_dir(root, parent_cid)
    if pdir is None:
        return []
    out: list[Path] = []
    try:
        entries = sorted(pdir.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for entry in entries:
        if len(out) >= limit:
            break
        if entry.name in {"drained", "rejected"} or _is_link_or_junction(entry) or not entry.is_file() or entry.suffix != ".json":
            continue
        try:
            if entry.stat().st_size > MAX_PENDING_FILE_BYTES:
                continue
        except OSError:
            continue
        out.append(entry)
    return out


def _is_valid_pending_summary_dict(data: Any, parent_cid: str, expected_instance_id: str | None) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    body = data.get("body")
    sig = data.get("signature")
    if not isinstance(body, dict) or not isinstance(sig, str) or not HMAC_SIG_RE.fullmatch(sig):
        return None
    if body.get("protocol") != PENDING_PROTOCOL or body.get("parent_conversation_id") != parent_cid:
        return None
    if expected_instance_id and body.get("broker_instance_id") != expected_instance_id:
        return None
    wname = body.get("worker_name")
    uid = body.get("event_uid")
    go_ref = body.get("go_ref")
    q_utc = body.get("queued_utc") or ""
    if not isinstance(wname, str) or not WORKER_NAME_RE.fullmatch(wname):
        return None
    if not isinstance(uid, str) or not EVENT_UID_RE.fullmatch(uid):
        return None
    if not isinstance(go_ref, str):
        return None
    try:
        parse_go_ref(go_ref)
    except Exception:
        return None
    if q_utc and (not isinstance(q_utc, str) or not UTC_TS_RE.fullmatch(q_utc)):
        q_utc = ""
    return {
        "worker_name": wname,
        "event_uid": uid,
        "go_ref": go_ref.strip(),
        "queued_utc": q_utc,
    }


def list_pending_appends(
    root: Path,
    parent_cid: str,
    *,
    limit: int = 32,
    expected_instance_id: str | None = None,
) -> list[dict[str, Any]]:
    """P1-A + P2-C hardened summary of queued swarm worker P0 appends awaiting coordinator drain.

    Strictly validates envelope format, regex-checks worker_name/event_uid/go_ref/queued_utc, and
    optionally filters by live broker_instance_id so untrusted/forged/oversized strings NEVER enter prompts.
    """
    items: list[dict[str, Any]] = []
    decode_json = _JSON_DECODER.decode
    for p in pending_files(root, parent_cid, limit=limit):
        try:
            data = decode_json(p.read_bytes().decode("utf-8"))
            summary = _is_valid_pending_summary_dict(data, parent_cid, expected_instance_id)
            if summary is not None:
                summary["file"] = p.name
                items.append(summary)
        except Exception:
            continue
    return items


def count_stale_pending_appends(
    root: Path,
    parent_cid: str,
    *,
    expected_instance_id: str | None = None,
    limit: int = 64,
) -> int:
    """P2-F: return ONLY a safe integer count of pending files that fail live instance/envelope validation
    (e.g. left over from a prior broker_instance_id after broker restart, or malformed). Never returns raw strings.
    """
    stale = 0
    decode_json = _JSON_DECODER.decode
    for p in pending_files(root, parent_cid, limit=limit):
        try:
            data = decode_json(p.read_bytes().decode("utf-8"))
            if _is_valid_pending_summary_dict(data, parent_cid, expected_instance_id) is None:
                stale += 1
        except Exception:
            stale += 1
    return stale


def _move_pending_to_subdir(root: Path, parent_cid: str, subdir_name: str, targets: list[Path]) -> int:
    pdir = _pending_parent_dir(root, parent_cid)
    if pdir is None or not targets:
        return 0
    dest_dir = pdir / subdir_name
    if _is_link_or_junction(dest_dir):
        raise LeaseError(f"pending-{subdir_name}-symlink-refused")
    dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    _check_path_within_root(dest_dir, Path(root))
    moved = 0
    for src in targets:
        if not src.exists() or _is_link_or_junction(src):
            continue
        dst = dest_dir / src.name
        if dst.exists():
            dst = dest_dir / f"{src.stem}.{uuid.uuid4().hex[:8]}.json"
        if _is_link_or_junction(dst):
            raise LeaseError(f"pending-{subdir_name}-symlink-refused")
        os.replace(src, dst)
        moved += 1
    return moved


def mark_pending_drained(
    root: Path,
    parent_cid: str,
    *,
    path: Path | None = None,
    event_uid: str | None = None,
) -> int:
    """Atomically move drained pending file(s) into <root>/swarm-pending-appends/<parent_cid>/drained/."""
    pdir = _pending_parent_dir(root, parent_cid)
    if pdir is None:
        return 0
    targets: list[Path] = []
    if path is not None:
        p = Path(path)
        if p.parent.resolve(strict=False) == pdir.resolve(strict=False) and p.is_file() and not _is_link_or_junction(p):
            targets.append(p)
    elif isinstance(event_uid, str) and event_uid:
        for p in pending_files(root, parent_cid, limit=64):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                body = data.get("body") if isinstance(data, dict) and isinstance(data.get("body"), dict) else data
                app = body.get("append_arguments") if isinstance(body, dict) and isinstance(body.get("append_arguments"), dict) else {}
                uid = (body.get("event_uid") if isinstance(body, dict) else None) or app.get("event_uid")
                if uid == event_uid:
                    targets.append(p)
            except Exception:
                continue
    return _move_pending_to_subdir(root, parent_cid, "drained", targets)


def mark_pending_rejected(root: Path, parent_cid: str, *, path: Path) -> int:
    """P1-A fix: move unauthenticated/forged/stale pending file into <root>/swarm-pending-appends/<parent_cid>/rejected/."""
    pdir = _pending_parent_dir(root, parent_cid)
    if pdir is None:
        return 0
    p = Path(path)
    if p.parent.resolve(strict=False) != pdir.resolve(strict=False) or not p.is_file() or _is_link_or_junction(p):
        return 0
    return _move_pending_to_subdir(root, parent_cid, "rejected", [p])


def _fault_path(root: Path, parent_cid: str) -> Path:
    return Path(root) / "swarm-post-commit-faults" / f"{safe_filename(parent_cid)}.json"


def write_post_commit_fault(
    root: Path,
    parent_cid: str,
    registration_id: str | None,
    event_uid: str,
    detail: str,
) -> Path:
    p = _fault_path(root, parent_cid)
    _atomic_write(
        p,
        {
            "parent_conversation_id": parent_cid,
            "registration_id": registration_id,
            "event_uid": event_uid,
            "reason": "post-commit-state-error",
            "detail": str(detail)[:200],
            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        mode=0o600,
        stop_at=Path(root),
    )
    return p


def has_post_commit_fault(root: Path, parent_cid: str, registration_id: str | None) -> bool:
    if not isinstance(parent_cid, str) or not UUID_RE.fullmatch(parent_cid):
        return False
    p = _fault_path(root, parent_cid)
    try:
        if not p.exists():
            return False
        if _is_link_or_junction(p):
            return True
        _check_path_within_root(p, Path(root))
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("parent_conversation_id") != parent_cid:
            return False
        fault_rid = data.get("registration_id")
        if fault_rid is None:
            return True
        if not registration_id:
            return False
        return fault_rid == registration_id
    except Exception:
        return True  # Fail-closed on corrupt fault marker


def clear_post_commit_fault(root: Path, parent_cid: str) -> None:
    if not isinstance(parent_cid, str) or not UUID_RE.fullmatch(parent_cid):
        return
    try:
        p = _fault_path(root, parent_cid)
        if p.exists() and not _is_link_or_junction(p):
            p.unlink(missing_ok=True)
    except OSError:
        pass


class SwarmWriteRelay:
    """Broker-side delegated write verifier + RAM-authoritative budget + authenticated fail-closed queue."""

    def __init__(self, root: Path, broker_secret: bytes, broker_instance_id: str) -> None:
        self.root = Path(root)
        self.secret = bytes(broker_secret)
        self.broker_instance_id = str(broker_instance_id)
        self.usage_dir = self.root / "swarm-leases"
        self.pending_dir = self.root / "swarm-pending-appends"
        # P2-A fix: RAM-authoritative usage tracking under lock (disk is audit-only, cannot be reset by unlink!)
        self._ram_lock = threading.Lock()
        self._ram_usage: dict[str, dict[str, Any]] = {}
        self._ram_drained: OrderedDict[tuple[str, str], float] = OrderedDict()

    def verify_lease(
        self,
        lease: dict[str, Any],
        *,
        caller_conversation_id: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        if not isinstance(lease, dict) or not isinstance(lease.get("body"), dict) or not isinstance(lease.get("signature"), str):
            raise LeaseError("malformed-lease")
        body = lease["body"]
        if body.get("protocol") != PROTOCOL:
            raise LeaseError("unsupported-lease-protocol")
        expected_sig = _sign_body(body, self.secret)
        if not hmac.compare_digest(lease["signature"], expected_sig):
            raise LeaseError("lease-signature-invalid")
        inst = body.get("broker_instance_id")
        if not isinstance(inst, str) or not hmac.compare_digest(inst, self.broker_instance_id):
            raise LeaseError("lease-broker-instance-mismatch")
        ts = time.time() if now is None else float(now)
        if ts >= float(body.get("expires_at", 0)):
            raise LeaseError("lease-expired")
        if not isinstance(caller_conversation_id, str) or body.get("worker_conversation_id") != caller_conversation_id:
            raise LeaseError("lease-worker-mismatch")
        if not isinstance(body.get("parent_conversation_id"), str) or not UUID_RE.fullmatch(body["parent_conversation_id"]):
            raise LeaseError("invalid-conversation-id")
        if not isinstance(body.get("worker_name"), str) or not WORKER_NAME_RE.fullmatch(body["worker_name"]):
            raise LeaseError("invalid-worker-name")
        max_appends = body.get("max_appends")
        if type(max_appends) is not int or not (1 <= max_appends <= MAX_LEASE_APPENDS):
            raise LeaseError("invalid-max-appends")
        return body

    def verify_pending_for_drain(
        self,
        envelope: dict[str, Any],
        *,
        expected_parent_cid: str,
        new_admission_id: str,
        now: float | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """P1-A + BRK-06: authenticate pending file using broker RAM secret + expiry/GO/replay guard."""
        append_args, lbody = validate_pending_record(
            envelope,
            broker_secret=self.secret,
            broker_instance_id=self.broker_instance_id,
            expected_parent_cid=expected_parent_cid,
            new_admission_id=new_admission_id,
            now=now,
        )
        key = (lbody["lease_id"], append_args["event_uid"])
        with self._ram_lock:
            if key in self._ram_drained:
                raise LeaseError("pending-already-drained")
        return append_args, lbody

    def record_pending_drained(self, lease_id: str, event_uid: str) -> None:
        key = (lease_id, event_uid)
        with self._ram_lock:
            self._ram_drained[key] = time.time()
            self._ram_drained.move_to_end(key)
            max_entries = MAX_RAM_USAGE_ENTRIES * 4
            while len(self._ram_drained) > max_entries:
                self._ram_drained.popitem(last=False)

    def _usage_path(self, lease_id: str) -> Path:
        return self.usage_dir / f"{safe_filename(lease_id)}.json"

    def _consume_ram_budget(self, body: dict[str, Any], event_entry: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """Atomically verify & charge 1 unit in RAM-authoritative budget tracker (P2-A)."""
        lease_id = body["lease_id"]
        max_appends = int(body["max_appends"])
        now_ts = time.time()
        with self._ram_lock:
            if len(self._ram_usage) >= MAX_RAM_USAGE_ENTRIES and lease_id not in self._ram_usage:
                # Prune expired lease entries only
                for lid, rec in list(self._ram_usage.items()):
                    if float(rec.get("expires_at", 0)) < now_ts:
                        self._ram_usage.pop(lid, None)
            usage = self._ram_usage.get(lease_id)
            if usage is None:
                usage = {"lease_id": lease_id, "expires_at": body.get("expires_at", 0), "used": 0, "events": []}
                self._ram_usage[lease_id] = usage
            if int(usage["used"]) >= max_appends:
                raise LeaseError("lease-append-budget-exhausted")
            usage["used"] = int(usage["used"]) + 1
            usage["events"].append(event_entry)
            remaining = max_appends - usage["used"]
            snapshot = {"lease_id": lease_id, "used": usage["used"], "events": list(usage["events"])}
        return snapshot, remaining

    def _audit_write_usage(self, lease_id: str, snapshot: dict[str, Any]) -> None:
        """Best-effort disk audit mirror; authoritative count always remains in RAM."""
        try:
            _atomic_write(self._usage_path(lease_id), snapshot, mode=0o600, stop_at=self.root)
        except Exception:
            pass

    def submit_worker_apply_event(
        self,
        *,
        lease: dict[str, Any],
        caller_conversation_id: str,
        payload: dict[str, Any],
        load_parent_state: Callable[[str], dict[str, Any]],
        save_parent_state: Callable[[str, dict[str, Any]], None],
        forward_append: Callable[[dict[str, Any]], dict[str, Any]],
        classify_error: Callable[[dict[str, Any]], tuple[str, str]] | None = None,
        extract_receipt: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any] | None] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        body = self.verify_lease(lease, caller_conversation_id=caller_conversation_id, now=now)
        append_args = validate_p0_payload(payload, body)

        parent_cid = body["parent_conversation_id"]
        pstate = load_parent_state(parent_cid)
        p_inst = pstate.get("broker_instance_id") if isinstance(pstate, dict) else None
        inst_ok = (p_inst is None) or (p_inst == self.broker_instance_id)
        parent_live = bool(
            isinstance(pstate, dict)
            and pstate
            and pstate.get("admission_verified")
            and not pstate.get("turn_memory_closed")
            and not pstate.get("stopped")
            and not pstate.get("gap_receipt_id")
            and pstate.get("generation") == body["parent_generation"]
            and pstate.get("admission_id") == body["parent_admission_id"]
            and pstate.get("registration_id") == body["parent_registration_id"]
            and inst_ok
            and pstate.get("append_outcome") not in {"not-sent", "unknown"}
            and not has_post_commit_fault(self.root, parent_cid, pstate.get("registration_id"))
        )

        if not parent_live:
            # P1-A + P2-1 + P2-A + P3-3: validate path containment, charge RAM budget BEFORE queuing,
            # and write an HMAC-SHA256-authenticated pending envelope containing the signed lease!
            parent_pending_dir = self.pending_dir / parent_cid
            _check_path_within_root(parent_pending_dir, self.root)
            safe_uid = safe_filename(append_args["event_uid"])[:96]
            uid_hash = hashlib.sha256(append_args["event_uid"].encode("utf-8")).hexdigest()[:16]
            q_path = parent_pending_dir / f"{body['worker_name']}-{safe_uid}-{uid_hash}.json"
            _check_path_within_root(q_path, self.root)

            ev_entry = {"event_uid": append_args["event_uid"], "queued": True, "queued_path": str(q_path)}
            usage_snap, remaining = self._consume_ram_budget(body, ev_entry)
            self._audit_write_usage(body["lease_id"], usage_snap)

            pending_body = {
                "protocol": PENDING_PROTOCOL,
                "broker_instance_id": self.broker_instance_id,
                "queued_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "reason": "lease-parent-turn-closed",
                "parent_conversation_id": parent_cid,
                "lease_id": body["lease_id"],
                "worker_name": body["worker_name"],
                "worker_conversation_id": body["worker_conversation_id"],
                "go_ref": body["go_ref"],
                "event_uid": append_args["event_uid"],
                "lease": lease,
                "append_arguments": {k: v for k, v in append_args.items() if k != "context_admission_id"},
            }
            pending_envelope = {
                "body": pending_body,
                "signature": _sign_body(pending_body, self.secret),
            }
            _atomic_write(q_path, pending_envelope, mode=0o600, stop_at=self.root)
            return {
                "ok": False,
                "outcome": "queued-for-next-owner-turn",
                "reason": "lease-parent-turn-closed",
                "queued_path": str(q_path),
                "lease_remaining": remaining,
                "warning": "pending queue is bound to current broker_instance_id and does not survive broker restart",
            }

        # Charge RAM budget BEFORE calling upstream so repeated failures or disk unlink cannot bypass max_appends!
        attempt_rec: dict[str, Any] = {
            "event_uid": append_args["event_uid"],
            "outcome": "attempted",
        }
        usage_snap, remaining = self._consume_ram_budget(body, attempt_rec)
        self._audit_write_usage(body["lease_id"], usage_snap)

        # Upstream call (P1-3 / ISS-109 parity on any error or exception)
        try:
            raw_result = forward_append(append_args)
        except Exception as exc:
            outcome = "unknown"
            reason = type(exc).__name__
            pstate["append_outcome"] = outcome
            pstate["append_failed_reason"] = reason
            pstate["append_failed_uid"] = append_args["event_uid"]
            attempt_rec["outcome"] = outcome
            attempt_rec["reason"] = reason
            self._audit_write_usage(body["lease_id"], usage_snap)
            try:
                save_parent_state(parent_cid, pstate)
            except Exception:
                try:
                    write_post_commit_fault(self.root, parent_cid, pstate.get("registration_id"), append_args["event_uid"], reason)
                except Exception:
                    pass
            return {
                "ok": False,
                "outcome": outcome,
                "error": reason,
                "event_uid": append_args["event_uid"],
                "lease_remaining": remaining,
            }

        if not isinstance(raw_result, dict) or raw_result.get("isError"):
            if classify_error is not None and isinstance(raw_result, dict):
                outcome, reason = classify_error(raw_result)
            else:
                outcome, reason = ("unknown", "upstream-append-error")
            pstate["append_outcome"] = outcome
            pstate["append_failed_reason"] = reason
            pstate["append_failed_uid"] = append_args["event_uid"]
            attempt_rec["outcome"] = outcome
            attempt_rec["reason"] = reason
            self._audit_write_usage(body["lease_id"], usage_snap)
            try:
                save_parent_state(parent_cid, pstate)
            except Exception:
                try:
                    write_post_commit_fault(self.root, parent_cid, pstate.get("registration_id"), append_args["event_uid"], reason)
                except Exception:
                    pass
            return {
                "ok": False,
                "outcome": outcome,
                "error": reason,
                "event_uid": append_args["event_uid"],
                "lease_remaining": remaining,
            }

        # Upstream committed! Any post-commit failure MUST mark parent state as unknown / fail-closed!
        try:
            if extract_receipt is not None:
                rec = extract_receipt(raw_result, append_args)
            else:
                rec = {
                    "event_uid": raw_result.get("event_uid") or append_args["event_uid"],
                    "event_id": raw_result.get("event_id"),
                    "request_sha256": raw_result.get("request_sha256"),
                }
            if not isinstance(rec, dict) or not rec.get("event_uid"):
                raise ValueError("receipt-parse-failed")
            attempt_rec.update({
                "outcome": "appended",
                "event_id": rec.get("event_id"),
                "request_sha256": rec.get("request_sha256"),
            })
            self._audit_write_usage(body["lease_id"], usage_snap)

            evs = pstate.setdefault("appended_events", [])
            if not any(e.get("event_uid") == rec["event_uid"] for e in evs):
                evs.append(rec)
            pstate["append_outcome"] = "recorded"
            pstate.pop("append_failed_reason", None)
            pstate.pop("append_failed_uid", None)
            save_parent_state(parent_cid, pstate)
            return {"ok": True, "outcome": "appended", "receipt": rec, "lease_remaining": remaining}
        except Exception as post_exc:
            pstate["append_outcome"] = "unknown"
            pstate["append_failed_reason"] = "post-commit-state-error"
            pstate["append_failed_uid"] = append_args["event_uid"]
            saved = False
            try:
                save_parent_state(parent_cid, pstate)
                saved = True
            except Exception:
                try:
                    write_post_commit_fault(
                        self.root,
                        parent_cid,
                        pstate.get("registration_id"),
                        append_args["event_uid"],
                        type(post_exc).__name__,
                    )
                except Exception:
                    pass
            return {
                "ok": False,
                "outcome": "unknown",
                "error": "post-commit-unknown",
                "reason": "post-commit-state-error",
                "state_saved": saved,
                "event_uid": append_args["event_uid"],
                "lease_remaining": remaining,
            }
