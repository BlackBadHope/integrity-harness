"""Canonical JSON serialization, deterministic SHA-256 tree hashing, HMAC-SHA256 certificate attestation, and Windows-safe atomic writes."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

CERT_ATTESTATION_ALG = "HMAC-SHA256"
CERT_ATTESTATION_DOMAIN = "rsi.certificate.v1|hmac-sha256|v2.1"
CERT_ATTESTATION_LEGACY_DOMAIN = "rsi.certificate.v1|hmac-sha256|v2.0"
CERT_FORMAT_VERSION = "2.1"
DEFAULT_CERT_TTL_S = 86400
MAX_CERT_TTL_S = 604800
MAX_CLOCK_SKEW_S = 60
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

def _default_isolated_keyring_dir() -> Path:
    """Resolve isolated OS-level keyring directory outside worker ~/.gemini and repo trees."""
    env_dir = (os.environ.get("INTEGRITY_KEYRING_DIR") or "").strip()
    if env_dir:
        return Path(env_dir)
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
        return base / "IntegrityControlPlane" / "keyring"
    xdg_state = (os.environ.get("XDG_STATE_HOME") or "").strip()
    base = Path(xdg_state) if xdg_state else (Path.home() / ".local" / "state")
    return base / "integrity-control-plane" / "keyring"


_LEGACY_GEMINI_KEY_PATH = Path.home() / ".gemini" / "rsi-gate" / "signing_key.hex"
DEFAULT_SIGNING_KEY_PATH = _default_isolated_keyring_dir() / "signing_key.hex"
DEFAULT_RETIRED_KEYS_PATH = _default_isolated_keyring_dir() / "signing_key_retired.json"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(ts: Any) -> datetime | None:
    if not isinstance(ts, str):
        return None
    s = ts.strip()
    if not _UTC_ISO_RE.match(s):
        return None
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(obj))


def strip_win_long_prefix(path_str: str) -> str:
    if path_str[:8].upper() == "\\\\?\\UNC\\":
        return "\\\\" + path_str[8:]
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    return path_str


def normalize_rel_path(path: Path, root: Path) -> str:
    abs_p = Path(strip_win_long_prefix(os.path.abspath(str(path))))
    abs_r = Path(strip_win_long_prefix(os.path.abspath(str(root))))
    try:
        rel = abs_p.relative_to(abs_r)
        rel_str = rel.as_posix()
    except ValueError:
        rel_str = abs_p.as_posix()
    return rel_str.lower() if os.name == "nt" else rel_str


def hash_file_raw(path: Path) -> tuple[int, str, str]:
    """Return (byte_size, sha256_hex, mtime_utc_iso) via single-open read+fstat (no TOCTOU)."""
    with open(path, "rb") as fh:
        data = fh.read()
        st = os.fstat(fh.fileno())
    mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return len(data), sha256_bytes(data), mtime_iso


def compute_tree_hashes(root: Path, files: list[Path]) -> tuple[str, list[dict[str, Any]], dict[str, str]]:
    """Compute deterministic target_tree_sha256 + file manifest + {rel_path: sha256} map.

    Missing files are hashed with an explicit tombstone so post-collect deletion triggers drift.
    """
    seen: dict[str, Path] = {}
    for fp in files:
        key = normalize_rel_path(fp, root)
        if key not in seen:
            seen[key] = fp

    hasher = hashlib.sha256()
    entries: list[dict[str, Any]] = []
    file_hashes: dict[str, str] = {}

    for rel_key in sorted(seen.keys()):
        fp = seen[rel_key]
        try:
            with open(fp, "rb") as fh:
                raw = fh.read()
                st = os.fstat(fh.fileno())
        except (FileNotFoundError, IsADirectoryError, PermissionError, OSError):
            tombstone = f"{rel_key}\0MISSING\0".encode("utf-8")
            hasher.update(tombstone)
            tomb_sha = sha256_bytes(tombstone)
            file_hashes[rel_key] = f"missing:{tomb_sha[:16]}"
            entries.append({
                "path": rel_key,
                "bytes": 0,
                "mtime_utc": None,
                "sha256": file_hashes[rel_key],
                "missing": True,
            })
            continue
        size = len(raw)
        fsha = sha256_bytes(raw)
        mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        hasher.update(f"{rel_key}\0{size}\0".encode("utf-8"))
        hasher.update(raw)
        file_hashes[rel_key] = fsha
        entries.append({
            "path": rel_key,
            "bytes": size,
            "mtime_utc": mtime_iso,
            "sha256": fsha,
            "missing": False,
        })

    return hasher.hexdigest(), entries, file_hashes


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    retries: int = 4,
    backoff_s: float = 0.05,
    backup: bool = False,
) -> Path | None:
    """Windows-safe atomic write (temp -> fsync -> pre-replace SHA verify -> optional .bak-<ts> -> os.replace with retry)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    expected_sha = sha256_bytes(data)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    backup_path: Path | None = None
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        with open(tmp, "rb") as vfh:
            written_sha = sha256_bytes(vfh.read())
        if written_sha != expected_sha:
            raise IOError(f"atomic_write_verify_failed:{path.name}:expected={expected_sha[:12]}:got={written_sha[:12]}")
        if backup and path.exists():
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup_path = path.with_name(f"{path.name}.bak-{ts}-{time.time_ns()}")
            bak_tmp = path.with_name(f".{backup_path.name}.{os.getpid()}.tmp")
            try:
                with open(path, "rb") as src_fh:
                    orig_bytes = src_fh.read()
                with open(bak_tmp, "wb") as bak_fh:
                    bak_fh.write(orig_bytes)
                    bak_fh.flush()
                    os.fsync(bak_fh.fileno())
                os.replace(bak_tmp, backup_path)
            except Exception:
                if bak_tmp.exists():
                    try:
                        bak_tmp.unlink()
                    except OSError:
                        pass
                raise
        last_err: Exception | None = None
        for attempt in range(max(1, retries)):
            try:
                os.replace(tmp, path)
                return backup_path
            except PermissionError as exc:
                last_err = exc
                time.sleep(backoff_s * (attempt + 1))
        if last_err is not None:
            if backup_path is not None and backup_path.exists():
                try:
                    backup_path.unlink()
                except OSError:
                    pass
            raise last_err
        return backup_path
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def atomic_write_json(path: Path, obj: Any, *, backup: bool = False) -> str:
    raw = (json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw, backup=backup)
    return sha256_bytes(raw)


def derive_key_id(key_bytes: bytes) -> str:
    return hashlib.sha256(key_bytes).hexdigest()[:16]


def _restrict_key_acl(path: Path) -> None:
    """Best-effort user-only ACL/chmod on signing key file or keyring directory outside repo."""
    try:
        if os.name == "nt":
            username = os.environ.get("USERNAME") or ""
            if username:
                perm = "(OI)(CI)F" if path.is_dir() else "(M)"
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:{perm}"],
                    capture_output=True,
                    timeout=3.0,
                    shell=False,
                    creationflags=_NO_WINDOW,
                )
        else:
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
    except Exception:
        pass


def _parse_key_hex(raw_text: str) -> bytes | None:
    s = raw_text.strip()
    if not _HEX_64_RE.match(s):
        return None
    try:
        kb = bytes.fromhex(s)
        return kb if len(kb) == 32 else None
    except ValueError:
        return None


def load_or_create_signing_key(
    key_path: Path | None = None,
    *,
    create_if_missing: bool = True,
) -> tuple[bytes, str]:
    """Load local 32-byte HMAC signing key (creating atomically with O_EXCL if absent).

    Uses O_CREAT | O_EXCL race-free creation so parallel processes on Windows never overwrite
    each other's newly generated key.
    """
    kp = _resolve_active_key_path(key_path)
    if kp.exists():
        kb = _parse_key_hex(kp.read_text(encoding="utf-8-sig", errors="replace"))
        if kb is None:
            raise ValueError(f"corrupt_signing_key:{kp}")
        return kb, derive_key_id(kb)

    if not create_if_missing:
        raise FileNotFoundError(f"signing_key_missing:{kp}")

    kp.parent.mkdir(parents=True, exist_ok=True)
    try:
        if os.name != "nt":
            os.chmod(kp.parent, 0o700)
        else:
            _restrict_key_acl(kp.parent)
    except Exception:
        pass
    new_key = secrets.token_bytes(32)
    payload = (new_key.hex() + "\n").encode("ascii")
    try:
        fd = os.open(str(kp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        _restrict_key_acl(kp)
        return new_key, derive_key_id(new_key)
    except FileExistsError:
        # Lost atomic race to sibling process: wait briefly for peer write to flush, then read
        for _ in range(10):
            try:
                kb = _parse_key_hex(kp.read_text(encoding="utf-8-sig", errors="replace"))
                if kb is not None:
                    return kb, derive_key_id(kb)
            except OSError:
                pass
            time.sleep(0.02)
        raise ValueError(f"corrupt_signing_key_after_race:{kp}")


def _resolve_active_key_path(key_path: Path | None) -> Path:
    if key_path is not None:
        return Path(key_path)
    env_dir = (os.environ.get("INTEGRITY_KEYRING_DIR") or "").strip()
    if env_dir:
        return Path(env_dir) / "signing_key.hex"
    return DEFAULT_SIGNING_KEY_PATH


def _retired_keys_path_for(key_path: Path | None, retired_path: Path | None = None) -> Path:
    if retired_path is not None:
        return Path(retired_path)
    if key_path is not None:
        return Path(key_path).with_name("signing_key_retired.json")
    env_dir = (os.environ.get("INTEGRITY_KEYRING_DIR") or "").strip()
    if env_dir:
        return Path(env_dir) / "signing_key_retired.json"
    return DEFAULT_RETIRED_KEYS_PATH


def load_verification_keyring(
    key_path: Path | None = None,
    retired_path: Path | None = None,
) -> tuple[dict[str, bytes], set[str]]:
    """Return ({key_id: key_bytes}, revoked_key_ids) from active + retired key files."""
    keys: dict[str, bytes] = {}
    revoked: set[str] = set()
    kp = _resolve_active_key_path(key_path)
    if kp.is_file():
        kb = _parse_key_hex(kp.read_text(encoding="utf-8-sig", errors="replace"))
        if kb is not None:
            keys[derive_key_id(kb)] = kb

    # Explicit opt-in read-only fallback for pre-isolation certs ONLY when INTEGRITY_KEYRING_DIR is unset
    if (
        key_path is None
        and not kp.is_file()
        and not (os.environ.get("INTEGRITY_KEYRING_DIR") or "").strip()
        and (os.environ.get("RSI_ALLOW_LEGACY_GEMINI_KEY_FALLBACK") or "").strip() == "1"
        and _LEGACY_GEMINI_KEY_PATH != kp
        and _LEGACY_GEMINI_KEY_PATH.is_file()
    ):
        try:
            leg_kb = _parse_key_hex(_LEGACY_GEMINI_KEY_PATH.read_text(encoding="utf-8-sig", errors="replace"))
            if leg_kb is not None:
                keys.setdefault(derive_key_id(leg_kb), leg_kb)
        except OSError:
            pass

    rp = _retired_keys_path_for(key_path, retired_path)
    if rp.is_file():
        try:
            raw = json.loads(rp.read_text(encoding="utf-8-sig", errors="replace"))
            if not isinstance(raw, (dict, list)):
                return {}, set()
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, str):
                        kb = _parse_key_hex(v)
                        if kb is None:
                            return {}, set()
                        dkid = derive_key_id(kb)
                        if dkid not in revoked:
                            keys[dkid] = kb
                    elif isinstance(v, dict):
                        if "revoked" in v and not isinstance(v.get("revoked"), bool):
                            return {}, set()
                        kh = v.get("key_hex")
                        if kh is not None and (not isinstance(kh, str) or _parse_key_hex(kh) is None):
                            return {}, set()
                        kb = _parse_key_hex(kh) if isinstance(kh, str) else None
                        norm_k = str(k or "").strip().lower()
                        kid = derive_key_id(kb) if kb is not None else norm_k
                        if v.get("revoked") is True:
                            if kid:
                                revoked.add(kid)
                                keys.pop(kid, None)
                            if norm_k:
                                revoked.add(norm_k)
                                keys.pop(norm_k, None)
                            continue
                        if kb is not None and kid not in revoked:
                            keys[kid] = kb
                    else:
                        return {}, set()
            else:
                for v in raw:
                    if isinstance(v, str):
                        kb = _parse_key_hex(v)
                        if kb is None:
                            return {}, set()
                        dkid = derive_key_id(kb)
                        if dkid not in revoked:
                            keys[dkid] = kb
                    elif isinstance(v, dict):
                        if "revoked" in v and not isinstance(v.get("revoked"), bool):
                            return {}, set()
                        raw_kid = v.get("key_id")
                        if raw_kid is not None and not isinstance(raw_kid, str):
                            return {}, set()
                        kh = v.get("key_hex")
                        if kh is not None and (not isinstance(kh, str) or _parse_key_hex(kh) is None):
                            return {}, set()
                        kb = _parse_key_hex(kh) if isinstance(kh, str) else None
                        norm_k = str(raw_kid or "").strip().lower()
                        kid = derive_key_id(kb) if kb is not None else norm_k
                        if v.get("revoked") is True:
                            if kid:
                                revoked.add(kid)
                                keys.pop(kid, None)
                            if norm_k:
                                revoked.add(norm_k)
                                keys.pop(norm_k, None)
                            continue
                        if kb is not None and kid not in revoked:
                            keys[kid] = kb
                    else:
                        return {}, set()
        except Exception:
            # Fail closed on corrupt/unreadable retired-keys file so revoked keys can never remain trusted
            return {}, set()
    return keys, revoked


def load_verification_keys(
    key_path: Path | None = None,
    retired_path: Path | None = None,
) -> dict[str, bytes]:
    """Return {key_id: key_bytes} from active signing key and optional retired keys file."""
    keys, _ = load_verification_keyring(key_path, retired_path)
    return keys


def rotate_signing_key(
    key_path: Path | None = None,
    *,
    reason: str = "scheduled_rotation",
    revoke_old: bool = False,
    revoke_key_id: str | None = None,
) -> dict[str, Any]:
    """Atomically rotate local HMAC signing key, archiving the old key with optional revocation.

    NEVER returns or logs raw key bytes.
    """
    kp = _resolve_active_key_path(key_path)
    rp = _retired_keys_path_for(key_path)
    now_iso = utc_now_iso()

    retired_map: dict[str, dict[str, Any]] = {}

    def _merge_retired_entry(kid: str, entry: dict[str, Any]) -> None:
        merged = dict(entry)
        prev = retired_map.get(kid)
        if prev is not None:
            prev_kh = prev.get("key_hex")
            new_kh = merged.get("key_hex")
            if isinstance(prev_kh, str) and isinstance(new_kh, str) and prev_kh.strip().lower() != new_kh.strip().lower():
                raise ValueError(f"conflicting_retired_key_hex:{kid}")
            if isinstance(prev_kh, str) and not new_kh:
                merged["key_hex"] = prev_kh
            if prev.get("revoked") is True:
                merged["revoked"] = True
                if "revoked_utc" in prev and not merged.get("revoked_utc"):
                    merged["revoked_utc"] = prev["revoked_utc"]
                if "revoke_reason" in prev and not merged.get("revoke_reason"):
                    merged["revoke_reason"] = prev["revoke_reason"]
        retired_map[kid] = merged

    if rp.is_file():
        try:
            raw = json.loads(rp.read_text(encoding="utf-8-sig", errors="replace"))
            if not isinstance(raw, (dict, list)):
                raise ValueError("retired_keys_root_not_dict_or_list")
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, str):
                        kb = _parse_key_hex(v)
                        if kb is None:
                            raise ValueError("retired_keys_invalid_hex_entry")
                        _merge_retired_entry(derive_key_id(kb), {
                            "key_hex": kb.hex(),
                            "retired_utc": now_iso,
                            "reason": "legacy_imported",
                            "revoked": False,
                        })
                    elif isinstance(v, dict):
                        if "revoked" in v and not isinstance(v.get("revoked"), bool):
                            raise ValueError("retired_keys_non_bool_revoked")
                        kh = v.get("key_hex")
                        if kh is not None and (not isinstance(kh, str) or _parse_key_hex(kh) is None):
                            raise ValueError("retired_keys_invalid_key_hex")
                        kb = _parse_key_hex(kh) if isinstance(kh, str) else None
                        kid = derive_key_id(kb) if kb is not None else str(k or "").strip().lower()
                        if not kid:
                            raise ValueError("retired_keys_missing_key_id")
                        _merge_retired_entry(kid, dict(v))
                    else:
                        raise ValueError("retired_keys_invalid_entry_type")
            else:
                for v in raw:
                    if isinstance(v, str):
                        kb = _parse_key_hex(v)
                        if kb is None:
                            raise ValueError("retired_keys_invalid_hex_entry")
                        _merge_retired_entry(derive_key_id(kb), {
                            "key_hex": kb.hex(),
                            "retired_utc": now_iso,
                            "reason": "legacy_imported",
                            "revoked": False,
                        })
                    elif isinstance(v, dict):
                        if "revoked" in v and not isinstance(v.get("revoked"), bool):
                            raise ValueError("retired_keys_non_bool_revoked")
                        raw_kid = v.get("key_id")
                        if raw_kid is not None and not isinstance(raw_kid, str):
                            raise ValueError("retired_keys_non_str_key_id")
                        kh = v.get("key_hex")
                        if kh is not None and (not isinstance(kh, str) or _parse_key_hex(kh) is None):
                            raise ValueError("retired_keys_invalid_key_hex")
                        kb = _parse_key_hex(kh) if isinstance(kh, str) else None
                        kid = derive_key_id(kb) if kb is not None else str(raw_kid or "").strip().lower()
                        if not kid:
                            raise ValueError("retired_keys_missing_key_id")
                        _merge_retired_entry(kid, dict(v))
                    else:
                        raise ValueError("retired_keys_invalid_entry_type")
        except Exception as exc:
            raise ValueError(f"corrupt_retired_keys_file:{type(exc).__name__}") from exc

    # Optional targeted revocation of an already-retired key ID without rotating active key
    if revoke_key_id:
        rk = str(revoke_key_id).strip().lower()
        active_kid = None
        if kp.is_file():
            akb = _parse_key_hex(kp.read_text(encoding="utf-8-sig", errors="replace"))
            if akb is not None:
                active_kid = derive_key_id(akb)
        if active_kid and rk == active_kid:
            raise ValueError("cannot_revoke_active_key_without_rotation:use_--revoke-old")
        if rk not in retired_map:
            raise KeyError(f"retired_key_id_not_found:{rk}")
        retired_map[rk]["revoked"] = True
        retired_map[rk]["revoked_utc"] = now_iso
        retired_map[rk]["revoke_reason"] = str(reason or "manual_revocation")[:200]
        atomic_write_json(rp, retired_map)
        _restrict_key_acl(rp)
        return {
            "ok": True,
            "action": "revoke_retired_key",
            "revoked_key_id": rk,
            "active_key_id": active_kid,
            "retired_count": len(retired_map),
            "rotated_utc": now_iso,
        }

    old_kb: bytes | None = None
    old_kid: str | None = None
    if kp.is_file():
        old_kb = _parse_key_hex(kp.read_text(encoding="utf-8-sig", errors="replace"))
        if old_kb is None:
            raise ValueError(f"corrupt_signing_key:{kp}")
        old_kid = derive_key_id(old_kb)
        _merge_retired_entry(old_kid, {
            "key_hex": old_kb.hex(),
            "retired_utc": now_iso,
            "reason": str(reason or "scheduled_rotation")[:200],
            "revoked": bool(revoke_old),
            **({"revoked_utc": now_iso} if revoke_old else {}),
        })
        atomic_write_json(rp, retired_map)
        _restrict_key_acl(rp)

    new_kb = secrets.token_bytes(32)
    new_kid = derive_key_id(new_kb)
    atomic_write_bytes(kp, (new_kb.hex() + "\n").encode("ascii"))
    _restrict_key_acl(kp)
    return {
        "ok": True,
        "action": "rotate_key",
        "old_key_id": old_kid,
        "new_key_id": new_kid,
        "revoked_old": bool(revoke_old) if old_kid else False,
        "retired_count": len(retired_map),
        "rotated_utc": now_iso,
    }


def cert_canonical_body(cert: dict[str, Any]) -> dict[str, Any]:
    """Return certificate payload excluding non-circular outer digest/attestation fields."""
    return {k: v for k, v in cert.items() if k not in ("certificate_sha256", "attestation")}


def compute_cert_digest(cert: dict[str, Any]) -> str:
    """Compute canonical certificate_sha256 over body (excluding certificate_sha256 & attestation)."""
    return sha256_canonical(cert_canonical_body(cert))


def compute_cert_hmac(
    key_bytes: bytes,
    key_id: str,
    cert_body: dict[str, Any],
    cert_sha256: str,
    *,
    domain: str = CERT_ATTESTATION_DOMAIN,
) -> str:
    """Compute domain-separated HMAC-SHA256 over key_id + cert_sha256 + canonical body."""
    msg = (
        f"{domain}\n{key_id}\n{cert_sha256}\n".encode("utf-8")
        + canonical_json_bytes(cert_body)
    )
    return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()


_AUTHORITATIVE_CERT_ENVELOPE_KEYS = frozenset({
    "schema",
    "cert_format_version",
    "issued_utc",
    "ttl_s",
    "expires_utc",
    "certificate_sha256",
    "attestation",
})


def sign_certificate_dict(
    cert_body: dict[str, Any],
    *,
    key_path: Path | None = None,
    ttl_s: int = DEFAULT_CERT_TTL_S,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Attach authoritative v2.1 freshness metadata, deterministic certificate_sha256, and HMAC-SHA256 attestation."""
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or ttl_s < 1 or ttl_s > MAX_CERT_TTL_S:
        raise ValueError(f"invalid_ttl_s:{ttl_s}(must be 1..{MAX_CERT_TTL_S})")
    issued_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    expires_dt = issued_dt + timedelta(seconds=ttl_s)

    base = {k: v for k, v in cert_body.items() if k not in _AUTHORITATIVE_CERT_ENVELOPE_KEYS}
    cert: dict[str, Any] = {
        "schema": "rsi.certificate.v1",
        "cert_format_version": CERT_FORMAT_VERSION,
        "issued_utc": format_utc_iso(issued_dt),
        "ttl_s": ttl_s,
        "expires_utc": format_utc_iso(expires_dt),
        **base,
    }
    body = cert_canonical_body(cert)
    cert_sha = sha256_canonical(body)
    key_bytes, key_id = load_or_create_signing_key(key_path, create_if_missing=True)
    sig_hex = compute_cert_hmac(key_bytes, key_id, body, cert_sha)
    cert["certificate_sha256"] = cert_sha
    cert["attestation"] = {
        "alg": CERT_ATTESTATION_ALG,
        "domain": CERT_ATTESTATION_DOMAIN,
        "key_id": key_id,
        "signature_hex": sig_hex,
    }
    return cert
