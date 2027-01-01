"""crypto_utils.py — Canonical JSON, SHA-256, External Keyring, and Unified Secret Detector (G3).

100% Python 3.10-3.13 stdlib, zero external dependencies.
Raw signing secrets NEVER enter SQLite; they are stored in a user-restricted keyfile
outside the workspace root.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64

_SECRET_KV_KEYS = (
    r"aws_secret_access_key|aws_session_token|secret_access_key|secret_key|"
    r"access_key|client_secret|signing_secret|webhook_secret|signing_key|"
    r"api_key|apikey|access_token|refresh_token|auth_token|bearer_token|"
    r"id_token|session_token|private_key|encryption_key|master_key|"
    r"secret|token"
)
_KV_VALUE_EXPR = (
    r"(?!(?:['\"]?(?:true|false|none|null|undefined|empty)['\"]?(?:[\s,;}\])]|$)))"
    r"(?!(?:['\"]?(?:\[REDACTED:|<REDACTED:|<PII:)))"
    r"(?:'[^'\r\n]{4,}'|\"[^\"\r\n]{4,}\"|[^\s'\"&;,}\])<>\[\]]{4,})"
)

# Single unified high-precision secret detector shared by integrity_mcp and integrity_airlock (G3/M6).
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("openai_sk", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprse]-[0-9A-Za-z-]{10,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_header", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*")),
    ("basic_auth_header", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}")),
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        ),
    ),
    ("url_password", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
    (
        "password_kv",
        re.compile(
            rf"(?i)(?<!REDACTED:)(?<!PII:)(?:['\"])?\b(?:[A-Za-z0-9_]*_)?(?:password|passwd|pwd|passphrase|passcode|pass)\b(?:['\"])?\s*[:=]\s*{_KV_VALUE_EXPR}"
        ),
    ),
    (
        "secret_kv",
        re.compile(
            rf"(?i)(?<!REDACTED:)(?<!PII:)(?:['\"])?\b(?:(?:[A-Za-z0-9_]*_)?(?:{_SECRET_KV_KEYS})|[A-Za-z0-9_]+_pat)\b(?:['\"])?\s*[:=]\s*{_KV_VALUE_EXPR}"
        ),
    ),
)

# Backwards-compatible internal alias
_SECRET_PATTERNS = SECRET_PATTERNS


def utc_ms() -> int:
    return int(time.time() * 1000)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def find_secret_hashes(text: str) -> set[tuple[str, str]]:
    """Return {(kind, sha256_prefix)} for every secret detected in text (never returns raw secret)."""
    found: set[tuple[str, str]] = set()
    if not text:
        return found
    for kind, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            found.add((kind, sha256_hex(m.group(0))[:16]))
    return found


def redact_secrets(text: str) -> str:
    """Scrub all matched secret patterns from text while preserving structure."""
    if not text:
        return text
    out = text
    for kind, pat in SECRET_PATTERNS:
        if kind == "url_password":
            out = pat.sub(
                lambda m: m.group(0).split("://", 1)[0]
                + "://"
                + m.group(0).split("://", 1)[1].split(":", 1)[0]
                + ":[REDACTED:url_password]@",
                out,
            )
        else:
            out = pat.sub(f"[REDACTED:{kind}]", out)
    return out


def scrub_nested(val: Any) -> Any:
    """Recursively redact secrets from strings, dicts, lists, and tuples."""
    if isinstance(val, str):
        return redact_secrets(val)
    if isinstance(val, dict):
        return {str(k): scrub_nested(v) for k, v in val.items()}
    if isinstance(val, list):
        return [scrub_nested(x) for x in val]
    if isinstance(val, tuple):
        return [scrub_nested(x) for x in val]
    return val


def wrap_untrusted_taint(text: str, *, source: str) -> tuple[str, str]:
    """Fence untrusted external/web text inside random-nonce tags to mitigate prompt injection."""
    nonce = secrets.token_hex(8)
    safe = redact_secrets(text)
    wrapped = (
        f'<UNTRUSTED_DATA source="{source}" nonce="{nonce}">\n'
        f"{safe}\n"
        f"</UNTRUSTED_DATA nonce=\"{nonce}\">"
    )
    return wrapped, nonce


class ExternalKeyring:
    """File-backed HMAC-SHA256 signing keyring stored strictly OUTSIDE SQLite and workspace jail."""

    def __init__(self, key_file: Path) -> None:
        self.key_file = Path(key_file).expanduser().resolve()
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        self._keys: dict[str, bytes] = {}
        self._active_kid: str = ""
        self._load_or_init()

    def _restrict_permissions(self) -> None:
        if os.name != "nt":
            try:
                os.chmod(self.key_file, 0o600)
            except OSError:
                pass

    def _load_or_init(self) -> None:
        if self.key_file.is_file():
            raw = json.loads(self.key_file.read_text(encoding="utf-8"))
            self._active_kid = str(raw["active_kid"])
            for kid, b64k in raw["keys"].items():
                self._keys[str(kid)] = base64.urlsafe_b64decode(b64k.encode("ascii"))
            if self._active_kid not in self._keys:
                raise ValueError("Corrupt keyring: active_kid missing from keys")
            return
        kid = f"hmac-v1-{secrets.token_hex(6)}"
        secret_bytes = secrets.token_bytes(32)
        self._active_kid = kid
        self._keys = {kid: secret_bytes}
        self._persist()

    def _persist(self) -> None:
        payload = {
            "schema": "integrity-keyring/v1",
            "active_kid": self._active_kid,
            "keys": {
                kid: base64.urlsafe_b64encode(kb).decode("ascii")
                for kid, kb in self._keys.items()
            },
        }
        tmp = self.key_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.key_file)
        self._restrict_permissions()

    @property
    def active_key_id(self) -> str:
        return self._active_kid

    def rotate(self) -> str:
        """Mint a new active key while retaining prior keys for historical verification."""
        new_kid = f"hmac-v1-{secrets.token_hex(6)}"
        self._keys[new_kid] = secrets.token_bytes(32)
        self._active_kid = new_kid
        self._persist()
        return new_kid

    def sign(self, domain: str, payload: dict[str, Any], *, key_id: str | None = None) -> dict[str, str]:
        kid = key_id or self._active_kid
        secret_bytes = self._keys.get(kid)
        if secret_bytes is None:
            raise KeyError(f"Unknown signing key_id: {kid}")
        msg = f"{domain}:{canonical_json(payload)}".encode()
        sig = hmac.new(secret_bytes, msg, hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return {"sig_alg": "hmac-sha256", "key_id": kid, "sig_b64": sig_b64}

    def verify(self, domain: str, payload: dict[str, Any], *, key_id: str, sig_b64: str) -> bool:
        secret_bytes = self._keys.get(key_id)
        if secret_bytes is None:
            return False
        msg = f"{domain}:{canonical_json(payload)}".encode()
        expected = hmac.new(secret_bytes, msg, hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected).decode("ascii").rstrip("=")
        return hmac.compare_digest(expected_b64, sig_b64)
