"""Fail-closed zero-echo secret scanner & redactor for Kahn Swarm artifacts."""
from __future__ import annotations

import re

_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{25,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*[\x27\x22]?[A-Za-z0-9_\-/.+=]{16,}"),
]


def assert_no_secrets(payload: str, *, context: str = "artifact") -> None:
    if not payload:
        return
    for pat in _SECRET_PATTERNS:
        if pat.search(payload):
            raise ValueError(f"Secret-like material blocked in {context} (zero-echo redaction)")


def redact_secrets_for_artifact(payload: str) -> str:
    if not payload:
        return payload
    out = payload
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out
