"""Fail-closed secret redactor for diffs, logs, cmdlines, and Red-Team prompts."""
from __future__ import annotations

import re
from pathlib import Path

SECRET_FILE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[\\/])\.env(?:\.|$)", re.IGNORECASE),
    re.compile(r"\.(?:pem|key|p12|pfx|jks|kdbx)$", re.IGNORECASE),
    re.compile(r"(?:^|[\\/]).*(?:secret|credential|cookie|studio_api\.token|_token|\.token)", re.IGNORECASE),
    re.compile(r"(?:^|[\\/])signing_key(?:\.hex|_retired\.json)$", re.IGNORECASE),
)

_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("private_key_truncated", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n(?:[+-]?[ \t]*[A-Za-z0-9+/=]{4,}|[+-]?[ \t]*(?:Proc-Type|DEK-Info):[^\r\n]*)[ \t]*)+"
    )),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("anthropic_key", re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("github_pat", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9\-]{12,}")),
    ("aws_key", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("provider_token", re.compile(r"(?<![A-Za-z0-9])(?:glpat-[A-Za-z0-9_-]{18,}|gsk_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|cfat_[A-Za-z0-9_-]{20,})")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_header", re.compile(r"""(?i)\b(Authorization["']?\s*:\s*["']?(?:Bearer|Basic)\s+["']?)([^\s"']{10,})(["']?)""")),
    ("x_token_header", re.compile(r"""(?i)\b(X-[A-Za-z0-9\-]*Token["']?\s*:\s*["']?)([^\s"']{10,})(["']?)""")),
    ("secret_assign", re.compile(
        r"""(?i)(?<![A-Za-z0-9])((?:api_key|secret_key|signing_key|access_token|auth_token|private_key|password|cookie|client_secret)["']?\s*[:=]\s*["']?)([A-Za-z0-9+/=_\-\.!@#$%^&*:?~]{16,})(["']?)"""
    )),
)

# Anchored whole-value placeholder patterns ONLY (no unanchored substring bypasses; case-sensitive YOUR_* allowlist).
_FP_WHOLE_RE = re.compile(
    r"^(?:\[REDACTED(?::[a-z0-9_]+)?\]|\$\{[^}\s]+\}|<(?:64[-_]?HEX|SHA[-_]?256|HEX(?:64)?|YOUR(?:_[A-Z0-9]+)*|REDACTED|DUMMY|EXAMPLE|FAKE|PLACEHOLDER|CHANGEME|SAMPLE|MOCK|API[-_]?KEY|KEY|TOKEN|SECRET|PASSWORD|PASS|CREDENTIAL|CLIENT[-_]?SECRET|AUTH[-_]?TOKEN|ACCESS[-_]?TOKEN|PRIVATE[-_]?KEY|SIGNING[-_]?KEY|COOKIE|VALUE|HERE|REPLACE[-_]?ME|TBD|TODO)(?:[-_](?:HERE|VALUE|HEX|KEY|TOKEN|SECRET|PASS|PASSWORD|STR))?>|(?-i:YOUR_(?:API_KEY|KEY|TOKEN|SECRET|PASSWORD|PASS|CREDENTIAL|CLIENT_SECRET|AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_KEY|VALUE|HERE)(?:_HERE)?)"
    r"|(?:REDACTED|DUMMY|EXAMPLE|FAKE|PLACEHOLDER|CHANGEME|SAMPLE|MOCK)(?:[-_](?:KEY|TOKEN|SECRET|VALUE|PASS|PASSWORD|API_KEY|HEX|STR|123))?"
    r"|X{8,})$",
    re.IGNORECASE,
)


class SecretLeakResidualError(RuntimeError):
    """Raised fail-closed if a high-confidence secret survives redaction."""


def is_secret_path(path: Path | str) -> bool:
    s = str(path)
    return any(p.search(s) for p in SECRET_FILE_PATTERNS)


def _is_false_positive(val: str, *, allow_hex64: bool = True) -> bool:
    cleaned = val.strip().strip("\"'")
    if _FP_WHOLE_RE.fullmatch(cleaned):
        return True
    # Ignore pure 64-hex SHA-256 digests ONLY when not bound to an explicit secret key/header
    if allow_hex64 and len(cleaned) == 64 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
        return True
    return False


def redact_text(text: str) -> tuple[str, int]:
    """Scrub secrets from text and verify zero high-confidence leaks remain (fail-closed)."""
    if not text:
        return "", 0
    hits = 0
    out = text
    for name, pat in _SECRET_RULES:
        def _repl(m: re.Match[str], rule_name: str = name) -> str:
            nonlocal hits
            full = m.group(0)
            if rule_name in ("secret_assign", "bearer_header", "x_token_header"):
                val = m.group(2)
                if _is_false_positive(val, allow_hex64=False):
                    return full
                hits += 1
                return f"{m.group(1)}[REDACTED:{rule_name}]{m.group(3)}"
            if _is_false_positive(full, allow_hex64=True):
                return full
            hits += 1
            return f"[REDACTED:{rule_name}]"

        out = pat.sub(_repl, out)

    # Second pass verification (fail-closed invariant; relies strictly on anchored _FP_WHOLE_RE)
    for name, pat in _SECRET_RULES:
        allow_h64 = name not in ("secret_assign", "bearer_header", "x_token_header")
        for m in pat.finditer(out):
            val = m.group(2) if name in ("secret_assign", "bearer_header", "x_token_header") else m.group(0)
            if not _is_false_positive(val, allow_hex64=allow_h64):
                raise SecretLeakResidualError(f"Residual secret pattern survived redaction: {name}")
    return out, hits
