"""integrity_airlock — Fail-closed local PII & Secret Airlock Proxy backed by crypto_utils (G3)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from integrity_mcp.crypto_utils import SECRET_PATTERNS

_PII_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PII_EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "PII_IPV4_PRIVATE",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
)


@dataclass
class AirlockResult:
    sanitized_text: str
    redactions: list[dict[str, Any]] = field(default_factory=list)
    hard_dropped_secrets: int = 0
    rehydratable_tokens: dict[str, str] = field(default_factory=dict)

    @property
    def clean(self) -> bool:
        return len(self.redactions) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "sanitized_text": self.sanitized_text,
            "redactions": list(self.redactions),
            "redaction_count": len(self.redactions),
            "hard_dropped_secrets": self.hard_dropped_secrets,
            "clean": self.clean,
        }


class LocalAirlock:
    """Fail-closed PII/secret sanitizer sharing crypto_utils.SECRET_PATTERNS (G3).

    Secrets are hard-dropped irreversibly; non-secret PII gets reversible placeholders.
    """

    def __init__(self, *, enforce_hard_drop: bool = True) -> None:
        self.enforce_hard_drop = enforce_hard_drop

    def scrub(self, text: str) -> AirlockResult:
        out = text
        redactions: list[dict[str, Any]] = []
        rehydratable: dict[str, str] = {}
        hard_dropped = 0
        seq = 0

        for kind, pattern in SECRET_PATTERNS:
            rule_id = f"SECRET_{kind.upper()}"

            def _replace_secret(match: re.Match[str], _rule: str = rule_id, _kind: str = kind) -> str:
                nonlocal hard_dropped, seq
                raw = match.group(0)
                digest12 = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
                seq += 1
                if self.enforce_hard_drop:
                    hard_dropped += 1
                    redactions.append({"rule_id": _rule, "sha256_prefix": digest12, "reversible": False})
                    if _kind == "url_password":
                        scheme, rest = raw.split("://", 1)
                        user = rest.split(":", 1)[0]
                        return f"{scheme}://{user}:<REDACTED:{_rule}:{digest12}>@"
                    return f"<REDACTED:{_rule}:{digest12}>"
                placeholder = f"<PII:{_rule}:{seq}>"
                rehydratable[placeholder] = raw
                redactions.append({"rule_id": _rule, "sha256_prefix": digest12, "reversible": True})
                return placeholder

            out = pattern.sub(_replace_secret, out)

        for rule_id, pattern in _PII_RULES:

            def _replace_pii(match: re.Match[str], _rule: str = rule_id) -> str:
                nonlocal seq
                raw = match.group(0)
                digest12 = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
                seq += 1
                placeholder = f"<PII:{_rule}:{seq}>"
                rehydratable[placeholder] = raw
                redactions.append({"rule_id": _rule, "sha256_prefix": digest12, "reversible": True})
                return placeholder

            out = pattern.sub(_replace_pii, out)

        return AirlockResult(
            sanitized_text=out,
            redactions=redactions,
            hard_dropped_secrets=hard_dropped,
            rehydratable_tokens=rehydratable,
        )

    def rehydrate(self, text: str, tokens: dict[str, str]) -> str:
        """Restore only reversible PII tokens; hard-dropped secrets can NEVER be rehydrated."""
        out = text
        for placeholder, original in tokens.items():
            if placeholder.startswith("<PII:"):
                out = out.replace(placeholder, original)
        return out
