"""Selective Human Decision Gate unified with `integrity_hooks.policy` (G1).

Combines token-based unified policy checks with reversible-local vs protected-scope
escalation rules.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from integrity_hooks.policy import HookRequest, evaluate_policy

PROTECTED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("production_mutation", re.compile(r"(?i)\b(prod|production|cutover|deploy|rollback|restart\s+service|migration|drop\s+table)\b")),
    ("secrets_and_auth", re.compile(r"(?i)(?:\b(?:secrets?|credentials?|api[_-]?keys?|private[_-]?keys?|oauth|tokens?|passwords?)\b|(?:^|[\s/\\'\"])\.env\b)")),
    ("governance_hooks", re.compile(r"(?i)\b(hooks?|policy|killswitch|decision[_-]?gate|denylist|opsec)\b")),
    ("destructive_ops", re.compile(r"(?i)\b(rm\s+-rf|delete\s+all|truncate|force[_-]?push|reset\s+--hard|wipe)\b")),
    ("external_egress", re.compile(r"(?i)\b(git\s+push|pypi\s+upload|publish|send\s+email|post\s+public|charge|payments?)\b")),
)


@dataclass(frozen=True)
class GateDecision:
    action: str  # "AUTO_PROCEED" | "ESCALATE_HUMAN"
    reason: str
    protected_classes: tuple[str, ...] = field(default_factory=tuple)
    confidence: float = 0.0
    receipt_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "reason": self.reason,
            "protected_classes": list(self.protected_classes),
            "confidence": self.confidence,
            "receipt_sha256": self.receipt_sha256,
        }


class SelectiveDecisionGate:
    """Deterministic fail-closed decision gate unified with `integrity_hooks.policy`."""

    def __init__(self, *, threshold: float = 0.85, mode: str = "selective") -> None:
        if mode not in ("strict", "selective", "advisory"):
            raise ValueError(f"Unsupported gate mode: {mode}")
        self.threshold = float(threshold)
        self.mode = mode

    def evaluate(
        self,
        proposal: str,
        *,
        reversible: bool = True,
        confidence: float = 1.0,
        target_scope: str = "local",
    ) -> GateDecision:
        matched_list = [cls_name for cls_name, rx in PROTECTED_PATTERNS if rx.search(proposal or "")]
        pol = evaluate_policy(
            HookRequest(event="PreToolUse", session_id="gate", tool_name="Bash", tool_input={"command": proposal or ""})
        )
        for rid in pol.rule_ids:
            if rid != "POL-SHELL-ALLOWLIST" and rid not in matched_list:
                matched_list.append(rid)
        matched = tuple(matched_list)
        payload = json.dumps(
            {"proposal": proposal, "reversible": reversible, "confidence": confidence, "scope": target_scope, "matched": matched},
            sort_keys=True,
        ).encode("utf-8")
        receipt = hashlib.sha256(payload).hexdigest()

        if self.mode == "strict":
            return GateDecision("ESCALATE_HUMAN", "strict_mode_requires_owner_go", matched, confidence, receipt)

        if matched:
            return GateDecision("ESCALATE_HUMAN", "hard_rule_wall_triggered", matched, confidence, receipt)

        if not reversible or target_scope != "local":
            return GateDecision("ESCALATE_HUMAN", "non_local_or_irreversible_scope", matched, confidence, receipt)

        if confidence < self.threshold:
            return GateDecision("ESCALATE_HUMAN", "confidence_below_threshold", matched, confidence, receipt)

        return GateDecision("AUTO_PROCEED", "reversible_local_cleared", (), confidence, receipt)
