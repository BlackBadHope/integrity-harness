"""integrity_immune — Compatibility facade backed by unified `integrity_hooks.policy` (G1)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from integrity_hooks.policy import POLICY_RULES, HookRequest, PolicyRule, evaluate_policy


@dataclass
class ImmuneVerdict:
    allowed: bool
    action: str = "none"
    blocked_by: list[str] = field(default_factory=list)
    shadow_hits: list[str] = field(default_factory=list)
    details: list[dict[str, Any]] = field(default_factory=list)


class ImmuneEngine:
    """Evaluates command strings through the unified token-based `POLICY_RULES` (G1)."""

    def __init__(self, rules: tuple[PolicyRule, ...] = POLICY_RULES) -> None:
        self.rules = rules

    def evaluate(self, text: str) -> ImmuneVerdict:
        req = HookRequest(
            event="PreToolUse",
            session_id="immune",
            tool_name="Bash",
            tool_input={"command": text or ""},
        )
        decision = evaluate_policy(req, rules=self.rules)
        blocked = list(decision.rule_ids) if decision.action == "deny" else []
        shadow = list(decision.rule_ids) if decision.action == "ask" else []
        details = (
            [{"rule_id": rid, "action": decision.action, "rationale": decision.reason} for rid in decision.rule_ids]
            if decision.rule_ids
            else []
        )
        return ImmuneVerdict(
            allowed=(decision.action != "deny"),
            action=decision.action,
            blocked_by=blocked,
            shadow_hits=shadow,
            details=details,
        )
