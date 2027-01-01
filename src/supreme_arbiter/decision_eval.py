"""Portable Decision Evaluator for Supreme Arbiter (zero private literals)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from integrity_hooks.decision_gate import SelectiveDecisionGate


@dataclass(frozen=True)
class EvalOutcome:
    decision: str
    score: float
    reasons: tuple[str, ...]
    receipt_sha256: str


def evaluate_arbiter_proposal(
    proposal: str,
    *,
    reversible: bool = True,
    confidence: float = 0.95,
    target_scope: str = "local",
    threshold: float = 0.85,
) -> EvalOutcome:
    gate = SelectiveDecisionGate(threshold=threshold, mode="selective")
    res = gate.evaluate(proposal, reversible=reversible, confidence=confidence, target_scope=target_scope)
    reasons = (res.reason,) + res.protected_classes
    return EvalOutcome(
        decision=res.action,
        score=res.confidence,
        reasons=reasons,
        receipt_sha256=res.receipt_sha256,
    )


def evaluate_batch(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for item in items:
        res = evaluate_arbiter_proposal(
            str(item.get("proposal", "")),
            reversible=bool(item.get("reversible", True)),
            confidence=float(item.get("confidence", 0.95)),
            target_scope=str(item.get("target_scope", "local")),
        )
        out.append({
            "id": item.get("id"),
            "decision": res.decision,
            "score": res.score,
            "reasons": list(res.reasons),
            "receipt_sha256": res.receipt_sha256,
        })
    return out
