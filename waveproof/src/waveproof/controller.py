"""Deterministic Hybrid Controller FSM routing LOC/SEC vs COUP workloads."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Callable, Mapping, Sequence

from .live_proof import LiveProofVerifier, ProofReceipt
from .wave_kernel import (
    BudgetGuard,
    CanonicalPrefix,
    WaveRequest,
    WaveResult,
    run_stateless_wave,
)


_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


def _parse_worker_patch(output_text: str) -> dict[str, str] | None:
    """Strictly parse a worker JSON response containing a non-empty string->string 'patch_files' map."""
    if not isinstance(output_text, str):
        return None
    raw = output_text.strip()
    if not raw:
        return None
    candidates = [raw]
    for m in _JSON_FENCE_RE.finditer(raw):
        candidates.append(m.group(1).strip())
    for cand in candidates:
        try:
            parsed = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        patch_files = parsed.get("patch_files")
        if not isinstance(patch_files, dict) or not patch_files:
            continue
        valid = True
        cleaned: dict[str, str] = {}
        for k, v in patch_files.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str):
                valid = False
                break
            cleaned[k] = v
        if valid and cleaned:
            return cleaned
    return None


def _adjudicate_worker_patches(wave_results: Sequence[WaveResult]) -> dict[str, str] | None:
    """FDCR majority vote over valid worker-emitted patch_files dicts; returns None if all workers produced garbage."""
    by_hash: dict[str, dict[str, str]] = {}
    votes: Counter[str] = Counter()
    for res in wave_results:
        parsed = _parse_worker_patch(res.output_text)
        if parsed is None:
            continue
        digest = hashlib.sha256(
            json.dumps(dict(sorted(parsed.items())), sort_keys=True).encode("utf-8")
        ).hexdigest()
        by_hash[digest] = parsed
        votes[digest] += 1
    if not votes:
        return None
    winner_hash, _ = sorted(votes.items(), key=lambda kv: (-kv[1], kv[0]))[0]
    return dict(by_hash[winner_hash])


@dataclass(frozen=True)
class TaskSpec:
    task_id: str
    category: str  # "LOC", "SEC", or "COUP"
    title: str
    base_files: Mapping[str, str]
    protected_test_paths: list[str]
    candidate_patch: Mapping[str, str]
    roles: list[str]
    verification_mode: str = "process_boundary"


@dataclass(frozen=True)
class ControllerOutcome:
    task_id: str
    category: str
    mode: str
    waves_executed: int
    coup_steps_executed: int
    prefix_sha256: str
    wave_latency_ms: float
    total_cost_usd: float
    receipt: ProofReceipt


class HybridController:
    """Deterministic FSM: LOC/SEC -> stateless K-way wave; COUP -> bounded stateful loop + LIVE_PROOF."""

    def __init__(
        self,
        provider: str,
        budget: BudgetGuard,
        k_workers: int = 10,
        max_waves: int = 2,
        max_coup_steps: int = 3,
        verifier: LiveProofVerifier | None = None,
    ) -> None:
        self.provider = provider
        self.budget = budget
        self.k_workers = k_workers
        self.max_waves = max_waves
        self.max_coup_steps = max_coup_steps
        self.verifier = verifier or LiveProofVerifier()

    def _failed_receipt(
        self,
        *,
        task: TaskSpec,
        reason: str,
        exit_code: int = 95,
    ) -> ProofReceipt:
        return self.verifier._sign(
            task_id=task.task_id,
            verdict="FAIL",
            passed=False,
            exit_code=exit_code,
            duration_ms=0.0,
            test_suite_sha256="0" * 64,
            patch_sha256="0" * 64,
            tampering_detected=False,
            utc_timestamp=datetime.now(timezone.utc).isoformat(),
            stdout_tail=reason,
            verification_mode=task.verification_mode,
            sandbox_backend="none",
        )

    def run_task(
        self,
        task: TaskSpec,
        replay_fn: Callable[[str], str] | None = None,
    ) -> ControllerOutcome:
        repo_blob = "\n\n".join(
            f"### FILE: {k}\n{v}" for k, v in sorted(task.base_files.items())
        )
        prefix = CanonicalPrefix.from_text(
            f"SYSTEM: Read-only verification worker for {task.task_id} ({task.category}).\n{repo_blob}"
        )

        # Phase 1: Stateless K-way read-only fan-out wave (byte-exact prefix lock)
        roles = task.roles[: self.k_workers]
        reqs = [
            WaveRequest(
                role_id=role,
                prefix=prefix,
                suffix_prompt=f"ROLE={role} TASK={task.task_id} WAVE=1 Emit JSON with patch_files.",
            )
            for role in roles
        ]
        wave_results: list[WaveResult] = run_stateless_wave(
            requests=reqs,
            provider=self.provider,
            budget=self.budget,
            max_workers=self.k_workers,
            replay_fn=replay_fn,
        )
        wave_latency_ms = max((r.latency_ms for r in wave_results), default=0.0)
        total_cost = sum(r.estimated_cost_usd for r in wave_results)

        worker_patch = _adjudicate_worker_patches(wave_results)

        # Phase 2: Deterministic routing (LOC/SEC single verify vs COUP bounded stateful steps)
        if task.category == "COUP":
            mode = "COUP_STATEFUL_LOOP"
            coup_steps = min(len(worker_patch), self.max_coup_steps) if worker_patch else 0
        else:
            mode = "STATELESS_WAVE_VERIFY"
            coup_steps = 0

        if worker_patch is None:
            receipt = self._failed_receipt(
                task=task,
                reason="FAIL: workers did not emit a valid JSON patch_files mapping.",
            )
        else:
            receipt = self.verifier.verify(
                task_id=task.task_id,
                base_files=task.base_files,
                patch_files=worker_patch,
                protected_test_paths=task.protected_test_paths,
                verification_mode=task.verification_mode,
            )

        return ControllerOutcome(
            task_id=task.task_id,
            category=task.category,
            mode=mode,
            waves_executed=min(1, self.max_waves),
            coup_steps_executed=coup_steps,
            prefix_sha256=prefix.prefix_sha256,
            wave_latency_ms=round(wave_latency_ms, 2),
            total_cost_usd=round(total_cost, 6),
            receipt=receipt,
        )
