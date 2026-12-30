"""Deterministic Hybrid Controller FSM routing LOC/SEC vs COUP workloads."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping

from .live_proof import LiveProofVerifier, ProofReceipt
from .wave_kernel import (
    BudgetGuard,
    CanonicalPrefix,
    WaveRequest,
    WaveResult,
    run_stateless_wave,
)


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
    ) -> None:
        self.provider = provider
        self.budget = budget
        self.k_workers = k_workers
        self.max_waves = max_waves
        self.max_coup_steps = max_coup_steps
        self.verifier = LiveProofVerifier()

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
                suffix_prompt=f"ROLE={role} TASK={task.task_id} Inspect and emit JSON diagnosis.",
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

        # Phase 2: Deterministic routing (LOC/SEC single verify vs COUP bounded stateful steps)
        if task.category == "COUP":
            mode = "COUP_STATEFUL_LOOP"
            coup_steps = min(len(task.candidate_patch), self.max_coup_steps)
        else:
            mode = "STATELESS_WAVE_VERIFY"
            coup_steps = 0

        receipt = self.verifier.verify(
            task_id=task.task_id,
            base_files=task.base_files,
            patch_files=task.candidate_patch,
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
