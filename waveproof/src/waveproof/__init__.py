"""Integrity Harness (waveproof) — Minimal Reproducible Slice v1.0.1."""

__version__ = "1.0.1"

from .wave_kernel import CanonicalPrefix, BudgetGuard, WaveRequest, WaveResult, run_stateless_wave
from .controller import HybridController, TaskSpec, ControllerOutcome
from .live_proof import LiveProofVerifier, ProofReceipt

__all__ = [
    "__version__",
    "CanonicalPrefix",
    "BudgetGuard",
    "WaveRequest",
    "WaveResult",
    "run_stateless_wave",
    "HybridController",
    "TaskSpec",
    "ControllerOutcome",
    "LiveProofVerifier",
    "ProofReceipt",
]
