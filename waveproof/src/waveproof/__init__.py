"""Integrity Harness (waveproof) — Minimal Reproducible Slice v1.0.2."""

__version__ = "1.0.2"

from .wave_kernel import (
    MODEL_PRICING_USD_PER_M,
    BudgetGuard,
    CanonicalPrefix,
    ProviderError,
    WaveRequest,
    WaveResult,
    run_stateless_wave,
)
from .boundary_helper import (
    CandidateExecutionError,
    CandidateProcessResult,
    call_candidate_json,
    run_candidate_python,
)
from .controller import HybridController, TaskSpec, ControllerOutcome
from .live_proof import (
    LiveProofVerifier,
    ProofReceipt,
    SandboxConfig,
    SandboxUnavailableError,
    detect_sandbox_backend,
    verify_receipt_attestation,
    verify_receipt_checksum,
    verify_receipt_integrity,
)

__all__ = [
    "__version__",
    "CandidateExecutionError",
    "CandidateProcessResult",
    "run_candidate_python",
    "call_candidate_json",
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
    "SandboxConfig",
    "SandboxUnavailableError",
    "detect_sandbox_backend",
    "verify_receipt_attestation",
    "verify_receipt_checksum",
    "verify_receipt_integrity",
]
