"""Digest-bound test execution cache and rate-limited monitor gate."""

from __future__ import annotations

from evidence_gate.core import build_parser, main, observe, run_evidence
from evidence_gate.runner import find_cached_pass, parse_test_count
from evidence_gate.storage import (
    POLICY_VERSION,
    SCHEMA_VERSION,
    BusyError,
    FileLease,
    PolicyError,
    environment_fingerprint,
    hash_artifacts,
)

__version__ = "0.1.3"

__all__ = [
    "POLICY_VERSION",
    "SCHEMA_VERSION",
    "BusyError",
    "FileLease",
    "PolicyError",
    "__version__",
    "build_parser",
    "environment_fingerprint",
    "find_cached_pass",
    "hash_artifacts",
    "main",
    "observe",
    "parse_test_count",
    "run_evidence",
]
