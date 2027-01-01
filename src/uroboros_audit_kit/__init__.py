"""Uroboros Ops-Route Audit & Anti-Glass-Cage Kit (stdlib Python 3.10+)."""

from __future__ import annotations

from uroboros_audit_kit.cli import main
from uroboros_audit_kit.lint import expect_anchor_errors, expect_anchor_why, go_object_path_check
from uroboros_audit_kit.pedigree import (
    blast_radius,
    build_index,
    quarantine_cascade,
    quarantined_route_ids,
    unquarantine_cascade,
)
from uroboros_audit_kit.redact import out_tail, redact, tail
from uroboros_audit_kit.t0_audit import collect_state, evaluate

__version__ = "0.1.1"

__all__ = [
    "__version__",
    "blast_radius",
    "build_index",
    "collect_state",
    "evaluate",
    "expect_anchor_errors",
    "expect_anchor_why",
    "go_object_path_check",
    "main",
    "out_tail",
    "quarantine_cascade",
    "quarantined_route_ids",
    "redact",
    "tail",
    "unquarantine_cascade",
]
