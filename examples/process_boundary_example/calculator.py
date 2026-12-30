"""Buggy base calculator used by the process_boundary example."""
from __future__ import annotations


def add(a: int, b: int) -> int:
    # Intentional bug: subtracts instead of adding.
    return a - b
