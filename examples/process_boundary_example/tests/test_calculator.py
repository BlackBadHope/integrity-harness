"""Process-boundary tests using waveproof.boundary_helper (never imports candidate code)."""
from __future__ import annotations

import unittest

from waveproof.boundary_helper import call_candidate_json


class TestCalculatorIPC(unittest.TestCase):
    def test_add_positive(self) -> None:
        self.assertEqual(call_candidate_json("calculator.py", "add", 2, 3), 5)

    def test_add_negative(self) -> None:
        self.assertEqual(call_candidate_json("calculator.py", "add", -4, 7), 3)
