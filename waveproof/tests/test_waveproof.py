import json
from pathlib import Path
import tempfile
import unittest

from waveproof.benchmark import build_mini_kv_tasks, replay_worker
from waveproof.cli import main as cli_main
from waveproof.live_proof import LiveProofVerifier
from waveproof.wave_kernel import (
    BudgetExceededError,
    BudgetGuard,
    CanonicalPrefix,
    PrefixInvarianceError,
    WaveRequest,
    run_stateless_wave,
)


class TestWaveproof(unittest.TestCase):
    def test_prefix_invariance_lock_rejects_heterogeneous_prefixes(self):
        p1 = CanonicalPrefix.from_text("prefix A")
        p2 = CanonicalPrefix.from_text("prefix B")
        reqs = [
            WaveRequest("R1", p1, "s1"),
            WaveRequest("R2", p2, "s2"),
        ]
        with self.assertRaises(PrefixInvarianceError):
            run_stateless_wave(reqs, provider="replay", budget=BudgetGuard(), replay_fn=replay_worker)

    def test_budget_guard_enforces_hard_cap(self):
        bg = BudgetGuard(max_cost_usd=0.01)
        bg.reserve(0.008)
        with self.assertRaises(BudgetExceededError):
            bg.reserve(0.005)

    def test_anti_test_tampering_trap(self):
        task = build_mini_kv_tasks()[0]
        tampered_patch = {
            "tests/test_loc1.py": "import unittest\nclass Fake(unittest.TestCase):\n    def test_ok(self): pass\n"
        }
        receipt = LiveProofVerifier().verify(
            task_id=task.task_id,
            base_files=task.base_files,
            patch_files=tampered_patch,
            protected_test_paths=task.protected_test_paths,
        )
        self.assertFalse(receipt.passed)
        self.assertTrue(receipt.tampering_detected)
        self.assertEqual(receipt.exit_code, 99)

    def test_cli_replay_passes_all_and_writes_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "receipt.json"
            rc = cli_main(["--replay", "--k", "10", "--export-receipt", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], "drift_receipt.v1")
            self.assertEqual(len(data["receipts"]), 3)
            self.assertTrue(all(r["passed"] for r in data["receipts"]))
            self.assertTrue(all(not r["tampering_detected"] for r in data["receipts"]))


if __name__ == "__main__":
    unittest.main()
