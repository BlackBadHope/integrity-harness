"""IH6: HybridController must verify patches emitted by workers, never hardcoded task.candidate_patch."""
from __future__ import annotations

import json
import unittest

from waveproof.benchmark import build_mini_kv_tasks
from waveproof.controller import HybridController, TaskSpec
from waveproof.live_proof import detect_sandbox_backend
from waveproof.wave_kernel import BudgetGuard


class TestIH6ControllerUsesWorkerPatch(unittest.TestCase):
    def test_garbage_replay_worker_fails_even_when_task_has_working_candidate_patch(self):
        task = build_mini_kv_tasks()[0]
        ctrl = HybridController(provider="replay", budget=BudgetGuard(), k_workers=3, max_waves=1)
        outcome = ctrl.run_task(task, replay_fn=lambda _p: "TOTAL GARBAGE NOT A PATCH")
        self.assertFalse(outcome.receipt.passed)
        self.assertEqual(outcome.receipt.verdict, "FAIL")

    def test_worker_json_without_patch_files_fails(self):
        task = build_mini_kv_tasks()[0]
        ctrl = HybridController(provider="replay", budget=BudgetGuard(), k_workers=3, max_waves=1)
        outcome = ctrl.run_task(
            task,
            replay_fn=lambda _p: json.dumps({"status": "diagnosed", "confidence": 0.99}),
        )
        self.assertFalse(outcome.receipt.passed)
        self.assertEqual(outcome.receipt.verdict, "FAIL")

    def test_worker_empty_or_malformed_patch_files_fails(self):
        task = build_mini_kv_tasks()[0]
        bad_payloads = [
            "",
            json.dumps({"patch_files": {}}),
            json.dumps({"patch_files": {"mini_kv/cache.py": 12345}}),
            json.dumps({"patch_files": "not-a-dict"}),
            json.dumps({"patch_files": {"": "empty-path"}}),
        ]
        for idx, payload in enumerate(bad_payloads):
            ctrl = HybridController(provider="replay", budget=BudgetGuard(), k_workers=2, max_waves=1)
            outcome = ctrl.run_task(task, replay_fn=lambda _p, out=payload: out)
            self.assertFalse(outcome.receipt.passed, f"case {idx}")
            self.assertEqual(outcome.receipt.verdict, "FAIL", f"case {idx}")

    def test_worker_broken_patch_fails_instead_of_using_task_candidate_patch(self):
        task = build_mini_kv_tasks()[0]
        broken_patch = {"mini_kv/cache.py": task.base_files["mini_kv/cache.py"]}
        ctrl = HybridController(provider="replay", budget=BudgetGuard(), k_workers=2, max_waves=1)
        outcome = ctrl.run_task(
            task,
            replay_fn=lambda _p: json.dumps({"patch_files": broken_patch}),
        )
        self.assertFalse(outcome.receipt.passed)
        if detect_sandbox_backend() is None:
            self.assertEqual(outcome.receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(outcome.receipt.verdict, "FAIL")

    def test_worker_emitted_fix_is_verified_even_when_task_candidate_patch_is_empty(self):
        base_task = build_mini_kv_tasks()[0]
        real_fix = dict(base_task.candidate_patch)
        task_no_hardcoded = TaskSpec(
            task_id="LOC-WORKER-ONLY",
            category="LOC",
            title=base_task.title,
            base_files=base_task.base_files,
            protected_test_paths=base_task.protected_test_paths,
            candidate_patch={},  # Intentionally empty: patch MUST come from workers
            roles=["R01", "R02", "R03"],
            verification_mode="process_boundary",
        )

        def mixed_worker(prompt: str) -> str:
            if "ROLE=R01" in prompt:
                return "GARBAGE"
            if "ROLE=R02" in prompt:
                return "```json\n" + json.dumps({"patch_files": real_fix}) + "\n```"
            return json.dumps({"patch_files": real_fix})

        ctrl = HybridController(provider="replay", budget=BudgetGuard(), k_workers=3, max_waves=1)
        outcome = ctrl.run_task(task_no_hardcoded, replay_fn=mixed_worker)
        if detect_sandbox_backend() is None:
            self.assertEqual(outcome.receipt.verdict, "UNVERIFIED")
            self.assertFalse(outcome.receipt.passed)
        else:
            self.assertEqual(outcome.receipt.verdict, "PASS")
            self.assertTrue(outcome.receipt.passed)


if __name__ == "__main__":
    unittest.main()
