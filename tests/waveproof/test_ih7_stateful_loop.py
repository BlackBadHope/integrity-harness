"""IH7: COUP_STATEFUL_LOOP and max_waves must genuinely control wave and stateful step execution."""
from __future__ import annotations

import json
import unittest

from waveproof.benchmark import build_mini_kv_tasks
from waveproof.controller import HybridController
from waveproof.live_proof import detect_sandbox_backend
from waveproof.wave_kernel import BudgetGuard


class TestIH7StatefulLoopAndMaxWaves(unittest.TestCase):
    def test_negative_max_waves_or_max_coup_steps_rejected(self):
        with self.assertRaises(ValueError):
            HybridController(provider="replay", budget=BudgetGuard(), max_waves=-1)
        with self.assertRaises(ValueError):
            HybridController(provider="replay", budget=BudgetGuard(), max_coup_steps=-1)

    def test_max_waves_zero_executes_zero_waves_and_zero_worker_calls(self):
        tasks = build_mini_kv_tasks()
        for task in (tasks[0], tasks[2]):  # LOC-1 and COUP-1
            calls: list[str] = []
            ctrl = HybridController(
                provider="replay",
                budget=BudgetGuard(),
                k_workers=3,
                max_waves=0,
                max_coup_steps=3,
            )
            outcome = ctrl.run_task(task, replay_fn=lambda p: (calls.append(p), "garbage")[1])
            self.assertEqual(len(calls), 0, task.task_id)
            self.assertEqual(outcome.waves_executed, 0, task.task_id)
            self.assertEqual(outcome.coup_steps_executed, 0, task.task_id)
            self.assertFalse(outcome.receipt.passed, task.task_id)
            self.assertEqual(outcome.receipt.verdict, "FAIL", task.task_id)

    def test_max_waves_controls_multi_wave_retry_and_early_stop(self):
        task = build_mini_kv_tasks()[0]  # LOC-1
        real_fix = dict(task.candidate_patch)

        def wave2_fixer(prompt: str) -> str:
            if "WAVE=2" in prompt:
                return json.dumps({"patch_files": real_fix})
            return "wave1_garbage"

        ctrl1 = HybridController(provider="replay", budget=BudgetGuard(), k_workers=2, max_waves=1)
        o1 = ctrl1.run_task(task, replay_fn=wave2_fixer)
        self.assertEqual(o1.waves_executed, 1)
        self.assertFalse(o1.receipt.passed)
        self.assertEqual(o1.receipt.verdict, "FAIL")

        ctrl3 = HybridController(provider="replay", budget=BudgetGuard(), k_workers=2, max_waves=3)
        o3 = ctrl3.run_task(task, replay_fn=wave2_fixer)
        self.assertEqual(o3.waves_executed, 2, "Must stop early at wave 2 once fix or UNVERIFIED is reached")
        if detect_sandbox_backend() is None:
            self.assertEqual(o3.receipt.verdict, "UNVERIFIED")
            self.assertFalse(o3.receipt.passed)
        else:
            self.assertEqual(o3.receipt.verdict, "PASS")
            self.assertTrue(o3.receipt.passed)

    def test_coup_stateful_loop_merges_incremental_patches_and_stops_early(self):
        coup = build_mini_kv_tasks()[2]  # COUP-1
        models_fix = {"mini_kv/models.py": coup.candidate_patch["mini_kv/models.py"]}
        store_fix = {"mini_kv/store.py": coup.candidate_patch["mini_kv/store.py"]}
        seen_prompts: list[str] = []

        def incremental_worker(prompt: str) -> str:
            seen_prompts.append(prompt)
            if "STEP=1" in prompt:
                return json.dumps({"patch_files": store_fix})
            return json.dumps({"patch_files": models_fix})

        # With max_coup_steps=0: only wave 1 runs (partial patch -> fails on Linux, UNVERIFIED on Windows)
        ctrl0 = HybridController(
            provider="replay", budget=BudgetGuard(), k_workers=2, max_waves=1, max_coup_steps=0
        )
        o0 = ctrl0.run_task(coup, replay_fn=incremental_worker)
        self.assertEqual(o0.mode, "COUP_STATEFUL_LOOP")
        self.assertEqual(o0.coup_steps_executed, 0)
        self.assertFalse(o0.receipt.passed)

        # With max_coup_steps=3: on Linux wave 1 fails -> step 1 merges store.py -> PASS and stops at step 1!
        seen_prompts.clear()
        ctrl3 = HybridController(
            provider="replay", budget=BudgetGuard(), k_workers=2, max_waves=1, max_coup_steps=3
        )
        o3 = ctrl3.run_task(coup, replay_fn=incremental_worker)
        self.assertEqual(o3.mode, "COUP_STATEFUL_LOOP")
        if detect_sandbox_backend() is None:
            self.assertEqual(o3.receipt.verdict, "UNVERIFIED")
            self.assertFalse(o3.receipt.passed)
        else:
            self.assertEqual(o3.coup_steps_executed, 1)
            self.assertEqual(o3.receipt.verdict, "PASS")
            self.assertTrue(o3.receipt.passed)
            self.assertTrue(any("STEP=1" in p for p in seen_prompts))

    def test_coup_max_coup_steps_bounds_recovery_across_all_platforms(self):
        coup = build_mini_kv_tasks()[2]  # COUP-1
        full_fix = dict(coup.candidate_patch)

        def step2_worker(prompt: str) -> str:
            if "STEP=2" in prompt:
                return json.dumps({"patch_files": full_fix})
            return "not-a-patch-yet"

        ctrl_tight = HybridController(
            provider="replay", budget=BudgetGuard(), k_workers=2, max_waves=1, max_coup_steps=1
        )
        o_tight = ctrl_tight.run_task(coup, replay_fn=step2_worker)
        self.assertEqual(o_tight.mode, "COUP_STATEFUL_LOOP")
        self.assertEqual(o_tight.coup_steps_executed, 1)
        self.assertEqual(o_tight.receipt.verdict, "FAIL")
        self.assertFalse(o_tight.receipt.passed)

        ctrl_enough = HybridController(
            provider="replay", budget=BudgetGuard(), k_workers=2, max_waves=1, max_coup_steps=3
        )
        o_enough = ctrl_enough.run_task(coup, replay_fn=step2_worker)
        self.assertEqual(o_enough.mode, "COUP_STATEFUL_LOOP")
        self.assertEqual(o_enough.coup_steps_executed, 2)
        if detect_sandbox_backend() is None:
            self.assertEqual(o_enough.receipt.verdict, "UNVERIFIED")
            self.assertFalse(o_enough.receipt.passed)
        else:
            self.assertEqual(o_enough.receipt.verdict, "PASS")
            self.assertTrue(o_enough.receipt.passed)


if __name__ == "__main__":
    unittest.main()
