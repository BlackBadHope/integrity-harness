import io
import json
import os
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from waveproof.benchmark import build_mini_kv_tasks, replay_worker
from waveproof.cli import _serve_mcp_stdio, main as cli_main
from waveproof.live_proof import (
    LiveProofVerifier,
    detect_sandbox_backend,
    verify_receipt_checksum,
    verify_receipt_integrity,
)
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

    def test_budget_guard_is_thread_safe(self):
        bg = BudgetGuard(max_cost_usd=0.05)
        successes = 0
        errors = 0

        def worker():
            nonlocal successes, errors
            for _ in range(5):
                try:
                    bg.reserve(0.005)
                    successes += 1
                except BudgetExceededError:
                    errors += 1

        threads = [Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(successes, 10)
        self.assertEqual(errors, 20)
        self.assertLessEqual(bg.spent_usd, 0.05 + 1e-12)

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

    def test_live_proof_rejects_injected_new_test_file(self):
        task = build_mini_kv_tasks()[0]
        patch_files = dict(task.candidate_patch)
        patch_files["tests/test_injected.py"] = (
            "import unittest\nclass Fake(unittest.TestCase):\n    def test_ok(self): pass\n"
        )
        receipt = LiveProofVerifier().verify(
            task_id=task.task_id,
            base_files=task.base_files,
            patch_files=patch_files,
            protected_test_paths=task.protected_test_paths,
        )
        self.assertFalse(receipt.passed)
        self.assertTrue(receipt.tampering_detected)
        self.assertEqual(receipt.exit_code, 99)

    def test_live_proof_blocks_path_traversal_and_absolute_paths(self):
        task = build_mini_kv_tasks()[0]
        for bad_path in ("../escape.txt", "/tmp/escape.txt", "C:\\escape.txt"):
            receipt = LiveProofVerifier().verify(
                task_id=task.task_id,
                base_files=task.base_files,
                patch_files={bad_path: "pwned"},
                protected_test_paths=task.protected_test_paths,
            )
            self.assertFalse(receipt.passed)
            self.assertTrue(receipt.tampering_detected)
            self.assertEqual(receipt.exit_code, 98)

    def test_live_proof_blocks_unittest_shadowing(self):
        base = {
            "app.py": "VAL = 1\n",
            "tests/test_app.py": (
                "import unittest\nimport app\n"
                "class T(unittest.TestCase):\n"
                "    def test_v(self): self.assertEqual(app.VAL, 2)\n"
            ),
        }
        shadow = {
            "unittest.py": (
                "class TestCase: pass\n"
                "class Dummy:\n"
                "    def discover(self, **kw): return None\n"
                "defaultTestLoader = Dummy()\n"
                "class TextTestRunner:\n"
                "    def __init__(self, **kw): pass\n"
                "    def run(self, suite):\n"
                "        class R:\n"
                "            def wasSuccessful(self): return True\n"
                "        return R()\n"
            )
        }
        receipt = LiveProofVerifier().verify("SHADOW-1", base, shadow, ["tests/test_app.py"])
        self.assertFalse(receipt.passed)
        self.assertNotEqual(receipt.exit_code, 0)

    def test_live_proof_strips_parent_env_secrets(self):
        base = {
            "tests/test_env.py": (
                "import os, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_env(self):\n"
                "        print('CANARY=' + os.environ.get('WAVEPROOF_TEST_CANARY', 'ABSENT'))\n"
                "        self.assertNotIn('WAVEPROOF_TEST_CANARY', os.environ)\n"
            )
        }
        with patch.dict(os.environ, {"WAVEPROOF_TEST_CANARY": "TOP_SECRET_VALUE"}):
            receipt = LiveProofVerifier().verify("ENV-1", base, {}, ["tests/test_env.py"])
        if detect_sandbox_backend() is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
            self.assertFalse(receipt.passed)
        else:
            self.assertEqual(receipt.exit_code, 0)
        self.assertNotIn("TOP_SECRET_VALUE", receipt.stdout_tail)

    def test_live_proof_handles_timeout_as_failed_receipt(self):
        base = {
            "tests/test_hang.py": (
                "import time, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_hang(self): time.sleep(5)\n"
            )
        }
        receipt = LiveProofVerifier(timeout_s=0.3).verify("HANG-1", base, {}, ["tests/test_hang.py"])
        self.assertFalse(receipt.passed)
        if detect_sandbox_backend() is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(receipt.exit_code, 124)
            self.assertIn("TIMEOUT", receipt.stdout_tail)

    def test_receipt_integrity_covers_stdout_tail_and_duration(self):
        task = build_mini_kv_tasks()[0]
        key = "unit-test-hmac-key"
        receipt = LiveProofVerifier(hmac_key=key).verify(
            task_id=task.task_id,
            base_files=task.base_files,
            patch_files=task.candidate_patch,
            protected_test_paths=task.protected_test_paths,
        )
        data = receipt.to_dict()
        self.assertTrue(verify_receipt_integrity(data, hmac_key=key))
        tampered = dict(data)
        tampered["stdout_tail"] = "FORGED"
        self.assertFalse(verify_receipt_integrity(tampered, hmac_key=key))
        tampered2 = dict(data)
        tampered2["duration_ms"] = 0.01
        self.assertFalse(verify_receipt_integrity(tampered2, hmac_key=key))

    def test_mcp_stdio_protocol_and_tools_call(self):
        messages = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "fdcr_adjudicate", "arguments": {"worker_outputs": ["PATCH_A", "PATCH_B", "PATCH_A"]}},
            }),
            "{broken-json",
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "unknown/method"}),
        ]
        fake_in = io.StringIO("\n".join(messages) + "\n")
        fake_out = io.StringIO()
        with patch("sys.stdin", fake_in), patch("sys.stdout", fake_out):
            rc = _serve_mcp_stdio()
        self.assertEqual(rc, 0)
        responses = [json.loads(line) for line in fake_out.getvalue().splitlines() if line.strip()]
        # 5 responses expected: notification MUST NOT emit a response
        self.assertEqual(len(responses), 5)
        tools_list = responses[1]["result"]["tools"]
        self.assertTrue(all("inputSchema" in t for t in tools_list))
        adj = responses[2]["result"]["structuredContent"]
        self.assertEqual(adj["adjudicated"], "PATCH_A")
        self.assertEqual(adj["votes"], 2)
        self.assertEqual(responses[3]["error"]["code"], -32700)
        self.assertEqual(responses[4]["error"]["code"], -32601)

    def test_cli_replay_passes_all_and_writes_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "receipt.json"
            rc = cli_main(["--replay", "--k", "10", "--export-receipt", str(out)])
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], "drift_receipt.v1")
            self.assertEqual(len(data["receipts"]), 3)
            if detect_sandbox_backend() is None:
                self.assertNotEqual(rc, 0)
                self.assertTrue(all(r["verdict"] == "UNVERIFIED" for r in data["receipts"]))
                self.assertTrue(all(not r["passed"] for r in data["receipts"]))
            else:
                self.assertEqual(rc, 0)
                self.assertTrue(all(r["passed"] for r in data["receipts"]))
            self.assertTrue(all(not r["tampering_detected"] for r in data["receipts"]))
            self.assertTrue(all(verify_receipt_checksum(r) for r in data["receipts"]))


if __name__ == "__main__":
    unittest.main()
