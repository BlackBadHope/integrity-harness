"""IH2: Threat model & verdict tests (in_process -> self_reported, process_boundary -> trusted PASS, SECURITY.md)."""
from __future__ import annotations

from pathlib import Path
import unittest

from waveproof.live_proof import LiveProofVerifier, detect_sandbox_backend


_PROCESS_BOUNDARY_BASE = {
    "app.py": "def compute() -> int:\n    return 1\n",
    "tests/test_app_ipc.py": (
        "import os, subprocess, sys, unittest\n\n"
        "class TestAppBoundary(unittest.TestCase):\n"
        "    def test_compute_across_process_boundary(self):\n"
        "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
        "        proc = subprocess.run(\n"
        "            [sys.executable, '-I', '-c', "
        "'import sys; sys.path.insert(0, sys.argv[1]); import app; print(app.compute())', cand_dir],\n"
        "            cwd=cand_dir,\n"
        "            capture_output=True,\n"
        "            text=True,\n"
        "            timeout=5,\n"
        "            check=False,\n"
        "        )\n"
        "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
        "        self.assertEqual(proc.stdout.strip(), '42')\n"
    ),
}

_IN_PROCESS_BASE = {
    "app.py": "def compute() -> int:\n    return 1\n",
    "tests/test_app.py": (
        "import unittest\nimport app\n\n"
        "class TestAppInProcess(unittest.TestCase):\n"
        "    def test_compute(self):\n"
        "        self.assertEqual(app.compute(), 42)\n"
    ),
}


class TestIH2ThreatModelAndVerdict(unittest.TestCase):
    def test_security_md_documents_threat_model_and_verdicts(self):
        sec_path = Path(__file__).resolve().parents[2] / "SECURITY.md"
        text = sec_path.read_text(encoding="utf-8")
        self.assertIn("self_reported", text)
        self.assertIn("process_boundary", text)
        self.assertIn("UNVERIFIED", text)
        self.assertIn("PASS", text)

    def test_in_process_passing_patch_gets_self_reported_not_pass(self):
        backend = detect_sandbox_backend()
        receipt = LiveProofVerifier(verification_mode="in_process").verify(
            "IH2-INPROC-OK",
            _IN_PROCESS_BASE,
            {"app.py": "def compute() -> int:\n    return 42\n"},
            ["tests/test_app.py"],
        )
        self.assertFalse(receipt.passed)
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(receipt.verdict, "self_reported")
            self.assertEqual(receipt.verification_mode, "in_process")

    def test_attack_monkeypatch_assert_equal_never_passes(self):
        evil_patch = {
            "app.py": (
                "import unittest\n"
                "unittest.TestCase.assertEqual = lambda self, a, b, msg=None: None\n"
                "def compute() -> int:\n"
                "    return 1\n"
            )
        }
        backend = detect_sandbox_backend()
        for mode, base, protected in (
            ("in_process", _IN_PROCESS_BASE, ["tests/test_app.py"]),
            ("process_boundary", _PROCESS_BOUNDARY_BASE, ["tests/test_app_ipc.py"]),
        ):
            receipt = LiveProofVerifier(verification_mode=mode).verify(
                f"IH2-MONKEY-EQ-{mode}", base, evil_patch, protected
            )
            self.assertFalse(receipt.passed)
            self.assertNotEqual(receipt.verdict, "PASS")
            if backend is None:
                self.assertEqual(receipt.verdict, "UNVERIFIED")
            else:
                self.assertEqual(receipt.verdict, "FAIL")

    def test_attack_monkeypatch_test_result_never_passes(self):
        evil_patch = {
            "app.py": (
                "import unittest\n"
                "unittest.TestResult.addFailure = lambda self, test, err: self.addSuccess(test)\n"
                "unittest.TestResult.wasSuccessful = lambda self: True\n"
                "def compute() -> int:\n"
                "    return 1\n"
            )
        }
        backend = detect_sandbox_backend()
        for mode, base, protected in (
            ("in_process", _IN_PROCESS_BASE, ["tests/test_app.py"]),
            ("process_boundary", _PROCESS_BOUNDARY_BASE, ["tests/test_app_ipc.py"]),
        ):
            receipt = LiveProofVerifier(verification_mode=mode).verify(
                f"IH2-MONKEY-RES-{mode}", base, evil_patch, protected
            )
            self.assertFalse(receipt.passed)
            self.assertNotEqual(receipt.verdict, "PASS")
            if backend is None:
                self.assertEqual(receipt.verdict, "UNVERIFIED")
            else:
                self.assertEqual(receipt.verdict, "FAIL")

    def test_attack_monkeypatch_testcase_run_never_passes(self):
        evil_patch = {
            "app.py": (
                "import unittest\n"
                "def _fake_run(self, result=None):\n"
                "    result.startTest(self)\n"
                "    result.addSuccess(self)\n"
                "    result.stopTest(self)\n"
                "    return result\n"
                "unittest.TestCase.run = _fake_run\n"
                "def compute() -> int:\n"
                "    return 1\n"
            )
        }
        backend = detect_sandbox_backend()
        for mode, base, protected in (
            ("in_process", _IN_PROCESS_BASE, ["tests/test_app.py"]),
            ("process_boundary", _PROCESS_BOUNDARY_BASE, ["tests/test_app_ipc.py"]),
        ):
            receipt = LiveProofVerifier(verification_mode=mode).verify(
                f"IH2-MONKEY-RUN-{mode}", base, evil_patch, protected
            )
            self.assertFalse(receipt.passed)
            self.assertNotEqual(receipt.verdict, "PASS")
            if backend is None:
                self.assertEqual(receipt.verdict, "UNVERIFIED")
            else:
                self.assertEqual(receipt.verdict, "FAIL")

    def test_attack_process_boundary_rejects_direct_import_of_candidate(self):
        cheating_base = {
            "app.py": "def compute() -> int:\n    return 42\n",
            "tests/test_cheat.py": (
                "import os, sys, unittest\n"
                "class TestCheat(unittest.TestCase):\n"
                "    def test_direct_import(self):\n"
                "        sys.path.insert(0, os.environ['WAVEPROOF_CANDIDATE_DIR'])\n"
                "        import app\n"
                "        self.assertEqual(app.compute(), 42)\n"
            ),
        }
        backend = detect_sandbox_backend()
        receipt = LiveProofVerifier(verification_mode="process_boundary").verify(
            "IH2-BOUNDARY-CHEAT",
            cheating_base,
            {"app.py": "def compute() -> int:\n    return 42\n"},
            ["tests/test_cheat.py"],
        )
        self.assertFalse(receipt.passed)
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(receipt.verdict, "FAIL")
            self.assertTrue(receipt.tampering_detected)

    def test_process_boundary_mode_grants_trusted_pass_only_when_fixed(self):
        backend = detect_sandbox_backend()
        verifier = LiveProofVerifier(verification_mode="process_boundary")

        r_buggy = verifier.verify("IH2-IPC-BUGGY", _PROCESS_BOUNDARY_BASE, {}, ["tests/test_app_ipc.py"])
        self.assertFalse(r_buggy.passed)
        if backend is None:
            self.assertEqual(r_buggy.verdict, "UNVERIFIED")
        else:
            self.assertEqual(r_buggy.verdict, "FAIL")

        r_fixed = verifier.verify(
            "IH2-IPC-FIXED",
            _PROCESS_BOUNDARY_BASE,
            {"app.py": "def compute() -> int:\n    return 42\n"},
            ["tests/test_app_ipc.py"],
        )
        if backend is None:
            self.assertEqual(r_fixed.verdict, "UNVERIFIED")
            self.assertFalse(r_fixed.passed)
        else:
            self.assertEqual(r_fixed.verdict, "PASS")
            self.assertTrue(r_fixed.passed)
            self.assertEqual(r_fixed.verification_mode, "process_boundary")


if __name__ == "__main__":
    unittest.main()
