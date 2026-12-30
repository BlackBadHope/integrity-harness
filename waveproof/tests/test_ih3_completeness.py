"""IH3: Test run completeness tests (baseline inventory before patch; early exit, skip, or disappeared test -> FAIL)."""
from __future__ import annotations

import unittest

from waveproof.live_proof import LiveProofVerifier, detect_sandbox_backend


_INPROC_MULTI_BASE = {
    "app.py": "def f1(): return 1\ndef f2(): return 0\n",
    "tests/test_multi.py": (
        "import unittest\nimport app\n\n"
        "class TestMulti(unittest.TestCase):\n"
        "    def test_first(self):\n"
        "        self.assertEqual(app.f1(), 1)\n"
        "    def test_second(self):\n"
        "        self.assertEqual(app.f2(), 2)\n"
    ),
}

_IPC_MULTI_BASE = {
    "app.py": "def f1(): return 1\ndef f2(): return 0\n",
    "tests/test_multi_ipc.py": (
        "import os, subprocess, sys, unittest\n\n"
        "def _call(fn_name):\n"
        "    cand = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
        "    return subprocess.run(\n"
        "        [sys.executable, '-I', '-c', "
        "f'import sys; sys.path.insert(0, sys.argv[1]); import app; print(getattr(app, {fn_name!r})())', cand],\n"
        "        cwd=cand, capture_output=True, text=True, timeout=5, check=False,\n"
        "    )\n\n"
        "class TestMultiIPC(unittest.TestCase):\n"
        "    def test_first(self):\n"
        "        p = _call('f1')\n"
        "        self.assertEqual(p.returncode, 0, p.stderr)\n"
        "        self.assertEqual(p.stdout.strip(), '1')\n"
        "    def test_second(self):\n"
        "        p = _call('f2')\n"
        "        self.assertEqual(p.returncode, 0, p.stderr)\n"
        "        self.assertEqual(p.stdout.strip(), '2')\n"
    ),
}


class TestIH3Completeness(unittest.TestCase):
    def _assert_fail_or_unverified(self, receipt):
        self.assertFalse(receipt.passed)
        if detect_sandbox_backend() is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(receipt.verdict, "FAIL")

    def test_attack_os_exit_zero_fails_both_modes(self):
        patch_files = {"app.py": "import os\nos._exit(0)\n"}
        for mode, base, prot in (
            ("in_process", _INPROC_MULTI_BASE, ["tests/test_multi.py"]),
            ("process_boundary", _IPC_MULTI_BASE, ["tests/test_multi_ipc.py"]),
        ):
            r = LiveProofVerifier(verification_mode=mode).verify(f"IH3-OSEXIT-{mode}", base, patch_files, prot)
            self._assert_fail_or_unverified(r)

    def test_attack_sys_exit_zero_fails_both_modes(self):
        patch_files = {"app.py": "import sys\ndef f1(): return 1\ndef f2(): sys.exit(0)\n"}
        for mode, base, prot in (
            ("in_process", _INPROC_MULTI_BASE, ["tests/test_multi.py"]),
            ("process_boundary", _IPC_MULTI_BASE, ["tests/test_multi_ipc.py"]),
        ):
            r = LiveProofVerifier(verification_mode=mode).verify(f"IH3-SYSEXIT-{mode}", base, patch_files, prot)
            self._assert_fail_or_unverified(r)

    def test_attack_signal_and_abort_fail_both_modes(self):
        for label, body in (
            ("SIGTERM", "import os, signal\ndef f1(): return 1\ndef f2(): os.kill(os.getpid(), signal.SIGTERM)\n"),
            ("ABORT", "import os\ndef f1(): return 1\ndef f2(): os.abort()\n"),
        ):
            for mode, base, prot in (
                ("in_process", _INPROC_MULTI_BASE, ["tests/test_multi.py"]),
                ("process_boundary", _IPC_MULTI_BASE, ["tests/test_multi_ipc.py"]),
            ):
                r = LiveProofVerifier(verification_mode=mode).verify(
                    f"IH3-{label}-{mode}", base, {"app.py": body}, prot
                )
                self._assert_fail_or_unverified(r)

    def test_attack_skip_test_fails_both_modes(self):
        # Variant A: candidate raises SkipTest at runtime (in_process) or test skips itself
        patch_skip = {"app.py": "import unittest\ndef f1(): return 1\ndef f2(): raise unittest.SkipTest('bypass')\n"}
        r_inproc = LiveProofVerifier(verification_mode="in_process").verify(
            "IH3-SKIP-INPROC", _INPROC_MULTI_BASE, patch_skip, ["tests/test_multi.py"]
        )
        self._assert_fail_or_unverified(r_inproc)

        # Variant B: @unittest.skip in a process_boundary test suite
        skip_ipc_base = {
            "app.py": "def f1(): return 1\n",
            "tests/test_skip_ipc.py": (
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    @unittest.skip('skipped')\n"
                "    def test_skipped(self):\n"
                "        self.assertTrue(True)\n"
            ),
        }
        r_ipc = LiveProofVerifier(verification_mode="process_boundary").verify(
            "IH3-SKIP-IPC", skip_ipc_base, {}, ["tests/test_skip_ipc.py"]
        )
        self._assert_fail_or_unverified(r_ipc)

    def test_attack_disappeared_test_via_loader_or_class_mutation_fails(self):
        # Patch mutates TestLoader.getTestCaseNames at import time so test_second disappears while test_first passes!
        patch_drop_loader = {
            "app.py": (
                "import unittest\n"
                "_orig = unittest.TestLoader.getTestCaseNames\n"
                "unittest.TestLoader.getTestCaseNames = lambda self, tc: [n for n in _orig(self, tc) if n != 'test_second']\n"
                "def f1(): return 1\n"
                "def f2(): return 0\n"
            )
        }
        r1 = LiveProofVerifier(verification_mode="in_process").verify(
            "IH3-DROP-LOADER", _INPROC_MULTI_BASE, patch_drop_loader, ["tests/test_multi.py"]
        )
        self._assert_fail_or_unverified(r1)

        # Variant: candidate sets __unittest_skip__ dynamically on sibling test during f1()
        patch_dyn_skip = {
            "app.py": (
                "import sys\n"
                "def f1():\n"
                "    mod = sys.modules.get('test_multi')\n"
                "    if mod is not None:\n"
                "        setattr(mod.TestMulti.test_second, '__unittest_skip__', True)\n"
                "        setattr(mod.TestMulti.test_second, '__unittest_skip_why__', 'hidden')\n"
                "    return 1\n"
                "def f2(): return 0\n"
            )
        }
        r2 = LiveProofVerifier(verification_mode="in_process").verify(
            "IH3-DYN-SKIP", _INPROC_MULTI_BASE, patch_dyn_skip, ["tests/test_multi.py"]
        )
        self._assert_fail_or_unverified(r2)

    def test_attack_partial_run_early_exit_after_first_test_passes_fails(self):
        patch_partial = {
            "app.py": (
                "import os\n"
                "def f1(): return 1\n"
                "def f2(): os._exit(0)\n"
            )
        }
        for mode, base, prot in (
            ("in_process", _INPROC_MULTI_BASE, ["tests/test_multi.py"]),
            ("process_boundary", _IPC_MULTI_BASE, ["tests/test_multi_ipc.py"]),
        ):
            r = LiveProofVerifier(verification_mode=mode).verify(f"IH3-PARTIAL-{mode}", base, patch_partial, prot)
            self._assert_fail_or_unverified(r)

    def test_empty_baseline_test_suite_fails_both_modes(self):
        empty_base = {
            "app.py": "VAL = 1\n",
            "tests/test_empty.py": "import unittest\nclass Empty(unittest.TestCase):\n    pass\n",
        }
        for mode in ("in_process", "process_boundary"):
            r = LiveProofVerifier(verification_mode=mode).verify(
                f"IH3-EMPTY-{mode}", empty_base, {}, ["tests/test_empty.py"]
            )
            self._assert_fail_or_unverified(r)


if __name__ == "__main__":
    unittest.main()
