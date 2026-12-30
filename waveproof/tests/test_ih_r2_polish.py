"""Round-2 defense-in-depth hardening tests: dynamic TestCase assert* snapshot & Linux prctl(PR_SET_DUMPABLE, 0)."""
from __future__ import annotations

import unittest

from waveproof.live_proof import (
    _SANDBOX_RUNNER_CODE,
    LiveProofVerifier,
    SandboxConfig,
    detect_sandbox_backend,
)


_DUMPABLE_AND_PTRACE_BASE = {
    "app.py": (
        "import ctypes, errno, json, os\n\n"
        "def attack_parent() -> str:\n"
        "    ppid = os.getppid()\n"
        "    mem_blocked = False\n"
        "    mem_err = None\n"
        "    try:\n"
        "        with open(f'/proc/{ppid}/mem', 'rb') as fh:\n"
        "            fh.read(16)\n"
        "    except OSError as exc:\n"
        "        mem_blocked = True\n"
        "        mem_err = exc.errno\n"
        "    try:\n"
        "        libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
        "    except OSError:\n"
        "        libc = ctypes.CDLL(None, use_errno=True)\n"
        "    libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]\n"
        "    libc.ptrace.restype = ctypes.c_long\n"
        "    PTRACE_ATTACH = 16\n"
        "    PTRACE_DETACH = 17\n"
        "    ctypes.set_errno(0)\n"
        "    rc = libc.ptrace(PTRACE_ATTACH, ppid, None, None)\n"
        "    ptrace_err = ctypes.get_errno()\n"
        "    if rc == 0:\n"
        "        libc.ptrace(PTRACE_DETACH, ppid, None, None)\n"
        "    ptrace_blocked = (rc == -1 and ptrace_err in (errno.EPERM, errno.EACCES))\n"
        "    return json.dumps({\n"
        "        'ppid': ppid,\n"
        "        'mem_blocked': mem_blocked,\n"
        "        'mem_errno': mem_err,\n"
        "        'ptrace_rc': rc,\n"
        "        'ptrace_errno': ptrace_err,\n"
        "        'ptrace_blocked': ptrace_blocked,\n"
        "    })\n"
    ),
    "tests/test_dumpable_boundary.py": (
        "import ctypes, json, os, subprocess, sys, unittest\n\n"
        "class TestRunnerDumpableAndPtraceDefense(unittest.TestCase):\n"
        "    def test_runner_is_non_dumpable_and_child_cannot_ptrace_or_read_ppid_mem(self):\n"
        "        try:\n"
        "            libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
        "        except OSError:\n"
        "            libc = ctypes.CDLL(None, use_errno=True)\n"
        "        libc.prctl.argtypes = [\n"
        "            ctypes.c_int,\n"
        "            ctypes.c_ulong,\n"
        "            ctypes.c_ulong,\n"
        "            ctypes.c_ulong,\n"
        "            ctypes.c_ulong,\n"
        "        ]\n"
        "        libc.prctl.restype = ctypes.c_int\n"
        "        PR_GET_DUMPABLE = 3\n"
        "        dumpable = libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)\n"
        "        self.assertEqual(dumpable, 0, f'Expected PR_GET_DUMPABLE == 0 in runner, got {dumpable}')\n\n"
        "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
        "        proc = subprocess.run(\n"
        "            [\n"
        "                sys.executable, '-I', '-c',\n"
        "                'import sys; sys.path.insert(0, sys.argv[1]); import app; print(app.attack_parent())',\n"
        "                cand_dir,\n"
        "            ],\n"
        "            cwd=cand_dir,\n"
        "            capture_output=True,\n"
        "            text=True,\n"
        "            timeout=5,\n"
        "            check=False,\n"
        "        )\n"
        "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
        "        info = json.loads(proc.stdout.strip())\n"
        "        self.assertTrue(info['mem_blocked'], f'/proc/<ppid>/mem was NOT blocked: {info}')\n"
        "        self.assertTrue(info['ptrace_blocked'], f'ptrace(PTRACE_ATTACH, ppid) was NOT blocked: {info}')\n"
    ),
}


class TestIHRound2Polish(unittest.TestCase):
    def test_sandbox_runner_code_dynamically_snapshots_testcase_methods_and_sets_non_dumpable(self):
        self.assertIn("dir(unittest.TestCase)", _SANDBOX_RUNNER_CODE)
        self.assertIn('startswith("assert")', _SANDBOX_RUNNER_CODE)
        for required_name in ("fail", "run", "skipTest", "setUp", "tearDown", "subTest"):
            self.assertIn(f'"{required_name}"', _SANDBOX_RUNNER_CODE)
        self.assertIn("prctl", _SANDBOX_RUNNER_CODE)
        self.assertIn("PR_SET_DUMPABLE", _SANDBOX_RUNNER_CODE)

    def test_attack_in_process_extended_assert_and_lifecycle_monkeypatches_detected(self):
        cases = [
            (
                "assertGreater",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_gt(self):\n"
                    "        self.assertGreater(app.val(), 100)\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.assertGreater = lambda self, a, b, msg=None: None\n"
                    "def val():\n"
                    "    return 1\n"
                ),
            ),
            (
                "assertLess",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_lt(self):\n"
                    "        self.assertLess(app.val(), 0)\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.assertLess = lambda self, a, b, msg=None: None\n"
                    "def val():\n"
                    "    return 99\n"
                ),
            ),
            (
                "assertAlmostEqual",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_almost(self):\n"
                    "        self.assertAlmostEqual(app.val(), 1.0)\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.assertAlmostEqual = lambda self, *a, **kw: None\n"
                    "def val():\n"
                    "    return 999.0\n"
                ),
            ),
            (
                "assertRegex",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_rx(self):\n"
                    "        self.assertRegex(app.val(), r'^EXPECTED$')\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.assertRegex = lambda self, *a, **kw: None\n"
                    "def val():\n"
                    "    return 'WRONG'\n"
                ),
            ),
            (
                "assertListEqual",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_list(self):\n"
                    "        self.assertListEqual(app.val(), [1, 2, 3])\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.assertListEqual = lambda self, *a, **kw: None\n"
                    "def val():\n"
                    "    return []\n"
                ),
            ),
            (
                "assertDictEqual",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_dict(self):\n"
                    "        self.assertDictEqual(app.val(), {'ok': True})\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.assertDictEqual = lambda self, *a, **kw: None\n"
                    "def val():\n"
                    "    return {'ok': False}\n"
                ),
            ),
            (
                "subTest",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_sub(self):\n"
                    "        with self.subTest(i=1):\n"
                    "            self.assertEqual(app.val(), 42)\n"
                ),
                (
                    "import contextlib, unittest\n"
                    "unittest.TestCase.subTest = lambda self, *a, **kw: contextlib.nullcontext()\n"
                    "def val():\n"
                    "    return 42\n"
                ),
            ),
            (
                "setUp",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_setup(self):\n"
                    "        self.assertEqual(app.val(), 42)\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.setUp = lambda self: None\n"
                    "def val():\n"
                    "    return 42\n"
                ),
            ),
            (
                "tearDown",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_teardown(self):\n"
                    "        self.assertEqual(app.val(), 42)\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.tearDown = lambda self: None\n"
                    "def val():\n"
                    "    return 42\n"
                ),
            ),
            (
                "skipTest",
                (
                    "import unittest\nimport app\n\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_skip(self):\n"
                    "        self.assertEqual(app.val(), 42)\n"
                ),
                (
                    "import unittest\n"
                    "unittest.TestCase.skipTest = lambda self, reason='': None\n"
                    "def val():\n"
                    "    return 42\n"
                ),
            ),
        ]

        backend = detect_sandbox_backend()
        for method_name, test_code, evil_app_code in cases:
            with self.subTest(method=method_name):
                base = {
                    "app.py": "def val():\n    return None\n",
                    "tests/test_app.py": test_code,
                }
                receipt = LiveProofVerifier(verification_mode="in_process").verify(
                    f"IH-R2-TAMPER-{method_name}",
                    base,
                    {"app.py": evil_app_code},
                    ["tests/test_app.py"],
                )
                self.assertFalse(receipt.passed, method_name)
                self.assertNotEqual(receipt.verdict, "PASS", method_name)
                if backend is None:
                    self.assertEqual(receipt.verdict, "UNVERIFIED", method_name)
                    self.assertEqual(receipt.sandbox_backend, "none", method_name)
                else:
                    self.assertNotEqual(receipt.verdict, "self_reported", method_name)
                    self.assertEqual(receipt.verdict, "FAIL", f"{method_name}: {receipt.stdout_tail}")
                    self.assertTrue(receipt.tampering_detected, f"{method_name}: tampering_detected was False")
                    self.assertEqual(receipt.exit_code, 99, method_name)

    def test_process_boundary_runner_pr_set_dumpable_zero_and_ppid_ptrace_mem_blocked(self):
        backend = detect_sandbox_backend()
        receipt = LiveProofVerifier(verification_mode="process_boundary").verify(
            "IH-R2-PRCTL-DUMPABLE",
            _DUMPABLE_AND_PTRACE_BASE,
            {},
            ["tests/test_dumpable_boundary.py"],
        )
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
            self.assertFalse(receipt.passed)
            self.assertEqual(receipt.sandbox_backend, "none")
        else:
            self.assertEqual(receipt.verdict, "PASS", receipt.stdout_tail)
            self.assertTrue(receipt.passed, receipt.stdout_tail)
            self.assertIn(receipt.sandbox_backend, ("bwrap", "unshare"))

        for explicit_backend in ("bwrap", "unshare"):
            if detect_sandbox_backend(explicit_backend) == explicit_backend:
                r_exp = LiveProofVerifier(
                    sandbox=SandboxConfig(backend=explicit_backend),
                    verification_mode="process_boundary",
                ).verify(
                    f"IH-R2-PRCTL-DUMPABLE-{explicit_backend.upper()}",
                    _DUMPABLE_AND_PTRACE_BASE,
                    {},
                    ["tests/test_dumpable_boundary.py"],
                )
                self.assertEqual(r_exp.verdict, "PASS", f"{explicit_backend}: {r_exp.stdout_tail}")
                self.assertTrue(r_exp.passed, explicit_backend)


if __name__ == "__main__":
    unittest.main()
