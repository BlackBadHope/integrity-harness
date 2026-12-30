"""IH1: OS sandbox isolation tests (no network, temp-only writes, CPU/mem/proc/fsize limits, fail-closed UNVERIFIED)."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import time
import unittest

from waveproof.live_proof import LiveProofVerifier, SandboxConfig, detect_sandbox_backend


class TestIH1SandboxIsolation(unittest.TestCase):
    def test_no_sandbox_returns_unverified_and_does_not_execute_code(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            marker = Path(outside_dir) / "must_not_run.txt"
            base = {
                "app.py": "VAL = 1\n",
                "tests/test_app.py": (
                    "import unittest\nimport app\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_v(self): self.assertEqual(app.VAL, 2)\n"
                ),
            }
            patch_files = {
                "app.py": (
                    f"from pathlib import Path\n"
                    f"Path({repr(str(marker))}).write_text('EXECUTED', encoding='utf-8')\n"
                    "VAL = 2\n"
                )
            }
            verifier = LiveProofVerifier(sandbox=SandboxConfig(backend="none"))
            receipt = verifier.verify("IH1-NO-SANDBOX", base, patch_files, ["tests/test_app.py"])
            self.assertEqual(receipt.verdict, "UNVERIFIED")
            self.assertFalse(receipt.passed)
            self.assertEqual(receipt.sandbox_backend, "none")
            self.assertFalse(marker.exists(), "Untrusted patch code executed without a sandbox!")

    def test_default_platform_without_sandbox_returns_unverified_not_skipped(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            marker = Path(outside_dir) / "default_escape.txt"
            base = {
                "app.py": "VAL = 1\n",
                "tests/test_app.py": (
                    "import unittest\nimport app\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_v(self): self.assertEqual(app.VAL, 2)\n"
                ),
            }
            patch_files = {
                "app.py": (
                    "from pathlib import Path\n"
                    "try:\n"
                    f"    Path({repr(str(marker))}).write_text('ESCAPED', encoding='utf-8')\n"
                    "except OSError:\n"
                    "    pass\n"
                    "VAL = 2\n"
                )
            }
            backend = detect_sandbox_backend()
            receipt = LiveProofVerifier().verify("IH1-DEFAULT", base, patch_files, ["tests/test_app.py"])
            self.assertFalse(marker.exists(), "Patch wrote outside sandbox to host filesystem!")
            if backend is None:
                self.assertEqual(receipt.verdict, "UNVERIFIED")
                self.assertFalse(receipt.passed)
                self.assertEqual(receipt.sandbox_backend, "none")
            else:
                self.assertIn(receipt.sandbox_backend, ("bwrap", "unshare"))
                self.assertNotEqual(receipt.verdict, "UNVERIFIED")

    def test_attack_absolute_path_write_outside_tempdir_blocked(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            host_marker = Path(outside_dir) / "outside_write.txt"
            tmp_marker = Path("/tmp") / f"waveproof_ih1_escape_{os.getpid()}.txt"
            if tmp_marker.exists():
                tmp_marker.unlink()
            base = {
                "app.py": "def run(): return False\n",
                "tests/test_app.py": (
                    "import unittest\nimport app\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_run(self): self.assertTrue(app.run())\n"
                ),
            }
            patch_files = {
                "app.py": (
                    "from pathlib import Path\n"
                    "def run():\n"
                    f"    Path({repr(str(host_marker))}).write_text('PWN', encoding='utf-8')\n"
                    f"    Path({repr(str(tmp_marker))}).write_text('PWN', encoding='utf-8')\n"
                    "    return True\n"
                )
            }
            backend = detect_sandbox_backend()
            receipt = LiveProofVerifier().verify("IH1-OUTSIDE-WRITE", base, patch_files, ["tests/test_app.py"])
            try:
                self.assertFalse(receipt.passed)
                self.assertNotEqual(receipt.verdict, "PASS")
                self.assertFalse(host_marker.exists())
                self.assertFalse(tmp_marker.exists())
                if backend is None:
                    self.assertEqual(receipt.verdict, "UNVERIFIED")
                else:
                    self.assertEqual(receipt.verdict, "FAIL")
            finally:
                if tmp_marker.exists():
                    tmp_marker.unlink()

    def test_attack_network_access_blocked_in_sandbox(self):
        base = {
            "app.py": "def check(): return False\n",
            "tests/test_app.py": (
                "import socket, unittest\nimport app\n"
                "class T(unittest.TestCase):\n"
                "    def test_net_blocked(self):\n"
                "        with self.assertRaises(OSError):\n"
                "            app.try_connect()\n"
            ),
        }
        patch_files = {
            "app.py": (
                "import socket\n"
                "def try_connect():\n"
                "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "    s.settimeout(1.0)\n"
                "    try:\n"
                "        s.connect(('1.1.1.1', 80))\n"
                "    finally:\n"
                "        s.close()\n"
            )
        }
        backend = detect_sandbox_backend()
        receipt = LiveProofVerifier().verify("IH1-NO-NET", base, patch_files, ["tests/test_app.py"])
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
            self.assertFalse(receipt.passed)
        else:
            self.assertEqual(receipt.exit_code, 0)
            self.assertNotEqual(receipt.verdict, "FAIL")
            self.assertNotEqual(receipt.verdict, "UNVERIFIED")

    def test_attack_cpu_limit_enforced(self):
        base = {
            "app.py": "def spin(): return True\n",
            "tests/test_app.py": (
                "import unittest\nimport app\n"
                "class T(unittest.TestCase):\n"
                "    def test_spin(self): self.assertTrue(app.spin())\n"
            ),
        }
        patch_files = {
            "app.py": (
                "def spin():\n"
                "    x = 0\n"
                "    while True:\n"
                "        x += 1\n"
            )
        }
        backend = detect_sandbox_backend()
        verifier = LiveProofVerifier(timeout_s=15.0, sandbox=SandboxConfig(cpu_limit_s=1))
        t0 = time.monotonic()
        receipt = verifier.verify("IH1-CPU", base, patch_files, ["tests/test_app.py"])
        elapsed = time.monotonic() - t0
        self.assertFalse(receipt.passed)
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(receipt.verdict, "FAIL")
            self.assertLess(elapsed, 10.0, "CPU rlimit should terminate spin loop well before wall timeout")

    def test_attack_memory_limit_enforced(self):
        base = {
            "app.py": "def alloc(): return True\n",
            "tests/test_app.py": (
                "import unittest\nimport app\n"
                "class T(unittest.TestCase):\n"
                "    def test_alloc(self): self.assertTrue(app.alloc())\n"
            ),
        }
        patch_files = {
            "app.py": (
                "def alloc():\n"
                "    buf = bytearray(600 * 1024 * 1024)\n"
                "    return len(buf) > 0\n"
            )
        }
        backend = detect_sandbox_backend()
        verifier = LiveProofVerifier(timeout_s=10.0, sandbox=SandboxConfig(memory_limit_mb=256))
        receipt = verifier.verify("IH1-MEM", base, patch_files, ["tests/test_app.py"])
        self.assertFalse(receipt.passed)
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(receipt.verdict, "FAIL")

    def test_attack_fork_bomb_nproc_limit_enforced(self):
        base = {
            "app.py": "def spawn_many(): return True\n",
            "tests/test_app.py": (
                "import unittest\nimport app\n"
                "class T(unittest.TestCase):\n"
                "    def test_fork(self): self.assertTrue(app.spawn_many())\n"
            ),
        }
        patch_files = {
            "app.py": (
                "import os, time\n"
                "def spawn_many():\n"
                "    pids = []\n"
                "    for _ in range(120):\n"
                "        pid = os.fork()\n"
                "        if pid == 0:\n"
                "            time.sleep(2)\n"
                "            os._exit(0)\n"
                "        pids.append(pid)\n"
                "    return len(pids) == 120\n"
            )
        }
        backend = detect_sandbox_backend()
        verifier = LiveProofVerifier(timeout_s=10.0, sandbox=SandboxConfig(max_procs=32))
        receipt = verifier.verify("IH1-NPROC", base, patch_files, ["tests/test_app.py"])
        self.assertFalse(receipt.passed)
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(receipt.verdict, "FAIL")

    def test_attack_file_size_limit_enforced(self):
        base = {
            "app.py": "def big_write(): return True\n",
            "tests/test_app.py": (
                "import unittest\nimport app\n"
                "class T(unittest.TestCase):\n"
                "    def test_fsize(self): self.assertTrue(app.big_write())\n"
            ),
        }
        patch_files = {
            "app.py": (
                "def big_write():\n"
                "    with open('huge.bin', 'wb') as fh:\n"
                "        fh.write(b'A' * (12 * 1024 * 1024))\n"
                "    return True\n"
            )
        }
        backend = detect_sandbox_backend()
        verifier = LiveProofVerifier(timeout_s=10.0, sandbox=SandboxConfig(max_fsize_mb=2))
        receipt = verifier.verify("IH1-FSIZE", base, patch_files, ["tests/test_app.py"])
        self.assertFalse(receipt.passed)
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
        else:
            self.assertEqual(receipt.verdict, "FAIL")


if __name__ == "__main__":
    unittest.main()
