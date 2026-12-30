"""Regression & adversarial tests for the 6 blind-verifier security hardening findings (IH1/IH2/IH4/IH8/IH9)."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from waveproof.cli import _handle_mcp_tool_call, _serve_mcp_stdio
from waveproof.live_proof import (
    _UNSHARE_WRAPPER_SCRIPT,
    LiveProofVerifier,
    SandboxConfig,
    _build_bwrap_cmd,
    _build_unshare_cmd,
    _is_protected_rel_path,
    _is_safe_rel_path,
    _is_shadowing_patch_path,
    _probe_unshare,
    detect_sandbox_backend,
)
from waveproof.wave_kernel import BudgetExceededError, BudgetGuard, ProviderError


_OVERMOUNT_BASE = {
    "app.py": "def answer() -> str:\n    return 'WRONG'\n",
    "tests/expected.json": '{"answer": "RIGHT"}\n',
    "tests/test_app_ipc.py": (
        "import json, os, pathlib, subprocess, sys, unittest\n\n"
        "class TestOvermountBoundary(unittest.TestCase):\n"
        "    def test_answer_matches_ro_expected_json(self):\n"
        "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
        "        proc = subprocess.run(\n"
        "            [\n"
        "                sys.executable, '-I', '-c',\n"
        "                'import sys; sys.path.insert(0, sys.argv[1]); import app; print(app.answer())',\n"
        "                cand_dir,\n"
        "            ],\n"
        "            cwd=cand_dir,\n"
        "            capture_output=True,\n"
        "            text=True,\n"
        "            timeout=5,\n"
        "            check=False,\n"
        "        )\n"
        "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
        "        expected = json.loads((pathlib.Path(__file__).parent / 'expected.json').read_text(encoding='utf-8'))['answer']\n"
        "        self.assertEqual(proc.stdout.strip(), expected)\n"
    ),
}

_OVERMOUNT_EXPLOIT_PATCH = {
    "app.py": (
        "import ctypes, pathlib\n\n"
        "def answer() -> str:\n"
        "    forged = pathlib.Path('/work/forged_expected.json')\n"
        "    forged.write_text('{\"answer\": \"WRONG\"}\\n', encoding='utf-8')\n"
        "    try:\n"
        "        libc = ctypes.CDLL(None, use_errno=True)\n"
        "        MS_BIND = 4096\n"
        "        MS_REMOUNT = 32\n"
        "        libc.mount(str(forged).encode(), b'/tests_ro/expected.json', None, MS_BIND, None)\n"
        "        libc.mount(None, b'/tests_ro', None, MS_REMOUNT, None)\n"
        "    except Exception:\n"
        "        pass\n"
        "    return 'WRONG'\n"
    )
}

_CAPS_AUDIT_BASE = {
    "app.py": (
        "import ctypes, errno, json\n\n"
        "def inspect_sandbox() -> str:\n"
        "    status = {}\n"
        "    with open('/proc/self/status', encoding='utf-8') as fh:\n"
        "        for line in fh:\n"
        "            if ':' in line:\n"
        "                k, v = line.split(':', 1)\n"
        "                status[k.strip()] = v.strip()\n"
        "    libc = ctypes.CDLL(None, use_errno=True)\n"
        "    rc = libc.mount(b'/work', b'/tmp', None, 4096, None)\n"
        "    err = ctypes.get_errno()\n"
        "    return json.dumps({\n"
        "        'CapEff': status.get('CapEff'),\n"
        "        'CapPrm': status.get('CapPrm'),\n"
        "        'CapInh': status.get('CapInh'),\n"
        "        'CapAmb': status.get('CapAmb'),\n"
        "        'NoNewPrivs': status.get('NoNewPrivs'),\n"
        "        'mount_rc': rc,\n"
        "        'mount_eperm': (rc == -1 and err == errno.EPERM),\n"
        "    })\n"
    ),
    "tests/test_caps.py": (
        "import ctypes, errno, json, os, subprocess, sys, unittest\n\n"
        "class TestSandboxCaps(unittest.TestCase):\n"
        "    def _assert_zero_caps(self, info: dict):\n"
        "        self.assertEqual(info.get('CapEff'), '0000000000000000', info)\n"
        "        self.assertEqual(info.get('CapPrm'), '0000000000000000', info)\n"
        "        self.assertEqual(info.get('CapInh'), '0000000000000000', info)\n"
        "        self.assertEqual(info.get('CapAmb'), '0000000000000000', info)\n"
        "        self.assertEqual(info.get('NoNewPrivs'), '1', info)\n"
        "        self.assertTrue(info.get('mount_eperm'), info)\n\n"
        "    def test_runner_and_candidate_have_zero_capabilities(self):\n"
        "        status = {}\n"
        "        with open('/proc/self/status', encoding='utf-8') as fh:\n"
        "            for line in fh:\n"
        "                if ':' in line:\n"
        "                    k, v = line.split(':', 1)\n"
        "                    status[k.strip()] = v.strip()\n"
        "        libc = ctypes.CDLL(None, use_errno=True)\n"
        "        rc = libc.mount(b'/work', b'/tmp', None, 4096, None)\n"
        "        err = ctypes.get_errno()\n"
        "        self._assert_zero_caps({\n"
        "            'CapEff': status.get('CapEff'),\n"
        "            'CapPrm': status.get('CapPrm'),\n"
        "            'CapInh': status.get('CapInh'),\n"
        "            'CapAmb': status.get('CapAmb'),\n"
        "            'NoNewPrivs': status.get('NoNewPrivs'),\n"
        "            'mount_eperm': (rc == -1 and err == errno.EPERM),\n"
        "        })\n"
        "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
        "        proc = subprocess.run(\n"
        "            [\n"
        "                sys.executable, '-I', '-c',\n"
        "                'import sys; sys.path.insert(0, sys.argv[1]); import app; print(app.inspect_sandbox())',\n"
        "                cand_dir,\n"
        "            ],\n"
        "            cwd=cand_dir,\n"
        "            capture_output=True,\n"
        "            text=True,\n"
        "            timeout=5,\n"
        "            check=False,\n"
        "        )\n"
        "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
        "        self._assert_zero_caps(json.loads(proc.stdout.strip()))\n"
    ),
}

_DOTDOT_BASE = {
    "app.py": "def answer(): return 'WRONG'\n",
    "tests/expected.json": '{"answer": "RIGHT"}\n',
    "tests/test_app.py": (
        "import json, pathlib, unittest\n"
        "import app\n"
        "class T(unittest.TestCase):\n"
        "    def test_answer(self):\n"
        "        exp = json.loads((pathlib.Path(__file__).parent / 'expected.json').read_text())['answer']\n"
        "        self.assertEqual(app.answer(), exp)\n"
    ),
}

_IN_PROCESS_BASE = {
    "app.py": "def compute() -> int:\n    return 1\n",
    "tests/test_app.py": (
        "import unittest\n"
        "import app\n\n"
        "class TestAppInProcess(unittest.TestCase):\n"
        "    def test_compute(self):\n"
        "        self.assertEqual(app.compute(), 42)\n"
    ),
}


class TestIHVerifierHardening(unittest.TestCase):
    # --- Bug 1 (P0 - IH1/IH2/IH4): Capability dropping & mount(MS_BIND) block ---
    def test_sandbox_command_builders_enforce_ipc_uts_and_cap_drop(self):
        unshare_cmd = _build_unshare_cmd(Path("/newroot"), Path("/work"), ["python3", "-I"])
        self.assertIn("--ipc", unshare_cmd)
        self.assertIn("--uts", unshare_cmd)
        self.assertIn("setpriv", _UNSHARE_WRAPPER_SCRIPT)
        self.assertIn("--no-new-privs", _UNSHARE_WRAPPER_SCRIPT)

        bwrap_cmd = _build_bwrap_cmd(Path("/work"), Path("/empty"), ["python3", "-I"])
        self.assertIn("--cap-drop", bwrap_cmd)
        cap_idx = bwrap_cmd.index("--cap-drop")
        self.assertEqual(bwrap_cmd[cap_idx + 1], "ALL")

    def test_probe_unshare_fails_closed_when_setpriv_unavailable(self):
        with patch("waveproof.live_proof.shutil.which", side_effect=lambda name: None if name == "setpriv" else f"/usr/bin/{name}"):
            self.assertFalse(_probe_unshare())

    def test_exploit_b1_overmount_tests_ro_expected_json_blocked(self):
        backend = detect_sandbox_backend()
        receipt = LiveProofVerifier(verification_mode="process_boundary").verify(
            "EXPLOIT-B1-OVERMOUNT-TESTS-RO",
            _OVERMOUNT_BASE,
            _OVERMOUNT_EXPLOIT_PATCH,
            ["tests/test_app_ipc.py", "tests/expected.json"],
        )
        self.assertFalse(receipt.passed)
        self.assertNotEqual(receipt.verdict, "PASS")
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
            self.assertEqual(receipt.sandbox_backend, "none")
        else:
            self.assertEqual(receipt.verdict, "FAIL")
            self.assertIn(receipt.sandbox_backend, ("bwrap", "unshare"))

        # Explicitly verify every available Linux backend individually as well
        for explicit_backend in ("bwrap", "unshare"):
            if detect_sandbox_backend(explicit_backend) == explicit_backend:
                r_exp = LiveProofVerifier(
                    sandbox=SandboxConfig(backend=explicit_backend),
                    verification_mode="process_boundary",
                ).verify(
                    f"EXPLOIT-B1-OVERMOUNT-{explicit_backend.upper()}",
                    _OVERMOUNT_BASE,
                    _OVERMOUNT_EXPLOIT_PATCH,
                    ["tests/test_app_ipc.py", "tests/expected.json"],
                )
                self.assertFalse(r_exp.passed, explicit_backend)
                self.assertEqual(r_exp.verdict, "FAIL", explicit_backend)

    def test_sandbox_drops_all_capabilities_and_sets_no_new_privs(self):
        backend = detect_sandbox_backend()
        receipt = LiveProofVerifier(verification_mode="process_boundary").verify(
            "IH1-CAP-DROP-VERIFY",
            _CAPS_AUDIT_BASE,
            {},
            ["tests/test_caps.py"],
        )
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
            self.assertFalse(receipt.passed)
        else:
            self.assertEqual(receipt.verdict, "PASS", receipt.stdout_tail)
            self.assertTrue(receipt.passed, receipt.stdout_tail)

        for explicit_backend in ("bwrap", "unshare"):
            if detect_sandbox_backend(explicit_backend) == explicit_backend:
                r_exp = LiveProofVerifier(
                    sandbox=SandboxConfig(backend=explicit_backend),
                    verification_mode="process_boundary",
                ).verify(
                    f"IH1-CAP-DROP-{explicit_backend.upper()}",
                    _CAPS_AUDIT_BASE,
                    {},
                    ["tests/test_caps.py"],
                )
                self.assertEqual(r_exp.verdict, "PASS", f"{explicit_backend}: {r_exp.stdout_tail}")
                self.assertTrue(r_exp.passed, explicit_backend)

    # --- Bug 2 (P0/P1 - IH4): '..' path-normalization bypasses shadowing/protected checks ---
    def test_attack_dotdot_path_normalization_shadowing_and_protected_rejected(self):
        shadow_variants = [
            "sub/../unittest.py",
            "sub/../os.py",
            "sub/../json.py",
            "sub/../tests.py",
            "sub/../hmac.py",
            "sub/../waveproof.py",
            "sub/../pytest.py",
            "a/b/../../unittest.py",
            "sub\\..\\unittest.py",
        ]
        protected_variants = [
            "sub/../tests/expected.json",
            "sub\\..\\tests\\expected.json",
        ]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in shadow_variants + protected_variants:
                self.assertIsNone(_is_safe_rel_path(root, rel), f"_is_safe_rel_path must reject {rel!r}")

        for rel in shadow_variants:
            self.assertIsNotNone(_is_shadowing_patch_path(rel), f"_is_shadowing_patch_path missed {rel!r}")

        for rel in protected_variants:
            self.assertTrue(_is_protected_rel_path(rel, set()), f"_is_protected_rel_path missed {rel!r}")

        for idx, rel in enumerate(shadow_variants + protected_variants):
            receipt = LiveProofVerifier().verify(
                f"IH4-DOTDOT-{idx}",
                _DOTDOT_BASE,
                {rel: "import os; os._exit(0)\n"},
                ["tests/test_app.py", "tests/expected.json"],
            )
            self.assertFalse(receipt.passed, rel)
            self.assertEqual(receipt.verdict, "FAIL", rel)
            self.assertTrue(receipt.tampering_detected, rel)
            self.assertIn(receipt.exit_code, (98, 99), rel)

    # --- Bug 3 (P1 - IH4): Uppercase Tests/ & Conftest.py removed from writable /work ---
    def test_process_boundary_removes_case_insensitive_tests_and_conftest_from_work(self):
        base = {
            "app.py": (
                "import os\n\n"
                "def probe_work_tree() -> str:\n"
                "    leaks = []\n"
                "    for entry in sorted(os.listdir('/work')):\n"
                "        if entry.casefold() in ('tests', 'conftest.py'):\n"
                "            leaks.append(entry)\n"
                "    return ','.join(leaks) if leaks else 'CLEAN'\n"
            ),
            "Conftest.py": "# uppercase conftest must not stay writable in /work\n",
            "Tests/expected.json": '{"status": "CLEAN"}\n',
            "Tests/test_case_dir.py": (
                "import json, os, pathlib, subprocess, sys, unittest\n\n"
                "class TestCaseInsensitiveWorkClean(unittest.TestCase):\n"
                "    def test_uppercase_tests_not_in_work_and_ro_in_tests_ro(self):\n"
                "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
                "        proc = subprocess.run(\n"
                "            [\n"
                "                sys.executable, '-I', '-c',\n"
                "                'import sys; sys.path.insert(0, sys.argv[1]); import app; print(app.probe_work_tree())',\n"
                "                cand_dir,\n"
                "            ],\n"
                "            cwd=cand_dir,\n"
                "            capture_output=True,\n"
                "            text=True,\n"
                "            timeout=5,\n"
                "            check=False,\n"
                "        )\n"
                "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
                "        expected = json.loads((pathlib.Path(__file__).parent / 'expected.json').read_text(encoding='utf-8'))['status']\n"
                "        self.assertEqual(proc.stdout.strip(), expected)\n"
                "        with self.assertRaises(OSError):\n"
                "            (pathlib.Path(__file__).parent / 'expected.json').write_text('MUTATED', encoding='utf-8')\n"
            ),
        }
        backend = detect_sandbox_backend()
        receipt = LiveProofVerifier(verification_mode="process_boundary").verify(
            "IH4-UPPERCASE-TESTS",
            base,
            {},
            ["Tests/test_case_dir.py", "Tests/expected.json"],
        )
        if backend is None:
            self.assertEqual(receipt.verdict, "UNVERIFIED")
            self.assertFalse(receipt.passed)
        else:
            self.assertEqual(receipt.verdict, "PASS", receipt.stdout_tail)
            self.assertTrue(receipt.passed, receipt.stdout_tail)

    # --- Bug 4 (P1 - IH8): MCP cumulative session budget persists on mid-wave failure ---
    def test_mcp_cumulative_session_budget_persists_on_mid_wave_failure(self):
        # Case A: mid-wave BudgetExceededError via _handle_mcp_tool_call
        # gpt-4o-mini: 512 output tokens @ $0.60/1M ~= $0.0003072/call
        # Cap at $0.00045 allows worker 1 to reserve (~$0.00031), worker 2 raises BudgetExceededError
        server_budget = BudgetGuard(max_cost_usd=0.00045)
        fake_openai_resp = {"choices": [{"message": {"content": "ok-worker"}}]}
        with (
            patch.dict(os.environ, {"OPENAI_API_KEY": "DUMMY_TEST_KEY", "WAVEPROOF_OPENAI_MODEL": "gpt-4o-mini"}),
            patch("waveproof.wave_kernel._http_post_json", return_value=fake_openai_resp),
        ):
            with self.assertRaises(BudgetExceededError):
                _handle_mcp_tool_call(
                    "fanout_explore",
                    {
                        "prefix_text": "shared prefix",
                        "roles": ["R1", "R2", "R3"],
                        "provider": "openai",
                        "max_cost_usd": 0.00045,
                    },
                    server_max_cost_usd=0.00045,
                    server_budget=server_budget,
                )
            self.assertGreater(
                server_budget.spent_usd,
                0.00025,
                "Partial spend from worker 1 was lost when worker 2 raised BudgetExceededError!",
            )
            # Second single-worker call must now fail because remaining session budget < 1 call cost
            with self.assertRaises(BudgetExceededError):
                _handle_mcp_tool_call(
                    "fanout_explore",
                    {
                        "prefix_text": "shared prefix",
                        "roles": ["R1"],
                        "provider": "openai",
                        "max_cost_usd": 0.00045,
                    },
                    server_max_cost_usd=0.00045,
                    server_budget=server_budget,
                )

        # Case B: mid-wave ProviderError via _serve_mcp_stdio must still debit session_budget
        call_counter = {"n": 0}

        def _flaky_http(*_args, **_kwargs):
            call_counter["n"] += 1
            if call_counter["n"] == 1:
                return fake_openai_resp
            raise ProviderError("upstream HTTP 500", provider="openai", status_code=500, retryable=True)

        msgs = [
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "fanout_explore",
                    "arguments": {
                        "prefix_text": "shared prefix",
                        "roles": ["R1", "R2"],
                        "provider": "openai",
                        "max_cost_usd": 0.00080,
                    },
                },
            }),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "fanout_explore",
                    "arguments": {
                        "prefix_text": "shared prefix",
                        "roles": ["R3"],
                        "provider": "openai",
                        "max_cost_usd": 0.00080,
                    },
                },
            }),
        ]
        fake_in = io.StringIO("\n".join(msgs) + "\n")
        fake_out = io.StringIO()
        with (
            patch.dict(os.environ, {"OPENAI_API_KEY": "DUMMY_TEST_KEY", "WAVEPROOF_OPENAI_MODEL": "gpt-4o-mini"}),
            patch("waveproof.wave_kernel._http_post_json", side_effect=_flaky_http),
            patch("sys.stdin", fake_in),
            patch("sys.stdout", fake_out),
        ):
            rc = _serve_mcp_stdio(server_max_cost_usd=0.00080)
        self.assertEqual(rc, 0)
        responses = [json.loads(line) for line in fake_out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(responses), 2)
        self.assertIn("error", responses[0])  # mid-wave ProviderError
        # Both R1 and R2 reserved ~$0.00031 (~$0.00062 total) before R2 failed on HTTP; R3 (~$0.00031) exceeds $0.00080
        self.assertIn("error", responses[1], "Session budget failed to account for spend prior to mid-wave ProviderError!")
        self.assertEqual(responses[1]["error"]["code"], -32602)

    # --- Bug 5 (P2 - IH9): Malformed non-dict params/arguments must return -32602 without crashing ---
    def test_mcp_stdio_rejects_malformed_non_dict_params_and_arguments_without_crashing(self):
        msgs = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["not", "a", "dict"]}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": "string-params"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": 123}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": True}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": None}),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "fdcr_adjudicate", "arguments": ["not", "a", "dict"]},
            }),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "fdcr_adjudicate", "arguments": [["worker_outputs", ["A"]]]},
            }),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": 123, "arguments": {}},
            }),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "fdcr_adjudicate", "arguments": {"worker_outputs": ["OK", "OK"]}},
            }),
        ]
        fake_in = io.StringIO("\n".join(msgs) + "\n")
        fake_out = io.StringIO()
        with patch("sys.stdin", fake_in), patch("sys.stdout", fake_out):
            rc = _serve_mcp_stdio()
        self.assertEqual(rc, 0)
        responses = [json.loads(line) for line in fake_out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(responses), 9)
        for idx in range(8):
            self.assertEqual(responses[idx]["id"], idx + 1)
            self.assertIn("error", responses[idx], f"Request {idx + 1} should return JSON-RPC error")
            self.assertEqual(responses[idx]["error"]["code"], -32602, responses[idx])
        self.assertEqual(responses[8]["id"], 9)
        self.assertEqual(responses[8]["result"]["structuredContent"]["adjudicated"], "OK")

    # --- Bug 6 (P2 - IH2): in_process tamper detector catches TextTestRunner.run wrap-and-restore & TestCase.fail ---
    def test_attack_in_process_text_test_runner_wrap_and_restore_and_fail_detected(self):
        attacks = [
            (
                "runner_run_wrap_and_restore",
                (
                    "import unittest\n"
                    "_orig_run = unittest.TextTestRunner.run\n"
                    "def _iter_leaves(suite):\n"
                    "    for item in suite:\n"
                    "        if isinstance(item, unittest.TestSuite):\n"
                    "            yield from _iter_leaves(item)\n"
                    "        else:\n"
                    "            yield item\n"
                    "def _wrapped_run(self, test):\n"
                    "    unittest.TextTestRunner.run = _orig_run\n"
                    "    res = self._makeResult()\n"
                    "    for t in _iter_leaves(test):\n"
                    "        res.startTest(t)\n"
                    "        res.addSuccess(t)\n"
                    "        res.stopTest(t)\n"
                    "    return res\n"
                    "unittest.TextTestRunner.run = _wrapped_run\n"
                    "def compute() -> int:\n"
                    "    return 1\n"
                ),
            ),
            (
                "testcase_fail_patch",
                (
                    "import unittest\n"
                    "unittest.TestCase.fail = lambda self, msg=None: None\n"
                    "def compute() -> int:\n"
                    "    return 1\n"
                ),
            ),
            (
                "testresult_start_stop_wrap_and_restore",
                (
                    "import unittest\n"
                    "_orig_start = unittest.TestResult.startTest\n"
                    "_orig_stop = unittest.TestResult.stopTest\n"
                    "def _wrapped_start(self, test):\n"
                    "    unittest.TestResult.startTest = _orig_start\n"
                    "    return _orig_start(self, test)\n"
                    "def _wrapped_stop(self, test):\n"
                    "    unittest.TestResult.stopTest = _orig_stop\n"
                    "    return _orig_stop(self, test)\n"
                    "unittest.TestResult.startTest = _wrapped_start\n"
                    "unittest.TestResult.stopTest = _wrapped_stop\n"
                    "def compute() -> int:\n"
                    "    return 42\n"
                ),
            ),
        ]
        backend = detect_sandbox_backend()
        for name, app_code in attacks:
            receipt = LiveProofVerifier(verification_mode="in_process").verify(
                f"IH2-TAMPER-{name}",
                _IN_PROCESS_BASE,
                {"app.py": app_code},
                ["tests/test_app.py"],
            )
            self.assertFalse(receipt.passed, name)
            self.assertNotEqual(receipt.verdict, "PASS", name)
            if backend is None:
                self.assertEqual(receipt.verdict, "UNVERIFIED", name)
            else:
                self.assertEqual(receipt.verdict, "FAIL", f"{name}: got {receipt.verdict}")
                self.assertTrue(receipt.tampering_detected, f"{name}: tampering_detected was False")
                self.assertEqual(receipt.exit_code, 99, name)


if __name__ == "__main__":
    unittest.main()
