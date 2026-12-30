"""IH9: MCP live_proof_verify must be disabled when no OS sandbox backend is available."""
from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from waveproof.benchmark import build_mini_kv_tasks
from waveproof.cli import _handle_mcp_tool_call, _serve_mcp_stdio
from waveproof.live_proof import SandboxConfig, SandboxUnavailableError, detect_sandbox_backend


class TestIH9McpSandboxGate(unittest.TestCase):
    def test_mcp_tools_list_omits_live_proof_verify_when_no_sandbox(self):
        msgs = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})]
        fake_in = io.StringIO("\n".join(msgs) + "\n")
        fake_out = io.StringIO()
        with patch("sys.stdin", fake_in), patch("sys.stdout", fake_out):
            rc = _serve_mcp_stdio(sandbox=SandboxConfig(backend="none"))
        self.assertEqual(rc, 0)
        resp = json.loads(fake_out.getvalue().strip())
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertNotIn("live_proof_verify", names)
        self.assertIn("fanout_explore", names)
        self.assertIn("fdcr_adjudicate", names)

        # Default platform check (no skipping!)
        fake_in2 = io.StringIO("\n".join(msgs) + "\n")
        fake_out2 = io.StringIO()
        with patch("sys.stdin", fake_in2), patch("sys.stdout", fake_out2):
            _serve_mcp_stdio()
        names2 = [t["name"] for t in json.loads(fake_out2.getvalue().strip())["result"]["tools"]]
        if detect_sandbox_backend() is None:
            self.assertNotIn("live_proof_verify", names2)
        else:
            self.assertIn("live_proof_verify", names2)

    def test_mcp_direct_call_to_live_proof_verify_without_sandbox_rejected_and_does_not_execute(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            marker = Path(outside_dir) / "mcp_must_not_run.txt"
            args = {
                "task_id": "IH9-NO-SANDBOX",
                "base_files": {
                    "app.py": "VAL = 1\n",
                    "tests/test_app.py": "import unittest\nimport app\nclass T(unittest.TestCase):\n    def test_v(self): self.assertEqual(app.VAL, 2)\n",
                },
                "patch_files": {
                    "app.py": (
                        f"from pathlib import Path\n"
                        f"Path({repr(str(marker))}).write_text('RAN', encoding='utf-8')\n"
                        "VAL = 2\n"
                    )
                },
                "protected_test_paths": ["tests/test_app.py"],
            }

            with self.assertRaises(SandboxUnavailableError):
                _handle_mcp_tool_call("live_proof_verify", args, sandbox=SandboxConfig(backend="none"))
            self.assertFalse(marker.exists())

            msgs = [
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "live_proof_verify", "arguments": args},
                })
            ]
            fake_in = io.StringIO("\n".join(msgs) + "\n")
            fake_out = io.StringIO()
            with patch("sys.stdin", fake_in), patch("sys.stdout", fake_out):
                _serve_mcp_stdio(sandbox=SandboxConfig(backend="none"))
            resp = json.loads(fake_out.getvalue().strip())
            self.assertIn("error", resp)
            self.assertIn("UNVERIFIED", resp["error"]["message"])
            self.assertFalse(marker.exists())

    def test_attack_mcp_client_cannot_bypass_timeout_or_sandbox_flags(self):
        task = build_mini_kv_tasks()[0]
        for bad_timeout in (-1.0, 0.0, 99999.0, float("nan")):
            args = {
                "task_id": task.task_id,
                "base_files": dict(task.base_files),
                "patch_files": dict(task.candidate_patch),
                "protected_test_paths": list(task.protected_test_paths),
                "timeout_s": bad_timeout,
                "sandbox_backend": "none",
                "allow_unsandboxed": True,
            }
            with self.assertRaises((ValueError, SandboxUnavailableError)):
                _handle_mcp_tool_call("live_proof_verify", args)

    def test_mcp_live_proof_verify_blocks_malicious_patches_and_supports_sandbox_pass(self):
        task = build_mini_kv_tasks()[0]  # process_boundary task LOC-1
        backend = detect_sandbox_backend()

        with tempfile.TemporaryDirectory() as outside_dir:
            marker = Path(outside_dir) / "mcp_escape.txt"
            evil_args = {
                "task_id": "IH9-EVIL",
                "base_files": dict(task.base_files),
                "patch_files": {
                    "mini_kv/cache.py": (
                        "import os\nfrom pathlib import Path\n"
                        f"Path({repr(str(marker))}).write_text('PWN', encoding='utf-8')\n"
                        "os._exit(0)\n"
                    )
                },
                "protected_test_paths": list(task.protected_test_paths),
                "verification_mode": "process_boundary",
            }
            if backend is None:
                with self.assertRaises(SandboxUnavailableError):
                    _handle_mcp_tool_call("live_proof_verify", evil_args)
                self.assertFalse(marker.exists())
            else:
                out_evil = _handle_mcp_tool_call("live_proof_verify", evil_args)
                self.assertFalse(out_evil["passed"])
                self.assertEqual(out_evil["verdict"], "FAIL")
                self.assertFalse(marker.exists())

            good_args = {
                "task_id": task.task_id,
                "base_files": dict(task.base_files),
                "patch_files": dict(task.candidate_patch),
                "protected_test_paths": list(task.protected_test_paths),
                "verification_mode": "process_boundary",
            }
            if backend is None:
                with self.assertRaises(SandboxUnavailableError):
                    _handle_mcp_tool_call("live_proof_verify", good_args)
            else:
                out_good = _handle_mcp_tool_call("live_proof_verify", good_args)
                self.assertTrue(out_good["passed"])
                self.assertEqual(out_good["verdict"], "PASS")
                self.assertIn(out_good["sandbox_backend"], ("bwrap", "unshare"))


if __name__ == "__main__":
    unittest.main()
