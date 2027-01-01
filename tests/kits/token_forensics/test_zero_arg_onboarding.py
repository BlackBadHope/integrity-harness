"""Regression tests for zero-arg onboarding, auto-discovery, and --demo mode."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from agent_token_forensics.cli import discover_recent_sessions, main


class TestZeroArgOnboarding(unittest.TestCase):
    def test_demo_flag_emits_valid_json_report(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(["analyze", "--demo", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out.getvalue())
        self.assertTrue(data.get("demo_mode"))
        turns = data["summary"]["turns"] if "summary" in data else data["turns"]
        self.assertGreater(turns, 0)
        self.assertIn("[demo]", err.getvalue())

    def test_zero_arg_falls_back_to_demo_when_no_sessions(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch("agent_token_forensics.cli.discover_recent_sessions", return_value=[]),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            rc = main([])
        self.assertEqual(rc, 0)
        self.assertIn("no local", err.getvalue())
        self.assertIn("Turns", out.getvalue())

    def test_discover_recent_sessions_finds_claude_and_codex_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / ".claude" / "projects" / "demo" / "s1.jsonl"
            p1.parent.mkdir(parents=True)
            p1.write_text('{"type":"assistant"}\n', encoding="utf-8")
            found = discover_recent_sessions(home=root, limit=5)
            self.assertEqual(found, [p1])


if __name__ == "__main__":
    unittest.main()
