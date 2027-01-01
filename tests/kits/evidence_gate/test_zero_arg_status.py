"""Regression tests for zero-arg status quickstart UX."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from evidence_gate import __version__
from evidence_gate.core import _configure_utf8_stdio, main


class TestZeroArgStatus(unittest.TestCase):
    def test_zero_arg_prints_quickstart_and_exits_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("evidence-gate", out)
        self.assertIn("evidence-gate run -- pytest", out)

    def test_status_json_on_empty_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = str(Path(tmp) / "ledger.jsonl")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["status", "--ledger", ledger, "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["decision"], "STATUS")
            self.assertEqual(data["entries"], 0)

    def test_version_and_utf8_stdio_reconfigure(self) -> None:
        self.assertEqual(__version__, "0.1.3")
        raw_buf = io.BytesIO()
        wrapper = io.TextIOWrapper(raw_buf, encoding="cp1251", errors="strict")
        orig_stdout = sys.stdout
        try:
            sys.stdout = wrapper
            _configure_utf8_stdio()
            sys.stdout.write("evidence-gate \u2014 SHA-256 \u2713\n")
            sys.stdout.flush()
        finally:
            sys.stdout = orig_stdout
        decoded = raw_buf.getvalue().decode("utf-8")
        self.assertIn("\u2014", decoded)
        self.assertIn("\u2713", decoded)


if __name__ == "__main__":
    unittest.main()
