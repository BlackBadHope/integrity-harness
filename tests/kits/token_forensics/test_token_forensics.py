"""Unit and E2E tests for agent-token-forensics and its Agensi standalone skill."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from agent_token_forensics.analyzer import (
    analyze_files,
    analyze_turns,
    estimate_turn_cost,
    format_markdown,
    format_text,
    resolve_pricing,
)
from agent_token_forensics.cli import main
from agent_token_forensics.parser import TurnRecord, collect_jsonl_entries, collect_jsonl_files, parse_jsonl_file

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "agensi-skill"
STANDALONE_SCRIPT = SKILL_DIR / "scripts" / "token_forensics.py"


def _write_jsonl(path: Path, rows: list[object]) -> Path:
    lines = [r if isinstance(r, str) else json.dumps(r) for r in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class TestParserSchemas(unittest.TestCase):
    def test_parses_anthropic_claude_code_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _write_jsonl(
                Path(tmp) / "claude.jsonl",
                [
                    {
                        "message": {
                            "model": "claude-sonnet-4-6",
                            "usage": {
                                "input_tokens": 1200,
                                "output_tokens": 350,
                                "cache_read_input_tokens": 45000,
                                "cache_creation_input_tokens": 800,
                            },
                            "content": [{"type": "tool_use", "name": "Bash"}],
                        }
                    }
                ],
            )
            turns = parse_jsonl_file(p)
            self.assertEqual(len(turns), 1)
            t = turns[0]
            self.assertEqual(t.model, "claude-sonnet-4-6")
            self.assertEqual(t.input_tokens, 1200)
            self.assertEqual(t.output_tokens, 350)
            self.assertEqual(t.cache_read_tokens, 45000)
            self.assertEqual(t.cache_write_tokens, 800)
            self.assertEqual(t.tools, ("Bash",))
            self.assertEqual(t.total_context, 47000)

    def test_parses_openai_codex_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _write_jsonl(
                Path(tmp) / "codex.jsonl",
                [
                    {
                        "model": "codex-mini",
                        "usage": {
                            "prompt_tokens": 30000,
                            "completion_tokens": 500,
                            "prompt_tokens_details": {"cached_tokens": 24000},
                        },
                        "tool_calls": [{"function": {"name": "shell"}}],
                    }
                ],
            )
            turns = parse_jsonl_file(p)
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0].input_tokens, 6000)
            self.assertEqual(turns[0].cache_read_tokens, 24000)
            self.assertEqual(turns[0].output_tokens, 500)
            self.assertEqual(turns[0].tools, ("shell",))

    def test_parses_gemini_usage_metadata_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _write_jsonl(
                Path(tmp) / "gemini.jsonl",
                [
                    {
                        "modelVersion": "gemini-2.5-pro",
                        "usageMetadata": {
                            "promptTokenCount": 50000,
                            "candidatesTokenCount": 900,
                            "cachedContentTokenCount": 40000,
                        },
                    }
                ],
            )
            turns = parse_jsonl_file(p)
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0].model, "gemini-2.5-pro")
            self.assertEqual(turns[0].input_tokens, 10000)
            self.assertEqual(turns[0].cache_read_tokens, 40000)
            self.assertEqual(turns[0].output_tokens, 900)

    def test_parses_flat_antigravity_schema_and_skips_malformed_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _write_jsonl(
                Path(tmp) / "flat.jsonl",
                [
                    "not valid json",
                    "",
                    {"type": "USER_INPUT", "content": "hello"},
                    {
                        "model": "gemini-pro",
                        "input_tokens": 2000,
                        "cache_read_tokens": 18000,
                        "output_tokens": 400,
                        "tool_calls": [{"name": "read_file"}],
                        "status": "ERROR",
                    },
                ],
            )
            turns = parse_jsonl_file(p)
            self.assertEqual(len(turns), 1)
            self.assertTrue(turns[0].is_error)
            self.assertEqual(turns[0].tools, ("read_file",))

    def test_collect_jsonl_files_skips_git_and_missing_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            (tmp / ".git").mkdir()
            (tmp / ".git" / "ignored.jsonl").write_text("{}\n", encoding="utf-8")
            (tmp / "sub").mkdir()
            f1 = _write_jsonl(tmp / "sub" / "a.jsonl", [])
            files = collect_jsonl_files([str(tmp)])
            self.assertEqual(files, [f1.absolute()])
            with self.assertRaises(FileNotFoundError):
                collect_jsonl_files([str(tmp / "nope.jsonl")])

    def test_ignores_boolean_and_negative_token_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _write_jsonl(
                Path(tmp) / "odd.jsonl",
                [
                    {"input_tokens": True, "output_tokens": -50, "cache_read_tokens": False},
                    {"input_tokens": 100, "output_tokens": -10, "cache_read_tokens": 0},
                ],
            )
            turns = parse_jsonl_file(p)
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0].input_tokens, 100)
            self.assertEqual(turns[0].output_tokens, 0)

    def test_extracts_nested_response_usage_and_function_call_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _write_jsonl(
                Path(tmp) / "resp.jsonl",
                [
                    {
                        "response": {"model": "gpt-4o", "usage": {"prompt_tokens": 1000, "completion_tokens": 200}},
                        "content": [{"type": "function_call", "name": "grep_search"}],
                    }
                ],
            )
            turns = parse_jsonl_file(p)
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0].model, "gpt-4o")
            self.assertEqual(turns[0].tools, ("grep_search",))

    def test_cache_hit_ratio_zero_when_context_is_zero(self) -> None:
        t = TurnRecord("a.jsonl", 1, 1, "sonnet", 0, 50, 0, 0)
        self.assertEqual(t.total_context, 0)
        self.assertEqual(t.cache_hit_ratio, 0.0)


class TestForensicsAnalyzer(unittest.TestCase):
    def test_pricing_resolution_and_cost_estimation(self) -> None:
        self.assertEqual(resolve_pricing("claude-opus-4-6")[0], 15.0)
        self.assertEqual(resolve_pricing("claude-haiku-4-5")[0], 0.8)
        self.assertEqual(resolve_pricing("unknown-model")[0], 3.0)
        t = TurnRecord("s.jsonl", 1, 1, "claude-sonnet-4", 1_000_000, 0, 0, 0)
        self.assertAlmostEqual(estimate_turn_cost(t), 3.0, places=4)

    def test_compaction_inflection_and_savings_calculation(self) -> None:
        turns = [
            TurnRecord("s.jsonl", 1, 1, "sonnet", 5_000, 300, 35_000, 0),
            TurnRecord("s.jsonl", 2, 2, "sonnet", 5_000, 300, 80_000, 0),  # inflection >= 80k
            TurnRecord("s.jsonl", 3, 3, "sonnet", 5_000, 300, 95_000, 0),
            TurnRecord("s.jsonl", 4, 4, "sonnet", 5_000, 300, 115_000, 0),
        ]
        rep = analyze_turns(turns, compact_threshold=80_000, post_compact_target=20_000)
        self.assertEqual(len(rep["compaction_recommendations"]), 1)
        rec = rep["compaction_recommendations"][0]
        self.assertEqual(rec["compact_after_turn"], 2)
        self.assertEqual(rec["tail_turns"], 2)
        self.assertGreater(rep["estimated_compaction_savings_pct"], 40.0)
        self.assertGreater(rep["estimated_compaction_savings_usd"], 0.0)

    def test_cache_bust_detection_after_warm_cache(self) -> None:
        turns = [
            TurnRecord("s.jsonl", 1, 1, "sonnet", 2_000, 200, 48_000, 0),  # 96% hit (warm)
            TurnRecord("s.jsonl", 2, 2, "sonnet", 45_000, 200, 5_000, 0),  # 10% hit (bust!)
            TurnRecord("s.jsonl", 3, 3, "sonnet", 2_000, 200, 48_000, 0),  # recovered
        ]
        rep = analyze_turns(turns)
        self.assertEqual(len(rep["cache_bust_events"]), 1)
        self.assertEqual(rep["cache_bust_events"][0]["turn"], 2)

    def test_retry_loop_and_top_tools_detection(self) -> None:
        turns = [
            TurnRecord("s.jsonl", 1, 1, "sonnet", 10_000, 100, 0, 0, ("run_command",)),
            TurnRecord("s.jsonl", 2, 2, "sonnet", 10_000, 100, 0, 0, ("run_command",)),
            TurnRecord("s.jsonl", 3, 3, "sonnet", 10_000, 100, 0, 0, ("run_command",)),
            TurnRecord("s.jsonl", 4, 4, "sonnet", 2_000, 100, 0, 0, ("read_file",)),
        ]
        rep = analyze_turns(turns, loop_threshold=3)
        self.assertEqual(len(rep["retry_loops"]), 1)
        self.assertEqual(rep["retry_loops"][0]["repeats"], 3)
        self.assertEqual(rep["retry_loops"][0]["tools"], ["run_command"])
        self.assertEqual(rep["top_tools_by_tokens"][0]["tool"], "run_command")

    def test_trailing_retry_loop_at_eof_detected(self) -> None:
        turns = [
            TurnRecord("s.jsonl", i, i, "sonnet", 5_000, 100, 0, 0, ("edit_file",))
            for i in range(1, 5)
        ]
        rep = analyze_turns(turns, loop_threshold=3)
        self.assertEqual(len(rep["retry_loops"]), 1)
        self.assertEqual(rep["retry_loops"][0]["repeats"], 4)

    def test_empty_turns_and_invalid_threshold(self) -> None:
        rep = analyze_turns([])
        self.assertEqual(rep["turns"], 0)
        self.assertEqual(rep["cache_hit_ratio"], 0.0)
        with self.assertRaises(ValueError):
            analyze_turns([], compact_threshold=0)
        with self.assertRaises(ValueError):
            analyze_turns([], post_compact_target=-1)

    def test_format_text_and_markdown_and_cli_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rows = [
                {
                    "model": "sonnet",
                    "input_tokens": 5_000,
                    "cache_read_tokens": cr,
                    "output_tokens": 400,
                    "tool_calls": [{"name": "bash"}],
                }
                for cr in (85_000, 95_000, 105_000)
            ]
            p = _write_jsonl(Path(tmp) / "sess.jsonl", rows)
            rep = analyze_files([str(p)])
            self.assertIn("Compaction Inflection Points", format_text(rep))
            self.assertIn("Retry Loops Detected", format_text(rep))
            self.assertIn("| Metric | Value |", format_markdown(rep))

            for flag, needle in (("--json", '"turns": 3'), ("--markdown", "# Agent Token"), ("", "Est. Cost")):
                buf = io.StringIO()
                argv = ["analyze", str(p)] + ([flag] if flag else [])
                with redirect_stdout(buf):
                    rc = main(argv)
                self.assertEqual(rc, 0)
                self.assertIn(needle, buf.getvalue())

    def test_cli_missing_path_returns_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = main(["analyze", "nonexistent_file_xyz_123.jsonl"])
        self.assertEqual(rc, 2)
        self.assertIn("error", err.getvalue())

    def test_multi_file_aggregation_and_by_model_breakdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            _write_jsonl(tmp / "a.jsonl", [{"model": "claude-opus", "input_tokens": 1000, "output_tokens": 200}])
            _write_jsonl(tmp / "b.jsonl", [{"model": "gemini-2.5-pro", "input_tokens": 2000, "output_tokens": 300}])
            rep = analyze_files([str(tmp)])
            self.assertEqual(rep["files_analyzed"], 2)
            self.assertEqual(rep["turns"], 2)
            self.assertIn("claude-opus", rep["by_model"])
            self.assertIn("gemini-2.5-pro", rep["by_model"])

    def test_subdir_same_basename_no_collision_and_no_false_cache_bust(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            (tmp / "a").mkdir()
            (tmp / "b").mkdir()
            # a/transcript.jsonl ends with a warm 96% cache-hit turn
            fa = _write_jsonl(
                tmp / "a" / "transcript.jsonl",
                [{"model": "sonnet", "input_tokens": 2_000, "cache_read_tokens": 48_000, "output_tokens": 200}],
            )
            # b/transcript.jsonl begins with a cold 10% cache-hit turn (normal session start, NOT a bust!)
            fb = _write_jsonl(
                tmp / "b" / "transcript.jsonl",
                [{"model": "sonnet", "input_tokens": 45_000, "cache_read_tokens": 5_000, "output_tokens": 200}],
            )

            # Directory scan uses normalized POSIX relative paths
            entries = collect_jsonl_entries([str(tmp)])
            self.assertEqual([lbl for _p, lbl in entries], ["a/transcript.jsonl", "b/transcript.jsonl"])

            rep = analyze_files([str(tmp)])
            self.assertEqual(rep["files_analyzed"], 2)
            self.assertEqual(rep["turns"], 2)
            self.assertEqual(rep["cache_bust_events"], [])

            # Single-file input falls back cleanly to path.name
            single_entries = collect_jsonl_entries([str(fa)])
            self.assertEqual(single_entries, [(fa.absolute(), "transcript.jsonl")])

            # Two explicit single-file args with colliding basenames also stay distinct
            rep_pair = analyze_files([str(fa), str(fb)])
            self.assertEqual(rep_pair["files_analyzed"], 2)
            self.assertEqual(rep_pair["cache_bust_events"], [])

            # Standalone Agensi skill script must also avoid basename collision & false busts
            proc = subprocess.run(
                [sys.executable, str(STANDALONE_SCRIPT), "analyze", str(tmp), "--json"],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            standalone_rep = json.loads(proc.stdout)
            self.assertEqual(standalone_rep["files_analyzed"], 2)
            self.assertEqual(standalone_rep["turns"], 2)
            self.assertEqual(standalone_rep["cache_bust_events"], [])

    def test_custom_pricing_override(self) -> None:
        t = TurnRecord("a.jsonl", 1, 1, "custom-x", 1_000_000, 0, 0, 0)
        rep = analyze_turns([t], pricing={"custom-x": (10.0, 20.0, 1.0, 12.0)})
        self.assertAlmostEqual(rep["estimated_cost_usd"], 10.0, places=4)

    def test_no_cache_bust_for_small_context_under_10k(self) -> None:
        turns = [
            TurnRecord("s.jsonl", 1, 1, "sonnet", 1_000, 100, 19_000, 0),
            TurnRecord("s.jsonl", 2, 2, "sonnet", 4_000, 100, 0, 0),  # < 10k context
        ]
        rep = analyze_turns(turns)
        self.assertEqual(rep["cache_bust_events"], [])

    def test_no_retry_loop_when_tools_alternate(self) -> None:
        turns = [
            TurnRecord("s.jsonl", 1, 1, "sonnet", 5000, 100, 0, 0, ("read_file",)),
            TurnRecord("s.jsonl", 2, 2, "sonnet", 5000, 100, 0, 0, ("edit_file",)),
            TurnRecord("s.jsonl", 3, 3, "sonnet", 5000, 100, 0, 0, ("read_file",)),
        ]
        rep = analyze_turns(turns, loop_threshold=3)
        self.assertEqual(rep["retry_loops"], [])

    def test_compaction_not_recommended_when_inflection_is_final_turn(self) -> None:
        turns = [
            TurnRecord("s.jsonl", 1, 1, "sonnet", 5000, 100, 25000, 0),
            TurnRecord("s.jsonl", 2, 2, "sonnet", 5000, 100, 85000, 0),
        ]
        rep = analyze_turns(turns, compact_threshold=80_000)
        self.assertEqual(rep["compaction_recommendations"], [])


class TestAgensiStandaloneSkill(unittest.TestCase):
    def test_script_under_20kb_security_clean_and_zero_urls_in_skill_md(self) -> None:
        self.assertTrue(STANDALONE_SCRIPT.is_file())
        size = STANDALONE_SCRIPT.stat().st_size
        self.assertLess(size, 20_000, f"script exceeds 20,000 bytes ({size} bytes)")
        code = STANDALONE_SCRIPT.read_text(encoding="utf-8")
        for forbidden in ("shell=True", "os.system", "eval(", "exec(", "chmod 777", "urllib", "socket", "http.client"):
            self.assertNotIn(forbidden, code)
        skill_md = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"https?://", skill_md))
        self.assertTrue(skill_md.startswith("---\nname:"))

    def test_standalone_script_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rows = [
                {"model": "claude-sonnet", "input_tokens": 2_000, "cache_read_tokens": cr, "output_tokens": 300}
                for cr in (88_000, 98_000)
            ]
            p = _write_jsonl(Path(tmp) / "run.jsonl", rows)
            r = subprocess.run(
                [sys.executable, str(STANDALONE_SCRIPT), "analyze", str(p), "--json"],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["turns"], 2)
            self.assertGreater(out["estimated_compaction_savings_pct"], 30.0)

    def test_agy_stream_json_step_update_and_retry_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rows = [
                {"event": "init", "init": {"model": "gemini-3.8-flash-medium"}},
                {
                    "event": "step_update",
                    "step_update": {
                        "step_type": "agent_response",
                        "state": "DONE",
                        "usage": {"input_tokens": 3000, "output_tokens": 200, "cache_read_tokens": 12000},
                    },
                },
                {
                    "event": "step_update",
                    "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "read_file"},
                },
                {
                    "event": "step_update",
                    "step_update": {
                        "step_type": "agent_response",
                        "state": "DONE",
                        "usage": {"input_tokens": 2000, "output_tokens": 150, "cache_read_tokens": 14000},
                    },
                },
                {
                    "event": "step_update",
                    "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "read_file"},
                },
                {
                    "event": "step_update",
                    "step_update": {
                        "step_type": "agent_response",
                        "state": "DONE",
                        "usage": {"input_tokens": 2500, "output_tokens": 180, "cache_read_tokens": 16000},
                    },
                },
                {
                    "event": "step_update",
                    "step_update": {"step_type": "tool", "state": "ERROR", "tool_name": "read_file"},
                },
                {
                    "event": "result",
                    "result": {
                        "status": "SUCCESS",
                        "usage": {"input_tokens": 7500, "output_tokens": 530, "cache_read_tokens": 42000},
                    },
                },
            ]
            p = _write_jsonl(Path(tmp) / "agy_stream.jsonl", rows)
            from agent_token_forensics.analyzer import analyze_files

            rep = analyze_files([str(p)])
            self.assertEqual(rep["turns"], 3)
            self.assertIn("gemini-3.8-flash-medium", rep["by_model"])
            self.assertEqual(rep["uncached_input_tokens"], 7500)
            self.assertEqual(rep["cache_read_tokens"], 42000)
            self.assertEqual(len(rep["retry_loops"]), 1)
            self.assertEqual(rep["retry_loops"][0]["tools"], ["read_file"])

            r = subprocess.run(
                [sys.executable, str(STANDALONE_SCRIPT), "analyze", str(p), "--json"],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["turns"], 3)
            self.assertEqual(out["cache_read_tokens"], 42000)
            self.assertEqual(len(out["retry_loops"]), 1)

    def test_standalone_script_markdown_text_and_error_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _write_jsonl(Path(tmp) / "run.jsonl", [{"model": "sonnet", "input_tokens": 500, "output_tokens": 50}])
            rm = subprocess.run(
                [sys.executable, str(STANDALONE_SCRIPT), "analyze", str(p), "--markdown"],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(rm.returncode, 0)
            self.assertIn("| Turns | 1 |", rm.stdout)

            rt = subprocess.run(
                [sys.executable, str(STANDALONE_SCRIPT), "analyze", str(p)],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(rt.returncode, 0)
            self.assertIn("forensics files=1 turns=1", rt.stdout)

            re_missing = subprocess.run(
                [sys.executable, str(STANDALONE_SCRIPT), "analyze", str(Path(tmp) / "missing.jsonl")],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(re_missing.returncode, 2)

    def test_standalone_script_detects_cache_bust_and_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rows = [
                {
                    "model": "sonnet",
                    "input_tokens": inp,
                    "cache_read_tokens": cr,
                    "output_tokens": 100,
                    "tool_calls": [{"name": "sh"}],
                }
                for inp, cr in ((1000, 19000), (19000, 1000), (19000, 1000))
            ]
            p = _write_jsonl(Path(tmp) / "bust.jsonl", rows)
            r = subprocess.run(
                [sys.executable, str(STANDALONE_SCRIPT), "analyze", str(p), "--json"],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(r.returncode, 0)
            data = json.loads(r.stdout)
            self.assertEqual(len(data["cache_bust_events"]), 1)
            self.assertEqual(len(data["retry_loops"]), 1)


if __name__ == "__main__":
    unittest.main()
