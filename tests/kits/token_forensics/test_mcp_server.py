"""Unit and stdio E2E tests for the zero-dependency read-only MCP server."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_token_forensics import __version__
from agent_token_forensics.cli import _configure_utf8_stdio as cli_configure_utf8
from agent_token_forensics.mcp_server import (
    ENV_ALLOWED_ROOTS,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    handle_line,
    handle_request,
    resolve_allowed_roots,
    run_stdio,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SHIM = REPO_ROOT / "agent_token_forensics_cli.py"


def _write_synthetic_transcript(path: Path) -> Path:
    """Create a synthetic JSONL transcript exhibiting cache bust, compaction inflection, and retry loop."""
    rows = [
        # Turn 1: warm cache (96% hit)
        {
            "message": {
                "model": "claude-sonnet-4-6",
                "usage": {
                    "input_tokens": 2_000,
                    "output_tokens": 250,
                    "cache_read_input_tokens": 48_000,
                    "cache_creation_input_tokens": 0,
                },
                "content": [{"type": "tool_use", "name": "read_file"}],
            }
        },
        # Turn 2: cache bust after warm cache (10% hit on 50k context) + retry loop #1
        {
            "message": {
                "model": "claude-sonnet-4-6",
                "usage": {
                    "input_tokens": 45_000,
                    "output_tokens": 200,
                    "cache_read_input_tokens": 5_000,
                    "cache_creation_input_tokens": 0,
                },
                "content": [{"type": "tool_use", "name": "Bash"}],
            }
        },
        # Turn 3: crosses 80k compaction threshold + retry loop #2
        {
            "message": {
                "model": "claude-sonnet-4-6",
                "usage": {
                    "input_tokens": 5_000,
                    "output_tokens": 300,
                    "cache_read_input_tokens": 80_000,
                    "cache_creation_input_tokens": 0,
                },
                "content": [{"type": "tool_use", "name": "Bash"}],
            }
        },
        # Turn 4: tail turn above threshold + retry loop #3
        {
            "message": {
                "model": "claude-sonnet-4-6",
                "usage": {
                    "input_tokens": 5_000,
                    "output_tokens": 300,
                    "cache_read_input_tokens": 95_000,
                    "cache_creation_input_tokens": 0,
                },
                "content": [{"type": "tool_use", "name": "Bash"}],
            }
        },
    ]
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


class TestMcpServerProtocol(unittest.TestCase):
    def test_initialize_notifications_and_ping(self) -> None:
        init_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "test"}},
            }
        )
        assert init_resp is not None
        self.assertEqual(init_resp["jsonrpc"], "2.0")
        self.assertEqual(init_resp["id"], 1)
        result = init_resp["result"]
        self.assertEqual(result["protocolVersion"], "2025-03-26")
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(result["serverInfo"]["name"], "agent-token-forensics")
        self.assertEqual(result["serverInfo"]["version"], __version__)

        # Notification produces no response
        notif_resp = handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(notif_resp)

        # Ping returns empty object
        ping_resp = handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping_resp is not None
        self.assertEqual(ping_resp["result"], {})

    def test_tools_list_exposes_two_read_only_tools(self) -> None:
        resp = handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert resp is not None
        tools = resp["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(names, ["analyze_transcripts", "forensics_about"])
        for tool in tools:
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["destructiveHint"])
            self.assertFalse(tool["annotations"]["openWorldHint"])

    def test_forensics_about_returns_version_schemas_and_guarantees(self) -> None:
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "forensics_about", "arguments": {}},
            }
        )
        assert resp is not None
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["name"], "agent-token-forensics")
        self.assertEqual(payload["version"], __version__)
        self.assertTrue(payload["guarantees"]["read_only"])
        self.assertTrue(payload["guarantees"]["zero_telemetry"])
        self.assertTrue(payload["guarantees"]["zero_network_calls"])
        self.assertTrue(payload["guarantees"]["zero_external_dependencies"])
        vendors = {s["vendor"] for s in payload["supported_transcript_schemas"]}
        self.assertIn("Claude Code / Anthropic", vendors)
        self.assertIn("OpenAI / Codex / Cursor", vendors)
        self.assertIn("Gemini", vendors)
        self.assertIn("Antigravity", vendors)

    def test_analyze_transcripts_json_and_markdown_and_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            transcript = _write_synthetic_transcript(Path(tmp) / "session.jsonl")

            # JSON format (explicit allowed root)
            allowed = (Path(tmp).resolve(),)
            resp_json = handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "analyze_transcripts",
                        "arguments": {
                            "path": str(transcript),
                            "compact_threshold": 80_000,
                            "post_compact_target": 20_000,
                            "output_format": "json",
                        },
                    },
                },
                allowed_roots=allowed,
            )
            assert resp_json is not None
            self.assertFalse(resp_json["result"]["isError"])
            data = json.loads(resp_json["result"]["content"][0]["text"])
            self.assertEqual(data["files_analyzed"], 1)
            self.assertEqual(data["turns"], 4)
            self.assertTrue(data["read_only"])
            self.assertEqual(len(data["cache_bust_events"]), 1)
            self.assertEqual(len(data["compaction_inflection_points"]), 1)
            self.assertEqual(data["compaction_inflection_points"][0]["compact_after_turn"], 3)
            self.assertEqual(len(data["retry_loops"]), 1)
            self.assertEqual(data["retry_loops"][0]["tools"], ["Bash"])
            self.assertEqual(data["top_tools_by_tokens"][0]["tool"], "Bash")
            self.assertGreater(data["cost_summary"]["estimated_cost_usd"], 0.0)
            self.assertGreater(data["cost_summary"]["estimated_compaction_savings_pct"], 0.0)

            # Markdown format
            resp_md = handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "analyze_transcripts",
                        "arguments": {"path": str(tmp), "output_format": "markdown"},
                    },
                },
                allowed_roots=allowed,
            )
            assert resp_md is not None
            self.assertFalse(resp_md["result"]["isError"])
            md_text = resp_md["result"]["content"][0]["text"]
            self.assertIn("# Agent Token & Quota Burn Forensics", md_text)
            self.assertIn("| Model turns | 4 |", md_text)
            self.assertIn("| Cache bust events | 1 |", md_text)

            # Missing path inside allowed root returns clean isError=True tool result
            missing = str(Path(tmp) / "does_not_exist.jsonl")
            resp_missing = handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {"name": "analyze_transcripts", "arguments": {"path": missing}},
                },
                allowed_roots=allowed,
            )
            assert resp_missing is not None
            self.assertTrue(resp_missing["result"]["isError"])
            err_payload = json.loads(resp_missing["result"]["content"][0]["text"])
            self.assertIn("does not exist", err_payload["error"])

    def test_error_handling_for_invalid_requests_and_args(self) -> None:
        parse_err = handle_line("{not valid json")
        assert parse_err is not None
        self.assertEqual(parse_err["error"]["code"], PARSE_ERROR)

        bad_ver = handle_request({"jsonrpc": "1.0", "id": 1, "method": "ping"})
        assert bad_ver is not None
        self.assertEqual(bad_ver["error"]["code"], INVALID_REQUEST)

        unknown_method = handle_request({"jsonrpc": "2.0", "id": 2, "method": "resources/list"})
        assert unknown_method is not None
        self.assertEqual(unknown_method["error"]["code"], METHOD_NOT_FOUND)

        unknown_tool = handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_everything"}}
        )
        assert unknown_tool is not None
        self.assertEqual(unknown_tool["error"]["code"], INVALID_PARAMS)

        bad_format = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "analyze_transcripts", "arguments": {"path": ".", "output_format": "xml"}},
            }
        )
        assert bad_format is not None
        self.assertTrue(bad_format["result"]["isError"])

        bad_threshold = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "analyze_transcripts", "arguments": {"path": ".", "compact_threshold": True}},
            }
        )
        assert bad_threshold is not None
        self.assertTrue(bad_threshold["result"]["isError"])

    def test_in_memory_stdio_loop(self) -> None:
        messages = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            "",
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ]
        in_buf = io.StringIO("\n".join(messages) + "\n")
        out_buf = io.StringIO()
        rc = run_stdio(stdin=in_buf, stdout=out_buf)
        self.assertEqual(rc, 0)
        lines = [line for line in out_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[0])["id"], 1)
        self.assertEqual(json.loads(lines[1])["id"], 2)

    def test_mcp_allowlist_anti_oracle_and_resource_caps(self) -> None:
        with tempfile.TemporaryDirectory() as allowed_dir, tempfile.TemporaryDirectory() as outside_dir:
            allowed_root = Path(allowed_dir).resolve()
            outside_existing = _write_synthetic_transcript(Path(outside_dir) / "secret.jsonl")
            outside_missing = Path(outside_dir) / "definitely_missing.jsonl"

            # Outside paths (both existing and missing) must return IDENTICAL error (zero existence oracle)
            resp_exist = handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {"name": "analyze_transcripts", "arguments": {"path": str(outside_existing)}},
                },
                allowed_roots=(allowed_root,),
            )
            resp_miss = handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {"name": "analyze_transcripts", "arguments": {"path": str(outside_missing)}},
                },
                allowed_roots=(allowed_root,),
            )
            assert resp_exist is not None and resp_miss is not None
            self.assertTrue(resp_exist["result"]["isError"])
            self.assertTrue(resp_miss["result"]["isError"])
            self.assertEqual(
                resp_exist["result"]["content"][0]["text"],
                resp_miss["result"]["content"][0]["text"],
            )
            self.assertIn("outside allowed transcript roots", resp_exist["result"]["content"][0]["text"])

            # Default roots include ~/.claude, ~/.codex, ~/.cursor, ~/.gemini + env var
            prev = os.environ.get(ENV_ALLOWED_ROOTS)
            os.environ[ENV_ALLOWED_ROOTS] = str(allowed_root)
            try:
                roots = resolve_allowed_roots()
                self.assertIn(allowed_root, roots)
                for folder in (".claude", ".codex", ".cursor", ".gemini"):
                    self.assertIn((Path.home() / folder).resolve(), roots)
            finally:
                if prev is None:
                    os.environ.pop(ENV_ALLOWED_ROOTS, None)
                else:
                    os.environ[ENV_ALLOWED_ROOTS] = prev

            # File-count cap enforced
            _write_synthetic_transcript(allowed_root / "a.jsonl")
            _write_synthetic_transcript(allowed_root / "b.jsonl")
            _write_synthetic_transcript(allowed_root / "c.jsonl")
            resp_max_files = handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 22,
                    "method": "tools/call",
                    "params": {"name": "analyze_transcripts", "arguments": {"path": str(allowed_root)}},
                },
                allowed_roots=(allowed_root,),
                max_files=2,
            )
            assert resp_max_files is not None
            self.assertTrue(resp_max_files["result"]["isError"])
            self.assertIn("max_files", resp_max_files["result"]["content"][0]["text"])

            # Byte-size cap enforced
            resp_max_bytes = handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 23,
                    "method": "tools/call",
                    "params": {"name": "analyze_transcripts", "arguments": {"path": str(allowed_root / "a.jsonl")}},
                },
                allowed_roots=(allowed_root,),
                max_total_bytes=64,
            )
            assert resp_max_bytes is not None
            self.assertTrue(resp_max_bytes["result"]["isError"])
            self.assertIn("max_total_bytes", resp_max_bytes["result"]["content"][0]["text"])

    def test_utf8_stdio_reconfigure_is_safe(self) -> None:
        raw_buf = io.BytesIO()
        wrapper = io.TextIOWrapper(raw_buf, encoding="cp1251", errors="strict")
        orig_stdout = sys.stdout
        try:
            sys.stdout = wrapper
            cli_configure_utf8()
            sys.stdout.write("Tokens: \u2192 \u2713 \u2014 OK\n")
            sys.stdout.flush()
        finally:
            sys.stdout = orig_stdout
        decoded = raw_buf.getvalue().decode("utf-8")
        self.assertIn("\u2192", decoded)
        self.assertIn("\u2713", decoded)


class TestMcpServerSubprocessE2E(unittest.TestCase):
    def _run_mcp_session(self, cmd: list[str], transcript: Path) -> list[dict[str, object]]:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "forensics_about", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "analyze_transcripts",
                    "arguments": {"path": str(transcript), "output_format": "json"},
                },
            },
        ]
        stdin_payload = "\n".join(json.dumps(req) for req in requests) + "\n"
        proc = subprocess.run(
            cmd,
            input=stdin_payload,
            capture_output=True,
            text=True,
            check=False,
            shell=False,
            cwd=str(REPO_ROOT),
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
        self.assertEqual(proc.stderr, "")
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 5)
        return [json.loads(line) for line in lines]

    def test_module_entrypoint_stdio_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            transcript = _write_synthetic_transcript(Path(tmp) / "e2e.jsonl")
            responses = self._run_mcp_session(
                [sys.executable, "-m", "agent_token_forensics.mcp_server", "--allow-root", tmp],
                transcript,
            )
            self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4, 5])
            analysis = json.loads(responses[4]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(analysis["turns"], 4)
            self.assertEqual(len(analysis["cache_bust_events"]), 1)
            self.assertEqual(len(analysis["compaction_inflection_points"]), 1)
            self.assertEqual(len(analysis["retry_loops"]), 1)

    def test_cli_shim_mcp_serve_stdio_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            transcript = _write_synthetic_transcript(Path(tmp) / "shim_e2e.jsonl")
            responses = self._run_mcp_session(
                [sys.executable, str(CLI_SHIM), "mcp-serve", "--allow-root", tmp],
                transcript,
            )
            self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4, 5])
            about = json.loads(responses[3]["result"]["content"][0]["text"])  # type: ignore[index]
            self.assertEqual(about["version"], __version__)
            self.assertTrue(about["guarantees"]["read_only"])

    def test_registry_manifests_are_valid(self) -> None:
        server_json = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server_json["name"], "io.github.BlackBadHope/agent-token-forensics")
        self.assertEqual(server_json["version"], __version__)
        self.assertEqual(server_json["repository"]["url"], "https://github.com/BlackBadHope/agent-token-forensics")
        self.assertEqual(server_json["packages"][0]["transport"]["type"], "stdio")
        self.assertLessEqual(len(server_json["description"]), 100)

        smithery = (REPO_ROOT / "smithery.yaml").read_text(encoding="utf-8")
        self.assertIn("type: stdio", smithery)
        self.assertIn("agent_token_forensics.mcp_server", smithery)


if __name__ == "__main__":
    unittest.main()
