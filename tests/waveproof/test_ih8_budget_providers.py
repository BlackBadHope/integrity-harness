"""IH8: Model pricing table, MCP server-side budget cap, provider timeouts/errors, and header-only API keys."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import threading
import time
import unittest
from unittest.mock import patch

from waveproof.cli import _handle_mcp_tool_call, _serve_mcp_stdio
from waveproof.wave_kernel import (
    MODEL_PRICING_USD_PER_M,
    BudgetExceededError,
    BudgetGuard,
    CanonicalPrefix,
    ProviderError,
    _build_provider_request,
    call_provider,
)


class _LoopbackProviderHandler(BaseHTTPRequestHandler):
    last_path: str = ""
    last_headers: dict[str, str] = {}

    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        type(self).last_path = self.path
        type(self).last_headers = {k.lower(): v for k, v in self.headers.items()}

        if self.path == "/ok-gemini":
            body = json.dumps({"candidates": [{"content": {"parts": [{"text": "ok-from-loopback"}]}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/slow":
            time.sleep(1.5)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")
        elif self.path == "/http500":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"internal upstream failure")
        elif self.path == "/http429":
            self.send_response(429)
            self.end_headers()
            self.wfile.write(b"rate limited")
        elif self.path == "/badjson":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<<<not-valid-json>>>")
        elif self.path == "/malformed":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"unexpected": true}')
        else:
            self.send_response(404)
            self.end_headers()


class TestIH8BudgetAndProviders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackProviderHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_model_pricing_table_differentiates_models_and_unknown_is_conservative(self):
        self.assertIn("gemini-2.5-flash", MODEL_PRICING_USD_PER_M)
        self.assertIn("gemini-2.5-pro", MODEL_PRICING_USD_PER_M)
        self.assertIn("gpt-4o-mini", MODEL_PRICING_USD_PER_M)
        self.assertIn("gpt-4o", MODEL_PRICING_USD_PER_M)
        self.assertIn("claude-3-5-haiku-latest", MODEL_PRICING_USD_PER_M)

        bg = BudgetGuard(max_cost_usd=100.0)
        c_g_flash = bg.estimate_call_usd(40_000, max_output_tokens=1000, model="gemini-2.5-flash")
        c_g_pro = bg.estimate_call_usd(40_000, max_output_tokens=1000, model="gemini-2.5-pro")
        c_o_mini = bg.estimate_call_usd(40_000, max_output_tokens=1000, model="gpt-4o-mini")
        c_o_4o = bg.estimate_call_usd(40_000, max_output_tokens=1000, model="gpt-4o")
        c_c_haiku = bg.estimate_call_usd(40_000, max_output_tokens=1000, model="claude-3-5-haiku-latest")
        c_c_opus = bg.estimate_call_usd(40_000, max_output_tokens=1000, model="claude-opus-4-1")
        c_unknown = bg.estimate_call_usd(40_000, max_output_tokens=1000, model="unlisted-expensive-model-x")

        self.assertLess(c_g_flash, c_g_pro)
        self.assertLess(c_o_mini, c_o_4o)
        self.assertLess(c_c_haiku, c_c_opus)
        self.assertGreaterEqual(c_unknown, c_o_4o)

    def test_mcp_client_cannot_raise_server_budget_limit(self):
        with self.assertRaises((BudgetExceededError, ValueError)):
            _handle_mcp_tool_call(
                "fanout_explore",
                {"prefix_text": "hello", "roles": ["R1"], "max_cost_usd": 50.0},
                server_max_cost_usd=0.45,
            )

        for bad_cost in (-0.1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                _handle_mcp_tool_call(
                    "fanout_explore",
                    {"prefix_text": "hello", "roles": ["R1"], "max_cost_usd": bad_cost},
                    server_max_cost_usd=0.45,
                )

        # JSON-RPC stdio envelope must also reject raising server limit
        msgs = [
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "fanout_explore",
                    "arguments": {"prefix_text": "hello", "roles": ["R1"], "max_cost_usd": 999.0},
                },
            })
        ]
        fake_in = io.StringIO("\n".join(msgs) + "\n")
        fake_out = io.StringIO()
        with patch("sys.stdin", fake_in), patch("sys.stdout", fake_out):
            _serve_mcp_stdio(server_max_cost_usd=0.45)
        resp = json.loads(fake_out.getvalue().strip())
        self.assertIn("error", resp)

        # Cumulative server budget across repeated MCP calls cannot be bypassed
        shared_budget = BudgetGuard(max_cost_usd=0.002)
        shared_budget.reserve(0.0019)
        with self.assertRaises(BudgetExceededError):
            # Calling reserve through shared server budget fails when remaining < needed
            shared_budget.reserve(0.0005)

    def test_gemini_api_key_sent_in_header_not_url_and_model_injection_blocked(self):
        prefix = CanonicalPrefix.from_text("system prompt")
        dummy_key = "DUMMY_HEADER_ONLY_KEY_987654"
        url, headers, _payload = _build_provider_request(
            "gemini", prefix, "user prompt", model="gemini-2.5-flash", api_key=dummy_key
        )
        self.assertNotIn("?key=", url)
        self.assertNotIn(dummy_key, url)
        self.assertEqual(headers.get("x-goog-api-key"), dummy_key)

        for bad_model in ("gemini-2.5-flash?key=evil", "../v1/models/x", "gemini flash", ""):
            with self.assertRaises(ValueError):
                _build_provider_request("gemini", prefix, "u", model=bad_model, api_key=dummy_key)

        # Live loopback HTTP roundtrip verifies wire request has header and no URL query key
        endpoint = f"http://127.0.0.1:{self.port}/ok-gemini"
        with patch.dict(os.environ, {"GEMINI_API_KEY": dummy_key}):
            text, cost = call_provider(
                "gemini", prefix, "u", BudgetGuard(max_cost_usd=1.0), timeout_s=5.0, endpoint_url=endpoint
            )
        self.assertEqual(text, "ok-from-loopback")
        self.assertGreater(cost, 0.0)
        self.assertNotIn("key=", _LoopbackProviderHandler.last_path)
        self.assertEqual(_LoopbackProviderHandler.last_headers.get("x-goog-api-key"), dummy_key)

    def test_provider_timeouts_and_error_handling_never_leak_api_key(self):
        prefix = CanonicalPrefix.from_text("system prompt")
        secret = "SUPER_SECRET_CANARY_TOKEN_555"

        # Invalid timeout rejected
        for bad_t in (0, -1.0, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                call_provider("gemini", prefix, "u", BudgetGuard(max_cost_usd=1.0), timeout_s=bad_t)

        # Missing API key raises ProviderError before consuming budget
        bg_empty = BudgetGuard(max_cost_usd=1.0)
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            with self.assertRaises(ProviderError):
                call_provider("gemini", prefix, "u", bg_empty, timeout_s=2.0)
        self.assertEqual(bg_empty.spent_usd, 0.0)

        # Real socket timeout via loopback /slow
        t0 = time.monotonic()
        with patch.dict(os.environ, {"GEMINI_API_KEY": secret}):
            with self.assertRaises(ProviderError) as ctx_to:
                call_provider(
                    "gemini",
                    prefix,
                    "u",
                    BudgetGuard(max_cost_usd=1.0),
                    timeout_s=0.15,
                    endpoint_url=f"http://127.0.0.1:{self.port}/slow",
                )
        self.assertLess(time.monotonic() - t0, 1.2)
        self.assertNotIn(secret, str(ctx_to.exception))

        # HTTP 500, HTTP 429, invalid JSON, and malformed schema all raise ProviderError without leaking key
        for route, expected_code, expected_retry in (
            ("/http500", 500, True),
            ("/http429", 429, True),
            ("/badjson", None, False),
            ("/malformed", None, False),
        ):
            with patch.dict(os.environ, {"GEMINI_API_KEY": secret}):
                with self.assertRaises(ProviderError) as ctx:
                    call_provider(
                        "gemini",
                        prefix,
                        "u",
                        BudgetGuard(max_cost_usd=1.0),
                        timeout_s=2.0,
                        endpoint_url=f"http://127.0.0.1:{self.port}{route}",
                    )
            self.assertNotIn(secret, str(ctx.exception), route)
            if expected_code is not None:
                self.assertEqual(ctx.exception.status_code, expected_code, route)
                self.assertEqual(ctx.exception.retryable, expected_retry, route)


if __name__ == "__main__":
    unittest.main()
