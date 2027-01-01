"""http_transport.py — Streamable HTTP 2025-03-26 loopback transport for IntegrityMCPServer."""
from __future__ import annotations

import hmac
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from integrity_mcp import MCP_PROTOCOL_VERSION, __version__
from integrity_mcp.memory import VALID_VENDORS

MAX_FRAME_BYTES = 4 * 1024 * 1024
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


class IntegrityHTTPHandler(BaseHTTPRequestHandler):
    """Loopback-only HTTP handler with Host/Origin DNS-rebinding defense and Bearer auth."""

    protocol_version = "HTTP/1.1"
    engine: Any = None
    tool_definitions_count: int = 0

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send(
        self,
        code: int,
        payload: dict[str, Any] | None,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def _check_loopback_and_dns_rebinding(self, *, allow_chrome_ext: bool = False) -> tuple[bool, int, str]:
        ip = self.client_address[0] if self.client_address else ""
        if ip not in ("127.0.0.1", "::1"):
            return False, 403, "FORBIDDEN_REMOTE_CLIENT"
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        if any(h in hdrs for h in ("x-forwarded-for", "x-real-ip", "forwarded")):
            return False, 403, "FORBIDDEN_PROXY_HEADER"
        host_hdr = hdrs.get("host", "").strip().lower()
        host_only = host_hdr.split(":")[0] if not host_hdr.startswith("[") else host_hdr.split("]")[0] + "]"
        if host_only not in ALLOWED_LOOPBACK_HOSTS:
            return False, 403, "FORBIDDEN_HOST_DNS_REBINDING"
        origin = hdrs.get("origin", "").strip()
        if origin:
            pu = urllib.parse.urlsplit(origin)
            ohost = (pu.hostname or "").lower()
            is_ext = allow_chrome_ext and pu.scheme == "chrome-extension" and bool(pu.netloc)
            is_local = pu.scheme == "http" and ohost in ("127.0.0.1", "localhost", "::1")
            if not (is_local or is_ext):
                return False, 403, "FORBIDDEN_ORIGIN"
        return True, 200, "OK"

    def _check_bearer(self, expected: str) -> bool:
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Bearer "):
            return False
        return hmac.compare_digest(hdr[7:].strip(), expected)

    def _read_json(self) -> tuple[bool, int, Any]:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._drain_small_body()
            return False, 415, {"error": "UNSUPPORTED_MEDIA_TYPE"}
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return False, 400, {"error": "BAD_CONTENT_LENGTH"}
        if length <= 0:
            return False, 400, {"error": "EMPTY_BODY"}
        if length > MAX_FRAME_BYTES:
            return False, 413, {"error": "PAYLOAD_TOO_LARGE"}
        try:
            return True, 200, json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
            return False, 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}

    def _cors_headers_for_companion(self, *, is_companion: bool) -> dict[str, str]:
        if not is_companion:
            return {}
        origin = (self.headers.get("Origin") or "").strip()
        pu = urllib.parse.urlsplit(origin)
        if pu.scheme == "chrome-extension" and pu.netloc:
            return {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Headers": "Authorization, Content-Type",
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "Vary": "Origin",
            }
        return {}

    def do_OPTIONS(self) -> None:
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        is_comp = path.startswith("/companion/")
        ok_net, _st_code, reason = self._check_loopback_and_dns_rebinding(allow_chrome_ext=is_comp)
        if not ok_net or not is_comp:
            self._send(403 if not ok_net else 405, {"ok": False, "error": reason if not ok_net else "METHOD_NOT_ALLOWED"})
            return
        cors = self._cors_headers_for_companion(is_companion=True)
        if not cors:
            self._send(403, {"ok": False, "error": "FORBIDDEN_ORIGIN"})
            return
        self._send(204, None, extra_headers=cors)

    def do_DELETE(self) -> None:
        ok_net, st_code, reason = self._check_loopback_and_dns_rebinding(allow_chrome_ext=False)
        if not ok_net:
            self._drain_small_body()
            self._send(st_code, {"ok": False, "error": reason})
            return
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        if path != "/mcp":
            self._drain_small_body()
            self._send(404, {"ok": False, "error": "NOT_FOUND"})
            return
        if not self._check_bearer(self.engine.bearer_token):
            self._drain_small_body()
            self._send(401, {"ok": False, "error": "UNAUTHORIZED"})
            return
        sid = self.headers.get("Mcp-Session-Id", "").strip()
        if not sid or sid not in self.engine._sessions:
            self._drain_small_body()
            self._send(404, {"ok": False, "error": "UNKNOWN_SESSION"})
            return
        self.engine._sessions.discard(sid)
        self._send(200, {"ok": True, "terminated_session": sid})

    def do_GET(self) -> None:
        ok_net, st_code, reason = self._check_loopback_and_dns_rebinding(allow_chrome_ext=True)
        if not ok_net:
            self._send(st_code, {"ok": False, "error": reason})
            return
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        if path == "/health":
            ks = self.engine.governance.killswitch_status()
            self._send(
                200,
                {
                    "ok": True,
                    "server": "integrity-mcp",
                    "version": __version__,
                    "protocol_version": MCP_PROTOCOL_VERSION,
                    "killswitch_posture": ks["posture"],
                    "tools_count": self.tool_definitions_count,
                },
            )
            return
        if path == "/companion/poll":
            cors = self._cors_headers_for_companion(is_companion=True)
            if not self._check_bearer(self.engine.companion.pairing_token):
                self._send(401, {"ok": False, "error": "UNAUTHORIZED_COMPANION"}, extra_headers=cors)
                return
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            origin = (qs.get("origin") or [""])[0]
            jobs = self.engine.companion.poll_pending_jobs(origin=origin)
            self._send(200, {"ok": True, "jobs": jobs}, extra_headers=cors)
            return
        self._send(404, {"ok": False, "error": "NOT_FOUND"})

    def _drain_small_body(self) -> None:
        try:
            n = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return
        if 0 < n <= 65536:
            try:
                self.rfile.read(n)
            except OSError:
                return

    def _handle_post_mcp(self) -> None:
        if not self._check_bearer(self.engine.bearer_token):
            self._drain_small_body()
            self._send(401, {"ok": False, "error": "UNAUTHORIZED"})
            return
        ok_b, code_b, body = self._read_json()
        if not ok_b:
            self._send(code_b, body)
            return
        sid = self.headers.get("Mcp-Session-Id", "").strip()
        if isinstance(body, dict) and body.get("method") != "initialize" and sid and sid not in self.engine._sessions:
            self._send(404, {"ok": False, "error": "UNKNOWN_SESSION"})
            return
        raw_vendor = (self.headers.get("X-Integrity-Vendor") or "system").strip().lower()
        safe_vendor = raw_vendor if raw_vendor in VALID_VENDORS else "system"
        resp, new_sid = self.engine.handle_jsonrpc(body, session_id=sid or "http", vendor=safe_vendor)
        if resp is None:
            self._send(202, None)
            return
        extra = {"Mcp-Session-Id": new_sid} if new_sid else None
        self._send(200, resp, extra_headers=extra)

    def _handle_post_companion(self, path: str) -> None:
        cors = self._cors_headers_for_companion(is_companion=True)
        if not self._check_bearer(self.engine.companion.pairing_token):
            self._drain_small_body()
            self._send(401, {"ok": False, "error": "UNAUTHORIZED_COMPANION"}, extra_headers=cors)
            return
        ok_b, code_b, body = self._read_json()
        if not ok_b or not isinstance(body, dict):
            self._send(code_b if not ok_b else 400, body if not ok_b else {"error": "INVALID_BODY"}, extra_headers=cors)
            return
        try:
            if path == "/companion/register":
                res = self.engine.companion.register_tab(
                    tab_id=str(body.get("tab_id", "")),
                    origin=str(body.get("origin", "")),
                    title=str(body.get("title", "")),
                )
            else:
                res = self.engine.companion.submit_job_result(
                    job_id=str(body.get("job_id", "")),
                    prompt_sha256=str(body.get("prompt_sha256", "")),
                    raw_output=str(body.get("raw_output", "")),
                    user_clicked_trusted=bool(body.get("user_clicked_trusted", False)),
                )
            self._send(200, {"ok": True, **res}, extra_headers=cors)
        except (PermissionError, ValueError, KeyError) as exc:
            self._send(403, {"ok": False, "error": str(exc)}, extra_headers=cors)

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        is_comp = path.startswith("/companion/")
        ok_net, st_code, reason = self._check_loopback_and_dns_rebinding(allow_chrome_ext=is_comp)
        if not ok_net:
            self._drain_small_body()
            self._send(st_code, {"ok": False, "error": reason})
            return
        if path == "/mcp":
            self._handle_post_mcp()
            return
        if path in ("/companion/register", "/companion/result"):
            self._handle_post_companion(path)
            return
        self._drain_small_body()
        self._send(404, {"ok": False, "error": "NOT_FOUND"})


def create_mcp_http_server(
    engine: Any,
    *,
    tool_definitions_count: int,
    host: str = "127.0.0.1",
    port: int = 18971,
) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refusing non-loopback bind {host!r}; Integrity MCP HTTP binds strictly to loopback")
    handler_cls = type(
        "BoundIntegrityHTTPHandler",
        (IntegrityHTTPHandler,),
        {"engine": engine, "tool_definitions_count": tool_definitions_count},
    )
    return ThreadingHTTPServer((host, port), handler_cls)
