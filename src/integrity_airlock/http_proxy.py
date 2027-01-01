"""Loopback HTTP PII-Redacting Airlock Proxy with Host validation & Bearer auth (G8).

Scrubs secrets/PII via `LocalAirlock` before egress and exposes `/health` and `/api/scrub`
strictly on loopback `127.0.0.1` with Host DNS-rebinding defense and mandatory Bearer token
on all POST requests.
"""
from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from integrity_airlock import LocalAirlock

SERVICE_ID = "integrity-airlock-proxy"
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def _host_is_loopback(host_header: str) -> bool:
    raw = host_header.strip().lower()
    if not raw:
        return False
    if raw.startswith("["):
        host = raw.split("]", 1)[0] + "]"
    else:
        host = raw.split(":", 1)[0]
    return host in ALLOWED_LOOPBACK_HOSTS


class AirlockHTTPProxy:
    """Loopback-only PII/secret scrubbing HTTP proxy with Host + Bearer auth enforcement (G8)."""

    def __init__(self, *, host: str = "127.0.0.1", port: int = 18940, auth_token: str | None = None) -> None:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError("AirlockHTTPProxy must bind strictly to 127.0.0.1")
        self.host = "127.0.0.1"
        self.requested_port = int(port)
        self.bound_port = int(port)
        self.auth_token = auth_token if (isinstance(auth_token, str) and len(auth_token) >= 24) else secrets.token_urlsafe(32)
        self.airlock = LocalAirlock()
        self.started_epoch = time.time()
        self.requests_scrubbed = 0
        self.total_redactions = 0
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        srv = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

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

            def _validate_host(self) -> bool:
                if self.headers.get("X-Forwarded-For"):
                    self._drain_small_body()
                    self._send(403, {"ok": False, "error": "FORBIDDEN_PROXY_HEADER"})
                    return False
                host_hdr = str(self.headers.get("Host") or "")
                if not _host_is_loopback(host_hdr):
                    self._drain_small_body()
                    self._send(403, {"ok": False, "error": "FORBIDDEN_HOST"})
                    return False
                return True

            def _validate_bearer(self) -> bool:
                auth = str(self.headers.get("Authorization") or "").strip()
                if not auth.startswith("Bearer "):
                    self._drain_small_body()
                    self._send(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return False
                candidate = auth[7:].strip()
                if not hmac.compare_digest(candidate, srv.auth_token):
                    self._drain_small_body()
                    self._send(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return False
                return True

            def _read_json(self) -> tuple[bool, dict[str, Any]]:
                try:
                    n = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    return False, {}
                if n <= 0 or n > 2 * 1024 * 1024:
                    return False, {}
                try:
                    raw = self.rfile.read(n)
                    obj = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, OSError):
                    return False, {}
                return (isinstance(obj, dict), obj if isinstance(obj, dict) else {})

            def do_GET(self) -> None:
                if not self._validate_host():
                    return
                if self.path == "/health":
                    self._send(
                        200,
                        {
                            "ok": True,
                            "service": SERVICE_ID,
                            "port": srv.bound_port,
                            "requests_scrubbed": srv.requests_scrubbed,
                            "total_redactions": srv.total_redactions,
                            "uptime_s": round(time.time() - srv.started_epoch, 2),
                        },
                    )
                    return
                self._send(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                if not self._validate_host():
                    return
                if not self._validate_bearer():
                    return
                if self.path in ("/api/scrub", "/v1/scrub"):
                    ok, body = self._read_json()
                    if not ok:
                        self._send(400, {"ok": False, "error": "invalid_json"})
                        return
                    text = str(body.get("text") or body.get("prompt") or "")
                    res = srv.airlock.scrub(text)
                    srv.requests_scrubbed += 1
                    srv.total_redactions += len(res.redactions)
                    self._send(200, {"ok": True, "result": res.to_dict()})
                    return
                self._drain_small_body()
                self._send(404, {"ok": False, "error": "not_found"})

        return Handler

    def start_background(self) -> int:
        self._httpd = ThreadingHTTPServer((self.host, self.requested_port), self._make_handler())
        self.bound_port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.bound_port

    def serve_forever(self) -> None:
        self._httpd = ThreadingHTTPServer((self.host, self.requested_port), self._make_handler())
        self.bound_port = int(self._httpd.server_address[1])
        self._httpd.serve_forever()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
