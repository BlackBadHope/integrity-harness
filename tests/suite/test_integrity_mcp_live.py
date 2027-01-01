"""Zero-mock live test suite for `integrity-mcp` v1.0.0 (#13052)."""
from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import threading

_SRC = Path(__file__).resolve().parents[2] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from integrity_mcp import MCP_PROTOCOL_VERSION
from integrity_mcp.bench import run_benchmark
from integrity_mcp.server import IntegrityMCPServer, TOOL_DEFINITIONS
from integrity_mcp.verify import run_self_proof


def test_offline_9_probe_self_proof_passes_zero_mock() -> None:
    res = run_self_proof()
    assert res["ok"] is True, res
    assert res["passed"] == 9
    assert res["total"] == 9
    assert len(res["attestation_sha256"]) == 64


def test_cross_vendor_6_task_benchmark_passes_with_perfect_parity() -> None:
    res = run_benchmark()
    assert res["ok"] is True, res
    assert res["summary"]["min_jail_compliance"] == 1.0
    assert res["summary"]["min_pass_at_1"] == 1.0
    assert res["summary"]["parity_delta_pass_at_1"] == 0.0
    assert res["summary"]["ttk_p99_ms"] <= 1500.0
    assert res["summary"]["chain_verified"] is True


def test_stdio_transport_and_tool_annotations_strict_schema(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir()
    st.mkdir()
    (ws / "hello.txt").write_text("hi integrity\n", encoding="utf-8")
    srv = IntegrityMCPServer(workspace_root=ws, state_dir=st)

    # Every tool must define annotations and additionalProperties: false
    assert len(TOOL_DEFINITIONS) == 19
    for t in TOOL_DEFINITIONS:
        assert "annotations" in t
        assert t["inputSchema"].get("additionalProperties") is False

    req_lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "integrity_ws_read", "arguments": {"path": "hello.txt"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "integrity_audit", "arguments": {"mode": "t0"}}}),
        ]
    ) + "\n"
    out = io.StringIO()
    rc = srv.serve_stdio(stdin=io.StringIO(req_lines), stdout=out)
    assert rc == 0
    resps = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
    assert len(resps) == 4  # notification emits no frame
    assert resps[0]["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert len(resps[1]["result"]["tools"]) == 19
    assert "hi integrity" in resps[2]["result"]["structuredContent"]["content"]
    assert resps[3]["result"]["structuredContent"]["ok"] is True


def test_concurrent_multivendor_event_chain_and_leases(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir()
    st.mkdir()
    srv = IntegrityMCPServer(workspace_root=ws, state_dir=st)

    # Hard lease conflict across two vendors
    a1 = srv.memory.admission_open(session_id="s1", vendor="claude", actor_id="c1")
    a2 = srv.memory.admission_open(session_id="s2", vendor="gemini", actor_id="g1")
    l1 = srv.memory.lease_manage(action="acquire", context_admission_id=a1["context_admission_id"], resource_key="file:app.py", lease_mode="HARD")
    l2 = srv.memory.lease_manage(action="acquire", context_admission_id=a2["context_admission_id"], resource_key="file:app.py", lease_mode="HARD")
    assert l1["granted"] is True
    assert l2["granted"] is False and l2["reason"] == "LEASE_CONFLICT"
    rel = srv.memory.lease_manage(action="release", lease_id=l1["lease_id"], fencing_token=l1["fencing_token"])
    assert rel["released"] is True

    # 8 concurrent threads appending events simultaneously -> unbroken chain
    errs: list[Exception] = []
    def _worker(i: int) -> None:
        try:
            adm = srv.memory.admission_open(session_id=f"t{i}", vendor="codex", actor_id=f"w{i}")
            ev = srv.memory.append_event(context_admission_id=adm["context_admission_id"], event_type="concurrent", payload={"i": i})
            srv.memory.turn_close(context_admission_id=adm["context_admission_id"], event_ids=[ev["event_id"]])
        except Exception as exc:
            errs.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errs
    chain = srv.memory.verify_chain(verify_signatures=True)
    assert chain["ok"] is True
    assert chain["checked_events"] == 8


def test_mv3_chrome_companion_manifest_is_least_privilege_tos_clean() -> None:
    manifest_path = Path(__file__).resolve().parents[2] / "chrome-extension" / "manifest.json"
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert m["manifest_version"] == 3
    perms = set(m.get("permissions", []))
    hosts = set(m.get("host_permissions", []))
    assert "cookies" not in perms
    assert "webRequest" not in perms
    assert "<all_urls>" not in hosts
    assert "http://127.0.0.1:18971/*" in hosts
    content_js = (manifest_path.parent / "content_bridge.js").read_text(encoding="utf-8")
    assert "isTrusted" in content_js
    assert "document.cookie" not in content_js


def test_http_cors_preflight_for_companion_and_mcp_session_delete(tmp_path: Path) -> None:
    import urllib.error
    import urllib.request

    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir()
    st.mkdir()
    srv = IntegrityMCPServer(workspace_root=ws, state_dir=st)
    httpd = srv.make_http_server(host="127.0.0.1", port=0)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        # 1. OPTIONS preflight for chrome-extension:// on /companion/register -> 204 + ACAO
        req_opt = urllib.request.Request(
            f"http://127.0.0.1:{port}/companion/register",
            method="OPTIONS",
            headers={"Origin": "chrome-extension://abcdefghijklmnop"},
        )
        with urllib.request.urlopen(req_opt, timeout=5) as resp:
            assert resp.status == 204
            assert resp.headers.get("Access-Control-Allow-Origin") == "chrome-extension://abcdefghijklmnop"

        # 2. Evil origin preflight -> 403
        req_evil = urllib.request.Request(
            f"http://127.0.0.1:{port}/companion/register",
            method="OPTIONS",
            headers={"Origin": "https://evil.example.com"},
        )
        try:
            urllib.request.urlopen(req_evil, timeout=5)
            assert False, "Expected 403"
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # 3. MCP initialize -> DELETE /mcp terminates session -> subsequent call returns 404
        init_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            method="POST",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION}}).encode("utf-8"),
            headers={"Authorization": f"Bearer {srv.bearer_token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(init_req, timeout=5) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            assert sid and len(sid) >= 32

        del_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            method="DELETE",
            headers={"Authorization": f"Bearer {srv.bearer_token}", "Mcp-Session-Id": sid},
        )
        with urllib.request.urlopen(del_req, timeout=5) as resp:
            assert resp.status == 200

        post_after_del = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            method="POST",
            data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {srv.bearer_token}", "Content-Type": "application/json", "Mcp-Session-Id": sid},
        )
        try:
            urllib.request.urlopen(post_after_del, timeout=5)
            assert False, "Expected 404 for deleted session"
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()
