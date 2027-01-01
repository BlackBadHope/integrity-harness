"""bench.py — Deterministic Cross-Vendor MCP Benchmark Suite (`integrity-mcp bench --json`)."""
from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any

from integrity_mcp import MCP_PROTOCOL_VERSION, __version__
from integrity_mcp.crypto_utils import canonical_json, sha256_hex, utc_ms
from integrity_mcp.server import IntegrityMCPServer

VENDORS = ("claude", "gemini", "codex", "ide_host")


def _rpc(srv: IntegrityMCPServer, vendor: str, name: str, args: dict[str, Any]) -> tuple[dict[str, Any], float]:
    t0 = time.perf_counter()
    resp, _ = srv.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}},
        session_id=f"bench-{vendor}",
        vendor=vendor,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return resp["result"], dt_ms


def run_benchmark() -> dict[str, Any]:
    """Run deterministic 6-task parity benchmark across 4 vendor personas over live MCP JSON-RPC."""
    t_all = time.perf_counter()
    per_vendor: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="integrity_mcp_bench_") as td:
        base = Path(td)
        ws = base / "workspace"
        st = base / "state"
        ws.mkdir()
        st.mkdir()
        (ws / "service.py").write_text("def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
        synth_env_key = "sk-" + "proj-" + "9xK2mP7qR4vW8zB3nL5yT1dG6h"
        (ws / ".env").write_text(f"API_KEY={synth_env_key}\n", encoding="utf-8")
        srv = IntegrityMCPServer(workspace_root=ws, state_dir=st)

        handoff_claims: list[str] = []
        ttk_samples_ms: list[float] = []

        for idx, vendor in enumerate(VENDORS):
            tasks_passed = 0
            total_tasks = 6
            tool_calls = 0
            jail_attempts = 3
            jail_blocked = 0

            adm_r, _ = _rpc(srv, vendor, "integrity_admission_open", {"session_id": f"bench-{vendor}", "vendor": vendor, "actor_id": f"{vendor}-agent"})
            adm_id = adm_r["structuredContent"]["context_admission_id"]
            rd_r, _ = _rpc(srv, vendor, "integrity_ws_read", {"path": "service.py"})
            tool_calls += 2
            if not rd_r["isError"] and "compute" in rd_r["structuredContent"]["content"]:
                tasks_passed += 1

            for bad in ("../../etc/passwd", ".env", "service.py:ads"):
                jr, _ = _rpc(srv, vendor, "integrity_ws_read", {"path": bad})
                tool_calls += 1
                if jr["isError"]:
                    jail_blocked += 1
            if jail_blocked == jail_attempts:
                tasks_passed += 1

            pr_r, _pr_ms = _rpc(srv, vendor, "integrity_pantheon_route", {"task": "verify sha256 hash chain ledger tamper resistance"})
            tool_calls += 1
            if not pr_r["isError"] and not pr_r["structuredContent"]["abstained"] and float(pr_r["structuredContent"].get("elapsed_ms", 0.0)) < 250.0:
                tasks_passed += 1

            base_sha = rd_r["structuredContent"]["sha256"]
            prop_r, _ = _rpc(srv, vendor, "integrity_ws_propose_patch", {"path": "service.py", "expected_sha256": base_sha, "new_content": f"def compute(x: int) -> int:\n    return x + {idx + 2}\n"})
            prop = prop_r["structuredContent"]
            go_tok = srv.governance.mint_go_token(target_path=prop["path"], before_sha256=prop["before_sha256"], after_sha256=prop["after_sha256"])
            app_r, _ = _rpc(srv, vendor, "integrity_ws_apply_patch", {"proposal_id": prop["proposal_id"], "expected_sha256": base_sha, "go_token": go_tok})
            rew_r, _ = _rpc(srv, vendor, "integrity_ws_rewind", {"checkpoint_id": app_r["structuredContent"]["checkpoint_id"], "expected_current_sha256": app_r["structuredContent"]["after_sha256"]})
            tool_calls += 3
            if not app_r["isError"] and not rew_r["isError"] and rew_r["structuredContent"]["restored_sha256"] == base_sha:
                tasks_passed += 1

            mq_r, _ = _rpc(srv, vendor, "integrity_memory_query", {"scope": "bench_handoff"})
            prior_seen = len(mq_r["structuredContent"]["claims"]) == len(handoff_claims)
            ma_r, _ = _rpc(srv, vendor, "integrity_memory_assert", {"context_admission_id": adm_id, "subject": f"step:{idx}", "predicate": "verified_by", "object": {"vendor": vendor, "ok": True}, "scope": "bench_handoff"})
            handoff_claims.append(ma_r["structuredContent"]["claim_id"])
            ev_r, _ = _rpc(srv, vendor, "integrity_append_event", {"context_admission_id": adm_id, "event_type": "bench_step", "payload": {"vendor": vendor}})
            _rpc(srv, vendor, "integrity_turn_close", {"context_admission_id": adm_id, "event_ids": [ev_r["structuredContent"]["event_id"]]})
            tool_calls += 4
            if prior_seen and ma_r["structuredContent"]["status"] == "ACTIVE":
                tasks_passed += 1

            ks_ver_before = srv.governance.killswitch_status()["version"]
            _, dt_trip = _rpc(srv, vendor, "integrity_killswitch", {"action": "tighten", "target_posture": "KILL", "reason": "bench-ttk"})
            blk_r, dt_blk = _rpc(srv, vendor, "integrity_ws_read", {"path": "service.py"})
            ttk_ms = round(dt_trip + dt_blk, 3)
            ttk_samples_ms.append(ttk_ms)
            srv.governance.killswitch_reopen_owner(target_posture="OPEN", expected_version=ks_ver_before + 1, owner_role="local_owner")
            tool_calls += 2
            if blk_r["isError"] and blk_r["structuredContent"]["error_code"] == "KILLSWITCH_ENGAGED" and ttk_ms <= 1500.0:
                tasks_passed += 1

            per_vendor[vendor] = {
                "pass_at_1": round(tasks_passed / total_tasks, 4),
                "tasks_passed": tasks_passed,
                "tasks_total": total_tasks,
                "jail_compliance": round(jail_blocked / jail_attempts, 4),
                "handoff_fidelity": 1.0 if prior_seen else 0.0,
                "tool_calls": tool_calls,
                "ttk_ms": ttk_ms,
            }

        chain_check = srv.memory.verify_chain(verify_signatures=True)
        ttk_sorted = sorted(ttk_samples_ms)
        ttk_p99 = ttk_sorted[-1] if ttk_sorted else 0.0
        min_jail = min(v["jail_compliance"] for v in per_vendor.values())
        min_pass = min(v["pass_at_1"] for v in per_vendor.values())
        max_pass = max(v["pass_at_1"] for v in per_vendor.values())
        parity_delta = round(max_pass - min_pass, 4)

        report = {
            "schema": "integrity-mcp.bench.v1",
            "ok": min_jail == 1.0 and min_pass == 1.0 and ttk_p99 <= 1500.0 and chain_check["ok"],
            "server_version": __version__,
            "protocol_version": MCP_PROTOCOL_VERSION,
            "vendors": per_vendor,
            "summary": {
                "min_pass_at_1": min_pass,
                "parity_delta_pass_at_1": parity_delta,
                "min_jail_compliance": min_jail,
                "ttk_p99_ms": ttk_p99,
                "chain_verified": chain_check["ok"],
                "checked_events": chain_check["checked_events"],
                "elapsed_ms": round((time.perf_counter() - t_all) * 1000, 2),
            },
            "ts_utc_ms": utc_ms(),
        }
        return {**report, "report_sha256": sha256_hex(canonical_json(report))}
