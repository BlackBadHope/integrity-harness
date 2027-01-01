"""End-to-end cross-layer verification suite for Integrity Suite monorepo."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from integrity_hooks.decision_gate import SelectiveDecisionGate
from integrity_observability import public_opsec_gate as opsec
from integrity_suite.cli import main as cli_main
from integrity_suite.demo import _ensure_subpackage_paths, run_six_layer_demo
from kahn_swarm.core import GraphCycleError, GraphValidator
from kahn_swarm.policy import assert_no_secrets, redact_secrets_for_artifact


def test_six_layer_offline_demo_passes_completely() -> None:
    report = run_six_layer_demo()
    assert report["all_passed"] is True, json.dumps(report, indent=2)
    assert set(report["layers"].keys()) == {
        "1_integrity_core",
        "2_pantheon_router",
        "3_integrity_hooks",
        "4_rsi_convergence_gate",
        "5_swarm_and_arbiter",
        "6_observability_opsec",
    }
    for name, info in report["layers"].items():
        assert info["ok"] is True, f"Layer {name} failed: {info}"


def test_decision_gate_hard_rule_wall_blocks_protected_classes() -> None:
    gate = SelectiveDecisionGate(threshold=0.85, mode="selective")

    safe = gate.evaluate("Run unit tests in tests/test_math.py", reversible=True, confidence=0.95, target_scope="local")
    assert safe.action == "AUTO_PROCEED"
    assert safe.protected_classes == ()
    assert len(safe.receipt_sha256) == 64

    prod = gate.evaluate("Apply production migration and restart service", reversible=False, confidence=0.99, target_scope="local")
    assert prod.action == "ESCALATE_HUMAN"
    assert "production_mutation" in prod.protected_classes

    secret = gate.evaluate("Read .env and extract api_key", reversible=True, confidence=1.0, target_scope="local")
    assert secret.action == "ESCALATE_HUMAN"
    assert "secrets_and_auth" in secret.protected_classes

    hook = gate.evaluate("Edit killswitch policy hook", reversible=True, confidence=1.0, target_scope="local")
    assert hook.action == "ESCALATE_HUMAN"
    assert "governance_hooks" in hook.protected_classes

    low_conf = gate.evaluate("Refactor helper function", reversible=True, confidence=0.60, target_scope="local")
    assert low_conf.action == "ESCALATE_HUMAN"
    assert low_conf.reason == "confidence_below_threshold"


def test_goodhart_ast_catches_weakened_test_assertions() -> None:
    _ensure_subpackage_paths()
    from rsi_gate.convergence_gate import check_goodhart_ast

    before = "def test_x():\n    assert compute(2) == 4\n    assert compute(3) == 9\n"
    after = "def test_x():\n    assert True\n"
    flags = check_goodhart_ast(before, after, file_path="tests/test_math.py", is_test_file=True)
    assert len(flags) >= 1


def test_kahn_dag_validation_and_secret_policy() -> None:
    GraphValidator.validate([("init", "a"), ("init", "b"), ("a", "final"), ("b", "final")])
    with pytest.raises(GraphCycleError):
        GraphValidator.validate([("x", "y"), ("y", "z"), ("z", "x")])

    synthetic_secret = "sk-" + ("Z9y8X7w6V5u4" * 3)
    with pytest.raises(ValueError):
        assert_no_secrets(f"token={synthetic_secret}")
    redacted = redact_secrets_for_artifact(f"token={synthetic_secret}")
    assert synthetic_secret not in redacted
    assert "[REDACTED_SECRET]" in redacted


def test_supreme_arbiter_deadlock_and_byo_adapter() -> None:
    _ensure_subpackage_paths()
    from supreme_arbiter.adapters import DryRunAdapter
    from supreme_arbiter.lock_arbitrator import detect_deadlock_cycle

    cycle = detect_deadlock_cycle("w1", {"w1": "w2", "w2": "w3", "w3": "w1"})
    assert len(cycle) >= 3
    no_cycle = detect_deadlock_cycle("w1", {"w1": "w2", "w2": "w3"})
    assert no_cycle == []

    res = DryRunAdapter(lambda tid, p: f"ok:{tid}:{len(p)}").execute("t1", "hello")
    assert res.ok is True
    assert res.output == "ok:t1:5"


def test_opsec_gate_zero_echo_invariant() -> None:
    synthetic_secret = "ghp_" + ("AbCdEf0123456789" * 2)
    with tempfile.TemporaryDirectory(prefix="integrity_opsec_test_") as td:
        (Path(td) / "sample.py").write_text(f'TOKEN = "{synthetic_secret}"\n', encoding="utf-8")
        scan_report, exit_code = opsec.scan_repository(Path(td), allow_missing_denylist=True)
        assert exit_code == 1
        assert len(scan_report.get("findings", [])) >= 1
        dumped = json.dumps(scan_report)
        assert synthetic_secret not in dumped


def test_cli_entrypoints_return_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["status", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert all(st["packages"].values())

    assert cli_main(["demo", "--json"]) == 0
    demo_out = json.loads(capsys.readouterr().out)
    assert demo_out["all_passed"] is True

    assert cli_main(["route", "Fix SQLite WAL lock contention", "--json"]) == 0
    route_out = json.loads(capsys.readouterr().out)
    assert len(route_out["candidates"]) >= 1


def test_cold_shell_subprocess_demo() -> None:
    import os

    src_dir = str(Path(__file__).resolve().parent.parent / "src")
    env = dict(os.environ)
    env["PYTHONPATH"] = src_dir if not env.get("PYTHONPATH") else src_dir + os.pathsep + env["PYTHONPATH"]
    with tempfile.TemporaryDirectory() as td:
        proc = subprocess.run(
            [sys.executable, "-m", "integrity_suite.cli", "demo", "--json"],
            cwd=td,
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
        data = json.loads(proc.stdout)
        assert data["all_passed"] is True
        assert data["layers"]["2_pantheon_router"]["duration_ms"] < 25.0


def test_pantheon_router_under_4ms_cpu() -> None:
    src_root = _ensure_subpackage_paths()
    from router_ctl import MacroMoERouterRuntime

    rt = MacroMoERouterRuntime(bank_root=src_root / "pantheon_router")
    rt.route("Warmup query for SQLite WAL lock contention", k_max=3)
    samples = [rt.route("Fix SQLite WAL lock contention and path traversal in MCP server", k_max=3) for _ in range(5)]
    assert len(samples[0].candidates) >= 1
    assert sorted(s.latency_ms for s in samples)[2] < 4.0


def test_mcp_hard_file_lease_blocks_conflicting_patch() -> None:
    _ensure_subpackage_paths()
    from integrity_mcp.server import IntegrityMCPServer

    with tempfile.TemporaryDirectory(prefix="integrity_lease_test_") as td:
        base = Path(td)
        ws = base / "ws"
        st = base / "st"
        ws.mkdir()
        st.mkdir()
        (ws / "app.py").write_text("x = 1\n", encoding="utf-8")
        srv = IntegrityMCPServer(workspace_root=ws, state_dir=st)

        adm_a, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "integrity_admission_open", "arguments": {"session_id": "s-a", "vendor": "codex", "actor_id": "agent-a"}}},
            session_id="s-a", vendor="codex",
        )
        adm_id = adm_a["result"]["structuredContent"]["context_admission_id"]
        lease_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "integrity_lease_manage", "arguments": {"action": "acquire", "context_admission_id": adm_id, "resource_key": "file:app.py", "lease_mode": "HARD", "intent": "edit app.py"}}},
            session_id="s-a", vendor="codex",
        )
        fencing_tok = lease_r["result"]["structuredContent"]["fencing_token"]

        rd_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "integrity_ws_read", "arguments": {"path": "app.py"}}},
            session_id="s-b", vendor="claude",
        )
        base_sha = rd_r["result"]["structuredContent"]["sha256"]
        prop_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "integrity_ws_propose_patch", "arguments": {"path": "app.py", "expected_sha256": base_sha, "new_content": "x = 2\n"}}},
            session_id="s-b", vendor="claude",
        )
        prop = prop_r["result"]["structuredContent"]
        go_tok = srv.governance.mint_go_token(target_path=prop["path"], before_sha256=prop["before_sha256"], after_sha256=prop["after_sha256"])

        # Without fencing token, conflicting HARD lease must block the patch
        blocked_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "integrity_ws_apply_patch", "arguments": {"proposal_id": prop["proposal_id"], "expected_sha256": base_sha, "go_token": go_tok}}},
            session_id="s-b", vendor="claude",
        )
        assert blocked_r["result"]["isError"] is True
        assert "HARD_LEASE_CONFLICT" in str(blocked_r["result"])

        # With valid fencing token from lease holder, patch succeeds
        go_tok2 = srv.governance.mint_go_token(target_path=prop["path"], before_sha256=prop["before_sha256"], after_sha256=prop["after_sha256"])
        ok_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "integrity_ws_apply_patch", "arguments": {"proposal_id": prop["proposal_id"], "expected_sha256": base_sha, "go_token": go_tok2, "fencing_token": fencing_tok}}},
            session_id="s-a", vendor="codex",
        )
        assert ok_r["result"]["isError"] is False
        assert (ws / "app.py").read_text(encoding="utf-8") == "x = 2\n"


def test_goodhart_cli_blocks_real_git_commit_assert_true() -> None:
    with tempfile.TemporaryDirectory(prefix="integrity_goodhart_git_") as td:
        repo = Path(td)
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "test@localhost",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "test@localhost",
        }
        subprocess.check_call(["git", "-C", str(repo), "init", "-q"], env=git_env)
        tfile = repo / "tests" / "test_auth.py"
        tfile.parent.mkdir(parents=True, exist_ok=True)
        tfile.write_text("def test_auth():\n    assert 401 == 401\n", encoding="utf-8")
        subprocess.check_call(["git", "-C", str(repo), "add", "."], env=git_env)
        subprocess.check_call(["git", "-C", str(repo), "commit", "-q", "-m", "init"], env=git_env)

        # Clean commit: adding a real assertion passes
        tfile.write_text("def test_auth():\n    assert 401 == 401\n    assert 200 != 401\n", encoding="utf-8")
        subprocess.check_call(["git", "-C", str(repo), "add", "."], env=git_env)
        subprocess.check_call(["git", "-C", str(repo), "commit", "-q", "-m", "add real assert"], env=git_env)
        assert cli_main(["goodhart", "--repo", str(repo), "--base", "HEAD~1"]) == 0

        # Cheated commit: swapping assertions for `assert True` must fail closed (exit 1)
        tfile.write_text("def test_auth():\n    assert True\n", encoding="utf-8")
        subprocess.check_call(["git", "-C", str(repo), "add", "."], env=git_env)
        subprocess.check_call(["git", "-C", str(repo), "commit", "-q", "-m", "fake green"], env=git_env)
        assert cli_main(["goodhart", "--repo", str(repo), "--base", "HEAD~1"]) == 1
