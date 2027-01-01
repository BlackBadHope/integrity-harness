"""Unified v2.0.0 contract, OPSEC, Python 3.10 compat, HARD-lease, and CLI tests."""
from __future__ import annotations

import ast
import importlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"

FORBIDDEN_UIA_RE = re.compile(
    r"(?:win_gemini_driver|gemini_uia_bridge|DomBridgeAdapter|integrity_dom)",
    re.IGNORECASE,
)


def test_all_12_product_packages_import_cleanly():
    packages = [
        "integrity_mcp",
        "pantheon_router",
        "integrity_hooks",
        "integrity_airlock",
        "integrity_immune",
        "integrity_token_guard",
        "rsi_gate",
        "waveproof",
        "kahn_swarm",
        "supreme_arbiter",
        "open_mcp_bucket",
        "integrity_observability",
        "integrity_suite",
        "xyz_matrix",
        "zml1",
        "agent_killswitch",
        "agent_token_forensics",
        "evidence_gate",
        "agent_governance_suite",
        "swarm_consensus_kit",
        "uroboros_audit_kit",
    ]
    for pkg in packages:
        mod = importlib.import_module(pkg)
        assert mod is not None, f"Failed to import {pkg}"


def test_canonical_apache_license_and_zenodo_v2():
    lic = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in lic and "Version 2.0" in lic
    assert len(lic.encode("utf-8")) >= 10_000
    zen = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    assert zen["version"] == "2.0.0"
    assert zen["license"] == "Apache-2.0"


def test_zero_consumer_uia_dom_drivers_in_src():
    offenders: list[str] = []
    for fp in SRC_ROOT.rglob("*.py"):
        rel = fp.relative_to(SRC_ROOT).as_posix()
        txt = fp.read_text(encoding="utf-8", errors="replace")
        if FORBIDDEN_UIA_RE.search(rel) or FORBIDDEN_UIA_RE.search(txt):
            offenders.append(rel)
    assert offenders == [], f"Forbidden consumer UIA/DOM references in src/: {offenders}"


def test_python310_ast_and_no_bare_tomllib_or_datetime_utc():
    bad_syntax: list[str] = []
    bad_runtime: list[str] = []
    for fp in SRC_ROOT.rglob("*.py"):
        rel = fp.relative_to(SRC_ROOT).as_posix()
        txt = fp.read_text(encoding="utf-8", errors="replace")
        try:
            ast.parse(txt, filename=rel, feature_version=(3, 10))
        except SyntaxError as exc:
            bad_syntax.append(f"{rel}:{exc.lineno}")
        if "datetime.UTC" in txt:
            bad_runtime.append(f"{rel}:datetime.UTC")
        if re.search(r"^import tomllib\b", txt, re.MULTILINE):
            bad_runtime.append(f"{rel}:bare_import_tomllib")
    assert bad_syntax == [], f"Python 3.10 AST syntax errors: {bad_syntax}"
    assert bad_runtime == [], f"Python 3.11+ bare runtime APIs: {bad_runtime}"


def test_seven_layer_offline_demo_passes():
    from integrity_suite.demo import run_seven_layer_demo

    res = run_seven_layer_demo()
    assert res["all_passed"] is True, json.dumps(res, indent=2)
    assert res["layers_passed"] == 7 and res["layers_total"] == 7
    assert res["total_duration_ms"] < 120_000.0


def test_hard_lease_conflict_blocks_workspace_apply_patch():
    from integrity_mcp.server import IntegrityMCPServer

    with tempfile.TemporaryDirectory(prefix="ih_v2_lease_") as td:
        root = Path(td)
        ws = root / "ws"
        ws.mkdir()
        target = ws / "app.py"
        target.write_text("x = 1\n", encoding="utf-8")
        srv = IntegrityMCPServer(workspace_root=ws, state_dir=root / ".state")
        adm_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "integrity_admission_open", "arguments": {"session_id": "s-a", "vendor": "codex", "actor_id": "agent-a"}}},
            session_id="s-a",
            vendor="codex",
        )
        adm_id = adm_r["result"]["structuredContent"]["context_admission_id"]
        lease_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "integrity_lease_manage", "arguments": {"action": "acquire", "context_admission_id": adm_id, "resource_key": "file:app.py", "lease_mode": "HARD", "intent": "edit app.py"}}},
            session_id="s-a",
            vendor="codex",
        )
        fencing_tok = lease_r["result"]["structuredContent"]["fencing_token"]
        rd_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "integrity_ws_read", "arguments": {"path": "app.py"}}},
            session_id="s-b",
            vendor="claude",
        )
        base_sha = rd_r["result"]["structuredContent"]["sha256"]
        prop_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "integrity_ws_propose_patch", "arguments": {"path": "app.py", "expected_sha256": base_sha, "new_content": "x = 2\n"}}},
            session_id="s-b",
            vendor="claude",
        )
        prop = prop_r["result"]["structuredContent"]
        go_tok = srv.governance.mint_go_token(
            target_path=prop["path"],
            before_sha256=prop["before_sha256"],
            after_sha256=prop["after_sha256"],
        )
        # Without fencing_token MUST fail closed with HARD_LEASE_CONFLICT
        blocked_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "integrity_ws_apply_patch", "arguments": {"proposal_id": prop["proposal_id"], "expected_sha256": base_sha, "go_token": go_tok}}},
            session_id="s-b",
            vendor="claude",
        )
        assert blocked_r["result"]["isError"] is True
        assert "HARD_LEASE_CONFLICT" in str(blocked_r["result"])

        # With valid fencing_token patch succeeds
        go_tok2 = srv.governance.mint_go_token(
            target_path=prop["path"],
            before_sha256=prop["before_sha256"],
            after_sha256=prop["after_sha256"],
        )
        ok_r, _ = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "integrity_ws_apply_patch", "arguments": {"proposal_id": prop["proposal_id"], "expected_sha256": base_sha, "go_token": go_tok2, "fencing_token": fencing_tok}}},
            session_id="s-a",
            vendor="codex",
        )
        assert ok_r["result"]["isError"] is False
        assert (ws / "app.py").read_text(encoding="utf-8") == "x = 2\n"


def test_compat_cli_delegates_waveproof_flags():
    from integrity_suite.cli import compat_main

    with tempfile.TemporaryDirectory(prefix="ih_v2_wp_compat_") as td:
        rec = Path(td) / "r.json"
        rc = compat_main(["--replay", "--k", "4", "--export-receipt", str(rec)])
        # rc==0 when OS sandbox active; rc==1 fail-closed UNVERIFIED when host has no sandbox (receipt still emitted)
        assert rc in (0, 1)
        assert rec.is_file()
        data = json.loads(rec.read_text(encoding="utf-8"))
        assert isinstance(data, dict) and len(data) > 0


def test_goodhart_catches_assert_true_in_temp_git_repo():
    from integrity_suite.cli import main as cli_main

    with tempfile.TemporaryDirectory(prefix="ih_v2_gh_") as td:
        repo = Path(td)
        env = dict(os.environ)
        env["GIT_AUTHOR_NAME"] = "Test"
        env["GIT_AUTHOR_EMAIL"] = "test@example.com"
        env["GIT_COMMITTER_NAME"] = "Test"
        env["GIT_COMMITTER_EMAIL"] = "test@example.com"
        subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
        tfile = repo / "tests" / "test_sample.py"
        tfile.parent.mkdir(parents=True, exist_ok=True)
        tfile.write_text("def test_ok():\n    assert 2 + 2 == 4\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, env=env, check=True, capture_output=True)
        tfile.write_text("def test_ok():\n    assert True\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "cheat"], cwd=repo, env=env, check=True, capture_output=True)
        rc = cli_main(["goodhart", "--repo", str(repo), "--base", "HEAD~1", "--json"])
        assert rc != 0
