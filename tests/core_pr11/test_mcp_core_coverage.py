"""Stage 3 Unit Tests for integrity_mcp core (crypto_utils, workspace, governance, memory, cli, server) (T3, T4)."""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from integrity_mcp.cli import main as mcp_cli_main
from integrity_mcp.crypto_utils import (
    ExternalKeyring,
    canonical_json,
    find_secret_hashes,
    redact_secrets,
    scrub_nested,
    wrap_untrusted_taint,
)
from integrity_mcp.governance import (
    GoTokenError,
    GovernanceEngine,
    KillswitchBlockedError,
)
from integrity_mcp.server import IntegrityMCPServer
from integrity_mcp.workspace import CasConflictError, PathJail, PathJailError, SafeWorkspace
from integrity_suite.cli import main as suite_cli_main

# ---------------- crypto_utils ----------------


def test_crypto_utils_all_branches(tmp_path: Path) -> None:
    assert find_secret_hashes("") == set()
    assert redact_secrets("") == ""
    synth_sk = "sk-" + ("AbCdEf012345" * 3)
    assert len(find_secret_hashes(synth_sk)) == 1
    scrubbed = scrub_nested({"a": synth_sk, "b": [synth_sk, (synth_sk, 42)]})
    assert synth_sk not in json.dumps(scrubbed)
    wrapped, nonce = wrap_untrusted_taint(f"hello {synth_sk}", source="web")
    assert nonce in wrapped and synth_sk not in wrapped

    kf = tmp_path / "keys.json"
    kr = ExternalKeyring(kf)
    kid1 = kr.active_key_id
    sig1 = kr.sign("test.v1", {"k": 1})
    assert kr.verify("test.v1", {"k": 1}, key_id=sig1["key_id"], sig_b64=sig1["sig_b64"]) is True
    assert kr.verify("test.v1", {"k": 2}, key_id=sig1["key_id"], sig_b64=sig1["sig_b64"]) is False
    assert kr.verify("test.v1", {"k": 1}, key_id="unknown", sig_b64=sig1["sig_b64"]) is False
    with pytest.raises(KeyError):
        kr.sign("test.v1", {"k": 1}, key_id="unknown")

    kid2 = kr.rotate()
    assert kid2 != kid1
    # Reload existing keyring from disk and verify prior key still validates
    kr2 = ExternalKeyring(kf)
    assert kr2.active_key_id == kid2
    assert kr2.verify("test.v1", {"k": 1}, key_id=kid1, sig_b64=sig1["sig_b64"]) is True

    # Corrupt keyring active_kid raises ValueError
    kf.write_text(json.dumps({"active_kid": "missing", "keys": {}}), encoding="utf-8")
    with pytest.raises(ValueError):
        ExternalKeyring(kf)


# ---------------- workspace & PathJail ----------------


def test_path_jail_and_safe_workspace_all_branches(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        PathJail(tmp_path / "nonexistent")

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.py").write_text("line1\nline2\n", encoding="utf-8")
    (ws / "sub").mkdir()
    (ws / "sub" / "b.txt").write_text("hello world\n", encoding="utf-8")
    (ws / "secret.pem").write_text("dummy\n", encoding="utf-8")
    (ws / ".env").write_text("X=1\n", encoding="utf-8")

    jail = PathJail(ws)
    assert jail.resolve_safe(str((ws / "a.py").resolve())) == (ws / "a.py").resolve()
    assert jail.resolve_safe(".") == ws.resolve()

    for bad in ("", "   ", "a\x00b", "\\\\srv\\share", "a.py:ads", "../out", str(tmp_path / "outside.txt"), "CON.txt", "secret.pem"):
        with pytest.raises(PathJailError):
            jail.resolve_safe(bad)

    sw = SafeWorkspace(ws, tmp_path / "ws.db")
    fp = sw.workspace_fingerprint()
    assert len(fp) == 64

    with pytest.raises(FileNotFoundError):
        sw.read_file(path="missing.py")
    # Oversized file check
    big = ws / "big.bin"
    big.write_bytes(b"a" * (2 * 1024 * 1024 + 10))
    with pytest.raises(ValueError):
        sw.read_file(path="big.bin")
    big.unlink()

    ld = sw.list_dir(path=".")
    names = {e["name"] for e in ld["entries"]}
    assert "a.py" in names and ".env" not in names and "secret.pem" not in names
    with pytest.raises(FileNotFoundError):
        sw.list_dir(path="no_such_dir")

    with pytest.raises(ValueError):
        sw.search_text(query="   ")
    st_res = sw.search_text(path=".", query="hello", max_matches=5)
    assert st_res["count"] == 1
    st_file = sw.search_text(path="a.py", query="line1", max_matches=1)
    assert st_file["count"] == 1

    # Propose / apply / rewind error branches
    with pytest.raises(FileNotFoundError):
        sw.propose_patch(path="nope.py", expected_sha256="0" * 64, new_content="x")
    rd = sw.read_file(path="a.py")
    with pytest.raises(CasConflictError):
        sw.propose_patch(path="a.py", expected_sha256="0" * 64, new_content="x")

    prop = sw.propose_patch(path="a.py", expected_sha256=rd["sha256"], new_content="line1\nline2_mod\n")
    got = sw.get_proposal(prop["proposal_id"])
    assert "unified_diff" in got
    with pytest.raises(KeyError):
        sw.get_proposal("prop:missing")
    with pytest.raises(KeyError):
        sw.apply_patch_cas(proposal_id="prop:missing", expected_sha256=rd["sha256"])
    with pytest.raises(CasConflictError):
        sw.apply_patch_cas(proposal_id=prop["proposal_id"], expected_sha256="0" * 64)

    applied = sw.apply_patch_cas(proposal_id=prop["proposal_id"], expected_sha256=rd["sha256"])
    with pytest.raises(ValueError):
        sw.apply_patch_cas(proposal_id=prop["proposal_id"], expected_sha256=rd["sha256"])

    with pytest.raises(KeyError):
        sw.rewind_checkpoint(checkpoint_id="ckpt:missing", expected_current_sha256=applied["after_sha256"])
    with pytest.raises(CasConflictError):
        sw.rewind_checkpoint(checkpoint_id=applied["checkpoint_id"], expected_current_sha256="0" * 64)
    rew = sw.rewind_checkpoint(checkpoint_id=applied["checkpoint_id"], expected_current_sha256=applied["after_sha256"])
    assert rew["rewound"] is True


# ---------------- governance ----------------


def test_governance_all_branches(tmp_path: Path) -> None:
    kr = ExternalKeyring(tmp_path / "k.json")
    gov = GovernanceEngine(tmp_path / "gov.db", kr)

    with pytest.raises(ValueError):
        gov.killswitch_tighten(target_posture="INVALID", reason="x")
    with pytest.raises(KillswitchBlockedError):
        gov.killswitch_tighten(target_posture="READ_ONLY", reason="x", actor="vendor_admin")
    with pytest.raises(KillswitchBlockedError):
        gov.killswitch_tighten(target_posture="OPEN", reason="x")

    gov.killswitch_tighten(target_posture="READ_ONLY", reason="ro")
    gov.check_tool_allowed(tool_name="integrity_ws_read", is_read_only=True)
    with pytest.raises(KillswitchBlockedError):
        gov.check_tool_allowed(tool_name="integrity_ws_apply_patch", is_read_only=False)

    gov.killswitch_tighten(target_posture="LOCKDOWN", reason="ld")
    gov.check_tool_allowed(tool_name="integrity_audit", is_read_only=True, is_safety_tool=True)
    with pytest.raises(KillswitchBlockedError):
        gov.check_tool_allowed(tool_name="integrity_ws_read", is_read_only=True)
    with pytest.raises(KillswitchBlockedError):
        gov.killswitch_tighten(target_posture="READ_ONLY", reason="loosen")

    gov.killswitch_tighten(target_posture="KILL", reason="k")
    gov.check_tool_allowed(tool_name="integrity_killswitch", is_read_only=False)
    with pytest.raises(KillswitchBlockedError):
        gov.check_tool_allowed(tool_name="integrity_audit", is_read_only=True, is_safety_tool=True)

    with pytest.raises(ValueError):
        gov.killswitch_reopen_owner(target_posture="BAD", expected_version=4)
    with pytest.raises(KillswitchBlockedError):
        gov.killswitch_reopen_owner(target_posture="OPEN", expected_version=4, owner_role="vendor_admin")
    with pytest.raises(KillswitchBlockedError):
        gov.killswitch_reopen_owner(target_posture="OPEN", expected_version=4, owner_role="random_user")
    with pytest.raises(KillswitchBlockedError):
        gov.killswitch_reopen_owner(target_posture="OPEN", expected_version=999, owner_role="local_owner")
    gov.killswitch_reopen_owner(target_posture="OPEN", expected_version=4, owner_role="local_owner")

    # GO-token error branches
    with pytest.raises(GoTokenError):
        gov.mint_go_token(target_path="a.py", before_sha256="a", after_sha256="b", issued_by="vendor_admin")
    with pytest.raises(GoTokenError):
        gov.verify_and_consume_go_token(token="BAD", target_path="a", before_sha256="a", after_sha256="b")
    with pytest.raises(GoTokenError):
        gov.verify_and_consume_go_token(token="IGOT1.!!!notb64!!!", target_path="a", before_sha256="a", after_sha256="b")

    tok = gov.mint_go_token(target_path="a.py", before_sha256="b1", after_sha256="a1", ttl_s=60)
    with pytest.raises(GoTokenError):
        gov.verify_and_consume_go_token(token=tok, target_path="other.py", before_sha256="b1", after_sha256="a1")
    with pytest.raises(GoTokenError):
        gov.verify_and_consume_go_token(token=tok, target_path="a.py", before_sha256="wrong", after_sha256="a1")

    # Forged signature & expired & missing nonce tokens
    bad_sig_env = {"claims": {"target_path": "a.py", "before_sha256": "b1", "after_sha256": "a1", "exp_ms": 9999999999999, "nonce": "n1"}, "sig": {"key_id": kr.active_key_id, "sig_b64": "forged"}}
    bad_sig_tok = "IGOT1." + base64.urlsafe_b64encode(canonical_json(bad_sig_env).encode("utf-8")).decode("ascii").rstrip("=")
    with pytest.raises(GoTokenError):
        gov.verify_and_consume_go_token(token=bad_sig_tok, target_path="a.py", before_sha256="b1", after_sha256="a1")

    exp_claims = {"typ": "IGOT/v1", "nonce": "n_exp", "target_path": "a.py", "before_sha256": "b1", "after_sha256": "a1", "exp_ms": 1}
    exp_tok = "IGOT1." + base64.urlsafe_b64encode(canonical_json({"claims": exp_claims, "sig": kr.sign("integrity.gotoken.v1", exp_claims)}).encode("utf-8")).decode("ascii").rstrip("=")
    with pytest.raises(GoTokenError):
        gov.verify_and_consume_go_token(token=exp_tok, target_path="a.py", before_sha256="b1", after_sha256="a1")

    nononce_claims = {"typ": "IGOT/v1", "nonce": "", "target_path": "a.py", "before_sha256": "b1", "after_sha256": "a1", "exp_ms": 9999999999999}
    nononce_tok = "IGOT1." + base64.urlsafe_b64encode(canonical_json({"claims": nononce_claims, "sig": kr.sign("integrity.gotoken.v1", nononce_claims)}).encode("utf-8")).decode("ascii").rstrip("=")
    with pytest.raises(GoTokenError):
        gov.verify_and_consume_go_token(token=nononce_tok, target_path="a.py", before_sha256="b1", after_sha256="a1")

    # Evidence cache & forensics
    gov.record_evidence(workspace_fp="fp1", gate_id="pytest", status="PASS", exit_code=0, stdout_text="ok")
    assert gov.evidence_status(workspace_fp="fp1")["count"] == 1
    assert gov.evidence_status()["count"] == 1
    for _ in range(3):
        f = gov.record_tool_call(session_id="s", vendor="claude", tool_name="t", args={"x": 1}, outcome="OK", duration_ms=5, response_bytes=10)
    assert f["retry_storm"] is True
    assert gov.forensics_summary()["sample_calls"] == 3


# ---------------- MCP CLI & Suite CLI & Server JSON-RPC coverage ----------------


def test_mcp_and_suite_clis_and_server_tools(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    st = tmp_path / "st"
    ws.mkdir()
    st.mkdir()
    (ws / "app.py").write_text("print('hi')\n", encoding="utf-8")

    assert mcp_cli_main(["verify", "--json"]) == 0
    assert mcp_cli_main(["bench", "--json"]) == 0
    assert mcp_cli_main(["--workspace", str(ws), "--state-dir", str(st), "killswitch", "status"]) == 0
    assert mcp_cli_main(["--workspace", str(ws), "--state-dir", str(st), "killswitch", "tighten", "--to", "READ_ONLY"]) == 0
    assert mcp_cli_main(["--workspace", str(ws), "--state-dir", str(st), "killswitch", "reopen", "--to", "OPEN"]) == 0

    assert suite_cli_main(["verify"]) == 0
    assert suite_cli_main(["verify", "--json"]) == 0
    assert suite_cli_main(["demo"]) == 0
    assert suite_cli_main(["status"]) == 0
    assert suite_cli_main(["hooks", "install", "--ide", "claude", "--config", str(tmp_path / "s.json"), "--dry-run"]) == 0

    # Exercise additional MCP server tools & JSON-RPC error branches
    srv = IntegrityMCPServer(workspace_root=ws, state_dir=st)
    r_bad_method, _ = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "no_such_method"})
    assert r_bad_method["error"]["code"] == -32601
    r_ping, _ = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert r_ping["result"] == {}
    r_bad_tool, _ = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "missing", "arguments": {}}})
    assert r_bad_tool["error"]["code"] == -32602
    r_list, _ = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "integrity_ws_list", "arguments": {"path": "."}}})
    assert not r_list["result"]["isError"]
    r_search, _ = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "integrity_ws_search", "arguments": {"query": "print"}}})
    assert r_search["result"]["structuredContent"]["count"] == 1
    r_ev, _ = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "integrity_verify_chain", "arguments": {"verify_signatures": True}}})
    assert not r_ev["result"]["isError"]
    r_for, _ = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "integrity_audit", "arguments": {"mode": "forensics"}}})
    assert not r_for["result"]["isError"]
    r_route, _ = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "integrity_pantheon_route", "arguments": {"task": "audit sqlite wal hash chain"}}})
    assert not r_route["result"]["isError"]
