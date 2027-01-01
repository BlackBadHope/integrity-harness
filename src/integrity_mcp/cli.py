"""cli.py — Unified Command-Line Interface for `integrity-mcp` with interactive go-mint (G6)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from integrity_mcp import __version__
from integrity_mcp.bench import run_benchmark
from integrity_mcp.server import IntegrityMCPServer
from integrity_mcp.verify import run_self_proof


def _default_state_dir(workspace: Path) -> Path:
    return Path.home() / ".integrity-mcp" / workspace.resolve().name


def run_go_mint_ceremony(
    engine: IntegrityMCPServer,
    *,
    proposal_id: str,
    ttl_s: int = 300,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> dict[str, Any]:
    """Require an interactive TTY, display the staged unified diff, and verify typed confirmation (G6)."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout

    if not in_stream.isatty():
        return {
            "ok": False,
            "error": "TTY_REQUIRED",
            "message": "go-mint requires an interactive terminal (TTY) for owner confirmation.",
        }

    prop = engine.workspace.get_proposal(proposal_id)
    diff_text = str(prop.get("unified_diff") or "")
    out_stream.write("=== GO-TOKEN MINT CEREMONY ===\n")
    out_stream.write(f"Proposal: {proposal_id}\n")
    out_stream.write(f"Target:   {prop['rel_path']}\n")
    out_stream.write(f"Before:   {prop['before_sha256']}\n")
    out_stream.write(f"After:    {prop['after_sha256']}\n")
    out_stream.write("--- Unified Diff ---\n")
    out_stream.write(diff_text if diff_text.endswith("\n") else diff_text + "\n")
    out_stream.write(f"Type exact proposal ID ({proposal_id}) to mint single-use GO-token: ")
    out_stream.flush()

    typed = in_stream.readline().strip()
    if typed != proposal_id:
        return {
            "ok": False,
            "error": "CONFIRMATION_REJECTED",
            "proposal_id": proposal_id,
            "message": "Typed confirmation did not match proposal_id; GO-token not minted.",
        }

    tok = engine.governance.mint_go_token(
        target_path=str(prop["rel_path"]),
        before_sha256=str(prop["before_sha256"]),
        after_sha256=str(prop["after_sha256"]),
        ttl_s=ttl_s,
        issued_by="local_owner",
    )
    return {"ok": True, "proposal_id": proposal_id, "go_token": tok}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="integrity-mcp", description=f"Unified Integrity MCP Server v{__version__}")
    ap.add_argument("--workspace", default=".", help="Workspace root directory (jailed)")
    ap.add_argument("--state-dir", default="", help="State/keyring directory (must be outside workspace)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("stdio", help="Run MCP 2025-03-26 server over stdio")

    p_http = sub.add_parser("http", help="Run loopback-only Streamable HTTP MCP server")
    p_http.add_argument("--host", default="127.0.0.1")
    p_http.add_argument("--port", type=int, default=18971)

    p_ver = sub.add_parser("verify", help="Run 9-probe offline adversarial self-proof")
    p_ver.add_argument("--json", action="store_true", help="Emit canonical JSON attestation")

    p_bench = sub.add_parser("bench", help="Run 6-task cross-vendor MCP parity benchmark")
    p_bench.add_argument("--json", action="store_true", help="Emit canonical JSON benchmark report")

    p_go = sub.add_parser("go-mint", help="Mint single-use Scoped GO-Token for a staged proposal (TTY required)")
    p_go.add_argument("--proposal-id", required=True)
    p_go.add_argument("--ttl", type=int, default=300)

    p_ks = sub.add_parser("killswitch", help="Owner killswitch control")
    p_ks.add_argument("ks_action", choices=["status", "tighten", "reopen"])
    p_ks.add_argument("--to", default="OPEN")
    p_ks.add_argument("--expected-version", type=int, default=0)
    p_ks.add_argument("--reason", default="owner_cli")

    args = ap.parse_args(argv)

    if args.cmd == "verify":
        res = run_self_proof()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["ok"] else 1

    if args.cmd == "bench":
        res = run_benchmark()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["ok"] else 1

    ws = Path(args.workspace).expanduser().resolve()
    st = Path(args.state_dir).expanduser().resolve() if args.state_dir else _default_state_dir(ws)
    engine = IntegrityMCPServer(workspace_root=ws, state_dir=st)

    if args.cmd == "stdio":
        return engine.serve_stdio()

    if args.cmd == "http":
        httpd = engine.make_http_server(host=args.host, port=args.port)
        sys.stderr.write(f"[integrity-mcp v{__version__}] listening on http://{args.host}:{args.port}/mcp (state={st})\n")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
        return 0

    if args.cmd == "go-mint":
        res = run_go_mint_ceremony(engine, proposal_id=args.proposal_id, ttl_s=args.ttl)
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 2

    if args.cmd == "killswitch":
        if args.ks_action == "status":
            print(json.dumps(engine.governance.killswitch_status(), ensure_ascii=False, indent=2))
            return 0
        if args.ks_action == "tighten":
            res = engine.governance.killswitch_tighten(target_posture=args.to, reason=args.reason, actor="local_owner")
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        cur_ver = args.expected_version or engine.governance.killswitch_status()["version"]
        res = engine.governance.killswitch_reopen_owner(
            target_posture=args.to,
            expected_version=cur_ver,
            owner_role="local_owner",
            reason=args.reason,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
