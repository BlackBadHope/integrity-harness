"""Unified CLI entrypoint for `integrity-harness` v2.0.0 (`integrity` + `integrity-harness` compat shim)."""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

WAVEPROOF_COMPAT_FLAGS = frozenset({
    "--replay",
    "--mcp-stdio",
    "--k",
    "--export-receipt",
    "--sandbox",
    "--max-cost",
    "--verify-receipt",
})

UNIFIED_TOOLS: tuple[tuple[str, str, str], ...] = (
    ("integrity", "integrity_suite.cli:main", "Unified 7-layer Integrity CLI"),
    ("waveproof", "waveproof.cli:main", "Stateless K-way worker waves & LIVE_PROOF verifier"),
    ("integrity-harness", "integrity_suite.cli:compat_main", "Backward-compatible waveproof/integrity dispatcher"),
    ("integrity-mcp", "integrity_mcp.cli:main", "MCP 2025-03-26 stdio & loopback HTTP server"),
    ("integrity-opsec", "integrity_observability.public_opsec_gate:main", "Zero-Echo OPSEC & PII scanner"),
    ("xyz-matrix", "xyz_matrix.cli:main", "Factorial discovery & S_P certification engine"),
    ("open-mcp-bucket", "open_mcp_bucket.cli:main", "Self-hosted MCP gateway & multi-vendor pool"),
    ("agent-killswitch", "agent_killswitch.core:main", "OS process-tree emergency killswitch"),
    ("agent-token-forensics", "agent_token_forensics.cli:main", "Read-only JSONL token & prompt-cache forensics"),
    ("evidence-gate", "evidence_gate.core:main", "SHA-256 digest-bound test execution cache"),
    ("agent-gov", "agent_governance_suite.cli:main", "Fail-closed GO-token governance suite"),
    ("swarm-consensus-kit", "swarm_consensus_kit.cli:main", "Zero-LLM swarm heartbeat & consensus engine"),
    ("uroboros-audit-kit", "uroboros_audit_kit.cli:main", "Anti-Glass-Cage T0 drift auditor"),
)


def _ensure_paths() -> Path:
    src_root = Path(__file__).resolve().parent.parent
    for sub in (src_root, src_root / "pantheon_router", src_root / "rsi_gate", src_root / "supreme_arbiter"):
        s = str(sub)
        if s not in sys.path:
            sys.path.insert(0, s)
    return src_root


def cmd_demo(args: argparse.Namespace) -> int:
    from integrity_suite.demo import run_seven_layer_demo

    res = run_seven_layer_demo()
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"Integrity Harness v2.0.0 — 7-Layer Offline Demo ({res['layers_passed']}/{res['layers_total']} PASS in {res['total_duration_ms']} ms)")
        for name, item in res["layers"].items():
            mark = "PASS" if item.get("ok") else "FAIL"
            print(f"  [{mark}] {name} ({item.get('duration_ms', 0)} ms): {item.get('summary', '')}")
    return 0 if res.get("all_passed") else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    from integrity_suite.doctor import run_doctor

    res = run_doctor(config_path=Path(args.config) if args.config else None)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(res.get("message") or f"Protection {'ACTIVE' if res.get('active') else 'INACTIVE'}")
        for chk in res.get("checks") or []:
            mark = "PASS" if chk.get("ok") else "FAIL"
            print(f"  [{mark}] {chk.get('name', '')}: {chk.get('observed', '')}")
    return 0 if res.get("ok") else 1


def cmd_verify(args: argparse.Namespace) -> int:
    from integrity_mcp.verify import run_self_proof

    res = run_self_proof()
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        ok = bool(res.get("ok") or res.get("all_passed"))
        print(f"Integrity MCP Core Self-Proof: {'PASS' if ok else 'FAIL'}")
    return 0 if (res.get("ok") or res.get("all_passed")) else 1


def cmd_route(args: argparse.Namespace) -> int:
    src_root = _ensure_paths()
    from router_ctl import MacroMoERouterRuntime

    rt = MacroMoERouterRuntime(bank_root=src_root / "pantheon_router")
    out = rt.route(args.query, k_max=args.top_k)
    items = [
        {"archetype": getattr(c, "archetype_id", str(c)), "domain": getattr(c, "domain_id", ""), "score": round(float(getattr(c, "score", 0.0)), 4)}
        for c in (getattr(out, "candidates", None) or [])[: args.top_k]
    ]
    if args.json:
        print(json.dumps({"query": args.query, "mode": getattr(out, "router_mode", "bm25_fallback"), "candidates": items}, indent=2, ensure_ascii=False))
    else:
        for it in items:
            print(f"  {it['score']:.4f}  {it['archetype']}::{it['domain']}")
    return 0 if items else 1


def cmd_opsec(args: argparse.Namespace) -> int:
    from integrity_observability import public_opsec_gate as opsec

    report, rc = opsec.scan_repository(Path(args.target), allow_missing_denylist=True)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"Zero-Echo OPSEC: findings={len(report.get('findings', []))} exit={rc}")
    return int(rc)


def cmd_goodhart(args: argparse.Namespace) -> int:
    from integrity_suite.goodhart_cli import run_goodhart_git_check

    res = run_goodhart_git_check(repo_root=args.repo, base_ref=args.base, head_ref=args.head)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        status = "PASS" if res.get("ok") else "FAIL"
        print(f"Goodhart AST gate [{status}]: checked={res.get('checked_files', 0)} violations={len(res.get('violations', []))}")
    return 0 if res.get("ok") else 1


def cmd_wave(args: argparse.Namespace) -> int:
    from waveproof.cli import main as wp_main

    return int(wp_main(list(args.wave_args)))


def cmd_pull_weights(args: argparse.Namespace) -> int:
    from pantheon_router.weights_loader import cli_main

    return int(cli_main(list(args.pw_args)))


def cmd_mcp(args: argparse.Namespace) -> int:
    from integrity_mcp.cli import main as mcp_main

    return int(mcp_main(list(args.mcp_args)))


def cmd_hooks(args: argparse.Namespace) -> int:
    from integrity_hooks.installer import install_ide_hooks

    res = install_ide_hooks(
        args.ide,
        config_path=Path(args.config) if getattr(args, "config", None) else None,
        dry_run=bool(getattr(args, "dry_run", False)),
        uninstall=bool(getattr(args, "uninstall", False)) or getattr(args, "hooks_cmd", "") == "uninstall",
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok", True) else 1


def cmd_airlock(args: argparse.Namespace) -> int:
    from integrity_airlock.http_proxy import AirlockHTTPProxy

    srv = AirlockHTTPProxy(port=int(args.port))
    print(f"Integrity Airlock Proxy listening on http://127.0.0.1:{args.port}")
    srv.serve_forever()
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    payload = [{"command": c, "entrypoint": e, "description": d} for c, e, d in UNIFIED_TOOLS]
    if args.json:
        print(json.dumps({"version": "2.0.0", "tools": payload}, indent=2, ensure_ascii=False))
    else:
        for c, _, d in UNIFIED_TOOLS:
            print(f"  {c:24s} {d}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    import importlib.util

    pkgs = [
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
    ]
    payload = {
        "package": "integrity-harness",
        "version": "2.0.0",
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "layers": 7,
        "unified_python_products": 12,
        "dependencies": [],
        "python_requires": ">=3.10",
        "license": "Apache-2.0",
        "weights_mode": "external_sha256_release_asset_with_bm25_fallback",
        "packages": {p: importlib.util.find_spec(p) is not None for p in pkgs},
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"Integrity Harness v2.0.0 (Python {payload['python']} on {payload['platform']})")
        for p, ok in payload["packages"].items():
            print(f"  [{'OK' if ok else 'MISSING'}] {p}")
    return 0 if all(payload["packages"].values()) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="integrity", description="Integrity Harness v2.0.0 — Unified 7-Layer Agent Guardrails & 12-Tool Stdlib Monorepo.")
    p.add_argument("--version", action="version", version="integrity-harness 2.0.0")
    sub = p.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run the 7-layer offline architecture self-proof (0 API keys).")
    p_demo.add_argument("--json", action="store_true")
    p_demo.set_defaults(func=cmd_demo)

    p_doc = sub.add_parser("doctor", help="Verify installed Claude Code hook protection status.")
    p_doc.add_argument("--config", default="")
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=cmd_doctor)

    p_ver = sub.add_parser("verify", help="Run the 9-probe hostile self-proof on Integrity MCP Core.")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=cmd_verify)

    p_rt = sub.add_parser("route", help="Route a task via the <4ms CPU PANTHEON router.")
    p_rt.add_argument("query")
    p_rt.add_argument("--top-k", type=int, default=3)
    p_rt.add_argument("--json", action="store_true")
    p_rt.set_defaults(func=cmd_route)

    p_op = sub.add_parser("opsec", help="Scan a directory with the Zero-Echo OPSEC & PII Gate.")
    p_op.add_argument("--target", default=".")
    p_op.add_argument("--json", action="store_true")
    p_op.set_defaults(func=cmd_opsec)

    p_gh = sub.add_parser("goodhart", help="Check git diff for AST Goodhart test-cheating.")
    p_gh.add_argument("--repo", default=".")
    p_gh.add_argument("--base", default="")
    p_gh.add_argument("--head", default="HEAD")
    p_gh.add_argument("--json", action="store_true")
    p_gh.set_defaults(func=cmd_goodhart)

    for alias in ("wave", "proof"):
        p_w = sub.add_parser(alias, help="Delegate to waveproof CLI.")
        p_w.add_argument("wave_args", nargs=argparse.REMAINDER)
        p_w.set_defaults(func=cmd_wave)

    p_pw = sub.add_parser("pull-weights", help="Verify or download optional signed Model2Vec weights.")
    p_pw.add_argument("pw_args", nargs=argparse.REMAINDER)
    p_pw.set_defaults(func=cmd_pull_weights)

    p_mcp = sub.add_parser("mcp", help="Launch MCP 2025-03-26 stdio/HTTP server.")
    p_mcp.add_argument("mcp_args", nargs=argparse.REMAINDER)
    p_mcp.set_defaults(func=cmd_mcp)

    p_hk = sub.add_parser("hooks", help="Install or uninstall IDE hooks.")
    hk_sub = p_hk.add_subparsers(dest="hooks_cmd", required=True)
    for act in ("install", "uninstall"):
        pa = hk_sub.add_parser(act)
        pa.add_argument("--ide", required=True, choices=["claude", "cursor", "codex"])
        pa.add_argument("--config", default="")
        pa.add_argument("--dry-run", action="store_true")
        pa.add_argument("--uninstall", action="store_true")
        pa.set_defaults(func=cmd_hooks)

    p_al = sub.add_parser("airlock", help="Local loopback PII-redacting Airlock HTTP proxy.")
    al_sub = p_al.add_subparsers(dest="airlock_cmd", required=True)
    p_al_up = al_sub.add_parser("up")
    p_al_up.add_argument("--host", default="127.0.0.1")
    p_al_up.add_argument("--port", type=int, default=18940)
    p_al_up.set_defaults(func=cmd_airlock)

    p_tl = sub.add_parser("tools", help="List all 12 unified pure-Python tools and CLI commands.")
    p_tl.add_argument("--json", action="store_true")
    p_tl.set_defaults(func=cmd_tools)

    p_st = sub.add_parser("status", help="Show unified Integrity Harness v2.0.0 status.")
    p_st.add_argument("--json", action="store_true")
    p_st.set_defaults(func=cmd_status)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


def compat_main(argv: Sequence[str] | None = None) -> int:
    """Backward-compatible `integrity-harness` entrypoint preserving 100% of v1.0.2 waveproof CLI flags."""
    raw = list(sys.argv[1:] if argv is None else argv)
    if any(tok in WAVEPROOF_COMPAT_FLAGS or tok.startswith(("--replay=", "--k=", "--export-receipt=", "--sandbox=", "--max-cost=")) for tok in raw):
        from waveproof.cli import main as wp_main

        return int(wp_main(raw))
    return main(raw)


if __name__ == "__main__":
    raise SystemExit(main())
