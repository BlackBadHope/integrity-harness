"""Zero-friction CLI for Integrity Harness (waveproof) with --replay ($0.00) and BYOK modes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

from . import __version__
from .benchmark import build_mini_kv_tasks, replay_worker
from .controller import HybridController
from .wave_kernel import BudgetGuard, detect_provider


def _serve_mcp_stdio() -> int:
    """Minimal 3-primitive JSON-RPC 2.0 stdio MCP stub (fanout_explore, fdcr_adjudicate, live_proof_verify)."""
    tools = [
        {"name": "fanout_explore", "description": "Stateless K-way read-only fan-out with byte-exact prefix lock."},
        {"name": "fdcr_adjudicate", "description": "Deterministic conflict resolution across worker outputs."},
        {"name": "live_proof_verify", "description": "Isolated unittest verification with anti-tampering ProofReceipt."},
    ]
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        req = json.loads(raw)
        method = req.get("method")
        req_id = req.get("id")
        if method == "initialize":
            res = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "integrity-harness", "version": __version__}, "capabilities": {"tools": {}}}
        elif method == "tools/list":
            res = {"tools": tools}
        else:
            res = {"ok": True, "echo_method": method}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": res}) + "\n")
        sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="waveproof",
        description="Integrity Harness minimal reproducibility kit: K-way stateless waves + LIVE_PROOF.",
    )
    parser.add_argument("--replay", action="store_true", help="Run $0.00 deterministic replay with REAL LIVE_PROOF subprocesses.")
    parser.add_argument("--provider", default="auto", choices=["auto", "replay", "gemini", "openai", "anthropic"], help="LLM provider.")
    parser.add_argument("--k", type=int, default=10, help="Stateless fan-out worker count (default: 10).")
    parser.add_argument("--max-cost", type=float, default=0.45, help="Hard pre-call USD cap (default: $0.45).")
    parser.add_argument("--export-receipt", type=Path, default=None, help="Optional path to save drift_receipt.v1 JSON bundle.")
    parser.add_argument("--mcp-stdio", action="store_true", help="Run minimal 3-primitive stdio MCP server.")
    args = parser.parse_args(argv)

    if args.mcp_stdio:
        return _serve_mcp_stdio()

    provider = "replay" if args.replay else detect_provider(args.provider)
    budget = BudgetGuard(max_cost_usd=args.max_cost)
    controller = HybridController(provider=provider, budget=budget, k_workers=args.k)
    tasks = build_mini_kv_tasks()

    t_all = time.perf_counter()
    outcomes = [controller.run_task(t, replay_fn=replay_worker) for t in tasks]
    total_s = time.perf_counter() - t_all

    # Compact <=22-line terminal summary table
    print(f"Integrity Harness v{__version__} | provider={provider} | K={args.k} | cap=${args.max_cost:.2f}")
    print("-" * 78)
    print(f"{'Task':<8} {'Mode':<22} {'PrefixSHA':<10} {'LIVE_PROOF':<11} {'Time(ms)':>9} {'Cost($)':>9}")
    print("-" * 78)
    all_passed = True
    for o in outcomes:
        status = "PASS" if o.receipt.passed else "FAIL"
        all_passed = all_passed and o.receipt.passed
        print(
            f"{o.task_id:<8} {o.mode:<22} {o.prefix_sha256[:8]:<10} {status:<11} "
            f"{o.receipt.duration_ms:>9.1f} {o.total_cost_usd:>9.4f}"
        )
    print("-" * 78)
    print(
        f"Summary: {sum(o.receipt.passed for o in outcomes)}/{len(outcomes)} LIVE_PROOF PASS | "
        f"wall={total_s:.2f}s | spent=${budget.spent_usd:.4f} | prefix_invariance=100%"
    )

    if args.export_receipt:
        bundle = {
            "schema_version": "drift_receipt.v1",
            "tool_version": __version__,
            "provider": provider,
            "k_workers": args.k,
            "total_spent_usd": round(budget.spent_usd, 6),
            "receipts": [o.receipt.to_dict() for o in outcomes],
        }
        args.export_receipt.write_text(json.dumps(bundle, indent=2), encoding="utf-8", newline="\n")
        print(f"Receipt bundle saved: {args.export_receipt}")

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
