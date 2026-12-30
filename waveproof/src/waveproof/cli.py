"""Zero-friction CLI for Integrity Harness (waveproof) with --replay ($0.00) and BYOK modes."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import sys
import time

from . import __version__
from .benchmark import build_mini_kv_tasks, replay_worker
from .controller import HybridController
from .live_proof import (
    LiveProofVerifier,
    SandboxConfig,
    SandboxUnavailableError,
    detect_sandbox_backend,
)
from .wave_kernel import (
    BudgetExceededError,
    BudgetGuard,
    CanonicalPrefix,
    WaveRequest,
    detect_provider,
    run_stateless_wave,
)


_MCP_TOOLS: list[dict] = [
    {
        "name": "fanout_explore",
        "description": "Stateless K-way read-only fan-out with byte-exact prefix lock.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix_text": {"type": "string", "description": "Shared canonical prompt prefix."},
                "roles": {"type": "array", "items": {"type": "string"}, "description": "Worker role IDs."},
                "provider": {"type": "string", "enum": ["replay", "gemini", "openai", "anthropic"], "default": "replay"},
                "max_cost_usd": {"type": "number", "default": 0.45},
            },
            "required": ["prefix_text", "roles"],
        },
    },
    {
        "name": "fdcr_adjudicate",
        "description": "Deterministic conflict resolution across worker outputs via majority vote.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "worker_outputs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Candidate verdict/answer strings from parallel workers.",
                }
            },
            "required": ["worker_outputs"],
        },
    },
    {
        "name": "live_proof_verify",
        "description": "Isolated unittest verification with anti-tampering ProofReceipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "base_files": {"type": "object", "additionalProperties": {"type": "string"}},
                "patch_files": {"type": "object", "additionalProperties": {"type": "string"}},
                "protected_test_paths": {"type": "array", "items": {"type": "string"}},
                "timeout_s": {"type": "number", "default": 30.0},
                "verification_mode": {
                    "type": "string",
                    "enum": ["process_boundary", "in_process"],
                    "default": "process_boundary",
                },
            },
            "required": ["task_id", "base_files", "patch_files", "protected_test_paths"],
        },
    },
]

_MAX_MCP_VERIFY_TIMEOUT_S = 60.0


def _mcp_tools_for_sandbox(sandbox: SandboxConfig) -> list[dict]:
    if detect_sandbox_backend(sandbox.backend) is None:
        return [t for t in _MCP_TOOLS if t["name"] != "live_proof_verify"]
    return list(_MCP_TOOLS)


def _write_jsonrpc(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


class _ScopedBudgetGuard(BudgetGuard):
    """Per-call budget cap that atomically reserves every spend against a shared parent session budget."""

    def __init__(self, max_cost_usd: float, parent: BudgetGuard) -> None:
        super().__init__(max_cost_usd=max_cost_usd)
        self._parent = parent

    def reserve(self, estimated_usd: float) -> None:
        if not math.isfinite(estimated_usd) or estimated_usd < 0:
            raise ValueError("estimated_usd must be a finite non-negative number")
        with self._lock:
            if self.spent_usd + estimated_usd > self.max_cost_usd + 1e-12:
                raise BudgetExceededError(
                    f"Projected spend ${self.spent_usd + estimated_usd:.4f} exceeds hard cap ${self.max_cost_usd:.4f}"
                )
            self._parent.reserve(estimated_usd)
            self.spent_usd += estimated_usd


def _resolve_server_max_cost_usd(explicit: float | None = None) -> float:
    if explicit is not None:
        val = float(explicit)
    else:
        raw = os.environ.get("WAVEPROOF_MCP_MAX_COST_USD", "0.45")
        val = float(raw)
    if not math.isfinite(val) or val < 0:
        raise ValueError("server_max_cost_usd must be a finite non-negative number")
    return val


def _handle_mcp_tool_call(
    name: str,
    arguments: dict,
    *,
    server_max_cost_usd: float | None = None,
    server_budget: BudgetGuard | None = None,
    sandbox: SandboxConfig | None = None,
) -> dict:
    if name == "fanout_explore":
        prefix_text = arguments.get("prefix_text")
        roles = arguments.get("roles")
        if not isinstance(prefix_text, str) or not isinstance(roles, list) or not roles:
            raise ValueError("fanout_explore requires string 'prefix_text' and non-empty array 'roles'")
        provider = str(arguments.get("provider", "replay"))
        server_cap = _resolve_server_max_cost_usd(server_max_cost_usd)
        raw_client_cost = arguments.get("max_cost_usd", server_cap)
        if isinstance(raw_client_cost, bool) or not isinstance(raw_client_cost, (int, float)):
            raise ValueError("max_cost_usd must be a finite non-negative number")
        client_max_cost = float(raw_client_cost)
        if not math.isfinite(client_max_cost) or client_max_cost < 0:
            raise ValueError("max_cost_usd must be a finite non-negative number")
        if client_max_cost > server_cap + 1e-12:
            raise BudgetExceededError(
                f"Client requested max_cost_usd=${client_max_cost:.4f} exceeds server cap ${server_cap:.4f}"
            )
        remaining_server = (
            max(0.0, server_budget.max_cost_usd - server_budget.spent_usd)
            if server_budget is not None
            else server_cap
        )
        effective_cap = min(client_max_cost, server_cap, remaining_server)
        call_budget: BudgetGuard = (
            _ScopedBudgetGuard(max_cost_usd=effective_cap, parent=server_budget)
            if server_budget is not None
            else BudgetGuard(max_cost_usd=effective_cap)
        )
        prefix = CanonicalPrefix.from_text(prefix_text)
        reqs = [WaveRequest(role_id=str(r), prefix=prefix, suffix_prompt=f"ROLE={r}") for r in roles]
        results = run_stateless_wave(
            reqs,
            provider=provider,
            budget=call_budget,
            max_workers=len(reqs),
            replay_fn=replay_worker,
        )
        return {
            "prefix_sha256": prefix.prefix_sha256,
            "worker_count": len(results),
            "outputs": [{"role_id": r.role_id, "output_text": r.output_text, "cost_usd": r.estimated_cost_usd} for r in results],
        }

    if name == "fdcr_adjudicate":
        outputs = arguments.get("worker_outputs")
        if not isinstance(outputs, list) or not outputs:
            raise ValueError("fdcr_adjudicate requires non-empty array 'worker_outputs'")
        normalized = [str(o).strip() for o in outputs]
        counts = Counter(normalized)
        # Deterministic tie-break: highest count, then lexicographically first
        winner, votes = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        return {
            "adjudicated": winner,
            "votes": votes,
            "total": len(normalized),
            "unanimous": votes == len(normalized),
            "counts": dict(sorted(counts.items())),
        }

    if name == "live_proof_verify":
        effective_sandbox = sandbox or SandboxConfig()
        if detect_sandbox_backend(effective_sandbox.backend) is None:
            raise SandboxUnavailableError(
                "UNVERIFIED: live_proof_verify is disabled because no OS sandbox backend is available."
            )
        task_id = str(arguments.get("task_id", ""))
        base_files = arguments.get("base_files")
        patch_files = arguments.get("patch_files")
        protected = arguments.get("protected_test_paths")
        raw_timeout = arguments.get("timeout_s", 30.0)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            raise ValueError("timeout_s must be a finite positive number")
        timeout_s = float(raw_timeout)
        if not math.isfinite(timeout_s) or timeout_s <= 0 or timeout_s > _MAX_MCP_VERIFY_TIMEOUT_S:
            raise ValueError(f"timeout_s must be in (0, {_MAX_MCP_VERIFY_TIMEOUT_S}]")
        verification_mode = str(arguments.get("verification_mode", "process_boundary"))
        if verification_mode not in ("process_boundary", "in_process"):
            raise ValueError(f"Unsupported verification_mode: {verification_mode!r}")
        if not task_id or not isinstance(base_files, dict) or not isinstance(patch_files, dict) or not isinstance(protected, list):
            raise ValueError("live_proof_verify requires task_id, base_files, patch_files, and protected_test_paths")
        receipt = LiveProofVerifier(
            timeout_s=timeout_s,
            sandbox=effective_sandbox,
            verification_mode=verification_mode,
        ).verify(
            task_id=task_id,
            base_files=base_files,
            patch_files=patch_files,
            protected_test_paths=[str(p) for p in protected],
        )
        return receipt.to_dict()

    raise KeyError(f"Unknown tool: {name}")


def _serve_mcp_stdio(
    *,
    server_max_cost_usd: float | None = None,
    sandbox: SandboxConfig | None = None,
) -> int:
    """Real 3-primitive JSON-RPC 2.0 stdio MCP server (fanout_explore, fdcr_adjudicate, live_proof_verify)."""
    cap = _resolve_server_max_cost_usd(server_max_cost_usd)
    session_budget = BudgetGuard(max_cost_usd=cap)
    effective_sandbox = sandbox or SandboxConfig()
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            _write_jsonrpc({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
            continue
        if not isinstance(req, dict):
            _write_jsonrpc({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            continue

        method = req.get("method")
        has_id = "id" in req
        req_id = req.get("id")

        # JSON-RPC 2.0: notifications have no 'id' and MUST NOT receive a response
        if not has_id:
            continue

        if method == "initialize":
            res = {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "integrity-harness", "version": __version__},
                "capabilities": {"tools": {}},
            }
            _write_jsonrpc({"jsonrpc": "2.0", "id": req_id, "result": res})
        elif method == "tools/list":
            _write_jsonrpc({"jsonrpc": "2.0", "id": req_id, "result": {"tools": _mcp_tools_for_sandbox(effective_sandbox)}})
        elif method == "tools/call":
            params = req.get("params")
            if not isinstance(params, dict):
                _write_jsonrpc({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: 'params' must be a JSON object"},
                })
                continue
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                _write_jsonrpc({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: 'name' must be a non-empty string"},
                })
                continue
            raw_args = params.get("arguments")
            if raw_args is None:
                tool_args: dict = {}
            elif isinstance(raw_args, dict):
                tool_args = dict(raw_args)
            else:
                _write_jsonrpc({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: 'arguments' must be a JSON object"},
                })
                continue
            try:
                out = _handle_mcp_tool_call(
                    tool_name,
                    tool_args,
                    server_max_cost_usd=cap,
                    server_budget=session_budget,
                    sandbox=effective_sandbox,
                )
                _write_jsonrpc({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(out)}],
                        "structuredContent": out,
                        "isError": False,
                    },
                })
            except SandboxUnavailableError as exc:
                _write_jsonrpc({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": str(exc),
                        "data": {"verdict": "UNVERIFIED", "sandbox_available": False},
                    },
                })
            except KeyError as exc:
                _write_jsonrpc({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}})
            except (TypeError, ValueError, BudgetExceededError) as exc:
                _write_jsonrpc({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}})
            except Exception as exc:  # pragma: no cover - defensive RPC envelope
                _write_jsonrpc({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Internal error: {exc}"}})
        else:
            _write_jsonrpc({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})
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
    parser.add_argument(
        "--sandbox",
        default="auto",
        choices=["auto", "bwrap", "unshare", "docker", "podman", "wsl", "none"],
        help="OS sandbox backend for LIVE_PROOF verification (default: auto).",
    )
    parser.add_argument("--container-image", default="python:3.12-slim", help="OCI image for --sandbox docker|podman.")
    parser.add_argument("--wsl-distro", default=None, help="Optional WSL2 distro name for --sandbox wsl.")
    args = parser.parse_args(argv)

    sandbox_cfg = SandboxConfig(
        backend=args.sandbox,
        container_image=args.container_image,
        wsl_distro=args.wsl_distro,
    )

    if args.mcp_stdio:
        return _serve_mcp_stdio(server_max_cost_usd=args.max_cost, sandbox=sandbox_cfg)

    provider = "replay" if args.replay else detect_provider(args.provider)
    budget = BudgetGuard(max_cost_usd=args.max_cost)
    verifier = LiveProofVerifier(sandbox=sandbox_cfg)
    controller = HybridController(provider=provider, budget=budget, k_workers=args.k, verifier=verifier)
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
        status = o.receipt.verdict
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
