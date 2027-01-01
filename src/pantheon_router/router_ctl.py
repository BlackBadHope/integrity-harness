#!/usr/bin/env python3
"""Zero-VRAM CPU MoE Router CLI (Pure Python 3.10+ stdlib, 0 ML deps, 0 MiB VRAM).

Resolves bank root strictly via `--bank-dir` or `MOE_BANK_DIR` env var (falling back to package root).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

_PKG_ROOT = pathlib.Path(__file__).resolve().parent
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from integration.envelope import build_worker_prompt  # noqa: E402
from router.manifest_verify import admit_cards, verify_model_manifest  # noqa: E402
from router.onnx_router import MacroMoERouterRuntime  # noqa: E402
from schemas.compiler import compile_profession, resolve_bank_root  # noqa: E402
from tools.content_linter import run_content_lint  # noqa: E402

UtilityLedger = None


def _cmd_info(args: argparse.Namespace) -> int:
    bank = resolve_bank_root(args.bank_dir)
    reg = json.loads((bank / "registry.v2.json").read_text(encoding="utf-8"))
    rt = MacroMoERouterRuntime(bank_root=bank, release_dir=args.release_dir)
    payload = {
        "ok": True,
        "bank_root": str(bank),
        "router_mode": rt.mode,
        "router_sha256": rt.router_sha256,
        "registry_sha256": reg.get("registry_sha256"),
        "archetype_count": reg.get("archetype_count"),
        "domain_count": reg.get("domain_count"),
        "combinatorial_capacity": reg.get("combinatorial_capacity"),
        "manifest_status": rt.manifest_status,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def _cmd_route(args: argparse.Namespace) -> int:
    if args.k < 1:
        print("ERROR: --k must be >= 1", file=sys.stderr)
        return 2
    bank = resolve_bank_root(args.bank_dir)
    rt = MacroMoERouterRuntime(bank_root=bank, release_dir=args.release_dir)
    resp = rt.route(args.task, k_max=args.k, layer_hint=args.layer_hint)
    adm = admit_cards(
        resp.candidates,
        task_bytes=len(args.task.encode("utf-8")),
        max_cards=args.k,
        router_mode=resp.router_mode,  # type: ignore[arg-type]
        ood_fallback=resp.ood_fallback,
    )
    out: dict[str, Any] = resp.to_http_dict()
    out["admission"] = adm.to_dict()
    if args.with_prompt and resp.candidates:
        prompt, meta = build_worker_prompt(
            task_prompt=args.task,
            spine_text=args.spine or "",
            compiled_card=resp.candidates[0].card,
            output_mode=args.output_mode,
            bank_root=bank,
        )
        out["top_prompt_meta"] = meta
        out["top_prompt"] = prompt
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _cmd_compile(args: argparse.Namespace) -> int:
    bank = resolve_bank_root(args.bank_dir)
    card = compile_profession(args.archetype, args.domain, bank_root=bank)
    print(json.dumps(card, ensure_ascii=False, indent=2))
    return 0


def _cmd_verify_manifest(args: argparse.Namespace) -> int:
    bank = resolve_bank_root(args.bank_dir)
    reg = json.loads((bank / "registry.v2.json").read_text(encoding="utf-8"))
    res = verify_model_manifest(
        pathlib.Path(args.manifest),
        expected_registry_sha256=str(reg.get("registry_sha256") or ""),
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_lint(args: argparse.Namespace) -> int:
    bank = resolve_bank_root(args.bank_dir)
    res = run_content_lint(bank_root=bank)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_feedback(args: argparse.Namespace) -> int:
    if UtilityLedger is None:
        print(json.dumps({"ok": False, "error": "utility_ledger_not_included_in_this_edition"}))
        return 2
    bank = resolve_bank_root(args.bank_dir)
    db_path = pathlib.Path(args.db) if args.db else (bank / "evolution" / "utility_ledger.db")
    ledger = UtilityLedger(db_path)
    res = ledger.record_outcome(
        run_tag=args.run_tag,
        card_id=args.card_id,
        verdict=args.verdict,
        confidence=args.confidence,
        minority_rescued=args.minority_rescued,
        dedup_key=args.dedup_key or f"{args.run_tag}:{args.card_id}",
        evidence_tier=args.evidence_tier,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Zero-VRAM CPU MoE Router CLI")
    ap.add_argument("--bank-dir", type=pathlib.Path, default=None, help="Override bank root (or set MOE_BANK_DIR).")
    ap.add_argument("--release-dir", type=pathlib.Path, default=None, help="Override model release directory.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="Show registry capacity and active router status.")

    p_route = sub.add_parser("route", help="Route a query to top-k factorized cards.")
    p_route.add_argument("--task", required=True, help="Query or incident description.")
    p_route.add_argument("--k", type=int, default=2)
    p_route.add_argument("--layer-hint", default=None)
    p_route.add_argument("--with-prompt", action="store_true")
    p_route.add_argument("--spine", default="")
    p_route.add_argument("--output-mode", choices=("audit", "codegen", "freeform"), default="audit")

    p_comp = sub.add_parser("compile", help="Compile a single (archetype, domain) card.")
    p_comp.add_argument("--archetype", required=True)
    p_comp.add_argument("--domain", required=True)

    p_ver = sub.add_parser("verify-manifest", help="Fail-closed manifest verification.")
    p_ver.add_argument("--manifest", required=True, type=pathlib.Path)

    sub.add_parser("lint", help="Run deterministic content & envelope linter.")

    p_fb = sub.add_parser("feedback", help="Record Bayesian feedback (Commercial edition).")
    p_fb.add_argument("--db", default=None)
    p_fb.add_argument("--run-tag", required=True)
    p_fb.add_argument("--card-id", required=True)
    p_fb.add_argument("--verdict", choices=("FINDING", "NOT_MY_LAYER", "CRANE_CALL", "ERROR"), required=True)
    p_fb.add_argument("--confidence", type=float, default=0.8)
    p_fb.add_argument("--minority-rescued", action="store_true")
    p_fb.add_argument("--dedup-key", default="")
    p_fb.add_argument("--evidence-tier", choices=("verified_verdict", "transport_ok"), default="verified_verdict")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    handlers = {
        "info": _cmd_info,
        "route": _cmd_route,
        "compile": _cmd_compile,
        "verify-manifest": _cmd_verify_manifest,
        "lint": _cmd_lint,
        "feedback": _cmd_feedback,
    }
    return handlers[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
