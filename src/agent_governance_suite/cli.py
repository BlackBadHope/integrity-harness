"""Unified CLI for Production Agent Safety & Governance Suite."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agent_governance_suite.context_guard import (
    ensure_utf8_streams,
    evaluate_context_thermostat,
    evaluate_read_window,
)
from agent_governance_suite.crosshost_compiler import (
    compile_contracts,
    deploy_with_rollback,
    plan_deploy,
    verify_manifest,
)
from agent_governance_suite.go_policy import (
    GoScope,
    PolicyContext,
    check_crlf_upload_sources,
    decide,
    redact_obj,
    validate_registry_commands,
)
from agent_governance_suite.quota_brake import DEFAULT_DAILY_LIMIT_PP, TASK_CLASSES, QuotaLedger


def _load_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    ensure_utf8_streams()
    parser = argparse.ArgumentParser(
        prog="agent-gov",
        description="Production Agent Safety & Governance Suite (GO-token policy, quota brake, cross-host compiler)",
    )
    sub = parser.add_subparsers(dest="module", required=True)

    # -- policy
    p_pol = sub.add_parser("policy", help="Evaluate a tool call against fail-closed GO-token policy")
    p_pol.add_argument("--cwd", required=True)
    p_pol.add_argument("--tool-call", required=True, help="Path to JSON tool-call payload")
    p_pol.add_argument("--read-root", action="append", default=[])
    p_pol.add_argument("--go-scope", help="Path to GO scope JSON")
    p_pol.add_argument("--go-token", help="Presented GO token")
    p_pol.add_argument("--task-id", default="")
    p_pol.add_argument("--signing-key", help="Optional HMAC-SHA256 signing key to verify GO scope signature")
    p_pol.add_argument("--used-nonce", action="append", default=[], help="Consumed nonce to reject replay (repeatable)")
    p_pol.add_argument("--tracked-kind")
    p_pol.add_argument("--harness-stopped", action="store_true")

    # -- quota
    p_q = sub.add_parser("quota", help="Fail-closed quota reservation and burn brake")
    p_q.add_argument("--ledger", required=True)
    p_q.add_argument("--daily-limit-pp", type=float, default=DEFAULT_DAILY_LIMIT_PP)
    p_q.add_argument("--tz", default="UTC")
    p_q.add_argument("--utc-offset-hours", type=float)
    q_sub = p_q.add_subparsers(dest="action", required=True)
    q_sub.add_parser("status")
    for name in ("gate", "reserve", "commit"):
        sp = q_sub.add_parser(name)
        sp.add_argument("--task-class", required=True, choices=TASK_CLASSES)
        sp.add_argument("--task-id", required=True)
        sp.add_argument("--weekly-remaining", type=float)
        sp.add_argument("--weekly-reset")
        sp.add_argument(
            "--incident-approval",
            "--incident-token",
            dest="incident_approval",
            help="Explicit non-empty approval reference required for --task-class incident",
        )

    # -- compile / verify / deploy
    p_comp = sub.add_parser("compile", help="Compile cross-host governance contracts (pwsh7 + POSIX)")
    p_comp.add_argument("--profiles", required=True, help="JSON file with list of host profile objects")
    p_comp.add_argument("--out", required=True, help="Output directory for compiled artifacts")
    p_comp.add_argument("--common-contract", help="Optional common markdown contract file")

    p_ver = sub.add_parser("verify", help="Verify compiled governance manifest for zero drift")
    p_ver.add_argument("--dir", required=True, help="Compiled output directory")

    p_dep = sub.add_parser("deploy", help="Plan or execute preimage-verified deployment with rollback")
    p_dep.add_argument("--compiled-dir", required=True)
    p_dep.add_argument(
        "--spec",
        required=True,
        help="JSON file with targets, preimage_baseline, rollback_dir, deployment_id",
    )
    p_dep.add_argument("--apply", action="store_true")

    # -- context-guard
    p_cg = sub.add_parser("context-guard", help="Context-budget thermostat and spill-file read-window guard")
    cg_sub = p_cg.add_subparsers(dest="cg_action", required=True)
    p_rc = cg_sub.add_parser("read-check", help="Evaluate read-window / spill-file guard")
    p_rc.add_argument("--path", required=True)
    p_rc.add_argument("--start-line", type=int)
    p_rc.add_argument("--end-line", type=int)
    p_rc.add_argument("--byte-offset", type=int, default=0)
    p_rc.add_argument("--file-size", type=int)

    p_th = cg_sub.add_parser("thermostat", help="Evaluate context-token pressure and worker ceiling")
    p_th.add_argument("--ctx-tokens", type=int, required=True)
    p_th.add_argument("--worker", action="store_true")
    p_th.add_argument("--tool-name")
    p_th.add_argument("--retries-used", type=int, default=0)

    # -- rule-guard
    p_rg = sub.add_parser("rule-guard", help="Fail-closed CRLF upload and command-registry guards")
    rg_sub = p_rg.add_subparsers(dest="rg_action", required=True)
    p_crlf = rg_sub.add_parser("crlf-check", help="Check local upload sources for CRLF line endings")
    p_crlf.add_argument("--command", required=True)
    p_reg = rg_sub.add_parser("registry-validate", help="Validate CLI lines against a verified command registry")
    p_reg.add_argument("--registry", required=True)
    p_reg.add_argument("--profile", required=True)
    p_reg.add_argument("--line", action="append", default=[])

    args = parser.parse_args(argv)

    if args.module == "policy":
        scope = GoScope.load(args.go_scope) if args.go_scope else None
        ctx = PolicyContext(
            cwd=args.cwd,
            read_roots=args.read_root,
            go=scope,
            go_token=args.go_token,
            task_id=args.task_id,
            harness_stopped=args.harness_stopped,
            signing_key=args.signing_key,
            used_nonces=set(args.used_nonce) if args.used_nonce else None,
        )
        tc = _load_json(args.tool_call)
        decision, reason = decide(tc, ctx, tracked_kind=args.tracked_kind)
        out = {
            "decision": decision,
            "reason": reason,
            "go_valid": ctx.go_valid,
            "tool_call_redacted": redact_obj(tc),
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if decision == "allow" else 3

    if args.module == "quota":
        ledger = QuotaLedger(
            args.ledger,
            daily_limit_pp=args.daily_limit_pp,
            tz_name=args.tz,
            utc_offset_hours=args.utc_offset_hours,
        )
        if args.action == "status":
            print(json.dumps(ledger.status(), ensure_ascii=False, indent=2))
            return 0
        sample = (
            {"weekly_remaining": args.weekly_remaining, "weekly_reset": args.weekly_reset}
            if args.weekly_remaining is not None
            else None
        )
        if args.action == "gate":
            res = ledger.gate(
                args.task_class,
                args.task_id,
                sample=sample,
                incident_approval=args.incident_approval,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res["allowed"] else 3
        if args.action == "reserve":
            gate_res, before_rec = ledger.reserve(
                args.task_class,
                args.task_id,
                sample=sample,
                incident_approval=args.incident_approval,
            )
            print(json.dumps({"gate": gate_res, "before": before_rec}, ensure_ascii=False, indent=2))
            return 0 if gate_res["allowed"] else 3
        after_rec = ledger.commit(args.task_class, args.task_id, sample=sample)
        print(json.dumps(after_rec, ensure_ascii=False, indent=2))
        return 0

    if args.module == "compile":
        profiles = _load_json(args.profiles)
        common_text = Path(args.common_contract).read_text(encoding="utf-8") if args.common_contract else ""
        manifest = compile_contracts(profiles, args.out, common_contract_text=common_text)
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
        return 0

    if args.module == "verify":
        res = verify_manifest(args.dir)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["ok"] else 2

    if args.module == "context-guard":
        if args.cg_action == "read-check":
            res = evaluate_read_window(
                args.path,
                start_line=args.start_line,
                end_line=args.end_line,
                byte_offset=args.byte_offset,
                file_size_bytes=args.file_size,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res["decision"] != "deny" else 3
        res = evaluate_context_thermostat(
            args.ctx_tokens,
            is_worker=args.worker,
            tool_name=args.tool_name,
            retries_used=args.retries_used,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["decision"] != "deny" else 3

    if args.module == "rule-guard":
        if args.rg_action == "crlf-check":
            probs = check_crlf_upload_sources(args.command)
        else:
            reg = _load_json(args.registry) if Path(args.registry).is_file() else None
            probs = validate_registry_commands(reg, args.profile, args.line)
        print(json.dumps({"ok": not probs, "problems": probs}, ensure_ascii=False, indent=2))
        return 0 if not probs else 3

    spec = _load_json(args.spec)
    if args.apply:
        receipt = deploy_with_rollback(
            args.compiled_dir,
            spec["targets"],
            spec["preimage_baseline"],
            spec["rollback_dir"],
            spec["deployment_id"],
        )
        print(json.dumps(receipt, ensure_ascii=False, indent=2))
        return 0
    plan = plan_deploy(args.compiled_dir, spec["targets"], spec["preimage_baseline"])
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    return 0 if plan["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
