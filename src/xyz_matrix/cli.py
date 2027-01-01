#!/usr/bin/env python3
"""XYZ Matrix — Universal Factorial Discovery, Synergy & Cliff Mapping, and Pareto Optimization CLI.

Pure Python 3.10+ stdlib only. Zero external dependencies, zero background daemons, zero ports.

Subcommands:
  presets            List built-in live presets
  init               Scaffold campaign.json + live probe.py for any target or preset
  validate           Validate campaign.json schema, constraints, and safety walls
  run                Execute baseline | ofat | factorial | all (resumable, RTB drift gate, .xyz_kill)
  status             Show compact campaign progress, ledger hash chain, and clean review streak
  analyze            Compute OFAT ranking, exact I(Xi,Xj), cliffs, Pareto matrix & Markdown report
  verify-ledger      Fail-closed SHA-256 hash-chain audit of ledger.jsonl (+ waves.jsonl if present)
  build-review-pack  Emit secret-scrubbed blind review pack (`xyz.review_pack.v1`)
  record-wave        Record blind review wave findings (resets clean_streak=0 on blocking findings)
  certify            Issue HMAC-SHA256 signed xyz_certificate.json (requires >=2 independent clean waves)
  verify-cert        Verify xyz_certificate.json (HMAC, domain, TTL, live disk parity, ledger chain)
  export-proposal    Export verified Pareto winners & cliffs as read-only candidate JSON

Exit codes:
  0 = CERTIFIED / OK
  1 = OPEN_FINDINGS / UNCONVERGED
  2 = HALT / BUDGET / HARD_WALL / TAMPER
"""
from __future__ import annotations

import argparse
import json
import shlex
from pathlib import Path
from typing import Any

from . import __version__
from .analyzer import analyze_campaign, render_markdown_report
from .certify import (
    ALLOWED_LIVE_EXECUTION_PLANES,
    _HEX_64_RE,
    _campaign_tracked_files,
    build_review_pack,
    certify_campaign,
    export_proposal,
    record_wave,
    verify_certificate,
)
from .engine import run_campaign
from .ledger import read_jsonl_rows, verify_hash_chain
from .presets import PRESET_CATALOG, init_campaign_dir
from .schema import load_campaign, validate_campaign
from .security import (
    HardWallError,
    assert_no_reparse_in_chain,
    assert_no_secrets_in_obj,
    atomic_write_bytes,
    atomic_write_json,
    compute_tree_hashes,
)


def _safe_cli_path(raw: str, *, label: str = "cli_path") -> Path:
    p = Path(raw)
    assert_no_reparse_in_chain(p, label=label)
    return p.resolve()


def _emit(payload: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    for k, v in payload.items():
        if isinstance(v, (dict, list)):
            print(f"{k}: {json.dumps(v, ensure_ascii=False)}")
        else:
            print(f"{k}: {v}")


def _cmd_presets(args: argparse.Namespace) -> int:
    out = {"ok": True, "count": len(PRESET_CATALOG), "presets": PRESET_CATALOG}
    _emit(out, as_json=args.json)
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    res = init_campaign_dir(
        _safe_cli_path(args.dir, label="init_dir"),
        preset=args.preset,
        campaign_id=args.campaign_id,
        force=bool(args.force),
    )
    _emit(res, as_json=args.json)
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    cdir = _safe_cli_path(args.dir, label="validate_dir")
    p = cdir if cdir.is_file() else (cdir / "campaign.json")
    assert_no_reparse_in_chain(p, label="campaign_json")
    if not p.exists():
        _emit({"ok": False, "errors": [f"missing:{p}"]}, as_json=args.json)
        return 2
    try:
        data = json.loads(
            p.read_text(encoding="utf-8"),
            parse_constant=lambda t: (_ for _ in ()).throw(ValueError(f"Non-finite JSON constant: {t}")),
        )
    except Exception as exc:
        _emit({"ok": False, "errors": [f"invalid_json:{exc}"]}, as_json=args.json)
        return 2
    res = validate_campaign(data)
    _emit(res, as_json=args.json)
    return 0 if res["ok"] else 2


def _cmd_run(args: argparse.Namespace) -> int:
    if args.max_runs is not None and int(args.max_runs) < 1:
        _emit({"ok": False, "exit_code": 2, "errors": [f"--max-runs must be >= 1, got {args.max_runs}"]}, as_json=args.json)
        return 2
    if args.max_wall_s is not None and (
        not (float(args.max_wall_s) > 0.0)
        or float(args.max_wall_s) == float("inf")
        or float(args.max_wall_s) != float(args.max_wall_s)
    ):
        _emit({"ok": False, "exit_code": 2, "errors": [f"--max-wall-s must be a positive finite number, got {args.max_wall_s}"]}, as_json=args.json)
        return 2
    res = run_campaign(
        _safe_cli_path(args.dir, label="run_dir"),
        phase=args.phase,
        resume=not bool(args.no_resume),
        max_runs=args.max_runs,
        max_wall_s=args.max_wall_s,
        dry_run=bool(args.dry_run),
    )
    _emit(res, as_json=args.json)
    return int(res.get("exit_code", 0 if res.get("ok") else 2))


def _cmd_status(args: argparse.Namespace) -> int:
    cdir = _safe_cli_path(args.dir, label="status_dir")
    campaign, _, spec_sha = load_campaign(cdir)
    lv = verify_hash_chain(cdir / "ledger.jsonl", require_non_empty=False)
    wv = verify_hash_chain(cdir / "waves.jsonl", require_non_empty=False)
    waves = read_jsonl_rows(cdir / "waves.jsonl") if wv["ok"] else []
    tracked = _campaign_tracked_files(cdir, campaign)
    cur_tree_sha, _, _ = compute_tree_hashes(cdir, tracked)
    seen_wids: set[str] = set()
    seen_rids: set[str] = set()
    seen_nonces: set[str] = set()
    seen_replies: set[str] = set()
    streak = 0
    for pw in reversed(waves):
        wid = str(pw.get("wave_id") or "").strip().casefold()
        rid = str(pw.get("reviewer_id") or "").strip().casefold()
        nc = str(pw.get("nonce") or "").strip().casefold()
        rsha = str(pw.get("reply_sha256") or "").lower()
        plane = str(pw.get("execution_plane") or "")
        if (
            pw.get("campaign_tree_sha256") == cur_tree_sha
            and pw.get("ledger_tail_sha256") == lv["tail_sha256"]
            and pw.get("verdict") == "CLEAN_PASS"
            and pw.get("open_p0") == 0
            and pw.get("open_p1") == 0
            and pw.get("open_p2") == 0
            and plane in ALLOWED_LIVE_EXECUTION_PLANES
            and _HEX_64_RE.match(rsha)
            and wid and wid not in seen_wids
            and rid and rid not in seen_rids
            and nc and nc not in seen_nonces
            and rsha not in seen_replies
        ):
            seen_wids.add(wid)
            seen_rids.add(rid)
            seen_nonces.add(nc)
            seen_replies.add(rsha)
            streak += 1
        else:
            break
    cert_exists = (cdir / "xyz_certificate.json").exists()
    state_path = cdir / "campaign_state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    out = {
        "ok": lv["ok"] and wv["ok"],
        "campaign_id": campaign["campaign_id"],
        "target_system": campaign["target_system"],
        "spec_sha256": spec_sha,
        "ledger_rows": lv["rows"],
        "ledger_ok": lv["ok"],
        "waves_rows": wv["rows"],
        "clean_streak": streak,
        "certified_file_present": cert_exists,
        "saturated": bool(state.get("saturated", False)),
        "execution_plane": state.get("execution_plane", ""),
    }
    _emit(out, as_json=args.json)
    return 0 if out["ok"] else 2


def _cmd_analyze(args: argparse.Namespace) -> int:
    cdir = _safe_cli_path(args.dir, label="analyze_dir")
    campaign, _, _ = load_campaign(cdir)
    lv = verify_hash_chain(cdir / "ledger.jsonl", require_non_empty=True)
    if not lv["ok"]:
        _emit({"ok": False, "errors": lv["errors"]}, as_json=args.json)
        return 2
    rows = read_jsonl_rows(cdir / "ledger.jsonl")
    exec_plane = "local_sandbox_live"
    st_path = cdir / "campaign_state.json"
    if st_path.exists() and not st_path.is_symlink():
        try:
            st_data = json.loads(st_path.read_text(encoding="utf-8"))
            if isinstance(st_data, dict) and st_data.get("execution_plane"):
                exec_plane = str(st_data["execution_plane"])
        except Exception:
            pass
    analysis = analyze_campaign(campaign, rows)
    analysis["execution_plane"] = exec_plane
    assert_no_secrets_in_obj(analysis, context="optimal_interaction_matrix")
    atomic_write_json(cdir / "optimal_interaction_matrix.json", analysis, allowed_root=cdir)
    md = render_markdown_report(analysis, execution_plane=exec_plane)
    assert_no_secrets_in_obj(md, context="optimal_interaction_report")
    atomic_write_bytes(cdir / "FINAL_OPTIMAL_INTERACTION_REPORT.md", md.encode("utf-8"), allowed_root=cdir)
    _emit(
        {
            "ok": True,
            "campaign_id": analysis["campaign_id"],
            "evaluated_vectors": analysis["evaluated_vectors"],
            "pareto_frontier_count": analysis["pareto_frontier_count"],
            "pareto_hypervolume": analysis["pareto_hypervolume"],
            "global_optimal_vector": analysis["global_optimal_vector"],
            "zero_deploy_fallback": analysis["zero_deploy_fallback"],
            "cliffs_count": len(analysis["cliffs"]),
            "interactions_count": len(analysis["interactions"]),
            "matrix_json": str(cdir / "optimal_interaction_matrix.json"),
            "report_md": str(cdir / "FINAL_OPTIMAL_INTERACTION_REPORT.md"),
        },
        as_json=args.json,
    )
    return 0


def _cmd_verify_ledger(args: argparse.Namespace) -> int:
    cdir = _safe_cli_path(args.dir, label="verify_ledger_dir")
    lv = verify_hash_chain(cdir / "ledger.jsonl", require_non_empty=bool(args.require_non_empty))
    wv = verify_hash_chain(cdir / "waves.jsonl", require_non_empty=False)
    ok = lv["ok"] and wv["ok"]
    _emit({"ok": ok, "ledger": lv, "waves": wv}, as_json=args.json)
    return 0 if ok else 2


def _cmd_build_review_pack(args: argparse.Namespace) -> int:
    res = build_review_pack(
        _safe_cli_path(args.dir, label="review_pack_dir"),
        wave_num=int(args.wave),
        out_path=_safe_cli_path(args.out, label="review_pack_out") if args.out else None,
    )
    _emit(res, as_json=args.json)
    return 0


def _cmd_record_wave(args: argparse.Namespace) -> int:
    findings: list[dict[str, Any]] = []
    if args.findings_json:
        fj_path = _safe_cli_path(args.findings_json, label="findings_json")
        raw = json.loads(
            fj_path.read_text(encoding="utf-8"),
            parse_constant=lambda t: (_ for _ in ()).throw(ValueError(f"Non-finite JSON constant: {t}")),
        )
        if isinstance(raw, list):
            findings = raw
        elif isinstance(raw, dict) and isinstance(raw.get("findings"), list):
            findings = raw["findings"]
        else:
            raise ValueError("--findings-json must be a JSON list or an object with a 'findings' list")
    res = record_wave(
        _safe_cli_path(args.dir, label="record_wave_dir"),
        wave_id=args.wave_id,
        reviewer_id=args.reviewer_id,
        open_p0=int(args.p0),
        open_p1=int(args.p1),
        open_p2=int(args.p2),
        nonce=args.nonce or "",
        execution_plane=args.plane,
        reply_sha256=args.reply_sha256 or "",
        findings=findings,
        require_issued_pack=not bool(getattr(args, "allow_unissued_pack", False)),
        p2_policy="advisory" if bool(getattr(args, "p2_advisory", False)) else "blocking",
    )
    _emit(res, as_json=args.json)
    return int(res["exit_code"])


def _cmd_certify(args: argparse.Namespace) -> int:
    q_argv = shlex.split(args.quality_cmd) if getattr(args, "quality_cmd", None) else None
    res = certify_campaign(
        _safe_cli_path(args.dir, label="certify_dir"),
        min_clean_waves=int(args.min_clean_waves),
        key_path=_safe_cli_path(args.key_path, label="key_path") if args.key_path else None,
        ttl_s=int(args.ttl_s),
        quality_argv=q_argv,
        allow_advisory_p2=bool(getattr(args, "p2_advisory", False)),
    )
    _emit(res, as_json=args.json)
    return int(res["exit_code"])


def _cmd_verify_cert(args: argparse.Namespace) -> int:
    res = verify_certificate(
        _safe_cli_path(args.dir, label="verify_cert_dir"),
        cert_path=_safe_cli_path(args.cert, label="cert_path") if args.cert else None,
        key_path=_safe_cli_path(args.key_path, label="key_path") if args.key_path else None,
        check_disk=not bool(args.no_disk),
        check_ledger=not bool(args.no_ledger),
        ignore_expiry=bool(args.ignore_expiry),
        allow_advisory_p2=bool(getattr(args, "p2_advisory", False)),
    )
    _emit(res, as_json=args.json)
    return int(res["exit_code"])


def _cmd_export_proposal(args: argparse.Namespace) -> int:
    res = export_proposal(
        _safe_cli_path(args.dir, label="export_dir"),
        out_path=_safe_cli_path(args.out, label="export_out") if args.out else None,
        key_path=_safe_cli_path(args.key_path, label="key_path") if args.key_path else None,
        allow_advisory_p2=bool(getattr(args, "p2_advisory", False)),
    )
    _emit(res, as_json=args.json)
    return int(res["exit_code"])


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xyz-matrix",
        description="XYZ Matrix — Zero-dependency factorial discovery, synergy & cliff mapping, and Pareto optimization CLI",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("presets", help="List built-in live presets")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_presets)

    sp = sub.add_parser("init", help="Scaffold a new campaign directory")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--preset", default="sqlite-locks", choices=sorted(PRESET_CATALOG.keys()))
    sp.add_argument("--campaign-id", default=None)
    sp.add_argument("--force", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_init)

    sp = sub.add_parser("validate", help="Validate campaign.json")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_validate)

    sp = sub.add_parser("run", help="Run baseline | ofat | factorial | all")
    sp.add_argument("phase", choices=["baseline", "ofat", "factorial", "all"], default="all", nargs="?")
    sp.add_argument("--dir", default=".")
    rg = sp.add_mutually_exclusive_group()
    rg.add_argument("--resume", action="store_true", help="Resume from verified ledger.jsonl (default behavior)")
    rg.add_argument("--no-resume", action="store_true")
    sp.add_argument("--max-runs", type=int, default=None)
    sp.add_argument("--max-wall-s", type=float, default=None)
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_run)

    sp = sub.add_parser("status", help="Show campaign status")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_status)

    sp = sub.add_parser("analyze", help="Compute OFAT, I(Xi,Xj), Pareto matrix, and Markdown report")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_analyze)

    sp = sub.add_parser("verify-ledger", help="Verify SHA-256 hash chain integrity")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--require-non-empty", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_verify_ledger)

    sp = sub.add_parser("build-review-pack", help="Build secret-scrubbed blind review pack (`xyz.review_pack.v1`)")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--wave", type=int, required=True)
    sp.add_argument("--out", default=None)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_build_review_pack)

    sp = sub.add_parser("record-wave", help="Record blind review wave verdict")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--wave-id", required=True)
    sp.add_argument("--reviewer-id", required=True)
    sp.add_argument("--p0", type=int, default=0)
    sp.add_argument("--p1", type=int, default=0)
    sp.add_argument("--p2", type=int, default=0)
    sp.add_argument("--nonce", default="")
    sp.add_argument("--plane", default="blind_reviewer", choices=sorted(ALLOWED_LIVE_EXECUTION_PLANES))
    sp.add_argument("--reply-sha256", default="")
    sp.add_argument("--findings-json", default=None)
    sp.add_argument("--allow-unissued-pack", action="store_true", help="Explicitly allow recording a wave without a prior build-review-pack receipt")
    sp.add_argument("--p2-advisory", action="store_true", help="Treat P2 as logged advisory (P0=P1=0 still strictly required)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_record_wave)

    sp = sub.add_parser("certify", help="Issue local HMAC-SHA256 self-attestation (xyz_certificate.json)")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--min-clean-waves", type=int, default=2)
    sp.add_argument("--key-path", default=None)
    sp.add_argument("--ttl-s", type=int, default=86400)
    sp.add_argument("--quality-cmd", default=None, help="Optional allowlisted quality command (e.g. 'pytest -q')")
    sp.add_argument("--p2-advisory", action="store_true", help="Allow CERTIFIED_P0P1_ZERO_ADVISORY_P2 (strict_zero_findings=false)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_certify)

    sp = sub.add_parser("verify-cert", help="Verify xyz_certificate.json fail-closed")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--cert", default=None)
    sp.add_argument("--key-path", default=None)
    sp.add_argument("--no-disk", action="store_true")
    sp.add_argument("--no-ledger", action="store_true")
    sp.add_argument("--ignore-expiry", action="store_true")
    sp.add_argument("--p2-advisory", action="store_true", help="Explicitly accept CERTIFIED_P0P1_ZERO_ADVISORY_P2 certificates")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_verify_cert)

    sp = sub.add_parser("export-proposal", help="Export verified Pareto winners & cliffs as read-only JSON")
    sp.add_argument("--dir", default=".")
    sp.add_argument("--out", default=None)
    sp.add_argument("--key-path", default=None)
    sp.add_argument("--p2-advisory", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_export_proposal)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except HardWallError as exc:
        print(json.dumps({"ok": False, "exit_code": 2, "hard_wall": exc.wall, "error": exc.detail}, ensure_ascii=False))
        return 2
    except Exception as exc:
        print(json.dumps({"ok": False, "exit_code": 2, "error": str(exc)}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
