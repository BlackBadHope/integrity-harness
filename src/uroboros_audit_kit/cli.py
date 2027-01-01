"""Unified CLI for `uroboros-audit-kit` (`t0`, `pedigree`, `lint`, `redact`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from uroboros_audit_kit.lint import expect_anchor_errors, go_object_path_check
from uroboros_audit_kit.pedigree import (
    blast_radius,
    build_index,
    load_quarantine,
    quarantine_cascade,
    unquarantine_cascade,
)
from uroboros_audit_kit.redact import out_tail, redact
from uroboros_audit_kit.t0_audit import collect_state, evaluate, write_snapshot


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="uroboros-audit-kit",
        description="Anti-Glass-Cage T0 auditor, pedigree quarantine, route linter, and linear-time secret redactor.",
    )
    sub = p.add_subparsers(dest="group", required=True)

    # T0 audit
    pt = sub.add_parser("t0", help="T0 drift & Anti-Glass-Cage corridor audit.")
    pt_sub = pt.add_subparsers(dest="cmd", required=True)
    for cname in ("snapshot", "check"):
        cp = pt_sub.add_parser(cname)
        cp.add_argument("--routes-dir", required=True)
        cp.add_argument("--metrics-dir", required=True)
        cp.add_argument("--t0-file", required=True)
        cp.add_argument("--days", type=int, default=7)
        cp.add_argument("--json", action="store_true")

    # Pedigree
    pp = sub.add_parser("pedigree", help="Transitive dependency graph and cascading quarantine.")
    pp_sub = pp.add_subparsers(dest="cmd", required=True)
    for cname in ("build", "blast-radius", "quarantine", "unquarantine", "status"):
        cp = pp_sub.add_parser(cname)
        cp.add_argument("--routes-dir", required=True)
        cp.add_argument("--state-dir", required=True)
        if cname in ("blast-radius", "quarantine", "unquarantine"):
            cp.add_argument("query")
        if cname == "quarantine":
            cp.add_argument("--reason", required=True)
        if cname in ("quarantine", "unquarantine"):
            cp.add_argument("--actor", default="operator")
        cp.add_argument("--json", action="store_true")

    # Lint
    pl = sub.add_parser("lint", help="Static regex-anchor and GO-path scope linter.")
    pl.add_argument("--route", required=True, help="Path to route JSON file.")
    pl.add_argument("--approved-object", default="", help="Optional approved GO object text to verify path scope.")
    pl.add_argument("--json", action="store_true")

    # Redact
    pr = sub.add_parser("redact", help="Linear-time secret redactor & bounded tail cutter.")
    pr.add_argument("--file", default="-", help="Input file path or '-' for stdin.")
    pr.add_argument("--max-lines", type=int, default=40)
    pr.add_argument("--max-bytes", type=int, default=4000)
    pr.add_argument("--full", action="store_true", help="Output full redacted text without tail truncation.")
    return p


def _ensure_utf8_streams() -> None:
    """Ensure stdout/stderr never crash on Windows legacy codepages (e.g., cp1251/cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_streams()
    args = build_parser().parse_args(argv)

    if args.group == "t0":
        cur = collect_state(Path(args.routes_dir), Path(args.metrics_dir), days=args.days)
        t0_path = Path(args.t0_file)
        if args.cmd == "snapshot":
            write_snapshot(t0_path, cur)
            print(json.dumps({"written": True, "path": str(t0_path), "sha256": cur["sha256"]}, ensure_ascii=False))
            return 0
        t0 = json.loads(t0_path.read_text(encoding="utf-8")) if t0_path.is_file() else None
        rep = evaluate(cur, t0)
        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(
                f"T0_AUDIT {rep['verdict']} active={cur['catalog']['active_routes']} "
                f"share={cur['metrics']['share_pct']}% novelty={cur['metrics']['novelty_pct']}% "
                f"alerts={len(rep['alerts'])}"
            )
        return 1 if rep["verdict"] == "DRIFT_ALERT" else 0

    if args.group == "pedigree":
        rdir, sdir = Path(args.routes_dir), Path(args.state_dir)
        if args.cmd == "build":
            idx = build_index(rdir, sdir)
            keys = ("protocol", "active_routes", "retired_routes", "unique_edges", "top_shared_dependencies")
            out = {k: idx[k] for k in keys}
        elif args.cmd == "blast-radius":
            out = blast_radius(args.query, build_index(rdir, sdir))
        elif args.cmd == "quarantine":
            out = quarantine_cascade(args.query, args.reason, routes_dir=rdir, state_dir=sdir, actor=args.actor)
        elif args.cmd == "unquarantine":
            out = unquarantine_cascade(args.query, routes_dir=rdir, state_dir=sdir, actor=args.actor)
        else:
            q = load_quarantine(sdir)
            qroutes = q.get("quarantined_routes") or {}
            out = {"quarantined_count": len(qroutes), "quarantined_routes": qroutes}
        print(json.dumps(out, ensure_ascii=False, indent=2 if args.json else None))
        return 0

    if args.group == "lint":
        doc = json.loads(Path(args.route).read_text(encoding="utf-8"))
        anchor_errs = expect_anchor_errors(doc)
        scope_level, scope_why = (None, "")
        if args.approved_object:
            target = (doc.get("blast_radius") or {}).get("target", "")
            scope_level, scope_why = go_object_path_check(args.approved_object, target)
        ok = not anchor_errs and scope_level != "FAIL"
        out = {"ok": ok, "anchor_errors": anchor_errs, "scope_level": scope_level, "scope_reason": scope_why}
        text = json.dumps(out, ensure_ascii=False, indent=2) if args.json else (
            f"LINT ok={ok} errs={len(anchor_errs)} scope={scope_level}"
        )
        print(text)
        return 0 if ok else 2

    raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8", errors="replace")
    if args.full:
        sys.stdout.write(redact(raw))
    else:
        t, _ = out_tail(raw, max_lines=args.max_lines, max_bytes=args.max_bytes)
        sys.stdout.write(t + ("\n" if t else ""))
    return 0
