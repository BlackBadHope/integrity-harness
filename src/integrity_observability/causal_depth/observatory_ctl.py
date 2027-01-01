#!/usr/bin/env python3
"""Cold-shell CLI v3 for Causal Cognitive-Depth Observatory (`operator-tools/causal-depth-observatory`).

Commands:
  extract            Stream raw transcripts -> anonymized corpus JSON with reconciliation proof.
  analyze            Run within-session FE + stratified causal attribution -> JSON + Markdown report.
  audit-arena        Audit any A/B arena JSON report for self-deception defects (abstain copy, LOO, power).
  code-sha           Compute deterministic SHA-256 over observatory code + config/schema assets (symlink-guarded).
  record-wave        Append a verified Pantheon + Blind Red-Team wave (strict --expected-code-sha TOCTOU guard).
  convergence-status Recompute and print 5-wave zero P0-P3 convergence verdict.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import struct
import sys
import time
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from causal_stats import audit_ab_experiment  # noqa: E402
from cause_effect_graph import build_causal_attribution_map  # noqa: E402
from convergence_5wave import _assert_no_reparse, _read_bytes_nofollow, append_wave, evaluate_convergence, load_ledger  # noqa: E402
from depth_extractor import DEFAULT_BRAIN_DIR, extract_corpus  # noqa: E402

_SHA64_RE = re.compile(r"^[0-9a-f]{64}$")


class _CodeShaToctouError(RuntimeError):
    """Raised when observatory code SHA changes between pre-lock check and in-lock commit."""
_HASHED_EXTS = frozenset({
    ".py", ".pyi", ".pyd", ".so", ".dll", ".dylib", ".pth",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".sql", ".sh", ".ps1", ".bat", ".cmd",
})
_EXEC_ALWAYS_HASH_EXTS = frozenset({".py", ".pyi", ".pyd", ".so", ".dll", ".dylib", ".pth"})
_IGNORED_PARTS = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", ".git"})


def _atomic_write_text(path: Path, text: str) -> None:
    _assert_no_reparse(path, "text output")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}")
    tmp_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        tmp_fd = os.open(str(tmp), tmp_flags, 0o600)
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        _assert_no_reparse(path, "text output")
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.05 * (attempt + 1))
        if last_err is not None:
            raise last_err
        if os.name != "nt":
            try:
                dir_fd = os.open(str(path.parent), os.O_RDONLY)
            except OSError:
                dir_fd = -1
            if dir_fd >= 0:
                try:
                    os.fsync(dir_fd)
                except OSError:
                    pass
                finally:
                    os.close(dir_fd)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _is_reparse_or_junction(p: Path) -> bool:
    if p.is_symlink():
        return True
    if hasattr(p, "is_junction") and p.is_junction():
        return True
    try:
        st = os.lstat(p)
    except OSError as exc:
        raise RuntimeError(f"Failed to lstat observatory entry: {p}") from exc
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_flag)


def compute_observatory_code_sha(code_dir: Path = _HERE) -> str:
    """Recursively hash ALL observatory source & config/schema assets (including tests/), rejecting symlinks & junctions."""
    abs_root = code_dir.absolute()
    for anc in (abs_root, *abs_root.parents):
        if anc.parent == anc:
            break
        if _is_reparse_or_junction(anc):
            raise RuntimeError(f"Symlink/junction disallowed on observatory code_dir or ancestor: {anc}")
    resolved_root = code_dir.resolve()
    assets: list[tuple[str, Path]] = []
    for p in sorted(code_dir.rglob("*")):
        rel_parts = p.relative_to(code_dir).parts
        if _is_reparse_or_junction(p):
            raise RuntimeError(f"Symlink/junction disallowed inside observatory code tree: {p}")
        if not p.resolve().is_relative_to(resolved_root):
            raise RuntimeError(f"Path escape disallowed inside observatory code tree: {p}")
        if not p.is_file():
            continue
        ext = p.suffix.lower()
        in_ignored = any(part in _IGNORED_PARTS for part in rel_parts)
        if in_ignored:
            # Never silently ignore executable/importable source or native code planted inside cache/VCS dirs
            if ext not in _EXEC_ALWAYS_HASH_EXTS:
                continue
        elif ext not in _HASHED_EXTS:
            continue
        assets.append((p.relative_to(code_dir).as_posix(), p))

    assets.sort(key=lambda kv: kv[0])
    has_tests = any(rel.startswith("tests/") and rel.lower().endswith(".py") for rel, _ in assets)
    if not has_tests:
        raise RuntimeError(f"Observatory code hash requires at least one test file under {code_dir / 'tests'}")
    h = hashlib.sha256()
    h.update(struct.pack(">Q", len(assets)))
    for rel, p in assets:
        rel_b = rel.encode("utf-8")
        data = _read_bytes_nofollow(p, "observatory asset")
        h.update(struct.pack(">Q", len(rel_b)))
        h.update(rel_b)
        h.update(struct.pack(">Q", len(data)))
        h.update(data)
    return h.hexdigest()


def _md_cell(val: Any) -> str:
    s = "-" if val is None else str(val)
    return s.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip() or "-"


def _md_code_span(val: Any) -> str:
    """CommonMark §6.1-safe inline code span neutralizing embedded newlines, backtick runs, and symmetric edge spaces."""
    raw = "-" if val is None else str(val)
    clean = raw.replace("\r", " ").replace("\n", " ")
    max_run = max((len(m.group(0)) for m in re.finditer(r"`+", clean)), default=0)
    fence = "`" * (max_run + 1)
    needs_pad = (
        clean.startswith("`")
        or clean.endswith("`")
        or (clean.startswith(" ") and clean.endswith(" ") and bool(clean.strip(" ")))
    )
    pad = " " if needs_pad else ""
    return f"{fence}{pad}{clean}{pad}{fence}"


def _md_table_code_span(val: Any) -> str:
    """GFM table-cell-safe inline code span escaping backslashes, pipes, backticks, and newlines."""
    raw = "-" if val is None else str(val)
    return _md_code_span(raw.replace("\\", "\\\\").replace("|", "\\|"))


def _fmt_signed(val: Any) -> str:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
        return f"{float(val):+.2f}"
    return "-"


def render_causal_markdown(corpus_meta: dict[str, Any], cmap: dict[str, Any]) -> str:
    lines: list[str] = [
        "# Causal Cognitive-Depth & Quality Attribution Report (v3)",
        "",
        f"- **Cutoff UTC:** {_md_code_span(corpus_meta.get('cutoff_utc'))}",
        f"- **Sessions:** `{corpus_meta.get('sessions_count')}` | **Turns:** `{corpus_meta.get('turns_count')}`",
        f"- **Reconciliation OK:** `{corpus_meta.get('reconciliation', {}).get('ok')}`",
        f"- **Diagnostics:** {_md_code_span(json.dumps(corpus_meta.get('diagnostics') or {}, ensure_ascii=False))}",
        f"- **BH-FDR alpha:** `{cmap.get('fdr_alpha', 0.05)}` across `{cmap.get('tested_hypotheses')}` pre-registered tests",
        f"- **Established associations:** `{cmap.get('established_count', 0)}` | **Unestablished:** `{cmap.get('unestablished_count', 0)}`",
        "",
        "## 1. Established Drivers (Passed Session Bootstrap 95% CI + Session/Stratum LOO + Permutation Noise Floor + BH-FDR)",
        "",
        "| Grade | Direction | Factor | Outcome | Effect [95% CI] | LOO | NoiseFloor | FDR q | N | Caveat |",
        "|---|---|---|---|---|---:|---:|---:|---|---|",
    ]
    for e in cmap.get("established_edges") or []:
        r = e.get("result") or {}
        n_lbl = (
            f"{r.get('n_paired_sessions')} paired ({r.get('n_treated_turns')}t/{r.get('n_control_turns')}c)"
            if r.get("estimator") == "within_session_fixed_effects"
            else f"{r.get('n_sessions_treated')}t/{r.get('n_sessions_control')}c ({r.get('matched_strata_count')} strata)"
        )
        cav_parts: list[str] = []
        if e.get("endogeneity_warning"):
            cav_parts.append(str(e["endogeneity_warning"]))
        if r.get("heterogeneity_sign_flip"):
            cav_parts.append(f"HTE_SIGN_FLIP(I2={r.get('i2_pct')}%, +{r.get('positive_strata_count')}/-{r.get('negative_strata_count')})")
        elif r.get("i2_pct") is not None and float(r["i2_pct"]) >= 50.0:
            cav_parts.append(f"I2={r.get('i2_pct')}%")
        cav = "; ".join(cav_parts) if cav_parts else "-"
        eff_ci = f"{_fmt_signed(r.get('effect'))} [{_fmt_signed(r.get('ci_lo'))}, {_fmt_signed(r.get('ci_hi'))}]"
        lines.append(
            f"| {_md_cell(e.get('grade'))} | **{_md_cell(e.get('direction'))}** | {_md_cell(e.get('factor_label'))} | "
            f"{_md_cell(e.get('outcome_label'))} | {eff_ci} | {_fmt_signed(r.get('loo_effect'))} | "
            f"{_md_cell(r.get('noise_floor'))} | {_md_cell(r.get('fdr_q_value'))} | {_md_cell(n_lbl)} | {_md_cell(cav)} |"
        )
    if not (cmap.get("established_edges") or []):
        lines.append("| - | - | (none passed all gates) | - | - | - | - | - | - | - |")

    lines.extend([
        "",
        "## 2. Unestablished / Fragile / Below-Noise / Failed-FDR Hypotheses (Honest Nulls)",
        "",
        "| Factor | Outcome | Reason | Effect | LOO | NoiseFloor | FDR q | N |",
        "|---|---|---|---:|---:|---:|---:|---|",
    ])
    for e in cmap.get("unestablished_edges") or []:
        r = e.get("result") or {}
        n_lbl = (
            f"{r.get('n_paired_sessions', 0)} paired"
            if r.get("estimator") == "within_session_fixed_effects"
            else f"{r.get('n_sessions_treated', 0)}t/{r.get('n_sessions_control', 0)}c"
        )
        lines.append(
            f"| {_md_cell(e.get('factor_label'))} | {_md_cell(e.get('outcome_label'))} | {_md_table_code_span(r.get('reason'))} | "
            f"{_fmt_signed(r.get('effect'))} | {_fmt_signed(r.get('loo_effect'))} | {_md_cell(r.get('noise_floor'))} | "
            f"{_md_cell(r.get('fdr_q_value'))} | {_md_cell(n_lbl)} |"
        )

    pl = cmap.get("placebo_dec08_neon_thinking_per_step")
    if isinstance(pl, dict):
        lines.extend([
            "",
            "## 3. Placebo Cut-Date Sensitivity (Dec 08 inside Pre-Dec-15 Neon Window)",
            f"- Verdict: {_md_code_span(pl.get('verdict'))} ({_md_code_span(pl.get('reason'))}), effect={_md_code_span(pl.get('effect'))}, noise_floor={_md_code_span(pl.get('noise_floor'))}",
        ])
    return "\n".join(lines) + "\n"


def _emit_err(code: str, detail: str) -> int:
    print(json.dumps({"ok": False, "error": code, "detail": detail}, indent=2, ensure_ascii=False))
    return 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Causal Cognitive-Depth Observatory CLI v3")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ex = sub.add_parser("extract")
    p_ex.add_argument("--brain-dir", type=Path, default=DEFAULT_BRAIN_DIR)
    p_ex.add_argument("--cutoff-utc", default="2026-12-01T00:00:00Z")
    p_ex.add_argument("--out", type=Path, required=True)
    p_ex.add_argument("--strict", action="store_true", help="Exit non-zero if unreadable>0 or pending_eof>0")

    p_an = sub.add_parser("analyze")
    p_an.add_argument("--corpus", type=Path, required=True)
    p_an.add_argument("--out-json", type=Path, required=True)
    p_an.add_argument("--out-md", type=Path, required=True)
    p_an.add_argument("--n-boot", type=int, default=1000)
    p_an.add_argument("--seed", type=int, default=42)
    p_an.add_argument("--fdr-alpha", type=float, default=0.05)

    p_aa = sub.add_parser("audit-arena")
    p_aa.add_argument("--report", type=Path, required=True)
    p_aa.add_argument("--target-mde", type=float, default=5.0)

    sub.add_parser("code-sha")

    p_rw = sub.add_parser("record-wave")
    p_rw.add_argument("--ledger", type=Path, required=True)
    p_rw.add_argument("--wave-id", required=True)
    p_rw.add_argument("--evidence", type=Path, required=True)
    p_rw.add_argument("--expected-code-sha", required=True, help="Mandatory 64-hex SHA TOCTOU guard")
    p_rw.add_argument("--p0", type=int, required=True)
    p_rw.add_argument("--p1", type=int, required=True)
    p_rw.add_argument("--p2", type=int, required=True)
    p_rw.add_argument("--p3", type=int, required=True)
    p_rw.add_argument("--dqg-passed", action="store_true")
    p_rw.add_argument("--tests-passed", action="store_true")
    p_rw.add_argument("--blind-verified", action="store_true")
    p_rw.add_argument("--workers", type=int, default=3)
    p_rw.add_argument("--notes", default="")

    p_cs = sub.add_parser("convergence-status")
    p_cs.add_argument("--ledger", type=Path, required=True)

    args = ap.parse_args(argv)

    try:
        if args.cmd == "extract":
            corpus = extract_corpus(args.brain_dir, cutoff_utc=args.cutoff_utc)
            _atomic_write_text(args.out, json.dumps(corpus, ensure_ascii=False))
            meta = {k: corpus[k] for k in ("schema", "cutoff_utc", "sessions_count", "turns_count", "excluded", "diagnostics", "reconciliation")}
            print(json.dumps(meta, indent=2, ensure_ascii=False))
            if args.strict:
                if (corpus["excluded"].get("unreadable", 0) > 0) or (corpus["diagnostics"].get("pending_eof_sessions", 0) > 0):
                    return 2
            return 0

        if args.cmd == "analyze":
            if args.n_boot < 1:
                return _emit_err("invalid_n_boot", f"--n-boot must be >= 1, got {args.n_boot}")
            if not math.isfinite(args.fdr_alpha) or not (0.0 < args.fdr_alpha < 1.0):
                return _emit_err("invalid_fdr_alpha", f"--fdr-alpha must be finite in (0, 1), got {args.fdr_alpha}")
            corpus = json.loads(_read_bytes_nofollow(args.corpus, "corpus").decode("utf-8-sig", errors="strict"))
            cmap = build_causal_attribution_map(
                corpus["sessions"],
                corpus["turns"],
                n_boot=args.n_boot,
                seed=args.seed,
                fdr_alpha=args.fdr_alpha,
            )
            _atomic_write_text(args.out_json, json.dumps(cmap, indent=2, ensure_ascii=False) + "\n")
            md = render_causal_markdown(corpus, cmap)
            _atomic_write_text(args.out_md, md)
            print(json.dumps({
                "ok": True,
                "established_count": cmap["established_count"],
                "unestablished_count": cmap["unestablished_count"],
                "out_json": str(args.out_json),
                "out_md": str(args.out_md),
            }, indent=2, ensure_ascii=False))
            return 0

        if args.cmd == "audit-arena":
            if not math.isfinite(args.target_mde) or args.target_mde <= 0.0:
                return _emit_err("invalid_target_mde", f"--target-mde must be finite > 0, got {args.target_mde}")
            rep = json.loads(_read_bytes_nofollow(args.report, "report").decode("utf-8-sig", errors="strict"))
            res = audit_ab_experiment(rep, target_mde=args.target_mde)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res["ok"] else 2

        if args.cmd == "code-sha":
            print(compute_observatory_code_sha())
            return 0

        if args.cmd == "record-wave":
            exp_sha = args.expected_code_sha
            if not isinstance(exp_sha, str) or not _SHA64_RE.fullmatch(exp_sha):
                return _emit_err("invalid_expected_code_sha", f"--expected-code-sha must be 64 lowercase hex chars, got {args.expected_code_sha!r}")
            csha = compute_observatory_code_sha()
            if exp_sha != csha:
                print(json.dumps({"ok": False, "error": "code_sha_toctou_mismatch", "expected": exp_sha, "actual": csha}, indent=2))
                return 2

            toctou_actual: list[str] = []

            def _verify_code_sha_in_lock() -> None:
                live_sha = compute_observatory_code_sha()
                if live_sha != exp_sha:
                    toctou_actual.append(live_sha)
                    raise _CodeShaToctouError(live_sha)

            try:
                verdict = append_wave(
                    args.ledger,
                    wave_id=args.wave_id,
                    code_sha256=csha,
                    evidence_path=args.evidence,
                    p0=args.p0,
                    p1=args.p1,
                    p2=args.p2,
                    p3=args.p3,
                    dqg_passed=bool(args.dqg_passed),
                    tests_passed=bool(args.tests_passed),
                    blind_red_team_verified=bool(args.blind_verified),
                    workers_count=args.workers,
                    notes=args.notes,
                    pre_commit_check=_verify_code_sha_in_lock,
                )
            except _CodeShaToctouError:
                print(json.dumps({"ok": False, "error": "code_sha_toctou_mismatch", "expected": exp_sha, "actual": toctou_actual[0]}, indent=2))
                return 2
            print(json.dumps(verdict, indent=2, ensure_ascii=False))
            if verdict["ok"]:
                return 0
            return 2 if verdict.get("verdict") == "LEDGER_TAMPERED_OR_INVALID" else 1

        if args.cmd == "convergence-status":
            verdict = evaluate_convergence(load_ledger(args.ledger))
            print(json.dumps(verdict, indent=2, ensure_ascii=False))
            if verdict["ok"]:
                return 0
            return 2 if verdict.get("verdict") == "LEDGER_TAMPERED_OR_INVALID" else 1

        return _emit_err("unknown_command", str(args.cmd))
    except (OSError, json.JSONDecodeError, ValueError, KeyError, TimeoutError, RuntimeError) as exc:
        return _emit_err(type(exc).__name__, str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
