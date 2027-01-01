"""Durable resumable XYZ Matrix experiment engine (Stage 0 -> 1 Baseline -> 2 OFAT+RTB -> 3 Adaptive 2+/3-Way+ Factorial).

Zero new daemons, zero new ports, zero new SQLite DBs.
Supports:
- Idempotent resume via `ledger.jsonl` canonical `run_hash` index.
- Mandatory mechanical Return-to-Baseline (RTB) drift gate (`ENV_DRIFT`).
- Progressive wave scheduling: Tier 1 OFAT -> Tier 2 Top-K + greedy IPOG pairwise -> Tier 3 adaptive 3-way+ Pareto beam + cliff bisection.
- Instant `.xyz_kill` circuit breaker, rolling 60-min rate pacer, budget caps, and atomic `halt_cert.json` (exit 2).
"""
from __future__ import annotations

import itertools
import json
import random
import statistics
import time
from pathlib import Path
from typing import Any

from .adapters import close_warm_workers, execute_probe
from .analyzer import analyze_campaign, compute_hypervolume_approx, render_markdown_report
from .ledger import (
    append_chained_row,
    collect_quarantined_filter,
    count_recent_submits,
    index_verified_runs,
    is_row_quarantined,
    read_jsonl_rows,
    verify_hash_chain,
)
from .schema import baseline_vector, canonical_vector, eval_hard_fail, is_vector_feasible, load_campaign, vector_id, vector_run_hash
from .security import HardWallError, assert_no_secrets_in_obj, atomic_write_bytes, atomic_write_json, sha256_text, utc_now_iso

TOOL_ROOT = Path(__file__).resolve().parent.parent


def _kill_latched(campaign_dir: Path) -> bool:
    return (campaign_dir / ".xyz_kill").exists() or (TOOL_ROOT / ".xyz_kill").exists()


def _write_halt_cert(
    campaign_dir: Path,
    *,
    campaign_id: str,
    stage: str,
    reason: str,
    completed_runs: int,
    pending_runs: int,
    ledger_tail_sha256: str,
    phase: str = "all",
) -> dict[str, Any]:
    cert = {
        "schema": "xyz.halt_cert.v1",
        "ts_utc": utc_now_iso(),
        "campaign_id": campaign_id,
        "verdict": "VALID_HALT",
        "stage": stage,
        "reason": reason,
        "completed_runs": completed_runs,
        "pending_runs": pending_runs,
        "ledger_tail_sha256": ledger_tail_sha256,
        "resume_cmd": f'xyz-matrix run {phase} --dir "{campaign_dir}" --resume',
    }
    assert_no_secrets_in_obj(cert, context="halt_cert")
    atomic_write_json(campaign_dir / "halt_cert.json", cert, allowed_root=campaign_dir)
    return cert


def generate_ofat_vectors(campaign: dict[str, Any]) -> list[tuple[str, dict[str, str]]]:
    """Generate all feasible single-factor variants around baseline B0."""
    b0 = baseline_vector(campaign)
    constraints = campaign.get("constraints") or []
    out: list[tuple[str, dict[str, str]]] = []
    for f in campaign["factors"]:
        fid = f["id"]
        base_lvl = str(f.get("baseline", "0"))
        for lvl in f["levels"].keys():
            slvl = str(lvl)
            if slvl == base_lvl:
                continue
            v = dict(b0)
            v[fid] = slvl
            ok, _ = is_vector_feasible(v, constraints)
            if ok:
                out.append((fid, canonical_vector(v)))
    return out


def generate_ipog_pairwise_vectors(
    campaign: dict[str, Any],
    active_factors: list[str],
    *,
    max_pairs: int = 40,
    ofat_ranking: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    """Generate Tier-2 pairwise vectors: OFAT-ranked Top-K exact pairs + greedy IPOG covering array.

    Design note:
    - Phase 1 emits exact 2-factor perturbations from B0 for `top_k = selected[:5]` so `analyze_campaign`
      computes algebraically exact 2-way `I(Xi, Xj)` interactions.
    - Phase 2 (when >5 active factors) packs remaining uncovered pairs into multi-factor IPOG vectors
      (`>2` factors changed from B0). Those rank-6+ IPOG vectors are **coverage-only** screening vectors
      (tagged `S3_IPOG_COVERAGE` in the ledger and evaluated for Pareto dominance & cliffs, NOT exact `I(Xi, Xj)`).
    """
    if int(max_pairs) <= 0:
        return []
    b0 = baseline_vector(campaign)
    constraints = campaign.get("constraints") or []
    f_map = {f["id"]: f for f in campaign["factors"]}
    ofat_by_fid = {str(r["factor"]): r for r in (ofat_ranking or []) if isinstance(r, dict) and "factor" in r}
    selected = [fid for fid in active_factors if fid in f_map]
    if len(selected) < 2:
        selected = [f["id"] for f in campaign["factors"][: min(5, len(campaign["factors"]))]]

    def _pick_representative_levels(fid: str) -> list[str]:
        base_lvl = str(f_map[fid].get("baseline", "0"))
        non_base = [str(k) for k in f_map[fid]["levels"].keys() if str(k) != base_lvl]
        if len(non_base) <= 2:
            return non_base
        row = ofat_by_fid.get(fid)
        if row and row.get("levels"):
            scored_all = sorted(
                [lv for lv in row["levels"] if str(lv.get("level")) in non_base],
                key=lambda x: float(x.get("scalar_signed_snr", 0.0)),
                reverse=True,
            )
            scored_safe = [lv for lv in scored_all if not lv.get("hard_fail") and not lv.get("is_cliff")]
            pool_lv = scored_safe if len(scored_safe) >= 2 else (scored_safe + [lv for lv in scored_all if lv not in scored_safe])
            if pool_lv:
                return [str(lv["level"]) for lv in pool_lv[:2]]
        return [non_base[0], non_base[-1]]

    vectors: list[dict[str, str]] = []
    seen_ids: set[str] = {vector_id(b0)}

    # 1. Exact 2-way pairs (only 2 factors changed from B0) so I(Xi, Xj) is algebraically exact
    top_k = selected[: min(5, len(selected))]
    for f1, f2 in itertools.combinations(top_k, 2):
        pick1 = _pick_representative_levels(f1)
        pick2 = _pick_representative_levels(f2)
        for a in pick1:
            for b in pick2:
                v = dict(b0)
                v[f1] = a
                v[f2] = b
                ok, _ = is_vector_feasible(v, constraints)
                vid = vector_id(v)
                if ok and vid not in seen_ids:
                    seen_ids.add(vid)
                    vectors.append(canonical_vector(v))
                    if len(vectors) >= max_pairs:
                        return vectors

    # 1b. Complete remaining exact 2-way non-base pairs for <=5 active factors (covers 3rd+ non-base levels without dropping them)
    if len(selected) <= 5 and len(vectors) < max_pairs:
        for f1, f2 in itertools.combinations(selected, 2):
            base1 = str(f_map[f1].get("baseline", "0"))
            base2 = str(f_map[f2].get("baseline", "0"))
            for a in f_map[f1]["levels"].keys():
                sa = str(a)
                if sa == base1:
                    continue
                for b in f_map[f2]["levels"].keys():
                    sb = str(b)
                    if sb == base2:
                        continue
                    v = dict(b0)
                    v[f1] = sa
                    v[f2] = sb
                    ok, _ = is_vector_feasible(v, constraints)
                    vid = vector_id(v)
                    if ok and vid not in seen_ids:
                        seen_ids.add(vid)
                        vectors.append(canonical_vector(v))
                        if len(vectors) >= max_pairs:
                            return vectors

    # 2. Greedy IPOG covering array for remaining uncovered factor pairs when >5 active factors (coverage-only, >2 factors changed)
    if len(selected) > 5 and len(vectors) < max_pairs:
        uncovered: set[tuple[str, str, str, str]] = set()
        # Pre-filter infeasible pairs and skip single-factor baseline pairs already covered by Stage-2 OFAT
        for f1, f2 in itertools.combinations(selected, 2):
            base1 = str(f_map[f1].get("baseline", "0"))
            base2 = str(f_map[f2].get("baseline", "0"))
            for a in f_map[f1]["levels"].keys():
                sa = str(a)
                if sa == base1:
                    continue
                for b in f_map[f2]["levels"].keys():
                    sb = str(b)
                    if sb == base2:
                        continue
                    probe_v = dict(b0)
                    probe_v[f1] = sa
                    probe_v[f2] = sb
                    if is_vector_feasible(probe_v, constraints)[0]:
                        uncovered.add((f1, sa, f2, sb))
        # Remove pairs already covered by exact 2-way vectors
        for v in vectors:
            for f1, f2 in itertools.combinations(selected, 2):
                uncovered.discard((f1, v[f1], f2, v[f2]))

        while uncovered and len(vectors) < max_pairs:
            seed_pair = sorted(uncovered)[0]
            cand = dict(b0)
            cand[seed_pair[0]] = seed_pair[1]
            cand[seed_pair[2]] = seed_pair[3]
            for fid in selected:
                if fid in (seed_pair[0], seed_pair[2]):
                    continue
                best_lvl = b0[fid]
                best_gain = 0
                for lvl in sorted(f_map[fid]["levels"].keys(), key=str):
                    trial = dict(cand)
                    trial[fid] = str(lvl)
                    ok, _ = is_vector_feasible(trial, constraints)
                    if not ok:
                        continue
                    gain = sum(
                        1 for other in selected
                        if other != fid and (
                            (fid, str(lvl), other, trial[other]) in uncovered
                            or (other, trial[other], fid, str(lvl)) in uncovered
                        )
                    )
                    if gain > best_gain:
                        best_gain = gain
                        best_lvl = str(lvl)
                cand[fid] = best_lvl
            if not is_vector_feasible(cand, constraints)[0]:
                # Fallback to clean b0-anchored seed pair guaranteed feasible
                cand = dict(b0)
                cand[seed_pair[0]] = seed_pair[1]
                cand[seed_pair[2]] = seed_pair[3]
            ok_c, _ = is_vector_feasible(cand, constraints)
            vid = vector_id(cand)
            if ok_c and vid not in seen_ids:
                seen_ids.add(vid)
                vectors.append(canonical_vector(cand))
                for f1, f2 in itertools.combinations(selected, 2):
                    uncovered.discard((f1, cand[f1], f2, cand[f2]))
            else:
                uncovered.discard(seed_pair)
    return vectors


def generate_tier3_composite_vectors(
    campaign: dict[str, Any],
    analysis: dict[str, Any],
    *,
    beam_width: int = 6,
) -> list[dict[str, str]]:
    """Generate Tier-3 3-way+ Pareto beam recombinations from top OFAT winners & positive synergies."""
    b0 = baseline_vector(campaign)
    constraints = campaign.get("constraints") or []
    evaluated_ids = {
        *(str(x) for x in (analysis.get("evaluated_vec_ids") or [])),
        *(p["vec_id"] for p in (analysis.get("pareto_frontier") or [])),
        vector_id(b0),
    }

    # Best BENEFICIAL non-cliff level per active factor from OFAT (prefer full category coverage)
    best_per_factor: dict[str, str] = {}
    for row in analysis.get("ofat_ranking") or []:
        if not row.get("active"):
            continue
        safe_all = [
            lv for lv in (row.get("levels") or [])
            if not lv.get("hard_fail")
            and not lv.get("is_cliff")
            and float(lv.get("scalar_signed_snr", 0.0)) > 0.0
        ]
        safe_full = [lv for lv in safe_all if lv.get("full_coverage", True)]
        pool_lvls = safe_full or safe_all
        if pool_lvls:
            best_lv = max(pool_lvls, key=lambda x: float(x.get("scalar_signed_snr", 0.0)))
            best_per_factor[row["factor"]] = str(best_lv["level"])

    candidates: list[dict[str, str]] = []
    seen: set[str] = set(evaluated_ids)

    # 1. All-active composite ("global greedy synergy candidate")
    if len(best_per_factor) >= 3:
        comp = dict(b0)
        comp.update(best_per_factor)
        ok, _ = is_vector_feasible(comp, constraints)
        vid = vector_id(comp)
        if ok and vid not in seen:
            seen.add(vid)
            candidates.append(canonical_vector(comp))

    # 2. Merge positive synergy pairs onto top-ranked Pareto frontier members (deterministic weighted score + vec_id order)
    synergies = [
        it for it in (analysis.get("interactions") or [])
        if it.get("classification") == "SUPER_LINEAR_SYNERGY" and not it.get("hard_fail")
    ]
    raw_frontier = list(analysis.get("pareto_frontier") or [])
    objectives_t3 = [m for m in (campaign.get("metrics") or []) if m.get("direction") in ("min", "max")]
    if len(raw_frontier) > 1 and objectives_t3:
        total_w_t3 = sum(float(m.get("weight", 1.0)) for m in objectives_t3) or 1.0
        f_bounds: dict[str, tuple[float, float]] = {}
        for m in objectives_t3:
            mid = m["id"]
            fvals = [float((pt.get("oriented") or {}).get(mid, 0.0)) for pt in raw_frontier]
            f_bounds[mid] = (min(fvals), max(fvals))

        def _frontier_rank_key(pt: dict[str, Any]) -> tuple[float, str]:
            score = 0.0
            for m in objectives_t3:
                mid = m["id"]
                w = float(m.get("weight", 1.0)) / total_w_t3
                lo, hi = f_bounds[mid]
                span = hi - lo
                norm = 1.0 if span <= 1e-12 else (float((pt.get("oriented") or {}).get(mid, lo)) - lo) / span
                score += w * norm
            return (-round(score, 9), str(pt.get("vec_id") or ""))

        raw_frontier.sort(key=_frontier_rank_key)
    frontier = raw_frontier[:beam_width]
    for f_item in frontier:
        base_v = dict(f_item["vector"])
        for syn in synergies[:beam_width]:
            trial = dict(base_v)
            for fid, lvl in zip(syn["factors"], syn["levels"]):
                trial[fid] = str(lvl)
            changed = sum(1 for k, v in trial.items() if v != b0.get(k))
            if changed < 3:
                continue
            ok, _ = is_vector_feasible(trial, constraints)
            vid = vector_id(trial)
            if ok and vid not in seen:
                seen.add(vid)
                candidates.append(canonical_vector(trial))
                if len(candidates) >= beam_width * 2:
                    return candidates

    # 3. 3-way combinations of top active factors
    top_active = list(best_per_factor.keys())[: min(5, len(best_per_factor))]
    for f1, f2, f3 in itertools.combinations(top_active, 3):
        trial = dict(b0)
        trial[f1] = best_per_factor[f1]
        trial[f2] = best_per_factor[f2]
        trial[f3] = best_per_factor[f3]
        ok, _ = is_vector_feasible(trial, constraints)
        vid = vector_id(trial)
        if ok and vid not in seen:
            seen.add(vid)
            candidates.append(canonical_vector(trial))
            if len(candidates) >= beam_width * 2:
                return candidates

    return candidates


def _check_rtb_drift(
    campaign: dict[str, Any],
    b0_anchor_by_cat: dict[tuple[str, str], float],
    b0_noise_by_cat: dict[tuple[str, str], float],
    rtb_metrics_by_cat: dict[str, dict[str, list[float]]],
    *,
    rel_tol: float = 0.05,
) -> tuple[bool, list[str]]:
    """Verify mechanical Return-to-Baseline drift gate per-category across objectives and constraint metrics."""
    reasons: list[str] = []
    cat_ids = [str(c["id"]) for c in campaign["categories"]]
    eff_rel_tol = max(0.0, float(rel_tol))
    for cid in cat_ids:
        cat_rtb = rtb_metrics_by_cat.get(cid) or {}
        for m in campaign["metrics"]:
            mid = m["id"]
            if (cid, mid) not in b0_anchor_by_cat:
                continue
            vals = cat_rtb.get(mid) or []
            if not vals:
                reasons.append(f"{cid}:{mid}:RTB_CATEGORY_MISSING")
                continue
            cur_med = statistics.median(vals)
            anc_med = b0_anchor_by_cat[(cid, mid)]
            nf_c = b0_noise_by_cat.get((cid, mid), 1e-6)
            tol = max(2.5 * nf_c, eff_rel_tol * abs(anc_med), 1e-6)
            if abs(cur_med - anc_med) > tol:
                reasons.append(f"{cid}:{mid}:anchor={anc_med:.4g},rtb={cur_med:.4g},tol={tol:.4g}")
            elif m.get("hard_fail") and eval_hard_fail(cur_med, m.get("hard_fail")) and not eval_hard_fail(anc_med, m.get("hard_fail")):
                reasons.append(f"{cid}:{mid}:RTB_HARD_FAIL({cur_med:.4g})")
    return len(reasons) == 0, reasons


def _is_t3_wave_ge(stage: Any, wave_i: int) -> bool:
    s = str(stage or "")
    if not s.startswith("S3_MULTIWAY_W"):
        return False
    try:
        return int(s.split("S3_MULTIWAY_W", 1)[1]) >= wave_i
    except ValueError:
        return False


def run_campaign(
    campaign_dir: Path,
    *,
    phase: str = "all",
    resume: bool = True,
    max_runs: int | None = None,
    max_wall_s: float | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Execute baseline / ofat / factorial / all with durable resume, RTB drift gate, and pacer/kill guards."""
    campaign, _spec_path, spec_sha = load_campaign(campaign_dir)
    ledger_path = campaign_dir / "ledger.jsonl"
    state_path = campaign_dir / "campaign_state.json"

    budget = campaign.get("budget") or {}
    replicates = max(1, int(budget.get("replicates", 2)))
    max_evals = int(max_runs if max_runs is not None else budget.get("max_evals", 400))
    wall_cap = float(max_wall_s if max_wall_s is not None else budget.get("max_wall_s", 3600.0))
    if isinstance(max_runs, bool) or max_evals < 1:
        raise ValueError(f"max_runs must be an integer >= 1, got {max_runs!r}")
    if isinstance(max_wall_s, bool) or not (wall_cap > 0.0) or wall_cap == float("inf") or wall_cap != wall_cap:
        raise ValueError(f"max_wall_s must be a positive finite number, got {max_wall_s!r}")
    pacer_60m_cap = int(budget.get("pacer_60m_cap", 44))
    rtb_every_factors = max(1, int(budget.get("rtb_every_factors", 2)))
    hv_eps = float(budget.get("hv_plateau_eps", 0.01))
    hv_waves_need = max(1, int(budget.get("hv_plateau_waves", 2)))
    max_tier2_pairs = int(budget.get("max_tier2_pairs", 24))
    beam_width = int(budget.get("beam_width", 6))

    adapter = str(campaign["probe"]["adapter"])
    pulse_info = {"ok": True, "execution_plane": "local_sandbox_live"}

    # Verify existing ledger chain before appending anything
    ver = verify_hash_chain(ledger_path, require_non_empty=False)
    if not ver["ok"]:
        raise HardWallError("WALL_3_LEDGER_CORRUPT", f"Ledger hash-chain invalid: {ver['errors'][:3]}")

    verified_rows = index_verified_runs(ledger_path) if resume else {}
    t_start = time.monotonic()
    evals_done = 0
    skipped_resume = 0
    # Reconstruct persisted drift_events from ledger.jsonl so --resume never resets max_drift_events
    existing_rows = read_jsonl_rows(ledger_path) if ledger_path.exists() else []
    if not resume and not dry_run and existing_rows:
        raise HardWallError(
            "WALL_3_NONEMPTY_LEDGER_NO_RESUME",
            "Refusing --no-resume against non-empty ledger.jsonl (would mix duplicate run_hash rows); use --resume or a fresh campaign dir",
        )
    drift_events = sum(1 for r in existing_rows if str(r.get("stage") or "").startswith("S2_RTB_DRIFT#"))
    max_drift_events = max(1, int(budget.get("max_drift_events", 3)))
    rtb_drift_policy = str(budget.get("rtb_drift_policy") or "quarantine_confirm_retry").strip().lower()
    rtb_rel_tol = float(budget.get("rtb_rel_tol", 0.05))
    b0 = baseline_vector(campaign)

    evals_per_vector = max(1, len(campaign["categories"]) * replicates)

    def _run_vector(
        stage: str,
        vec: dict[str, str],
        *,
        rtb_idx: int = 0,
        legacy_resume_stage: str = "",
    ) -> tuple[bool, str, dict[str, dict[str, list[float]]], int]:
        nonlocal evals_done, skipped_resume
        collected_by_cat: dict[str, dict[str, list[float]]] = {
            str(c["id"]): {m["id"]: [] for m in campaign["metrics"]}
            for c in campaign["categories"]
        }
        total_slots = evals_per_vector
        done_slots = 0
        for cat in campaign["categories"]:
            cid = str(cat["id"])
            for rep in range(1, replicates + 1):
                stage_key = f"{stage}#{rtb_idx}" if rtb_idx > 0 else stage
                rhash = vector_run_hash(
                    campaign_id=campaign["campaign_id"],
                    spec_sha256=spec_sha,
                    vector=vec,
                    category_id=cid,
                    replicate=rep,
                    stage=stage_key,
                )
                cached_row = verified_rows.get(rhash) if resume else None
                if cached_row is None and resume and legacy_resume_stage:
                    leg_key = f"{legacy_resume_stage}#{rtb_idx}" if rtb_idx > 0 else legacy_resume_stage
                    leg_hash = vector_run_hash(
                        campaign_id=campaign["campaign_id"],
                        spec_sha256=spec_sha,
                        vector=vec,
                        category_id=cid,
                        replicate=rep,
                        stage=leg_key,
                    )
                    cached_row = verified_rows.get(leg_hash)
                if cached_row is not None:
                    skipped_resume += 1
                    done_slots += 1
                    cached_m = (cached_row.get("metrics") or {})
                    if isinstance(cached_m, dict):
                        for mid, mv in cached_m.items():
                            if mid in collected_by_cat[cid] and isinstance(mv, (int, float)) and not isinstance(mv, bool):
                                collected_by_cat[cid][mid].append(float(mv))
                    continue
                if _kill_latched(campaign_dir):
                    return False, "KILL_SWITCH_LATCHED", collected_by_cat, total_slots - done_slots
                if evals_done >= max_evals:
                    return False, "MAX_EVALS_CAP", collected_by_cat, total_slots - done_slots
                if (time.monotonic() - t_start) >= wall_cap:
                    return False, "MAX_WALL_S_CAP", collected_by_cat, total_slots - done_slots
                if budget.get("pacer_60m_cap") is not None:
                    recent = count_recent_submits(ledger_path, window_s=3600.0, adapter=adapter)
                    if recent >= pacer_60m_cap:
                        return False, f"PACER_60M_CAP({recent}/{pacer_60m_cap})", collected_by_cat, total_slots - done_slots

                if dry_run:
                    evals_done += 1
                    done_slots += 1
                    continue

                res = execute_probe(campaign, campaign_dir, vec, cat, rep)
                row = {
                    "campaign_id": campaign["campaign_id"],
                    "spec_sha256": spec_sha,
                    "stage": stage_key,
                    "vec_id": vector_id(vec),
                    "run_hash": rhash,
                    "vector": vec,
                    "category_id": cid,
                    "replicate": rep,
                    "adapter": adapter,
                    "status": res["status"],
                    "provenance": res["provenance"],
                    "metrics": res["metrics"],
                    "raw_out_sha256": res["raw_out_sha256"],
                    "redacted": bool(res.get("redacted", False)),
                    "anomalies": list(res.get("anomalies") or []),
                    "error": str(res.get("error") or ""),
                    "wall_s": float(res.get("wall_s", 0.0)),
                    "dispatch_units": int(res.get("dispatch_units", 0)),
                    "ts_epoch": round(time.time(), 3),
                }
                written = append_chained_row(ledger_path, row, allowed_root=campaign_dir)
                evals_done += 1
                done_slots += 1
                if res["status"] == "ok":
                    verified_rows[rhash] = written
                    if isinstance(res.get("metrics"), dict):
                        for mid, mv in res["metrics"].items():
                            if mid in collected_by_cat[cid] and isinstance(mv, (int, float)) and not isinstance(mv, bool):
                                collected_by_cat[cid][mid].append(float(mv))
        return True, "", collected_by_cat, 0

    halt_reason = ""
    current_stage = "S1_BASELINE_B0"

    # Stage 1: Baseline B0
    if phase in ("baseline", "ofat", "factorial", "all"):
        ok, halt_reason, _, rem_b0 = _run_vector("S1_BASELINE_B0", b0)
        if not ok:
            tail = verify_hash_chain(ledger_path)["tail_sha256"]
            hc = _write_halt_cert(
                campaign_dir,
                campaign_id=campaign["campaign_id"],
                stage=current_stage,
                reason=halt_reason,
                completed_runs=evals_done,
                pending_runs=rem_b0,
                ledger_tail_sha256=tail,
                phase=phase,
            )
            return {"ok": False, "exit_code": 2, "verdict": "VALID_HALT", "halt_cert": hc, "evals_done": evals_done, "skipped_resume": skipped_resume}

    # Anchor per-category baseline medians & noise floors strictly on non-quarantined S1_BASELINE_B0 rows
    b0_anchor_by_cat: dict[tuple[str, str], float] = {}
    b0_noise_by_cat: dict[tuple[str, str], float] = {}
    if not dry_run:
        all_b0_ledger = read_jsonl_rows(ledger_path)
        q_seqs_b0, q_ranges_b0 = collect_quarantined_filter(all_b0_ledger)
        b0_only_rows = [
            r for r in all_b0_ledger
            if r.get("stage") == "S1_BASELINE_B0" and not is_row_quarantined(r, q_seqs_b0, q_ranges_b0)
        ]
        b0_analysis = analyze_campaign(campaign, b0_only_rows)
        b0_global_nf = b0_analysis.get("noise_floors") or {}
        b0_cat_samples: dict[tuple[str, str], list[float]] = {}
        for r in b0_only_rows:
            if r.get("status") != "ok":
                continue
            rcid = str(r.get("category_id") or "")
            rm = r.get("metrics")
            if not isinstance(rm, dict):
                continue
            for m in campaign["metrics"]:
                mid = m["id"]
                mv = rm.get(mid)
                if isinstance(mv, (int, float)) and not isinstance(mv, bool):
                    b0_cat_samples.setdefault((rcid, mid), []).append(float(mv))
        for (rcid, mid), vals in b0_cat_samples.items():
            if vals:
                b0_anchor_by_cat[(rcid, mid)] = statistics.median(vals)
                m_def = next((mm for mm in campaign["metrics"] if mm["id"] == mid), {})
                abs_f = float(m_def.get("noise_floor_abs", 1e-6))
                rel_c = float(m_def.get("noise_floor_rel", 0.02))
                b0_noise_by_cat[(rcid, mid)] = max(abs_f, rel_c * abs(b0_anchor_by_cat[(rcid, mid)]), float(b0_global_nf.get(mid, 1e-9)), 1e-9)
    expected_b0_pairs = {(str(c["id"]), m["id"]) for c in campaign["categories"] for m in campaign["metrics"]}
    missing_b0_pairs = sorted(expected_b0_pairs - set(b0_anchor_by_cat.keys()))
    if not dry_run and phase in ("ofat", "factorial", "all") and (not b0_anchor_by_cat or missing_b0_pairs):
        tail = verify_hash_chain(ledger_path)["tail_sha256"]
        hc = _write_halt_cert(
            campaign_dir,
            campaign_id=campaign["campaign_id"],
            stage="S1_BASELINE_B0",
            reason="BASELINE_B0_FAILED_NO_METRICS" if not b0_anchor_by_cat else f"BASELINE_B0_INCOMPLETE_COVERAGE:{len(missing_b0_pairs)}",
            completed_runs=evals_done,
            pending_runs=evals_per_vector,
            ledger_tail_sha256=tail,
            phase=phase,
        )
        return {"ok": False, "exit_code": 2, "verdict": "VALID_HALT", "halt_cert": hc, "evals_done": evals_done, "skipped_resume": skipped_resume}

    # Stage 2: OFAT + Mandatory Mechanical Return-to-Baseline (RTB)
    if phase in ("ofat", "factorial", "all"):
        current_stage = "S2_OFAT_RTB"
        ofat_plan = generate_ofat_vectors(campaign)
        randomize_order = bool(budget.get("randomize_order", False))
        rtb_in_factorial = bool(budget.get("rtb_in_factorial", True))
        seed_base = int(budget.get("seed", int(spec_sha[:8], 16)))
        if randomize_order:
            # Shuffle factor order deterministically (seeded) while keeping each factor's levels grouped for clean RTB brackets
            by_fid: dict[str, list[tuple[str, dict[str, str]]]] = {}
            for item in ofat_plan:
                by_fid.setdefault(item[0], []).append(item)
            fids_order = list(by_fid.keys())
            rng = random.Random(seed_base ^ 0x5A17)
            rng.shuffle(fids_order)
            ofat_plan = []
            for fid_k in fids_order:
                grp = list(by_fid[fid_k])
                rng.shuffle(grp)
                ofat_plan.extend(grp)
        factors_seen: list[str] = []
        # Deterministic bracket index (1..N) + skip RTB re-probes for brackets already confirmed recovered
        rtb_counter = 0
        recovered_brackets: set[int] = set()
        for er in existing_rows:
            st_s = str(er.get("stage") or "")
            if st_s.startswith("S2_RTB_RECOVERED#"):
                try:
                    recovered_brackets.add(int(st_s.split("#", 1)[1]))
                except ValueError:
                    pass
        bracket_vectors: list[dict[str, str]] = []
        last_ofat_idx = -1
        rem_current_vec = 0
        for idx_v, (fid, vec) in enumerate(ofat_plan):
            last_ofat_idx = idx_v
            ok, halt_reason, _, rem_current_vec = _run_vector("S2_OFAT", vec)
            if not ok:
                break
            bracket_vectors.append(vec)
            next_fid = ofat_plan[idx_v + 1][0] if idx_v + 1 < len(ofat_plan) else None
            if fid != next_fid:
                factors_seen.append(fid)
                if len(factors_seen) % rtb_every_factors == 0 or next_fid is None:
                    rtb_counter += 1
                    if resume and rtb_counter in recovered_brackets:
                        bracket_vectors = []
                        continue
                    ok_rtb, halt_reason, rtb_metrics, rem_rtb = _run_vector("S2_RTB_CHECK", b0, rtb_idx=rtb_counter)
                    if not ok_rtb:
                        rem_current_vec = rem_rtb
                        break
                    if not dry_run and b0_anchor_by_cat:
                        clean_rtb, d_reasons = _check_rtb_drift(campaign, b0_anchor_by_cat, b0_noise_by_cat, rtb_metrics, rel_tol=rtb_rel_tol)
                        if not clean_rtb:
                            drift_events += 1
                            # Quarantine ONLY the exact non-quarantined seq IDs belonging to this drifted bracket
                            # (never swallows unrelated interleaved valid rows across --resume!).
                            bracket_vids = {vector_id(bv) for bv in bracket_vectors}
                            rtb_stage_key = f"S2_RTB_CHECK#{rtb_counter}"
                            all_rows_now = read_jsonl_rows(ledger_path)
                            prev_q_seqs, prev_q_ranges = collect_quarantined_filter(all_rows_now)
                            bracket_q_seqs: set[int] = set()
                            for lr in all_rows_now:
                                if is_row_quarantined(lr, prev_q_seqs, prev_q_ranges):
                                    continue
                                seq_i = lr.get("seq")
                                if not isinstance(seq_i, int) or isinstance(seq_i, bool):
                                    continue
                                st_lr = str(lr.get("stage") or "")
                                if (st_lr == "S2_OFAT" and lr.get("vec_id") in bracket_vids) or st_lr == rtb_stage_key:
                                    bracket_q_seqs.add(seq_i)
                            q_seqs_sorted = sorted(bracket_q_seqs)
                            drift_rhash = sha256_text(f"drift:{spec_sha[:12]}:{rtb_counter}:{q_seqs_sorted}")[:24]
                            append_chained_row(
                                ledger_path,
                                {
                                    "campaign_id": campaign["campaign_id"],
                                    "spec_sha256": spec_sha,
                                    "stage": f"S2_RTB_DRIFT#{rtb_counter}",
                                    "vec_id": vector_id(b0),
                                    "run_hash": drift_rhash,
                                    "vector": b0,
                                    "category_id": "RTB_GATE",
                                    "replicate": 1,
                                    "adapter": adapter,
                                    "status": "drift",
                                    "provenance": "LIVE_DIRECT",
                                    "metrics": {},
                                    "quarantined_seqs": q_seqs_sorted,
                                    "anomalies": [f"ENV_DRIFT:{';'.join(d_reasons)}"],
                                    "raw_out_sha256": "",
                                    "dispatch_units": 0,
                                    "ts_epoch": round(time.time(), 3),
                                },
                                allowed_root=campaign_dir,
                            )
                            # Prune quarantined rows from in-memory verified_rows cache immediately
                            verified_rows = index_verified_runs(ledger_path) if resume else {}
                            if rtb_drift_policy == "halt" or drift_events >= max_drift_events:
                                halt_reason = f"ENV_DRIFT:{';'.join(d_reasons)}"
                                break
                            # Confirm whether drift is persistent vs transient jitter; persistent drift halts fail-closed!
                            ok_conf, conf_halt, conf_metrics, rem_conf = _run_vector(f"S2_RTB_CONFIRM_A{drift_events}", b0, rtb_idx=rtb_counter)
                            if not ok_conf:
                                halt_reason = conf_halt
                                rem_current_vec = rem_conf
                                break
                            conf_clean, conf_reasons = _check_rtb_drift(campaign, b0_anchor_by_cat, b0_noise_by_cat, conf_metrics, rel_tol=rtb_rel_tol)
                            if not conf_clean:
                                halt_reason = f"ENV_DRIFT_PERSISTENT:{';'.join(conf_reasons)}"
                                break
                            # Transient jitter confirmed recovered -> re-run quarantined bracket vectors under canonical S2_OFAT
                            # (quarantined originals are already pruned from verified_rows, so --resume sees these cleanly once!)
                            for qvec in bracket_vectors:
                                ok_q, halt_reason, _, rem_q = _run_vector("S2_OFAT", qvec)
                                if not ok_q:
                                    rem_current_vec = rem_q
                                    break
                            if halt_reason:
                                break
                            append_chained_row(
                                ledger_path,
                                {
                                    "campaign_id": campaign["campaign_id"],
                                    "spec_sha256": spec_sha,
                                    "stage": f"S2_RTB_RECOVERED#{rtb_counter}",
                                    "vec_id": vector_id(b0),
                                    "run_hash": sha256_text(f"recovered:{spec_sha[:12]}:{rtb_counter}")[:24],
                                    "vector": b0,
                                    "category_id": "RTB_GATE",
                                    "replicate": 1,
                                    "adapter": adapter,
                                    "status": "drift",
                                    "provenance": "LIVE_DIRECT",
                                    "metrics": {},
                                    "raw_out_sha256": "",
                                    "dispatch_units": 0,
                                    "ts_epoch": round(time.time(), 3),
                                },
                                allowed_root=campaign_dir,
                            )
                            recovered_brackets.add(rtb_counter)
                    bracket_vectors = []
        if halt_reason:
            tail = verify_hash_chain(ledger_path)["tail_sha256"]
            remaining_vecs = max(0, len(ofat_plan) - (last_ofat_idx + 1))
            pending_evals = rem_current_vec + remaining_vecs * evals_per_vector
            hc = _write_halt_cert(
                campaign_dir,
                campaign_id=campaign["campaign_id"],
                stage=current_stage,
                reason=halt_reason,
                completed_runs=evals_done,
                pending_runs=pending_evals,
                ledger_tail_sha256=tail,
                phase=phase,
            )
            return {"ok": False, "exit_code": 2, "verdict": "VALID_HALT", "halt_cert": hc, "evals_done": evals_done, "skipped_resume": skipped_resume}

    # Stage 3: Adaptive Factorial (Tier 2 Pairwise Top-K + IPOG -> Tier 3 3-Way+ Pareto Beam)
    saturated = False
    hv_history: list[dict[str, Any]] = []
    objectives = [m for m in campaign["metrics"] if m.get("direction") in ("min", "max")]
    if phase in ("factorial", "all"):
        current_stage = "S3_TIER2_PAIRWISE"
        # Filter strictly to pre-Stage-3 rows so Tier-1 nadir_ref, active_factors & t2_vectors stay invariant across --resume
        t1_rows = [r for r in read_jsonl_rows(ledger_path) if not str(r.get("stage") or "").startswith("S3_")] if not dry_run else []
        an_t1 = analyze_campaign(campaign, t1_rows) if not dry_run else {"ofat_ranking": [], "pareto_hypervolume": 0.0, "pareto_frontier": []}
        prev_front = list(an_t1.get("pareto_frontier") or [])
        # Fix nadir reference strictly on Tier-1 baseline/frontier (never shifts downward in later waves!)
        nadir_ref: dict[str, float] = {}
        b0_ori = ((an_t1.get("baseline_b0") or {}).get("oriented") or {})
        for m in objectives:
            mid = m["id"]
            vals = [float((pt.get("oriented") or {}).get(mid, 0.0)) for pt in prev_front]
            if mid in b0_ori:
                vals.append(float(b0_ori[mid]))
            nadir_ref[mid] = min(vals) if vals else 0.0

        active_factors = [r["factor"] for r in (an_t1.get("ofat_ranking") or []) if r.get("active")]
        # Preserve pure-synergy / epistatic factors explicitly pinned or when include_inactive_in_pairs=True
        include_inactive = bool(budget.get("include_inactive_in_pairs", False))
        cliff_factors = {
            r["factor"]
            for r in (an_t1.get("ofat_ranking") or [])
            if all(lv.get("is_cliff") or lv.get("hard_fail") for lv in (r.get("levels") or [])) and (r.get("levels") or [])
        }
        for f_def in campaign.get("factors") or []:
            fid = str(f_def.get("id") or "")
            if not fid or fid in active_factors:
                continue
            if bool(f_def.get("pin_for_interactions", False)):
                active_factors.append(fid)
            elif include_inactive and fid not in cliff_factors:
                active_factors.append(fid)
        if len(active_factors) < 2:
            active_factors = [f["id"] for f in campaign["factors"][: min(4, len(campaign["factors"]))]]

        t2_vectors = generate_ipog_pairwise_vectors(
            campaign,
            active_factors,
            max_pairs=max_tier2_pairs,
            ofat_ranking=an_t1.get("ofat_ranking") or [],
        )
        randomize_order = bool(budget.get("randomize_order", False))
        rtb_in_factorial = bool(budget.get("rtb_in_factorial", True))
        seed_base = int(budget.get("seed", int(spec_sha[:8], 16)))
        if randomize_order and len(t2_vectors) > 1:
            t2_vectors = list(t2_vectors)
            random.Random(seed_base ^ 0x2B4C).shuffle(t2_vectors)
        last_t2_idx = -1
        rem_t2_cur = 0
        for idx_t2, vec in enumerate(t2_vectors):
            last_t2_idx = idx_t2
            n_changed = sum(1 for fid, val in vec.items() if val != b0.get(fid))
            if n_changed > 2:
                ok, halt_reason, _, rem_t2_cur = _run_vector("S3_IPOG_COVERAGE", vec, legacy_resume_stage="S3_PAIRWISE")
            else:
                ok, halt_reason, _, rem_t2_cur = _run_vector("S3_PAIRWISE", vec)
            if not ok:
                break
        if not halt_reason and rtb_in_factorial and t2_vectors and not dry_run and b0_anchor_by_cat:
            ok_rtb_s3, halt_reason, rtb_s3_metrics, rem_rtb_s3 = _run_vector("S3_RTB_CHECK", b0, rtb_idx=1)
            if not ok_rtb_s3:
                rem_t2_cur = rem_rtb_s3
            else:
                clean_s3, s3_reasons = _check_rtb_drift(campaign, b0_anchor_by_cat, b0_noise_by_cat, rtb_s3_metrics, rel_tol=rtb_rel_tol)
                if not clean_s3:
                    drift_events += 1
                    t2_vids = {vector_id(v) for v in t2_vectors}
                    all_now = read_jsonl_rows(ledger_path)
                    pq_s, pq_r = collect_quarantined_filter(all_now)
                    s3_q = sorted(
                        lr["seq"]
                        for lr in all_now
                        if not is_row_quarantined(lr, pq_s, pq_r)
                        and isinstance(lr.get("seq"), int)
                        and not isinstance(lr.get("seq"), bool)
                        and (
                            (str(lr.get("stage") or "") in ("S3_PAIRWISE", "S3_IPOG_COVERAGE") and lr.get("vec_id") in t2_vids)
                            or str(lr.get("stage") or "") == "S3_RTB_CHECK#1"
                        )
                    )
                    append_chained_row(
                        ledger_path,
                        {
                            "campaign_id": campaign["campaign_id"],
                            "spec_sha256": spec_sha,
                            "stage": "S3_RTB_DRIFT#1",
                            "vec_id": vector_id(b0),
                            "run_hash": sha256_text(f"s3_drift:{spec_sha[:12]}:1:{s3_q}")[:24],
                            "vector": b0,
                            "category_id": "RTB_GATE",
                            "replicate": 1,
                            "adapter": adapter,
                            "status": "drift",
                            "provenance": "LIVE_DIRECT",
                            "metrics": {},
                            "quarantined_seqs": s3_q,
                            "anomalies": [f"ENV_DRIFT_STAGE3:{';'.join(s3_reasons)}"],
                            "raw_out_sha256": "",
                            "dispatch_units": 0,
                            "ts_epoch": round(time.time(), 3),
                        },
                        allowed_root=campaign_dir,
                    )
                    verified_rows = index_verified_runs(ledger_path) if resume else {}
                    if rtb_drift_policy == "halt" or drift_events >= max_drift_events:
                        halt_reason = f"ENV_DRIFT_STAGE3:{';'.join(s3_reasons)}"
                    else:
                        ok_c3, c3_halt, c3_metrics, rem_c3 = _run_vector(f"S3_RTB_CONFIRM_A{drift_events}", b0, rtb_idx=1)
                        if not ok_c3:
                            halt_reason = c3_halt
                            rem_t2_cur = rem_c3
                        else:
                            c3_clean, c3_reasons = _check_rtb_drift(campaign, b0_anchor_by_cat, b0_noise_by_cat, c3_metrics, rel_tol=rtb_rel_tol)
                            if not c3_clean:
                                halt_reason = f"ENV_DRIFT_STAGE3_PERSISTENT:{';'.join(c3_reasons)}"
                            else:
                                for qvec in t2_vectors:
                                    n_ch = sum(1 for fid, val in qvec.items() if val != b0.get(fid))
                                    st_q = "S3_IPOG_COVERAGE" if n_ch > 2 else "S3_PAIRWISE"
                                    ok_q, halt_reason, _, rem_t2_cur = _run_vector(st_q, qvec)
                                    if not ok_q:
                                        break
        if halt_reason:
            tail = verify_hash_chain(ledger_path)["tail_sha256"]
            pending_t2 = rem_t2_cur + max(0, len(t2_vectors) - (last_t2_idx + 1)) * evals_per_vector
            hc = _write_halt_cert(
                campaign_dir,
                campaign_id=campaign["campaign_id"],
                stage=current_stage,
                reason=halt_reason,
                completed_runs=evals_done,
                pending_runs=pending_t2,
                ledger_tail_sha256=tail,
                phase=phase,
            )
            return {"ok": False, "exit_code": 2, "verdict": "VALID_HALT", "halt_cert": hc, "evals_done": evals_done, "skipped_resume": skipped_resume}

        current_stage = "S3_TIER3_MULTIWAY"
        plateau_streak = 0
        max_t3_waves = max(1, int(budget.get("max_tier3_waves", 3)))
        ran_t3_in_last_wave = False
        for wave_i in range(1, max_t3_waves + 1):
            # Exclude S3_MULTIWAY_W{k} for k >= wave_i so interrupted waves resume with identical hv_history & candidate batch
            rows_before_wave = [
                r for r in read_jsonl_rows(ledger_path)
                if not _is_t3_wave_ge(r.get("stage"), wave_i)
            ] if not dry_run else []
            an_cur = analyze_campaign(campaign, rows_before_wave) if not dry_run else {"pareto_hypervolume": 0.0, "pareto_frontier": []}
            cur_front = list(an_cur.get("pareto_frontier") or [])
            # Compare prev_front vs cur_front against strictly fixed Tier-1 nadir_ref + shared upper ceiling
            union_pts = prev_front + cur_front
            shared_bounds: dict[str, tuple[float, float]] = {}
            for m in objectives:
                mid = m["id"]
                vals = [float((pt.get("oriented") or {}).get(mid, 0.0)) for pt in union_pts]
                lo = nadir_ref.get(mid, 0.0)
                hi = max([lo] + vals) if vals else (lo + 1.0)
                shared_bounds[mid] = (lo, hi)
            hv_prev_shared = compute_hypervolume_approx(prev_front, objectives, shared_bounds)
            hv_cur_shared = compute_hypervolume_approx(cur_front, objectives, shared_bounds)
            degenerate_hv = (hv_prev_shared == 0.0 and hv_cur_shared == 0.0)
            rel_gain = 0.0 if degenerate_hv else ((hv_cur_shared - hv_prev_shared) / max(hv_prev_shared, 1e-6) if hv_prev_shared > 0 else 1.0)
            hv_history.append({
                "wave": wave_i,
                "hv_prev_shared": hv_prev_shared,
                "hv_cur_shared": hv_cur_shared,
                "rel_gain": round(rel_gain, 6),
                "degenerate_tied_frontier": degenerate_hv,
            })
            prev_front = cur_front

            if wave_i > 1 and not degenerate_hv and rel_gain < hv_eps:
                plateau_streak += 1
                if plateau_streak >= hv_waves_need:
                    saturated = True
                    ran_t3_in_last_wave = False
                    break
            else:
                plateau_streak = 0

            t3_vectors = generate_tier3_composite_vectors(campaign, an_cur, beam_width=beam_width) if not dry_run else []
            if not t3_vectors:
                if not dry_run:
                    saturated = True
                ran_t3_in_last_wave = False
                break
            ran_t3_in_last_wave = True
            last_t3_idx = -1
            rem_t3_cur = 0
            for idx_t3, vec in enumerate(t3_vectors):
                last_t3_idx = idx_t3
                ok, halt_reason, _, rem_t3_cur = _run_vector(f"S3_MULTIWAY_W{wave_i}", vec)
                if not ok:
                    break
            if halt_reason:
                tail = verify_hash_chain(ledger_path)["tail_sha256"]
                pending_t3 = rem_t3_cur + max(0, len(t3_vectors) - (last_t3_idx + 1)) * evals_per_vector
                hc = _write_halt_cert(
                    campaign_dir,
                    campaign_id=campaign["campaign_id"],
                    stage=current_stage,
                    reason=halt_reason,
                    completed_runs=evals_done,
                    pending_runs=pending_t3,
                    ledger_tail_sha256=tail,
                    phase=phase,
                )
                return {"ok": False, "exit_code": 2, "verdict": "VALID_HALT", "halt_cert": hc, "evals_done": evals_done, "skipped_resume": skipped_resume}

        # Record final post-wave HV gain after the last Tier-3 wave completes
        if ran_t3_in_last_wave and not dry_run:
            an_post = analyze_campaign(campaign, read_jsonl_rows(ledger_path))
            post_front = list(an_post.get("pareto_frontier") or [])
            union_pts = prev_front + post_front
            shared_bounds = {}
            for m in objectives:
                mid = m["id"]
                vals = [float((pt.get("oriented") or {}).get(mid, 0.0)) for pt in union_pts]
                lo = nadir_ref.get(mid, 0.0)
                hi = max([lo] + vals) if vals else (lo + 1.0)
                shared_bounds[mid] = (lo, hi)
            hv_prev_shared = compute_hypervolume_approx(prev_front, objectives, shared_bounds)
            hv_cur_shared = compute_hypervolume_approx(post_front, objectives, shared_bounds)
            degenerate_hv = (hv_prev_shared == 0.0 and hv_cur_shared == 0.0)
            rel_gain = 0.0 if degenerate_hv else ((hv_cur_shared - hv_prev_shared) / max(hv_prev_shared, 1e-6) if hv_prev_shared > 0 else 1.0)
            hv_history.append({
                "wave": max_t3_waves + 1,
                "hv_prev_shared": hv_prev_shared,
                "hv_cur_shared": hv_cur_shared,
                "rel_gain": round(rel_gain, 6),
                "degenerate_tied_frontier": degenerate_hv,
            })
            if not degenerate_hv and rel_gain < hv_eps:
                plateau_streak += 1
                if plateau_streak >= hv_waves_need:
                    saturated = True

    # Stage 4: Compute Pareto Matrix & Grounded Report
    analysis: dict[str, Any] = {}
    exec_plane = str(pulse_info.get("execution_plane") or "local_sandbox_live")
    if not dry_run and ledger_path.exists():
        rows = read_jsonl_rows(ledger_path)
        analysis = analyze_campaign(campaign, rows)
        analysis["execution_plane"] = exec_plane
        assert_no_secrets_in_obj(analysis, context="optimal_interaction_matrix")
        atomic_write_json(campaign_dir / "optimal_interaction_matrix.json", analysis, allowed_root=campaign_dir)
        md = render_markdown_report(analysis, execution_plane=exec_plane)
        assert_no_secrets_in_obj(md, context="optimal_interaction_report")
        atomic_write_bytes(campaign_dir / "FINAL_OPTIMAL_INTERACTION_REPORT.md", md.encode("utf-8"), allowed_root=campaign_dir)

    ledger_ver = verify_hash_chain(ledger_path, require_non_empty=False)
    state = {
        "schema": "xyz.campaign_state.v1",
        "updated_utc": utc_now_iso(),
        "campaign_id": campaign["campaign_id"],
        "spec_sha256": spec_sha,
        "phase_completed": phase,
        "execution_plane": exec_plane,
        "evals_done_last_run": evals_done,
        "skipped_resume": skipped_resume,
        "drift_events": drift_events,
        "saturated": saturated,
        "hv_history": hv_history,
        "ledger_rows": ledger_ver["rows"],
        "ledger_tail_sha256": ledger_ver["tail_sha256"],
        "dry_run": dry_run,
    }
    if not dry_run:
        assert_no_secrets_in_obj(state, context="campaign_state")
        atomic_write_json(state_path, state, allowed_root=campaign_dir)
        # Clear any stale halt_cert.json STRICTLY AFTER clean state & report commit (never if kill-switch is still latched)
        if not _kill_latched(campaign_dir):
            halt_path = campaign_dir / "halt_cert.json"
            if halt_path.exists() and not halt_path.is_symlink():
                try:
                    halt_path.unlink(missing_ok=True)
                except OSError:
                    pass

    close_warm_workers()
    return {
        "ok": True,
        "exit_code": 0,
        "verdict": "DRY_RUN_COMPLETE" if dry_run else ("SATURATED" if saturated else "PHASE_COMPLETE"),
        "state": state,
        "global_optimal_vector": analysis.get("global_optimal_vector"),
        "pareto_frontier_count": analysis.get("pareto_frontier_count", 0),
        "cliffs_count": len(analysis.get("cliffs") or []),
    }
