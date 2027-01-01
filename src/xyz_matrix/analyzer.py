"""Statistical analyzer, exact 2-way interaction solver, epsilon-Pareto frontier, and grounded report builder.

Pure Python 3.10+ stdlib only (`math`, `statistics`, `itertools`).
"""
from __future__ import annotations

import itertools
import math
import statistics
from typing import Any

from .ledger import collect_quarantined_filter, is_row_quarantined
from .schema import baseline_vector, eval_hard_fail, vector_id
from .security import utc_now_iso


def _median_iqr(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    xs = sorted(float(x) for x in values)
    med = statistics.median(xs)
    if len(xs) < 2:
        return med, 0.0
    mid = len(xs) // 2
    lower = xs[:mid]
    upper = xs[mid:] if len(xs) % 2 == 0 else xs[mid + 1 :]
    q1 = statistics.median(lower) if lower else xs[0]
    q3 = statistics.median(upper) if upper else xs[-1]
    return med, max(0.0, q3 - q1)


def _orient(metric: dict[str, Any], raw_val: float) -> float:
    return -float(raw_val) if metric.get("direction") == "min" else float(raw_val)


def _noise_floor(metric: dict[str, Any], b0_med: float, b0_iqr: float) -> float:
    def _safe_nonneg(val: Any, default: float) -> float:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return default
        fv = float(val)
        return fv if (math.isfinite(fv) and fv >= 0.0) else default

    abs_f = _safe_nonneg(metric.get("noise_floor_abs"), 1e-6)
    rel_coef = _safe_nonneg(metric.get("noise_floor_rel"), 0.02)
    med_v = float(b0_med) if (isinstance(b0_med, (int, float)) and not isinstance(b0_med, bool) and math.isfinite(float(b0_med))) else 0.0
    iqr_v = _safe_nonneg(b0_iqr, 0.0)
    return max(abs_f, rel_coef * abs(med_v), 0.7413 * iqr_v, 1e-9)


def aggregate_ledger(
    campaign: dict[str, Any],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Group valid LIVE_DIRECT / GROUNDED_MODEL ledger rows by vector_id and (vector_id, category_id)."""
    metrics_def = campaign["metrics"]
    by_vec: dict[str, dict[str, Any]] = {}
    by_vec_cat: dict[tuple[str, str], dict[str, list[float]]] = {}
    cat_hard_fails: dict[tuple[str, str], bool] = {}
    anomalies_all: list[dict[str, Any]] = []
    provenance_counts: dict[str, int] = {}
    error_rows_by_vec_id: dict[str, int] = {}

    # Collect explicit quarantined seq IDs (preferred) and legacy contiguous ranges from any ENV_DRIFT markers
    q_seqs, q_ranges = collect_quarantined_filter(rows)

    quarantined_rows_count = 0
    for r in rows:
        prov = str(r.get("provenance") or "ERROR")
        provenance_counts[prov] = provenance_counts.get(prov, 0) + 1
        if r.get("anomalies"):
            anomalies_all.append({
                "seq": r.get("seq"),
                "stage": r.get("stage"),
                "vector": r.get("vector"),
                "category_id": r.get("category_id"),
                "anomalies": r.get("anomalies"),
            })
        if r.get("status") != "ok" or prov == "ERROR":
            if r.get("status") == "error" or prov == "ERROR":
                evid = str(r.get("vec_id") or (vector_id(r["vector"]) if isinstance(r.get("vector"), dict) else "unknown"))
                error_rows_by_vec_id[evid] = error_rows_by_vec_id.get(evid, 0) + 1
            continue
        if is_row_quarantined(r, q_seqs, q_ranges):
            quarantined_rows_count += 1
            continue
        vec = r.get("vector")
        if not isinstance(vec, dict):
            continue
        vid = vector_id(vec)
        cat_id = str(r.get("category_id") or "default")
        raw_m = r.get("metrics")
        m_vals = raw_m if isinstance(raw_m, dict) else {}
        if vid not in by_vec:
            by_vec[vid] = {
                "vec_id": vid,
                "vector": dict(vec),
                "samples": {m["id"]: [] for m in metrics_def},
                "stages": set(),
                "categories": set(),
                "hard_fail_reasons": [],
                "n_rows": 0,
            }
        slot = by_vec[vid]
        slot["n_rows"] += 1
        slot["stages"].add(str(r.get("stage") or ""))
        slot["categories"].add(cat_id)
        cat_slot = by_vec_cat.setdefault((vid, cat_id), {m["id"]: [] for m in metrics_def})
        for m in metrics_def:
            mid = m["id"]
            if mid not in m_vals:
                slot["hard_fail_reasons"].append(f"{cat_id}:{mid}=MISSING")
                cat_hard_fails[(vid, cat_id)] = True
                continue
            val = m_vals[mid]
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
                fv = float(val)
                slot["samples"][mid].append(fv)
                cat_slot[mid].append(fv)
                if eval_hard_fail(fv, m.get("hard_fail")):
                    slot["hard_fail_reasons"].append(f"{cat_id}:{mid}={fv}")
            else:
                slot["hard_fail_reasons"].append(f"{cat_id}:{mid}=NON_FINITE")
                cat_hard_fails[(vid, cat_id)] = True

    stats_by_vec: dict[str, dict[str, Any]] = {}
    for vid, slot in by_vec.items():
        m_med: dict[str, float] = {}
        m_iqr: dict[str, float] = {}
        m_oriented: dict[str, float] = {}
        for m in metrics_def:
            mid = m["id"]
            vals = slot["samples"][mid]
            if not vals:
                continue
            med, iqr = _median_iqr(vals)
            m_med[mid] = med
            m_iqr[mid] = iqr
            m_oriented[mid] = _orient(m, med)
        stats_by_vec[vid] = {
            "vec_id": vid,
            "vector": slot["vector"],
            "n_rows": slot["n_rows"],
            "stages": sorted(slot["stages"]),
            "categories": sorted(slot["categories"]),
            "medians": m_med,
            "iqrs": m_iqr,
            "oriented": m_oriented,
            "hard_fail": len(slot["hard_fail_reasons"]) > 0,
            "hard_fail_reasons": sorted(set(slot["hard_fail_reasons"])),
        }

    cat_stats: dict[tuple[str, str], dict[str, Any]] = {}
    for key, m_dict in by_vec_cat.items():
        meds: dict[str, float] = {}
        iqrs: dict[str, float] = {}
        orients: dict[str, float] = {}
        hf = bool(cat_hard_fails.get(key, False))
        for m in metrics_def:
            mid = m["id"]
            vals = m_dict.get(mid) or []
            if not vals:
                continue
            med, iqr = _median_iqr(vals)
            meds[mid] = med
            iqrs[mid] = iqr
            orients[mid] = _orient(m, med)
            if any(eval_hard_fail(x, m.get("hard_fail")) for x in vals):
                hf = True
        cat_stats[key] = {"medians": meds, "iqrs": iqrs, "oriented": orients, "hard_fail": hf, "n": max((len(v) for v in m_dict.values()), default=0)}

    return {
        "by_vec": stats_by_vec,
        "by_vec_cat": cat_stats,
        "anomalies": anomalies_all,
        "provenance_counts": provenance_counts,
        "error_rows_by_vec_id": error_rows_by_vec_id,
        "quarantined_rows_count": quarantined_rows_count,
    }


def compute_pareto_front(
    candidates: list[dict[str, Any]],
    objectives: list[dict[str, Any]],
    noise_map: dict[str, float] | None = None,
) -> list[dict[str, Any]]:
    """Compute non-dominated epsilon-Pareto frontier over hard_fail-clean complete candidates using calibrated noise floors."""
    obj_ids = [m["id"] for m in objectives]
    clean = [
        c for c in candidates
        if not c.get("hard_fail")
        and isinstance(c.get("oriented"), dict)
        and all(mid in c["oriented"] for mid in obj_ids)
    ]
    if not clean:
        return []
    front: list[dict[str, Any]] = []
    for cand in clean:
        dominated = False
        for other in clean:
            if other["vec_id"] == cand["vec_id"]:
                continue
            all_ge = True
            strict_gt = False
            exact_all_ge = True
            exact_strict_gt = False
            for m in objectives:
                mid = m["id"]
                eps = float((noise_map or {}).get(mid, m.get("noise_floor_abs", 1e-6)))
                # Align small float-jitter lower tolerance (<=5% of eps, capped at 0.02) so sub-noise-floor jitter never bloats the frontier
                # while keeping strict_gt (> eps, >=20x larger) cycle-free; also eliminate exact strictly-dominated vectors
                low_tol = max(1e-9, min(0.05 * eps, 0.02))
                yo = float(other["oriented"].get(mid, 0.0))
                yc = float(cand["oriented"].get(mid, 0.0))
                if yo < yc - low_tol:
                    all_ge = False
                if yo > yc + eps:
                    strict_gt = True
                if yo < yc - 1e-12:
                    exact_all_ge = False
                if yo > yc + 1e-12:
                    exact_strict_gt = True
                if not all_ge and not exact_all_ge:
                    break
            if (all_ge and strict_gt) or (exact_all_ge and exact_strict_gt):
                dominated = True
                break
        if not dominated:
            front.append(cand)
    return front


def _first_n_primes(n: int) -> list[int]:
    primes: list[int] = []
    cand = 2
    while len(primes) < max(1, n):
        if all(cand % p != 0 for p in primes):
            primes.append(cand)
        cand += 1
    return primes


def compute_hypervolume_approx(
    front: list[dict[str, Any]],
    objectives: list[dict[str, Any]],
    bounds: dict[str, tuple[float, float]],
) -> float:
    """Deterministic normalized hypervolume proxy on [0,1]^M over non-degenerate dimensions."""
    if not front or not objectives:
        return 0.0
    m_ids = [m["id"] for m in objectives]
    # Drop degenerate constant dimensions (span <= 1e-12) so tied objectives (e.g. accuracy==1.0) never collapse HV to 0.0
    active_ids = [mid for mid in m_ids if (bounds.get(mid, (0.0, 1.0))[1] - bounds.get(mid, (0.0, 1.0))[0]) > 1e-12]
    if not active_ids:
        return 0.0
    norm_pts: list[tuple[float, ...]] = []
    for item in front:
        pt: list[float] = []
        for mid in active_ids:
            lo, hi = bounds[mid]
            span = hi - lo
            val = float(item["oriented"].get(mid, lo))
            u = max(0.0, min(1.0, (val - lo) / span))
            pt.append(u)
        norm_pts.append(tuple(pt))

    dim = len(active_ids)
    if dim == 1:
        return round(max(p[0] for p in norm_pts), 6)
    if dim == 2:
        pts_sorted = sorted(norm_pts, key=lambda p: (-p[0], -p[1]))
        hv = 0.0
        prev_y = 0.0
        for x, y in pts_sorted:
            if y > prev_y:
                hv += x * (y - prev_y)
                prev_y = y
        return round(hv, 6)

    # Deterministic Cranley-Patterson shifted Halton quasi-Monte Carlo sample (dim-scaled N, eliminates high-prime correlation)
    primes = _first_n_primes(dim)
    n_samples = min(2048, max(512, 256 * dim))
    phi = 0.6180339887498949
    shifts = [((d + 1) * phi) % 1.0 for d in range(dim)]
    hits = 0
    for idx in range(1, n_samples + 1):
        sample: list[float] = []
        for d in range(dim):
            base = primes[d]
            f = 1.0
            r = 0.0
            n = idx
            while n > 0:
                f /= base
                r += f * (n % base)
                n //= base
            sample.append((r + shifts[d]) % 1.0)
        if any(all(p[d] >= sample[d] for d in range(dim)) for p in norm_pts):
            hits += 1
    return round(hits / n_samples, 6)


def _select_knee(
    front: list[dict[str, Any]],
    objectives: list[dict[str, Any]],
    campaign: dict[str, Any],
    b0: dict[str, str],
    *,
    noise_map: dict[str, float] | None = None,
) -> dict[str, Any] | None:
    if not front:
        return None
    if len(front) == 1:
        return front[0]

    bounds: dict[str, tuple[float, float]] = {}
    for m in objectives:
        mid = m["id"]
        vals = [float(c["oriented"].get(mid, 0.0)) for c in front]
        bounds[mid] = (min(vals), max(vals))

    cost_map = {f["id"]: float(f.get("cost_weight", 0.0)) for f in campaign["factors"]}
    total_w = sum(float(m.get("weight", 1.0)) for m in objectives) or 1.0

    def _score_key(c: dict[str, Any]) -> tuple[float, float, int]:
        s = 0.0
        for m in objectives:
            mid = m["id"]
            w = float(m.get("weight", 1.0)) / total_w
            lo, hi = bounds[mid]
            nf = float((noise_map or {}).get(mid, m.get("noise_floor_abs", 0.0)))
            span = hi - lo
            # When the entire frontier's spread lies within the declared noise floor, treat the metric as tied (Occam tie-break)
            norm = 1.0 if span <= max(nf, 1e-12) else (float(c["oriented"].get(mid, lo)) - lo) / span
            s += w * norm
        changed = sum(1 for fid, val in c["vector"].items() if val != b0.get(fid))
        deploy_cost = sum(cost_map.get(fid, 0.0) for fid, val in c["vector"].items() if val != b0.get(fid))
        # Maximize weighted score, tie-break by lower deploy_cost and fewer changes from B0 (Occam)
        return (round(s, 9), -deploy_cost, -changed)

    return max(front, key=_score_key)


def _fit_crossover_thresholds(
    campaign: dict[str, Any],
    per_category_matrix: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Pure-stdlib balanced-accuracy sweep over observable numeric category features."""
    categories = campaign.get("categories") or []
    if len(categories) < 2:
        return []
    feature_keys: set[str] = set()
    for c in categories:
        for k, v in (c.get("features") or {}).items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                feature_keys.add(str(k))
    if not feature_keys:
        return []

    winners = {cid: info["vec_id"] for cid, info in per_category_matrix.items() if info.get("vec_id")}
    distinct_arms = sorted(set(winners.values()))
    if len(distinct_arms) < 2:
        return []

    crossovers: list[dict[str, Any]] = []
    for arm_a, arm_b in itertools.combinations(distinct_arms, 2):
        for fk in sorted(feature_keys):
            pts: list[tuple[float, str]] = []
            for c in categories:
                cid = c["id"]
                arm = winners.get(cid)
                if arm not in (arm_a, arm_b):
                    continue
                feats = c.get("features") or {}
                if fk in feats and isinstance(feats[fk], (int, float)) and not isinstance(feats[fk], bool):
                    pts.append((float(feats[fk]), arm))
            n_a = sum(1 for _, a in pts if a == arm_a)
            n_b = sum(1 for _, a in pts if a == arm_b)
            if n_a < 2 or n_b < 2:
                continue
            pts.sort(key=lambda x: x[0])
            xs = sorted({p[0] for p in pts})
            if len(xs) < 2:
                continue
            mids = [(xs[i] + xs[i + 1]) / 2.0 for i in range(len(xs) - 1)]
            best_ba = -1.0
            tied_by_dir: dict[tuple[str, str], list[int]] = {}
            for m_idx, tau in enumerate(mids):
                for low_arm, high_arm in ((arm_a, arm_b), (arm_b, arm_a)):
                    tp = sum(1 for x, a in pts if x <= tau and a == low_arm)
                    fn = sum(1 for x, a in pts if x > tau and a == low_arm)
                    tn = sum(1 for x, a in pts if x > tau and a == high_arm)
                    fp = sum(1 for x, a in pts if x <= tau and a == high_arm)
                    tpr = tp / max(1, tp + fn)
                    tnr = tn / max(1, tn + fp)
                    ba = 0.5 * (tpr + tnr)
                    if ba > best_ba + 1e-12:
                        best_ba = ba
                        tied_by_dir = {(low_arm, high_arm): [m_idx]}
                    elif abs(ba - best_ba) <= 1e-12:
                        tied_by_dir.setdefault((low_arm, high_arm), []).append(m_idx)
            if best_ba >= 0.80 and tied_by_dir:
                best_choice: tuple[int, float, int, int, tuple[str, str], float] | None = None
                for orient_idx, (dkey, idxs) in enumerate(tied_by_dir.items()):
                    runs: list[list[int]] = []
                    for i_m in sorted(idxs):
                        if runs and i_m == runs[-1][-1] + 1:
                            runs[-1].append(i_m)
                        else:
                            runs.append([i_m])
                    widest = max(
                        runs,
                        key=lambda r: (len(r), round(xs[r[len(r) // 2] + 1] - xs[r[len(r) // 2]], 9), -r[0]),
                    )
                    center_idx = widest[len(widest) // 2]
                    center_gap = round(xs[center_idx + 1] - xs[center_idx], 9)
                    center_tau = mids[center_idx]
                    cand_score = (len(widest), center_gap, len(idxs), -orient_idx)
                    if best_choice is None or cand_score > best_choice[:4]:
                        best_choice = (cand_score[0], cand_score[1], cand_score[2], cand_score[3], dkey, center_tau)
                if best_choice is not None:
                    (low_arm, high_arm), best_tau = best_choice[4], best_choice[5]
                    tau_r = round(best_tau, 4)
                    best_dir = f"{fk} <= {tau_r} -> {low_arm}; > {tau_r} -> {high_arm}"
                    crossovers.append({
                        "feature": fk,
                        "arm_a": arm_a,
                        "arm_b": arm_b,
                        "threshold": tau_r,
                        "balanced_accuracy": round(best_ba, 4),
                        "rule": best_dir,
                    })
    return crossovers


def analyze_campaign(
    campaign: dict[str, Any],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run complete OFAT main-effect, cliff, 2-way interaction, Pareto, and per-category analysis."""
    agg = aggregate_ledger(campaign, rows)
    by_vec = agg["by_vec"]
    by_vec_cat = agg["by_vec_cat"]

    b0 = baseline_vector(campaign)
    b0_id = vector_id(b0)
    b0_stats = by_vec.get(b0_id)

    metrics_def = campaign["metrics"]
    objectives = [m for m in metrics_def if m.get("direction") in ("min", "max")]
    total_w = sum(float(m.get("weight", 1.0)) for m in objectives) or 1.0

    all_cat_ids = {str(c["id"]) for c in campaign["categories"]}

    def _has_full_coverage(st: dict[str, Any]) -> bool:
        return all_cat_ids.issubset(set(st.get("categories") or []))

    # Noise floors from B0: compute within-category replicate noise floors FIRST so between-category scale
    # spread (e.g. Small vs Large categories) never inflates global epsilon-Pareto noise floors!
    cat_noise_floors: dict[tuple[str, str], float] = {}
    b0_by_cat: dict[str, dict[str, Any]] = {}
    for c in campaign["categories"]:
        cid = str(c["id"])
        b0_cat = by_vec_cat.get((b0_id, cid))
        if b0_cat:
            b0_by_cat[cid] = {
                "n": b0_cat.get("n", 0),
                "medians": b0_cat["medians"],
                "iqrs": b0_cat["iqrs"],
                "hard_fail": bool(b0_cat.get("hard_fail", False)),
            }
        for m in metrics_def:
            mid = m["id"]
            if b0_cat and mid in b0_cat["medians"]:
                cat_noise_floors[(cid, mid)] = _noise_floor(m, b0_cat["medians"][mid], b0_cat["iqrs"].get(mid, 0.0))

    noise_floors: dict[str, float] = {}
    for m in metrics_def:
        mid = m["id"]
        per_c = [cat_noise_floors[(str(c["id"]), mid)] for c in campaign["categories"] if (str(c["id"]), mid) in cat_noise_floors]
        if per_c:
            noise_floors[mid] = statistics.median(per_c)
        else:
            b0_med = b0_stats["medians"].get(mid, 0.0) if b0_stats else 0.0
            b0_iqr = b0_stats["iqrs"].get(mid, 0.0) if b0_stats else 0.0
            noise_floors[mid] = _noise_floor(m, b0_med, b0_iqr)
        for c in campaign["categories"]:
            cid = str(c["id"])
            cat_noise_floors.setdefault((cid, mid), noise_floors[mid])

    # 1. OFAT Main Effects & Cliffs (paired per-category deltas over common categories; guarded against missing B0)
    ofat_effects: list[dict[str, Any]] = []
    cliffs: list[dict[str, Any]] = []
    factor_scores: dict[str, float] = {}

    if b0_stats is not None:
        b0_cats = set(b0_stats.get("categories") or [])
        for f in campaign["factors"]:
            fid = f["id"]
            base_lvl = str(f.get("baseline", "0"))
            best_abs_s = 0.0
            best_signed_s = -1e18
            level_rows: list[dict[str, Any]] = []
            for lvl in f["levels"].keys():
                if str(lvl) == base_lvl:
                    continue
                v = dict(b0)
                v[fid] = str(lvl)
                vid = vector_id(v)
                st = by_vec.get(vid)
                if not st:
                    continue
                common_cats = sorted(b0_cats & set(st.get("categories") or []))
                if not common_cats:
                    continue
                deltas: dict[str, float] = {}
                snrs: dict[str, float] = {}
                scalar_abs_snr = 0.0
                scalar_signed_snr = 0.0
                is_cliff = False
                cliff_reasons: list[str] = []

                b0_hf_keys = {r.split("=", 1)[0] for r in b0_stats["hard_fail_reasons"]}
                new_hf_reasons = sorted(r for r in st["hard_fail_reasons"] if r.split("=", 1)[0] not in b0_hf_keys)
                if new_hf_reasons:
                    is_cliff = True
                    cliff_reasons.append(f"hard_fail:{','.join(new_hf_reasons[:3])}")

                for m in objectives:
                    mid = m["id"]
                    cat_deltas: list[float] = []
                    cat_snrs: list[float] = []
                    cat_rel_drops: list[float] = []
                    iqr_exploded = False
                    zero_base_drop = False
                    for cid in common_cats:
                        vc = by_vec_cat.get((vid, cid))
                        b0c = by_vec_cat.get((b0_id, cid))
                        if not vc or not b0c or mid not in vc["oriented"] or mid not in b0c["oriented"]:
                            continue
                        cd = vc["oriented"][mid] - b0c["oriented"][mid]
                        nf_c = cat_noise_floors[(cid, mid)]
                        cat_deltas.append(cd)
                        cat_snrs.append(cd / max(nf_c, 1e-9))
                        b0c_med = abs(b0c["medians"].get(mid, 0.0))
                        # Smooth cliff gate: require >=3*nf_c drop before either relative (-25%) or near-zero-base cliff fires
                        if cd < -3.0 * nf_c:
                            if b0c_med >= 3.0 * nf_c:
                                cat_rel_drops.append(cd / b0c_med)
                            else:
                                zero_base_drop = True
                        b0c_iqr = b0c["iqrs"].get(mid, 0.0)
                        iqr_ref = max(b0c_iqr, nf_c)
                        if vc["iqrs"].get(mid, 0.0) > 3.0 * iqr_ref:
                            iqr_exploded = True
                    delta = statistics.median(cat_deltas) if cat_deltas else 0.0
                    snr = statistics.median(cat_snrs) if cat_snrs else 0.0
                    deltas[mid] = round(delta, 6)
                    snrs[mid] = round(snr, 3)
                    w_norm = float(m.get("weight", 1.0)) / total_w
                    scalar_abs_snr += w_norm * abs(snr)
                    scalar_signed_snr += w_norm * snr

                    if iqr_exploded:
                        is_cliff = True
                        cliff_reasons.append(f"iqr_explosion:{mid}")
                    if zero_base_drop:
                        is_cliff = True
                        cliff_reasons.append(f"zero_base_regression:{mid}")
                    if cat_rel_drops:
                        worst_drop = min(cat_rel_drops)
                        if worst_drop < -0.25:
                            is_cliff = True
                            dir_s = str(m.get("direction") or "max")
                            dir_note = "latency_or_cost_increase" if dir_s == "min" else "value_drop"
                            cliff_reasons.append(f"drop_gt_25pct:{mid}({worst_drop:.2%},{dir_note})")

                entry = {
                    "factor": fid,
                    "level": str(lvl),
                    "vec_id": vid,
                    "common_categories": len(common_cats),
                    "full_coverage": _has_full_coverage(st),
                    "medians": st["medians"],
                    "deltas_oriented": deltas,
                    "snrs": snrs,
                    "scalar_snr": round(scalar_abs_snr, 3),
                    "scalar_abs_snr": round(scalar_abs_snr, 3),
                    "scalar_signed_snr": round(scalar_signed_snr, 3),
                    "hard_fail": st["hard_fail"],
                    "is_cliff": is_cliff,
                    "cliff_reasons": cliff_reasons,
                }
                level_rows.append(entry)
                if scalar_abs_snr > best_abs_s:
                    best_abs_s = scalar_abs_snr
                if scalar_signed_snr > best_signed_s:
                    best_signed_s = scalar_signed_snr
                if is_cliff:
                    cliffs.append({
                        "kind": "OFAT_CLIFF",
                        "factor": fid,
                        "level": str(lvl),
                        "vector": v,
                        "reasons": cliff_reasons,
                    })
            factor_scores[fid] = round(best_abs_s, 3)
            has_snr = best_abs_s >= 2.0
            has_cliff_lvl = any(r["is_cliff"] for r in level_rows)
            active_reason = (
                "snr_and_cliff" if (has_snr and has_cliff_lvl)
                else ("snr" if has_snr else ("cliff_only" if has_cliff_lvl else "inactive"))
            )
            ofat_effects.append({
                "factor": fid,
                "name": f.get("name", fid),
                "max_scalar_snr": round(best_abs_s, 3),
                "max_signed_snr": round(best_signed_s if best_signed_s > -1e17 else 0.0, 3),
                "active": has_snr or has_cliff_lvl,
                "active_reason": active_reason,
                "levels": level_rows,
            })
        ofat_effects.sort(key=lambda x: x["max_scalar_snr"], reverse=True)

    # 2. Exact Paired 2-Way Interaction Matrix I(Xi, Xj) = Y(Xi,Xj) - Y(Xi,0) - Y(0,Xj) + Y(0,0)
    # Multi-factor (>2 changed factors) IPOG coverage vectors & Tier-3 composites are evaluated in Pareto/cliffs,
    # not exact 2-way I(Xi,Xj).
    interactions: list[dict[str, Any]] = []
    multi_factor_coverage_vectors = 0
    if b0_stats:
        b0_cats = set(b0_stats.get("categories") or [])
        for vid, st in by_vec.items():
            diff_factors = [(fid, lvl) for fid, lvl in st["vector"].items() if lvl != b0.get(fid)]
            if len(diff_factors) > 2:
                multi_factor_coverage_vectors += 1
                continue
            if len(diff_factors) != 2:
                continue
            (f1, l1), (f2, l2) = sorted(diff_factors)
            v1 = dict(b0)
            v1[f1] = l1
            v2 = dict(b0)
            v2[f2] = l2
            v1_id = vector_id(v1)
            v2_id = vector_id(v2)
            s1 = by_vec.get(v1_id)
            s2 = by_vec.get(v2_id)
            if not s1 or not s2:
                continue
            common_cats = sorted(b0_cats & set(st.get("categories") or []) & set(s1.get("categories") or []) & set(s2.get("categories") or []))
            if not common_cats:
                continue
            i_vals: dict[str, float] = {}
            i_snrs: dict[str, float] = {}
            cls = "ADDITIVE"
            max_abs_z = 0.0
            has_anti_synergy = False
            has_destructive_anti = False
            has_mild_negative = False
            has_super_synergy = False
            has_sub_recovery = False
            for m in objectives:
                mid = m["id"]
                cat_is: list[float] = []
                cat_izs: list[float] = []
                cat_beats_all: list[bool] = []
                cat_degrades_below_parent: list[bool] = []
                for cid in common_cats:
                    c12 = by_vec_cat.get((vid, cid))
                    c10 = by_vec_cat.get((v1_id, cid))
                    c02 = by_vec_cat.get((v2_id, cid))
                    c00 = by_vec_cat.get((b0_id, cid))
                    if not (c12 and c10 and c02 and c00):
                        continue
                    if not all(mid in x["oriented"] for x in (c12, c10, c02, c00)):
                        continue
                    y12 = c12["oriented"][mid]
                    y10 = c10["oriented"][mid]
                    y02 = c02["oriented"][mid]
                    y00 = c00["oriented"][mid]
                    iv = y12 - y10 - y02 + y00
                    nf = cat_noise_floors[(cid, mid)]
                    cat_is.append(iv)
                    cat_izs.append(iv / max(2.0 * nf, 1e-9))
                    cat_beats_all.append(y12 > max(y00, y10, y02) + nf)
                    cat_degrades_below_parent.append(y12 < max(y00, y10, y02) - nf)
                ival = statistics.median(cat_is) if cat_is else 0.0
                iz = statistics.median(cat_izs) if cat_izs else 0.0
                i_vals[mid] = round(ival, 6)
                i_snrs[mid] = round(iz, 3)
                if abs(iz) > max_abs_z:
                    max_abs_z = abs(iz)
                if iz <= -2.0 or (cat_izs and min(cat_izs) <= -2.5):
                    has_anti_synergy = True
                    if any(cat_degrades_below_parent):
                        has_destructive_anti = True
                elif iz <= -1.0 or (cat_izs and min(cat_izs) <= -1.5):
                    has_mild_negative = True
                elif iz >= 2.0:
                    if cat_beats_all and all(cat_beats_all):
                        has_super_synergy = True
                    else:
                        has_sub_recovery = True
            # Fail-safe precedence: destructive anti-synergy -> ANTI_SYNERGY_CLIFF;
            # inherited main-effect hard_fail without destructive interaction -> HARD_FAIL_VETO;
            # non-degrading negative interaction (diminishing returns saturation) -> SUB_ADDITIVE_SATURATION
            if has_destructive_anti:
                cls = "ANTI_SYNERGY_CLIFF"
            elif st["hard_fail"]:
                cls = "HARD_FAIL_VETO"
            elif has_anti_synergy:
                cls = "SUB_ADDITIVE_SATURATION"
            elif has_super_synergy and not has_mild_negative and not s1["hard_fail"] and not s2["hard_fail"]:
                cls = "SUPER_LINEAR_SYNERGY"
            elif has_super_synergy and has_mild_negative:
                cls = "MIXED_TRADE_OFF"
            elif has_sub_recovery or has_super_synergy:
                cls = "SUB_BASELINE_RECOVERY"
            if st["hard_fail"]:
                cliffs.append({
                    "kind": "PAIRWISE_CLIFF",
                    "pair": f"{f1}={l1} x {f2}={l2}",
                    "vector": st["vector"],
                    "reasons": st["hard_fail_reasons"],
                })
            interactions.append({
                "pair": f"{f1}={l1} x {f2}={l2}",
                "factors": [f1, f2],
                "levels": [l1, l2],
                "vec_id": vid,
                "common_categories": len(common_cats),
                "interaction_oriented": i_vals,
                "interaction_snrs": i_snrs,
                "max_abs_snr": round(max_abs_z, 3),
                "classification": cls,
                "hard_fail": st["hard_fail"],
            })
    interactions.sort(key=lambda x: x["max_abs_snr"], reverse=True)

    # 3. Global Pareto Frontier & Optimal Vectors (STRICT full-category-coverage required — never silently fall back to partial coverage!)
    all_vecs = [v for v in by_vec.values() if _has_full_coverage(v)]
    global_coverage_incomplete = len(by_vec) > 0 and len(all_vecs) == 0
    bounds: dict[str, tuple[float, float]] = {}
    for m in objectives:
        mid = m["id"]
        vals = [float(c["oriented"].get(mid, 0.0)) for c in all_vecs if not c["hard_fail"]]
        bounds[mid] = (min(vals), max(vals)) if vals else (0.0, 1.0)

    ofat_cliff_pairs: set[tuple[str, str]] = {
        (str(cl.get("factor")), str(cl.get("level")))
        for cl in cliffs
        if cl.get("kind") == "OFAT_CLIFF" and cl.get("factor") is not None and cl.get("level") is not None
    }

    def _has_ofat_cliff(vec: dict[str, Any]) -> bool:
        return any((str(fid), str(lvl)) in ofat_cliff_pairs for fid, lvl in vec.items() if str(lvl) != str(b0.get(fid)))

    pareto_front = compute_pareto_front(all_vecs, objectives, noise_map=noise_floors)
    hv = compute_hypervolume_approx(pareto_front, objectives, bounds)
    global_opt = _select_knee(pareto_front, objectives, campaign, b0, noise_map=noise_floors)

    # Zero-deploy fallback (only factors marked zero_deploy=True may deviate from baseline;
    # prefer OFAT_CLIFF-free clean vectors first, falling back to cliff-flagged clean vectors only if none are cliff-free)

    zd_allowed = {f["id"] for f in campaign["factors"] if bool(f.get("zero_deploy", True))}
    zd_cands = [
        c for c in all_vecs
        if not c["hard_fail"] and all((val == b0.get(fid) or fid in zd_allowed) for fid, val in c["vector"].items())
    ]
    zd_cliff_free = [c for c in zd_cands if not _has_ofat_cliff(c["vector"])]
    zd_pool = zd_cliff_free if zd_cliff_free else zd_cands
    zd_front = compute_pareto_front(zd_pool, objectives, noise_map=noise_floors)
    zd_opt = _select_knee(zd_front, objectives, campaign, b0, noise_map=noise_floors)
    zd_uses_cliff = bool(zd_opt and _has_ofat_cliff(zd_opt["vector"]))

    # 4. Per-Category Optimal Recipe Matrix (with global hard_fail veto & category-specific noise floor shrinkage guard)
    per_cat: dict[str, dict[str, Any]] = {}
    for cat in campaign["categories"]:
        cid = str(cat["id"])
        cat_cands: list[dict[str, Any]] = []
        for vid, st in by_vec.items():
            if st.get("hard_fail"):
                continue
            cst = by_vec_cat.get((vid, cid))
            if not cst:
                continue
            cat_cands.append({
                "vec_id": vid,
                "vector": st["vector"],
                "medians": cst["medians"],
                "iqrs": cst["iqrs"],
                "oriented": cst["oriented"],
                "hard_fail": bool(cst["hard_fail"]),
            })
        cat_nm = {m["id"]: cat_noise_floors[(cid, m["id"])] for m in objectives}
        c_front = compute_pareto_front(cat_cands, objectives, noise_map=cat_nm)
        c_opt = _select_knee(c_front, objectives, campaign, b0, noise_map=cat_nm)
        unshrunk_vid: str | None = None
        unshrunk_meds: dict[str, float] | None = None
        if c_opt and global_opt and c_opt["vec_id"] != global_opt["vec_id"]:
            g_cat = by_vec_cat.get((global_opt["vec_id"], cid))
            g_has_cliff = _has_ofat_cliff(global_opt["vector"])
            c_has_cliff = _has_ofat_cliff(c_opt["vector"])
            if g_cat and not g_cat.get("hard_fail") and not (g_has_cliff and not c_has_cliff):
                # Shrinkage guard: NEVER shrink when c_opt Pareto-dominates global_opt on this category
                # (all objectives >= global_opt and strictly better by > 1.5*nf on >= 1 objective);
                # otherwise require net positive weighted SNR gain AND no severe regression on any objective.
                net_weighted_snr = 0.0
                severe_regression = False
                all_ge = True
                any_strict_gt = False
                for m in objectives:
                    mid = m["id"]
                    nf_c = max(cat_noise_floors[(cid, mid)], 1e-9)
                    yc = float(c_opt["oriented"].get(mid, 0.0))
                    yg = float(g_cat["oriented"].get(mid, 0.0))
                    diff_snr = (yc - yg) / nf_c
                    net_weighted_snr += (float(m.get("weight", 1.0)) / total_w) * diff_snr
                    if yc < yg - 1e-12:
                        all_ge = False
                    if diff_snr > 1.5:
                        any_strict_gt = True
                    if diff_snr < -1.5:
                        severe_regression = True
                pareto_dominates_global = all_ge and any_strict_gt
                if (not pareto_dominates_global) and (severe_regression or net_weighted_snr <= 1.5):
                    unshrunk_vid = c_opt["vec_id"]
                    unshrunk_meds = c_opt["medians"]
                    c_opt = {
                        "vec_id": global_opt["vec_id"],
                        "vector": global_opt["vector"],
                        "medians": g_cat["medians"],
                        "iqrs": g_cat["iqrs"],
                        "oriented": g_cat["oriented"],
                        "shrunk_to_global": True,
                    }
        if c_opt:
            cat_entry: dict[str, Any] = {
                "category_name": cat.get("name", cid),
                "risk_class": cat.get("risk_class", "reversible_local"),
                "vec_id": c_opt["vec_id"],
                "vector": c_opt["vector"],
                "medians": c_opt["medians"],
                "iqrs": c_opt.get("iqrs") or {},
                "uses_ofat_cliff_level": _has_ofat_cliff(c_opt["vector"]),
                "shrunk_to_global": bool(c_opt.get("shrunk_to_global", False)),
            }
            if unshrunk_vid is not None and unshrunk_meds is not None:
                cat_entry["unshrunk_vec_id"] = unshrunk_vid
                cat_entry["unshrunk_medians"] = unshrunk_meds
            per_cat[cid] = cat_entry

    crossovers = _fit_crossover_thresholds(campaign, per_cat)

    return {
        "schema": "xyz.optimal_matrix.v1",
        "generated_utc": utc_now_iso(),
        "campaign_id": campaign["campaign_id"],
        "target_system": campaign["target_system"],
        "ledger_rows": len(rows),
        "quarantined_rows_count": agg["quarantined_rows_count"],
        "evaluated_vectors": len(by_vec),
        "evaluated_vec_ids": sorted(by_vec.keys()),
        "baseline_missing": b0_stats is None,
        "global_coverage_incomplete": global_coverage_incomplete,
        "iqr_checks_available": any(v.get("n", 0) >= 2 for v in by_vec_cat.values()),
        "provenance_counts": agg["provenance_counts"],
        "error_rows_by_vec_id": agg["error_rows_by_vec_id"],
        "baseline_b0": b0_stats,
        "baseline_b0_by_category": b0_by_cat,
        "ofat_active_rule": "max_scalar_snr >= 2.0 or any_ofat_cliff",
        "noise_floors": {k: round(v, 6) for k, v in noise_floors.items()},
        "ofat_ranking": ofat_effects,
        "interactions": interactions,
        "multi_factor_coverage_vectors": multi_factor_coverage_vectors,
        "cliffs": cliffs,
        "pareto_frontier_count": len(pareto_front),
        "pareto_hypervolume": hv,
        "pareto_frontier": [
            {"vec_id": c["vec_id"], "vector": c["vector"], "medians": c["medians"], "oriented": c["oriented"]}
            for c in pareto_front
        ],
        "global_optimal_vector": (
            {
                "vec_id": global_opt["vec_id"],
                "vector": global_opt["vector"],
                "medians": global_opt["medians"],
                "uses_ofat_cliff_level": _has_ofat_cliff(global_opt["vector"]),
            }
            if global_opt
            else None
        ),
        "zero_deploy_fallback": (
            {
                "vec_id": zd_opt["vec_id"],
                "vector": zd_opt["vector"],
                "medians": zd_opt["medians"],
                "uses_ofat_cliff_level": zd_uses_cliff,
            }
            if zd_opt
            else None
        ),
        "per_category_matrix": per_cat,
        "routing_crossover_thresholds": crossovers,
        "anomalies": agg["anomalies"],
    }


def render_markdown_report(analysis: dict[str, Any], *, execution_plane: str = "") -> str:
    """Generate grounded human-readable Markdown report (honest provenance + B0 medians + anomaly preservation)."""
    eff_plane = str(execution_plane or analysis.get("execution_plane") or "local_sandbox_live")
    lines: list[str] = [
        f"# XYZ Matrix Optimal Interaction Report — `{analysis['campaign_id']}`",
        "",
        f"- **Generated UTC:** `{analysis['generated_utc']}`",
        f"- **Target System:** `{analysis['target_system']}` | **Execution Plane:** `{eff_plane}`",
        f"- **Ledger Rows:** `{analysis['ledger_rows']}` | **Evaluated Vectors:** `{analysis['evaluated_vectors']}` | **Pareto Frontier:** `{analysis['pareto_frontier_count']}` (Global-Bounds HV=`{analysis['pareto_hypervolume']}`; note: per-wave `hv_history` uses Tier-1 nadir-anchored shared bounds)",
        f"- **Provenance Breakdown:** `{analysis['provenance_counts']}`",
    ]
    err_map = analysis.get("error_rows_by_vec_id") or {}
    if err_map:
        lines.append(f"- **Excluded Error Rows by Vector:** `{err_map}` (excluded from aggregation & Pareto)")
    b0_st = analysis.get("baseline_b0")
    if isinstance(b0_st, dict):
        hf_r = b0_st.get("hard_fail_reasons") or []
        lines.append(
            f"- **Baseline B0 (`{b0_st.get('vec_id')}`):** n_rows=`{b0_st.get('n_rows')}`, stages=`{b0_st.get('stages')}`, "
            f"pooled medians=`{b0_st.get('medians')}`, IQRs=`{b0_st.get('iqrs')}`, hard_fail=`{b0_st.get('hard_fail')}`"
            + (f", reasons=`{hf_r}`" if hf_r else "")
        )
    lines.extend([
        "",
        "## 1. Global Optimal Vector & Zero-Deploy Fallback",
        "- *Note: Global medians are pooled across all evaluated categories/replicates; see Section 4 for per-category medians.*",
    ])
    gopt = analysis.get("global_optimal_vector")
    if gopt:
        lines.append(f"- **Global Optimal (`{gopt['vec_id']}`):** `{gopt['vector']}`")
        lines.append(f"  - Pooled Medians: `{gopt['medians']}`")
    elif analysis.get("global_coverage_incomplete"):
        lines.append("- **Global Optimal:** None (incomplete category coverage — no evaluated vector covered all categories)")
    else:
        lines.append("- **Global Optimal:** None (all evaluated vectors hit hard_fail or empty ledger)")
    zd = analysis.get("zero_deploy_fallback")
    if zd:
        cliff_tag = " *(WARNING: contains OFAT_CLIFF level; no cliff-free clean candidate existed)*" if zd.get("uses_ofat_cliff_level") else " *(OFAT_CLIFF-free)*"
        lines.append(f"- **Zero-Deploy Fallback (`{zd['vec_id']}`):** `{zd['vector']}`{cliff_tag}")
        lines.append(f"  - Pooled Medians: `{zd['medians']}`")

    lines.extend(["", "## 2. OFAT Main-Effect Ranking", "| Rank | Factor | Max Scalar SNR | Active | Best Safe Level / Notes |", "|---:|---|---:|---|---|"])
    for idx, row in enumerate(analysis.get("ofat_ranking") or [], start=1):
        lvls = row.get("levels") or []
        safe_lvls = [x for x in lvls if not x.get("is_cliff")]
        if safe_lvls:
            best = max(safe_lvls, key=lambda x: x.get("scalar_signed_snr", x.get("scalar_snr", 0.0)))
            cliff_lvls = [str(x["level"]) for x in lvls if x.get("is_cliff")]
            veto_s = f", vetoed_cliffs={cliff_lvls}" if cliff_lvls else ""
            note = f"`{best['level']}` (signed_SNR={best.get('scalar_signed_snr', best['scalar_snr'])}, cliff=False{veto_s})"
        elif lvls:
            vetoed = [str(x["level"]) for x in lvls]
            note = f"`baseline` (ALL variants vetoed as cliff: {vetoed})"
        else:
            note = "no variants run"
        lines.append(f"| {idx} | `{row['factor']}` ({row.get('name', '')}) | `{row['max_scalar_snr']}` | `{row['active']}` | {note} |")

    lines.extend([
        "",
        "## 3. Pairwise Interactions (`I(Xi, Xj)`) & Cliffs",
        "- *Note: `I(Xi, Xj)` is computed as the median of stratified per-category paired deltas across `common_categories` (not from pooled medians). `SUB_ADDITIVE_SATURATION` on bounded `[0, 1]` metrics reflects upper-bound ceiling clamping, not regression.*",
    ])
    inters = analysis.get("interactions") or []
    if inters:
        lines.extend(["| Pair | Classification | Max |SNR| | Hard Fail | Interaction `I(Xi,Xj)` |", "|---|---|---:|---|---|"])
        for it in inters[:20]:
            lines.append(f"| `{it['pair']}` | `{it['classification']}` | `{it['max_abs_snr']}` | `{it['hard_fail']}` | `{it['interaction_oriented']}` |")
    else:
        lines.append("- No 2-way interaction pairs evaluated yet.")
    mf_cnt = int(analysis.get("multi_factor_coverage_vectors") or 0)
    if mf_cnt > 0:
        lines.append(
            f"- Note: `{mf_cnt}` multi-factor (>2 factors changed, e.g. IPOG rank-6+ coverage / Tier-3 composites) "
            "vectors are included in Pareto & cliff evaluation and excluded from exact 2-factor `I(Xi, Xj)`."
        )

    if analysis.get("cliffs"):
        lines.extend(["", "### Detected Operational Cliffs"])
        for cl in analysis["cliffs"]:
            target_lbl = f"{cl['factor']}={cl['level']}" if (cl.get("factor") and cl.get("level") is not None) else str(cl.get("factor") or cl.get("pair") or "")
            lines.append(f"- `{cl.get('kind')}` `{target_lbl}`: `{cl.get('reasons')}`")

    lines.extend([
        "",
        "## 4. Per-Category Optimal Matrix",
        "- *Note: `Shrunk to Global = True` occurs only when the unshrunk category winner's gain over Global Optimal falls within the declared noise floor (`<= 1.5x` weighted SNR, Occam shrinkage).*",
        "| Category | Risk Class | Winner Vector | Shrunk to Global | Medians |",
        "|---|---|---|---|---|",
    ])
    for cid, cinfo in (analysis.get("per_category_matrix") or {}).items():
        lines.append(
            f"| `{cid}` ({cinfo.get('category_name', '')}) | `{cinfo.get('risk_class')}` | `{cinfo.get('vector')}` | `{cinfo.get('shrunk_to_global')}` | `{cinfo.get('medians')}` |"
        )

    if analysis.get("routing_crossover_thresholds"):
        lines.extend(["", "## 5. Routing Crossover Thresholds"])
        for cr in analysis["routing_crossover_thresholds"]:
            lines.append(f"- `{cr['rule']}` (balanced accuracy=`{cr['balanced_accuracy']}`)")

    if analysis.get("anomalies"):
        lines.extend(["", "## 6. Preserved Minority Anomalies (Zero-Loss Audit)"])
        for an in analysis["anomalies"]:
            lines.append(f"- seq=`{an.get('seq')}` stage=`{an.get('stage')}` cat=`{an.get('category_id')}`: `{an.get('anomalies')}`")

    lines.append("")
    return "\n".join(lines)
