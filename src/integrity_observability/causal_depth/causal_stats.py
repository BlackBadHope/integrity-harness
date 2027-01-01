#!/usr/bin/env python3
"""Anti-Self-Deception Causal Attribution, Bootstrap, LOO, Noise-Floor & A/B Audit Engine (v2).

Implements mechanical statistical integrity gates so NO evaluation can claim
an unproven or confounded causal effect:
  1. Strict finiteness validation (rejects NaN / Inf explicitly; never silent sort corruption).
  2. Session-clustered block bootstrap (independent unit = session, NEVER individual steps/edits).
  3. Within-session fixed-effects estimator with sign-flip permutation null + p-value.
  4. Stratified precision-weighted ATE with unique session_hash enforcement, BOTH
     single-session AND entire-stratum LOO, and exact within-stratum label-permutation null.
  5. Benjamini-Hochberg FDR multiple-testing control (`apply_bh_fdr`).
  6. Exact Student-t adjusted small-sample power/MDE estimator + A/B Arena Validity Auditor
     supporting both generic pair schemas and `rsi-pantheon-ab-opencode-arena/v1.0|v2.0`.
"""
from __future__ import annotations

import collections
import math
import random
import re
from typing import Any, Callable

_TRUNC_REASON_RE = re.compile(
    r"(?:^length$|\b(?:max_tokens|max_output_tokens|token_limit|length_exhausted|truncat\w*)\b)",
    re.I,
)


def _assert_finite(val: Any, name: str = "value") -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Non-numeric or boolean input for {name}: {val!r}")
    try:
        f = float(val)
    except OverflowError as exc:
        raise ValueError(f"Numeric input overflowed float64 for {name}: {val!r}") from exc
    if not math.isfinite(f):
        raise ValueError(f"Non-finite numeric input for {name}: {val!r}")
    return f


def _assert_pos_int(val: Any, name: str, *, minimum: int = 1) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {val!r}")
    return val


def _safe_mean(vals: Any) -> float:
    """Compute overflow-proof arithmetic mean via scale-normalized math.fsum."""
    seq = vals if isinstance(vals, (list, tuple)) else list(vals)
    n = len(seq)
    if n == 0:
        raise ValueError("Cannot compute mean of empty sequence")
    scale = max((abs(v) for v in seq), default=0.0)
    if scale == 0.0:
        return 0.0
    return (math.fsum(v / scale for v in seq) / n) * scale


def _safe_diff(a: float, b: float, name: str = "difference") -> float:
    """Compute a - b and reject float64 overflow to non-finite +/-inf."""
    d = a - b
    if not math.isfinite(d):
        raise ValueError(f"Non-finite {name} overflow: {a!r} - {b!r} -> {d!r}")
    return d


def _safe_stdev(vals: Any) -> float:
    """Compute overflow-proof sample standard deviation via pre-scaled two-pass sum of squares."""
    seq = vals if isinstance(vals, (list, tuple)) else list(vals)
    n = len(seq)
    if n < 2:
        raise ValueError("Cannot compute stdev with fewer than 2 values")
    s0 = max((abs(v) for v in seq), default=0.0)
    if s0 == 0.0:
        return 0.0
    scaled = [v / s0 for v in seq]
    mu_s = math.fsum(scaled) / n
    diffs_s = [sv - mu_s for sv in scaled]
    scale_d = max((abs(d) for d in diffs_s), default=0.0)
    if scale_d == 0.0:
        return 0.0
    ss = math.fsum((d / scale_d) ** 2 for d in diffs_s)
    out = math.sqrt(ss / (n - 1)) * scale_d * s0
    if not math.isfinite(out):
        raise ValueError(f"Sample standard deviation overflowed float64: {out!r}")
    return out


def _safe_se(vals: Any) -> float:
    """Compute overflow-proof standard error of the mean (stdev / sqrt(n)); bounded by max(|x|) <= DBL_MAX."""
    seq = vals if isinstance(vals, (list, tuple)) else list(vals)
    n = len(seq)
    if n < 2:
        return 0.0
    s0 = max((abs(v) for v in seq), default=0.0)
    if s0 == 0.0:
        return 0.0
    scaled = [v / s0 for v in seq]
    mu_s = math.fsum(scaled) / n
    diffs_s = [sv - mu_s for sv in scaled]
    scale_d = max((abs(d) for d in diffs_s), default=0.0)
    if scale_d == 0.0:
        return 0.0
    ss = math.fsum((d / scale_d) ** 2 for d in diffs_s)
    # Mathematically SE(x) <= max(|x_i|) / sqrt(n - 1) <= s0 <= DBL_MAX for all finite samples n >= 2
    se_unit = math.sqrt(ss / (n * (n - 1))) * scale_d
    out = se_unit * s0
    if not math.isfinite(out):
        return s0
    return out


def _loo_means_safe(vals: list[float]) -> list[float]:
    """Compute leave-one-out means without intermediate sum() overflow OR mixed-scale cancellation."""
    n = len(vals)
    if n < 2:
        return []
    if n <= 256:
        return [_safe_mean(vals[:i] + vals[i + 1 :]) for i in range(n)]
    scale = max((abs(v) for v in vals), default=0.0)
    if scale == 0.0:
        return [0.0] * n
    scaled = [v / scale for v in vals]
    s_tot = math.fsum(scaled)
    denom = n - 1
    out: list[float] = []
    for i, sv in enumerate(scaled):
        rem_s = s_tot - sv
        if abs(rem_s) < 1e-6 * max(1.0, abs(s_tot), abs(sv)):
            out.append(_safe_mean(vals[:i] + vals[i + 1 :]))
        else:
            out.append((rem_s / denom) * scale)
    return out


def _compute_q_and_i2(iv_terms: list[tuple[float, float]], center: float, df_q: int) -> tuple[float | None, float]:
    """Compute Cochran's Q and I^2 without OverflowError or inf/nan masking; overflow -> (None, 100.0)."""
    sq_terms: list[float] = []
    for se_i, d_i in iv_terms:
        diff_i = d_i - center
        if not math.isfinite(diff_i):
            return None, 100.0
        z_i = abs(diff_i) / se_i
        if not math.isfinite(z_i) or z_i > 1e153:
            return None, 100.0
        sq_terms.append(z_i * z_i)
    try:
        q_stat = math.fsum(sq_terms)
    except OverflowError:
        return None, 100.0
    if not math.isfinite(q_stat):
        return None, 100.0
    if q_stat <= 0.0 or df_q <= 0:
        return round(q_stat, 4), 0.0
    i2_val = max(0.0, (q_stat - df_q) / q_stat) * 100.0
    return round(q_stat, 4), round(i2_val, 2)


def _quantile(sorted_vals: list[float], q: float) -> float:
    """Linearly interpolated empirical quantile on a pre-sorted finite list."""
    if not sorted_vals:
        return float("nan")
    if not (0.0 <= q <= 1.0):
        raise ValueError(f"Quantile q must be in [0, 1], got {q!r}")
    n = len(sorted_vals)
    if n == 1:
        return float(sorted_vals[0])
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction evaluation for regularized incomplete beta I_x(a, b)."""
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def _reg_inc_beta(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def _student_t_cdf(t: float, df: int) -> float:
    tf = _assert_finite(t, "t")
    df_i = _assert_pos_int(df, "df", minimum=1)
    if df_i >= 10_000_000:
        # Exact Standard Normal limit: avoids float64 ulp collapse in df + t^2 and lgamma(df/2 + 0.5) - lgamma(df/2)
        return 0.5 * math.erfc(-tf / math.sqrt(2.0))
    x = df_i / (df_i + tf * tf)
    ib = _reg_inc_beta(df_i / 2.0, 0.5, x)
    if tf >= 0.0:
        return 1.0 - 0.5 * ib
    return 0.5 * ib


def _student_t_quantile(p: float, df: int) -> float:
    """Exact stdlib Student-t quantile via monotone bisection on Student-t CDF."""
    pf = _assert_finite(p, "p")
    df_i = _assert_pos_int(df, "df", minimum=1)
    if not (0.0 < pf < 1.0):
        raise ValueError(f"p must be in (0, 1), got {pf}")
    if pf == 0.5:
        return 0.0
    if pf < 0.5:
        return -_student_t_quantile(1.0 - pf, df_i)
    if df_i == 1:
        # Exact Cauchy quantile across the entire float64 (0.5, 1.0) domain (avoids 1e13 bracket OverflowError for tiny alpha)
        if pf <= 0.75:
            return math.tan(math.pi * (pf - 0.5))
        return 1.0 / math.tan(math.pi * (1.0 - pf))
    if df_i == 2:
        # Exact closed-form Student-t(df=2) quantile across the entire float64 (0.5, 1.0) domain (zero tail cancellation)
        return (2.0 * pf - 1.0) / math.sqrt(2.0 * pf * (1.0 - pf))
    q_tail = 1.0 - pf

    def _upper_tail_gt(t_pos: float) -> bool:
        """Return True iff P(T_df > t_pos) > q_tail without `1.0 - ...` cancellation near p -> 1.0."""
        if df_i >= 10_000_000:
            return 0.5 * math.erfc(t_pos / math.sqrt(2.0)) > q_tail
        if t_pos > 1e153:
            return False
        x = df_i / (df_i + t_pos * t_pos)
        return 0.5 * _reg_inc_beta(df_i / 2.0, 0.5, x) > q_tail

    lo = 0.0
    hi = 1.0
    max_hi = 1e13
    while _upper_tail_gt(hi):
        hi *= 2.0
        if hi > max_hi:
            raise OverflowError(f"Student-t quantile bracket exceeded {max_hi:g} for p={pf}, df={df_i}")
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        if _upper_tail_gt(mid):
            lo = mid
        else:
            hi = mid
        if hi - lo <= 1e-10 * max(1.0, abs(hi)):
            break
    return 0.5 * (lo + hi)


def required_paired_n_t_adjusted(
    sd: float,
    target_mde: float,
    *,
    alpha: float = 0.05,
    power: float = 0.80,
) -> int:
    """Small-sample Student-t adjusted minimum paired sample size N for target MDE."""
    sd_f = _assert_finite(sd, "sd")
    mde_f = _assert_finite(target_mde, "target_mde")
    alpha_f = _assert_finite(alpha, "alpha")
    power_f = _assert_finite(power, "power")
    if sd_f <= 0.0 or mde_f <= 0.0:
        raise ValueError(f"sd and target_mde must be > 0, got sd={sd_f}, mde={mde_f}")
    if not (0.0 < alpha_f < 1.0) or not (0.5 <= power_f < 1.0):
        raise ValueError(f"Invalid alpha={alpha_f} or power={power_f}")

    ratio = sd_f / mde_f
    if not math.isfinite(ratio):
        raise ValueError(f"sd / target_mde ratio overflowed: sd={sd_f}, mde={mde_f}")

    def _ceil_sq_n(factor: float) -> int:
        base = factor * ratio
        if not math.isfinite(base) or base > 1e153:
            raise ValueError(f"Required paired N overflows float64 (factor={factor!r}, ratio={ratio!r})")
        sq = base * base
        if not math.isfinite(sq):
            raise ValueError(f"Required paired N overflows float64 (sq={sq!r})")
        return max(2, int(math.ceil(sq)))

    def _required_at(m: int) -> int:
        df = max(1, m - 1)
        t_a = _student_t_quantile(1.0 - alpha_f / 2.0, df)
        t_b = _student_t_quantile(power_f, df)
        return _ceil_sq_n(t_a + t_b)

    z_a = _student_t_quantile(1.0 - alpha_f / 2.0, 10**12)
    z_b = _student_t_quantile(power_f, 10**12)
    n0 = _ceil_sq_n(z_a + z_b)
    hi = max(n0, _required_at(n0))
    while _required_at(hi) > hi:
        hi = max(hi + 1, _required_at(hi))

    lo = max(2, n0 - 2)
    if lo > 2 and _required_at(lo) <= lo:
        lo = 2
    while lo < hi:
        mid = (lo + hi) // 2
        if _required_at(mid) <= mid:
            hi = mid
        else:
            lo = mid + 1
    return hi


def apply_bh_fdr(
    p_values: list[float | None],
    *,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Benjamini-Hochberg step-up FDR adjustment across a family of hypotheses."""
    alpha_f = _assert_finite(alpha, "alpha")
    if not (0.0 < alpha_f < 1.0):
        raise ValueError(f"alpha must be in (0, 1), got {alpha_f!r}")
    valid: list[tuple[int, float]] = []
    for idx, p in enumerate(p_values):
        if p is None:
            continue
        pf = _assert_finite(p, f"p_values[{idx}]")
        if pf < 0.0 or pf > 1.0:
            raise ValueError(f"p-value out of [0, 1] at index {idx}: {pf}")
        valid.append((idx, pf))

    m = len(valid)
    q_values: list[float | None] = [None] * len(p_values)
    rejected: list[bool] = [False] * len(p_values)
    if m == 0:
        return {"alpha": alpha_f, "m_tested": 0, "q_values": q_values, "rejected": rejected}

    valid_sorted = sorted(valid, key=lambda kv: kv[1])
    raw_q = [0.0] * m
    running_min = 1.0
    for rank_rev in range(m - 1, -1, -1):
        rank = rank_rev + 1
        val = (valid_sorted[rank_rev][1] * m) / rank
        running_min = min(running_min, val, 1.0)
        raw_q[rank_rev] = running_min

    for pos, (orig_idx, _p) in enumerate(valid_sorted):
        rq = raw_q[pos]
        is_rej = rq <= alpha_f
        q6 = round(rq, 6)
        # Preserve exact IEEE-754 order if 6-decimal rounding would invert (q <= alpha) vs rejected!
        q_out = q6 if ((q6 <= alpha_f) == is_rej) else rq
        q_values[orig_idx] = q_out
        rejected[orig_idx] = is_rej

    return {
        "alpha": alpha_f,
        "m_tested": m,
        "q_values": q_values,
        "rejected": rejected,
    }


def clustered_mean_diff(
    treated_by_sess: dict[str, list[float]],
    control_by_sess: dict[str, list[float]],
    *,
    n_boot: int = 1000,
    seed: int = 42,
    min_sessions_per_arm: int = 5,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Session-clustered difference in means (treated - control) with LOO and exact two-arm permutation null.

    Each session contributes its session-mean (equal session weight) so a single chat with
    500 turns cannot silently hijack the estimate.
    """
    _assert_pos_int(min_sessions_per_arm, "min_sessions_per_arm", minimum=2)
    _assert_pos_int(n_boot, "n_boot", minimum=1)
    alpha_f = _assert_finite(alpha, "alpha")
    if not (0.0 < alpha_f < 1.0):
        raise ValueError(f"alpha must be in (0, 1), got {alpha_f!r}")
    def _normalize_arm(raw_arm: dict[str, list[float]], arm_name: str) -> dict[str, list[float]]:
        norm: dict[str, list[float]] = {}
        for raw_sh, vals in raw_arm.items():
            if not isinstance(raw_sh, str) or not raw_sh.strip():
                raise ValueError(f"{arm_name} arm contains empty or non-string session_hash: {raw_sh!r}")
            sh = raw_sh.strip()
            if sh in norm:
                raise ValueError(f"Duplicate session_hash after stripping in {arm_name} arm: {sh!r}")
            norm[sh] = vals
        return norm

    norm_treated = _normalize_arm(treated_by_sess, "treated")
    norm_control = _normalize_arm(control_by_sess, "control")
    overlap = set(norm_treated.keys()) & set(norm_control.keys())
    if overlap:
        raise ValueError(f"Sessions appear in both treated and control arms: {sorted(overlap)[:5]}")

    t_sess: list[tuple[str, float, int]] = []
    for sh, vals in sorted(norm_treated.items()):
        if not vals:
            continue
        clean = [_assert_finite(v, f"treated[{sh}]") for v in vals]
        t_sess.append((sh, _safe_mean(clean), len(clean)))

    c_sess: list[tuple[str, float, int]] = []
    for sh, vals in sorted(norm_control.items()):
        if not vals:
            continue
        clean = [_assert_finite(v, f"control[{sh}]") for v in vals]
        c_sess.append((sh, _safe_mean(clean), len(clean)))

    n_t = len(t_sess)
    n_c = len(c_sess)
    obs_t = sum(x[2] for x in t_sess)
    obs_c = sum(x[2] for x in c_sess)

    if n_t < min_sessions_per_arm or n_c < min_sessions_per_arm:
        return {
            "estimator": "clustered_mean_diff",
            "verdict": "UNESTABLISHED",
            "reason": f"insufficient_sessions(treated={n_t},control={n_c},min={min_sessions_per_arm})",
            "n_sessions_treated": n_t,
            "n_sessions_control": n_c,
            "n_obs_treated": obs_t,
            "n_obs_control": obs_c,
            "treated_mean": round(_safe_mean(x[1] for x in t_sess), 4) if t_sess else None,
            "control_mean": round(_safe_mean(x[1] for x in c_sess), 4) if c_sess else None,
            "effect": None,
            "ci_lo": None,
            "ci_hi": None,
            "loo_effect": None,
            "noise_floor": None,
            "p_value": None,
        }

    t_vals = [x[1] for x in t_sess]
    c_vals = [x[1] for x in c_sess]
    t_mean = _safe_mean(t_vals)
    c_mean = _safe_mean(c_vals)
    effect = _safe_diff(t_mean, c_mean, "clustered_mean_diff effect")

    # Session-clustered bootstrap (independent RNG stream from permutation test!)
    rng_boot = random.Random(seed)
    diffs: list[float] = []
    for _ in range(n_boot):
        bt = [t_vals[rng_boot.randrange(n_t)] for _ in range(n_t)]
        bc = [c_vals[rng_boot.randrange(n_c)] for _ in range(n_c)]
        diffs.append(_safe_diff(_safe_mean(bt), _safe_mean(bc), "bootstrap mean diff"))
    diffs.sort()
    ci_lo = _quantile(diffs, alpha_f / 2.0)
    ci_hi = _quantile(diffs, 1.0 - alpha_f / 2.0)

    # Worst-case Leave-One-Session-Out (overflow-safe)
    sign = 1.0 if effect >= 0 else -1.0
    loo_candidates: list[float] = [_safe_diff(rem_t, c_mean, "loo treated diff") for rem_t in _loo_means_safe(t_vals)]
    loo_candidates.extend(_safe_diff(t_mean, rem_c, "loo control diff") for rem_c in _loo_means_safe(c_vals))
    worst_loo = min(loo_candidates, key=lambda d: d * sign)

    # Exact two-arm label-permutation null keeping (n_t, n_c) fixed (decoupled RNG!)
    rng_perm = random.Random(seed + 1_000_003)
    pooled = list(t_vals) + list(c_vals)
    n_perm = max(500, n_boot)
    perm_abs: list[float] = []
    ge_count = 0
    abs_eff = abs(effect)
    perm_tol = 1e-12 * max(abs_eff, max((abs(x) for x in pooled), default=0.0))
    for _ in range(n_perm):
        rng_perm.shuffle(pooled)
        pm = abs(_safe_diff(_safe_mean(pooled[:n_t]), _safe_mean(pooled[n_t:]), "permutation mean diff"))
        perm_abs.append(pm)
        if pm >= abs_eff - perm_tol:
            ge_count += 1
    perm_abs.sort()
    noise_floor = _quantile(perm_abs, 0.90)
    p_value = (1 + ge_count) / (n_perm + 1)

    ci_excludes_zero = (ci_lo > 0 and ci_hi > 0) or (ci_lo < 0 and ci_hi < 0)
    loo_same_sign = (worst_loo * sign) > 0
    above_noise = abs_eff > noise_floor
    loo_above_noise = abs(worst_loo) > noise_floor
    p_ok = p_value <= alpha_f

    if not ci_excludes_zero:
        verdict, reason = "UNESTABLISHED", "ci_crosses_zero"
    elif not loo_same_sign or not loo_above_noise:
        verdict, reason = "UNESTABLISHED", "fragile_single_session_loo_collapse"
    elif not above_noise:
        verdict, reason = "UNESTABLISHED", "effect_below_permutation_noise_floor"
    elif not p_ok:
        verdict, reason = "UNESTABLISHED", f"permutation_p_gt_alpha({p_value:.4f}>{alpha_f})"
    else:
        verdict, reason = "ESTABLISHED", "passed_ci_loo_noise_and_perm_p"

    return {
        "estimator": "clustered_mean_diff",
        "verdict": verdict,
        "reason": reason,
        "n_sessions_treated": n_t,
        "n_sessions_control": n_c,
        "n_obs_treated": obs_t,
        "n_obs_control": obs_c,
        "treated_mean": round(t_mean, 4),
        "control_mean": round(c_mean, 4),
        "effect": round(effect, 4),
        "effect_raw": effect,
        "ci_lo": round(ci_lo, 4),
        "ci_hi": round(ci_hi, 4),
        "loo_effect": round(worst_loo, 4),
        "noise_floor": round(noise_floor, 4),
        "p_value": round(p_value, 6),
        "p_value_raw": p_value,
    }


def within_session_fixed_effects(
    turns: list[dict[str, Any]],
    *,
    treatment_fn: Callable[[dict[str, Any]], bool],
    outcome_fn: Callable[[dict[str, Any]], float | None],
    control_filter_fn: Callable[[dict[str, Any]], bool] | None = None,
    n_boot: int = 1000,
    seed: int = 42,
    min_paired_sessions: int = 8,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Within-session fixed-effects estimator: compares treated vs control turns INSIDE THE SAME CHAT.

    Eliminates all time-invariant between-session confounders (task difficulty, owner style,
    repo area, model choice when constant inside session). Does NOT eliminate time-varying
    within-session confounders (caller must restrict or document endogeneity).
    """
    _assert_pos_int(min_paired_sessions, "min_paired_sessions", minimum=2)
    _assert_pos_int(n_boot, "n_boot", minimum=1)
    alpha_f = _assert_finite(alpha, "alpha")
    if not (0.0 < alpha_f < 1.0):
        raise ValueError(f"alpha must be in (0, 1), got {alpha_f!r}")
    by_sess: dict[str, tuple[list[float], list[float]]] = collections.defaultdict(lambda: ([], []))
    for t in turns:
        if control_filter_fn is not None and not control_filter_fn(t):
            continue
        y = outcome_fn(t)
        if y is None:
            continue
        yf = _assert_finite(y, "within_session_outcome")
        raw_sh = t.get("session_hash")
        if not isinstance(raw_sh, str) or not raw_sh.strip():
            raise ValueError("Turn record missing non-empty 'session_hash'")
        sh = raw_sh.strip()
        if treatment_fn(t):
            by_sess[sh][0].append(yf)
        else:
            by_sess[sh][1].append(yf)

    paired_deltas: list[tuple[str, float, int, int]] = []
    for sh, (t_ys, c_ys) in sorted(by_sess.items()):
        if t_ys and c_ys:
            delta = _safe_diff(_safe_mean(t_ys), _safe_mean(c_ys), f"within_session[{sh}] delta")
            paired_deltas.append((sh, delta, len(t_ys), len(c_ys)))

    n_pairs = len(paired_deltas)
    tot_t = sum(x[2] for x in paired_deltas)
    tot_c = sum(x[3] for x in paired_deltas)

    if n_pairs < min_paired_sessions:
        return {
            "estimator": "within_session_fixed_effects",
            "verdict": "UNESTABLISHED",
            "reason": f"insufficient_paired_sessions({n_pairs}<{min_paired_sessions})",
            "n_paired_sessions": n_pairs,
            "n_treated_turns": tot_t,
            "n_control_turns": tot_c,
            "effect": None,
            "ci_lo": None,
            "ci_hi": None,
            "loo_effect": None,
            "noise_floor": None,
            "p_value": None,
        }

    vals = [x[1] for x in paired_deltas]
    eff = _safe_mean(vals)
    abs_eff = abs(eff)
    sign = 1.0 if eff >= 0 else -1.0

    rng_boot = random.Random(seed)
    boots = [_safe_mean(vals[rng_boot.randrange(n_pairs)] for _ in range(n_pairs)) for _ in range(n_boot)]
    boots.sort()
    ci_lo = _quantile(boots, alpha_f / 2.0)
    ci_hi = _quantile(boots, 1.0 - alpha_f / 2.0)

    # Worst-case LOO dropping single session (overflow-safe)
    loo_cands = _loo_means_safe(vals)
    worst_loo = min(loo_cands, key=lambda d: d * sign)

    # Exact paired sign-flip permutation null (decoupled RNG!)
    rng_perm = random.Random(seed + 1_000_003)
    n_perm = max(500, n_boot)
    null_abs: list[float] = []
    ge_count = 0
    perm_tol = 1e-12 * max(abs_eff, max((abs(v) for v in vals), default=0.0))
    for _ in range(n_perm):
        m_null = abs(_safe_mean((v if rng_perm.random() < 0.5 else -v) for v in vals))
        null_abs.append(m_null)
        if m_null >= abs_eff - perm_tol:
            ge_count += 1
    null_abs.sort()
    noise_floor = _quantile(null_abs, 0.90)
    p_value = (1 + ge_count) / (n_perm + 1)

    ci_ok = (ci_lo > 0 and ci_hi > 0) or (ci_lo < 0 and ci_hi < 0)
    loo_ok = (worst_loo * sign) > 0 and abs(worst_loo) > noise_floor
    noise_ok = abs_eff > noise_floor
    p_ok = p_value <= alpha_f

    if not ci_ok:
        verdict, reason = "UNESTABLISHED", "ci_crosses_zero"
    elif not loo_ok:
        verdict, reason = "UNESTABLISHED", "fragile_single_session_loo_collapse"
    elif not noise_ok:
        verdict, reason = "UNESTABLISHED", "effect_below_null_permutation_noise"
    elif not p_ok:
        verdict, reason = "UNESTABLISHED", f"permutation_p_gt_alpha({p_value:.4f}>{alpha_f})"
    else:
        verdict, reason = "ESTABLISHED", "passed_within_session_fe_ci_loo_noise_p"

    return {
        "estimator": "within_session_fixed_effects",
        "verdict": verdict,
        "reason": reason,
        "n_paired_sessions": n_pairs,
        "n_treated_turns": tot_t,
        "n_control_turns": tot_c,
        "effect": round(eff, 4),
        "effect_raw": eff,
        "ci_lo": round(ci_lo, 4),
        "ci_hi": round(ci_hi, 4),
        "loo_effect": round(worst_loo, 4),
        "noise_floor": round(noise_floor, 4),
        "p_value": round(p_value, 6),
        "p_value_raw": p_value,
    }


def stratified_session_ate(
    sessions: list[dict[str, Any]],
    *,
    treatment_fn: Callable[[dict[str, Any]], bool],
    outcome_fn: Callable[[dict[str, Any]], float | None],
    stratum_keys: tuple[str, ...] = ("role", "prompt_task_type", "iso_week"),
    min_sessions_per_arm: int = 5,
    n_boot: int = 1000,
    seed: int = 42,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Stratified precision-weighted ATE across matched strata (NEVER pools unmatched strata!).

    Enforces:
      - Unique session_hash across input sessions (prevents pseudo-replication).
      - Finite numeric outcomes only (rejects bool/NaN/Inf).
      - BOTH single-session LOO AND entire-stratum LOO (when >= 2 matched strata).
      - Exact within-stratum label-permutation null keeping (n_t, n_c) fixed per stratum.
      - Cochran Q / I^2 heterogeneity and opposite-sign HTE flagging across strata.
    """
    _assert_pos_int(min_sessions_per_arm, "min_sessions_per_arm", minimum=2)
    _assert_pos_int(n_boot, "n_boot", minimum=1)
    alpha_f = _assert_finite(alpha, "alpha")
    if not (0.0 < alpha_f < 1.0):
        raise ValueError(f"alpha must be in (0, 1), got {alpha_f!r}")
    seen_hashes: set[str] = set()
    excluded_missing_stratum = 0
    strata: dict[tuple[str, ...], tuple[list[tuple[str, float]], list[tuple[str, float]]]] = collections.defaultdict(lambda: ([], []))
    for s in sessions:
        raw_sh = s.get("session_hash")
        if not isinstance(raw_sh, str) or not raw_sh.strip():
            raise ValueError("Session record missing non-empty 'session_hash'")
        sh = raw_sh.strip()
        if sh in seen_hashes:
            raise ValueError(f"Duplicate session_hash detected in stratified_session_ate: {sh!r}")
        seen_hashes.add(sh)
        y = outcome_fn(s)
        if y is None:
            continue
        yf = _assert_finite(y, f"session[{sh}].outcome")
        raw_vals = [s.get(sk) for sk in stratum_keys]
        if any(
            v is None
            or isinstance(v, bool)
            or not isinstance(v, (str, int, float))
            or (isinstance(v, float) and not math.isfinite(v))
            or not str(v).strip()
            for v in raw_vals
        ):
            excluded_missing_stratum += 1
            continue
        k = tuple(str(v).strip() for v in raw_vals)
        if treatment_fn(s):
            strata[k][0].append((sh, yf))
        else:
            strata[k][1].append((sh, yf))

    matched: list[dict[str, Any]] = []
    for k, (t_rows, c_rows) in sorted(strata.items()):
        if len(t_rows) < min_sessions_per_arm or len(c_rows) < min_sessions_per_arm:
            continue
        nt, nc = len(t_rows), len(c_rows)
        w = (nt * nc) / (nt + nc)
        t_m = _safe_mean(x[1] for x in t_rows)
        c_m = _safe_mean(x[1] for x in c_rows)
        diff_m = _safe_diff(t_m, c_m, f"stratum[{' / '.join(k)}] diff")
        matched.append({
            "stratum": " / ".join(k),
            "n_t": nt,
            "n_c": nc,
            "weight": w,
            "t_vals": [x[1] for x in t_rows],
            "c_vals": [x[1] for x in c_rows],
            "diff": diff_m,
            "t_mean_raw": t_m,
            "c_mean_raw": c_m,
            "t_mean": round(t_m, 4),
            "c_mean": round(c_m, 4),
        })

    if not matched:
        return {
            "estimator": "stratified_session_ate",
            "verdict": "UNESTABLISHED",
            "reason": "no_matched_strata",
            "matched_strata_count": 0,
            "excluded_missing_stratum": excluded_missing_stratum,
            "n_sessions_treated": 0,
            "n_sessions_control": 0,
            "effect": None,
            "ci_lo": None,
            "ci_hi": None,
            "loo_effect": None,
            "session_loo_effect": None,
            "stratum_loo_effect": None,
            "noise_floor": None,
            "p_value": None,
            "cochran_q": None,
            "i2_pct": None,
            "heterogeneity_sign_flip": False,
            "positive_strata_count": 0,
            "negative_strata_count": 0,
            "strata_detail": [],
        }

    tot_w = sum(m["weight"] for m in matched)
    ate = math.fsum((m["weight"] / tot_w) * m["diff"] for m in matched)
    abs_ate = abs(ate)
    sign = 1.0 if ate >= 0 else -1.0

    # Stratified session bootstrap (decoupled RNG, cancellation-safe math.fsum!)
    rng_boot = random.Random(seed)
    boots: list[float] = []
    for _ in range(n_boot):
        boot_terms: list[float] = []
        for m in matched:
            tv, cv = m["t_vals"], m["c_vals"]
            bt = _safe_mean(tv[rng_boot.randrange(len(tv))] for _ in range(len(tv)))
            bc = _safe_mean(cv[rng_boot.randrange(len(cv))] for _ in range(len(cv)))
            boot_terms.append((m["weight"] / tot_w) * _safe_diff(bt, bc, "stratified bootstrap diff"))
        boots.append(math.fsum(boot_terms))
    boots.sort()
    ci_lo = _quantile(boots, alpha_f / 2.0)
    ci_hi = _quantile(boots, 1.0 - alpha_f / 2.0)

    # 1) Single-session LOO (recomputing stratum harmonic weight after dropping 1 session, overflow- & cancellation-safe)
    sess_loo_cands: list[float] = []
    for idx_m, m in enumerate(matched):
        tv, cv = m["t_vals"], m["c_vals"]
        nt, nc = len(tv), len(cv)
        t_mean_m, c_mean_m = m["t_mean_raw"], m["c_mean_raw"]
        other_strata = [(x["weight"], x["diff"]) for j, x in enumerate(matched) if j != idx_m]
        other_w = tot_w - m["weight"]
        w_t1 = ((nt - 1) * nc) / ((nt - 1) + nc)
        w_c1 = (nt * (nc - 1)) / (nt + (nc - 1))
        denom_t1 = other_w + w_t1
        denom_c1 = other_w + w_c1
        other_terms_t1 = [(w_o / denom_t1) * d_o for w_o, d_o in other_strata]
        other_terms_c1 = [(w_o / denom_c1) * d_o for w_o, d_o in other_strata]
        for rem_t in _loo_means_safe(tv):
            d_i = _safe_diff(rem_t, c_mean_m, "stratified loo treated diff")
            sess_loo_cands.append(math.fsum(other_terms_t1 + [(w_t1 / denom_t1) * d_i]))
        for rem_c in _loo_means_safe(cv):
            d_j = _safe_diff(t_mean_m, rem_c, "stratified loo control diff")
            sess_loo_cands.append(math.fsum(other_terms_c1 + [(w_c1 / denom_c1) * d_j]))
    worst_sess_loo = min(sess_loo_cands, key=lambda d: d * sign)

    # 2) Entire-stratum LOO (when >= 2 matched strata exist, overflow-safe)
    stratum_loo_cands: list[float] = []
    if len(matched) >= 2:
        for idx_m, m in enumerate(matched):
            rem_w = tot_w - m["weight"]
            if rem_w > 0:
                stratum_loo_cands.append(
                    math.fsum((x["weight"] / rem_w) * x["diff"] for j, x in enumerate(matched) if j != idx_m)
                )
    worst_stratum_loo = min(stratum_loo_cands, key=lambda d: d * sign) if stratum_loo_cands else None

    all_loo_cands = list(sess_loo_cands) + list(stratum_loo_cands)
    worst_loo = min(all_loo_cands, key=lambda d: d * sign)

    # 3) Exact within-stratum label-permutation null keeping (n_t, n_c) fixed (decoupled RNG, cancellation-safe math.fsum!)
    rng_perm = random.Random(seed + 1_000_003)
    n_perm = max(500, n_boot)
    perm_abs: list[float] = []
    ge_count = 0
    pooled_strata = [(m["weight"], m["n_t"], list(m["t_vals"]) + list(m["c_vals"])) for m in matched]
    perm_tol = 1e-12 * max(abs_ate, max((abs(x) for _, _, pool in pooled_strata for x in pool), default=0.0))
    for _ in range(n_perm):
        perm_terms: list[float] = []
        for w_m, nt_m, pool in pooled_strata:
            rng_perm.shuffle(pool)
            perm_terms.append((w_m / tot_w) * _safe_diff(_safe_mean(pool[:nt_m]), _safe_mean(pool[nt_m:]), "stratified permutation diff"))
        pm = abs(math.fsum(perm_terms))
        perm_abs.append(pm)
        if pm >= abs_ate - perm_tol:
            ge_count += 1
    perm_abs.sort()
    noise_floor = _quantile(perm_abs, 0.90)
    p_value = (1 + ge_count) / (n_perm + 1)

    # 4) Cross-stratum heterogeneity diagnostics (overflow-proof & scale-invariant Cochran's Q, I^2, Welch-Satterthwaite HTE)
    pos_strata = 0
    neg_strata = 0
    sig_pos_strata = 0
    sig_neg_strata = 0
    zero_var_diffs: list[float] = []
    iv_terms_raw: list[tuple[float, float, float]] = []  # (se_scale, se_rel, diff) — overflow-proof & ratio-normalized
    for m in matched:
        d = float(m["diff"])
        tv, cv = m["t_vals"], m["c_vals"]
        nt_m, nc_m = len(tv), len(cv)
        max_abs_y = max(
            max((abs(x) for x in tv), default=0.0),
            max((abs(x) for x in cv), default=0.0),
            0.0,
        )
        diff_tol = 1e-12 * max(max_abs_y, abs(d))
        if d > diff_tol:
            pos_strata += 1
        elif d < -diff_tol:
            neg_strata += 1
        se_t = _safe_se(tv)
        se_c = _safe_se(cv)
        se_scale = max(se_t, se_c)
        if se_scale > diff_tol:
            se_rel = math.hypot(se_t / se_scale, se_c / se_scale)
            iv_terms_raw.append((se_scale, se_rel, d))
            r_t = (se_t / se_scale) / se_rel
            r_c = (se_c / se_scale) / se_rel
            denom_w = (
                ((r_t ** 4) / (nt_m - 1) if nt_m >= 2 else 0.0)
                + ((r_c ** 4) / (nc_m - 1) if nc_m >= 2 else 0.0)
            )
            if denom_w > 1e-30:
                df_w = max(1, int(math.floor(1.0 / denom_w)))
            else:
                df_w = max(1, min(nt_m, nc_m) - 1)
            t_crit = _student_t_quantile(1.0 - alpha_f / 2.0, df_w)
            abs_d_over_se = (abs(d) / se_scale) / se_rel
            if d > 0.0 and abs_d_over_se > t_crit:
                sig_pos_strata += 1
            elif d < 0.0 and abs_d_over_se > t_crit:
                sig_neg_strata += 1
        else:
            zero_var_diffs.append(d)
            # Zero-variance stratum with non-zero diff has exact separation (infinite t-score)
            if d > diff_tol:
                sig_pos_strata += 1
            elif d < -diff_tol:
                sig_neg_strata += 1
    need_half = any(not math.isfinite(sc * sr) for sc, sr, _ in iv_terms_raw)
    iv_terms: list[tuple[float, float]] = []
    for sc, sr, d_i in iv_terms_raw:
        eff_se = ((sc * 0.5) * sr) if need_half else (sc * sr)
        if eff_se <= 0.0:
            # Subnormal SE underflowing under extreme-range need_half has infinite relative precision -> zero-var stratum
            zero_var_diffs.append(d_i)
        else:
            iv_terms.append((eff_se, d_i * 0.5 if need_half else d_i))
    zv_scaled = [d_i * 0.5 for d_i in zero_var_diffs] if need_half else zero_var_diffs
    cochran_q: float | None = None
    i2_pct: float | None = None
    # Evaluate distinct zero-variance strata on UNSCALED zero_var_diffs so subnormal 5e-324 * 0.5 -> 0.0 never masks I^2=100%!
    zv_scale = max((abs(x) for x in zero_var_diffs), default=0.0)
    if len(zero_var_diffs) >= 2 and (zv_scale > 0.0 and ((max(zero_var_diffs) / zv_scale) - (min(zero_var_diffs) / zv_scale)) > 1e-12):
        # >=2 zero-variance strata with distinct effects -> truly infinite Cochran's Q -> I^2 = 100%
        cochran_q = None
        i2_pct = 100.0
    elif zv_scaled and iv_terms:
        # All zero-variance strata share exact value d_0 -> exact limiting mu_iv = d_0, finite Q (or (None, 100.0) on overflow)!
        cochran_q, i2_pct = _compute_q_and_i2(iv_terms, zv_scaled[0], len(matched) - 1)
    elif len(iv_terms) >= 2:
        min_se = min(se_i for se_i, _ in iv_terms)
        w_norms = [(min_se / se_i) ** 2 for se_i, _ in iv_terms]
        sum_w = math.fsum(w_norms)
        mu_iv = math.fsum((w_n / sum_w) * d_i for w_n, (_, d_i) in zip(w_norms, iv_terms))
        cochran_q, i2_pct = _compute_q_and_i2(iv_terms, mu_iv, len(iv_terms) - 1)
    elif len(zero_var_diffs) >= 2:
        # All >=2 zero-variance strata agree identically (max-min <= 1e-12) -> exact zero heterogeneity
        cochran_q = 0.0
        i2_pct = 0.0
    het_sign_flip = bool(sig_pos_strata >= 1 and sig_neg_strata >= 1)

    ci_ok = (ci_lo > 0 and ci_hi > 0) or (ci_lo < 0 and ci_hi < 0)
    sess_loo_ok = (worst_sess_loo * sign) > 0 and abs(worst_sess_loo) > noise_floor
    strat_loo_ok = True if worst_stratum_loo is None else ((worst_stratum_loo * sign) > 0 and abs(worst_stratum_loo) > noise_floor)
    noise_ok = abs_ate > noise_floor
    p_ok = p_value <= alpha_f

    if not ci_ok:
        verdict, reason = "UNESTABLISHED", "ci_crosses_zero"
    elif not sess_loo_ok:
        verdict, reason = "UNESTABLISHED", "fragile_single_session_loo_collapse"
    elif not strat_loo_ok:
        verdict, reason = "UNESTABLISHED", "fragile_single_stratum_loo_collapse"
    elif not noise_ok:
        verdict, reason = "UNESTABLISHED", "effect_below_permutation_noise_floor"
    elif not p_ok:
        verdict, reason = "UNESTABLISHED", f"permutation_p_gt_alpha({p_value:.4f}>{alpha_f})"
    else:
        verdict, reason = "ESTABLISHED", "passed_stratified_ci_loo_stratum_noise_p"

    return {
        "estimator": "stratified_session_ate",
        "verdict": verdict,
        "reason": reason,
        "matched_strata_count": len(matched),
        "excluded_missing_stratum": excluded_missing_stratum,
        "n_sessions_treated": sum(m["n_t"] for m in matched),
        "n_sessions_control": sum(m["n_c"] for m in matched),
        "effect": round(ate, 4),
        "effect_raw": ate,
        "ci_lo": round(ci_lo, 4),
        "ci_hi": round(ci_hi, 4),
        "loo_effect": round(worst_loo, 4),
        "session_loo_effect": round(worst_sess_loo, 4),
        "stratum_loo_effect": round(worst_stratum_loo, 4) if worst_stratum_loo is not None else None,
        "noise_floor": round(noise_floor, 4),
        "p_value": round(p_value, 6),
        "p_value_raw": p_value,
        "cochran_q": cochran_q,
        "i2_pct": i2_pct,
        "heterogeneity_sign_flip": het_sign_flip,
        "positive_strata_count": pos_strata,
        "negative_strata_count": neg_strata,
        "strata_detail": [
            {k: m[k] for k in ("stratum", "n_t", "n_c", "t_mean", "c_mean", "diff")}
            for m in matched
        ],
    }


def _is_truncated_record(item: dict[str, Any]) -> bool:
    if item.get("truncated") is True or item.get("length_truncated") is True or item.get("length_exhausted") is True:
        return True
    st = str(item.get("status") or "").strip().lower()
    sr = str(item.get("stop_reason") or item.get("finish_reason") or "").strip().lower()
    if any(tok in st for tok in ("truncat", "length_exhausted", "token_limit")):
        return True
    if sr and _TRUNC_REASON_RE.search(sr):
        return True
    return False


def _strict_optional_nonneg_int(val: Any) -> tuple[int, bool]:
    """Return (nonneg_int, is_invalid); None -> (0, False); bool/str/neg/non-int/NaN -> (0, True)."""
    if val is None:
        return 0, False
    if isinstance(val, bool):
        return 0, True
    if isinstance(val, int):
        return (val, False) if val >= 0 else (0, True)
    if isinstance(val, float) and math.isfinite(val) and val >= 0 and val.is_integer():
        return int(val), False
    return 0, True


def _strict_optional_float(val: Any) -> tuple[float | None, bool]:
    """Return (finite_float, is_invalid_flag); rejects bool/NaN/Inf and overflowing ints explicitly."""
    if val is None:
        return None, False
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None, True
    try:
        fv = float(val)
    except OverflowError:
        return None, True
    if not math.isfinite(fv):
        return None, True
    return fv, False


def _extract_arena_pairs(report: dict[str, Any]) -> tuple[list[tuple[str, float, bool]], int, int, int, list[dict[str, Any]]]:
    """Extract (scenario, delta, is_truncated) pairs + (copied_abstain, truncated_pairs, totals_trunc, defects)."""
    defects: list[dict[str, Any]] = []
    raw_pairs = report.get("pairs") or report.get("results") or report.get("rows")
    totals = report.get("totals") if isinstance(report.get("totals"), dict) else {}
    totals_abstain, bad_abstain = _strict_optional_nonneg_int(totals.get("abstain_reused_records"))
    totals_trunc, bad_trunc = _strict_optional_nonneg_int(totals.get("length_exhausted_calls"))
    if bad_abstain:
        defects.append({
            "code": "MALFORMED_SUMMARY_COUNTER",
            "severity": "P0",
            "detail": f"totals.abstain_reused_records is malformed: {totals.get('abstain_reused_records')!r}.",
        })
    if bad_trunc:
        defects.append({
            "code": "MALFORMED_SUMMARY_COUNTER",
            "severity": "P0",
            "detail": f"totals.length_exhausted_calls is malformed: {totals.get('length_exhausted_calls')!r}.",
        })

    copied_abstain = 0
    truncated_pairs = 0
    deltas: list[tuple[str, float, bool]] = []

    _PAIR_BOOL_FLAGS = (
        "abstain_identical_to_base",
        "abstain_reused",
        "truncated",
        "length_truncated",
        "length_exhausted",
    )
    for scope_name, container in (("report", report), ("totals", totals)):
        if "abstain_identical_to_base" in container:
            raw_af = container.get("abstain_identical_to_base")
            if raw_af is not None and not isinstance(raw_af, bool):
                defects.append({
                    "code": "MALFORMED_BOOL_FLAG",
                    "severity": "P1",
                    "detail": f"{scope_name}.abstain_identical_to_base must be a strict bool, got {raw_af!r}.",
                })

    if isinstance(raw_pairs, list) and raw_pairs:
        for idx, item in enumerate(raw_pairs):
            if not isinstance(item, dict):
                continue
            for flag_k in _PAIR_BOOL_FLAGS:
                if flag_k in item:
                    raw_fv = item.get(flag_k)
                    if raw_fv is not None and not isinstance(raw_fv, bool):
                        defects.append({
                            "code": "MALFORMED_BOOL_FLAG",
                            "severity": "P1",
                            "detail": f"Pair index {idx} field '{flag_k}' must be a strict bool, got {raw_fv!r}.",
                        })
            if item.get("abstain_identical_to_base") is True or item.get("abstain_reused") is True:
                copied_abstain += 1
            is_trunc = _is_truncated_record(item)
            if is_trunc:
                truncated_pairs += 1
            d_val = item.get("delta")
            if d_val is not None:
                fv, bad = _strict_optional_float(d_val)
                if bad or fv is None:
                    defects.append({
                        "code": "NON_FINITE_DELTA",
                        "severity": "P0",
                        "detail": f"Pair index {idx} has invalid/non-finite delta={d_val!r}.",
                    })
                    continue
            elif item.get("treatment_score") is not None or item.get("base_score") is not None:
                tv, bad_t = _strict_optional_float(item.get("treatment_score"))
                bv, bad_b = _strict_optional_float(item.get("base_score"))
                if bad_t or bad_b or tv is None or bv is None:
                    defects.append({
                        "code": "NON_FINITE_DELTA",
                        "severity": "P0",
                        "detail": f"Pair index {idx} has invalid treatment_score/base_score.",
                    })
                    continue
                fv = tv - bv
                if not math.isfinite(fv):
                    defects.append({
                        "code": "NON_FINITE_DELTA",
                        "severity": "P0",
                        "detail": f"Pair index {idx} treatment_score - base_score overflowed to non-finite {fv!r}.",
                    })
                    continue
            else:
                continue
            scen = str(item.get("scenario") or item.get("task_id") or f"pair_{idx}")
            deltas.append((scen, fv, is_trunc))
        return deltas, max(copied_abstain, totals_abstain), max(truncated_pairs, totals_trunc), totals_trunc, defects

    copied_abstain = totals_abstain
    truncated_pairs = totals_trunc

    lb = report.get("leaderboard_models")
    if isinstance(lb, list) and lb:
        for m_row in lb:
            if not isinstance(m_row, dict):
                continue
            base_map = m_row.get("base_by_scenario") if isinstance(m_row.get("base_by_scenario"), dict) else {}
            pan_map = m_row.get("pantheon_by_scenario") if isinstance(m_row.get("pantheon_by_scenario"), dict) else {}
            for sc in sorted(set(base_map.keys()) & set(pan_map.keys())):
                bv, bad_b = _strict_optional_float(base_map[sc])
                pv, bad_p = _strict_optional_float(pan_map[sc])
                if bv is None and pv is None and not bad_b and not bad_p:
                    continue
                if bad_b or bad_p or bv is None or pv is None:
                    defects.append({
                        "code": "NON_FINITE_DELTA",
                        "severity": "P0",
                        "detail": f"Model '{m_row.get('model')}' scenario '{sc}' produced invalid/non-finite score.",
                    })
                    continue
                diff_v = pv - bv
                if not math.isfinite(diff_v):
                    defects.append({
                        "code": "NON_FINITE_DELTA",
                        "severity": "P0",
                        "detail": f"Model '{m_row.get('model')}' scenario '{sc}' score difference overflowed to non-finite {diff_v!r}.",
                    })
                    continue
                deltas.append((str(sc), diff_v, False))

    return deltas, copied_abstain, truncated_pairs, totals_trunc, defects


def audit_ab_experiment(
    report: dict[str, Any],
    *,
    target_mde: float = 5.0,
    alpha: float = 0.05,
    power: float = 0.80,
) -> dict[str, Any]:
    """Mechanically audit an A/B arena report JSON for self-deception defects."""
    mde_f = _assert_finite(target_mde, "target_mde")
    if mde_f <= 0.0:
        raise ValueError(f"target_mde must be > 0, got {target_mde!r}")
    alpha_f = _assert_finite(alpha, "alpha")
    power_f = _assert_finite(power, "power")
    if not (0.0 < alpha_f < 1.0) or not (0.5 <= power_f < 1.0):
        raise ValueError(f"Invalid alpha={alpha!r} or power={power!r}")

    deltas, copied_abstain, truncated_pairs, totals_trunc, defects = _extract_arena_pairs(report)
    totals = report.get("totals") if isinstance(report.get("totals"), dict) else {}

    abstain_flag = (
        report.get("abstain_identical_to_base") is True
        or totals.get("abstain_identical_to_base") is True
        or copied_abstain > 0
    )
    if abstain_flag:
        defects.append({
            "code": "COPIED_BASELINE_ON_ABSTAIN",
            "severity": "P0",
            "detail": f"abstain_identical_to_base/abstain_reused detected ({copied_abstain} record(s)); zero diff obtained by construction.",
        })

    n_pairs = len(deltas)
    if n_pairs < 2:
        defects.append({
            "code": "INSUFFICIENT_PAIRS",
            "severity": "P0",
            "detail": f"A/B experiment has only N={n_pairs} valid pair(s); need >=2 pairs to evaluate variance or LOO.",
        })

    mean_all = _safe_mean(d[1] for d in deltas) if deltas else None
    pair_trunc_count = sum(1 for d in deltas if d[2])
    clean_deltas = [d[1] for d in deltas if not d[2]]
    mean_no_trunc = _safe_mean(clean_deltas) if clean_deltas else None

    # Summary-level truncation comparison ONLY when pair-level truncation flags were not attached
    raw_clean_summary = totals.get("clean_paired_delta")
    if raw_clean_summary is None:
        raw_clean_summary = totals.get("mean_delta_excluding_length_exhausted")
    clean_summary_val, bad_clean_summary = _strict_optional_float(raw_clean_summary)
    if bad_clean_summary:
        defects.append({
            "code": "NON_FINITE_DELTA",
            "severity": "P0",
            "detail": f"Summary clean_paired_delta is invalid/non-finite: {raw_clean_summary!r}.",
        })
    if (pair_trunc_count == 0 or totals_trunc > pair_trunc_count) and clean_summary_val is not None:
        mean_no_trunc = clean_summary_val
        if mean_all is None:
            raw_glob = totals.get("global_paired_delta")
            if raw_glob is None:
                raw_glob = totals.get("mean_delta_all_pairs")
            glob_val, bad_glob = _strict_optional_float(raw_glob)
            if bad_glob:
                defects.append({
                    "code": "NON_FINITE_DELTA",
                    "severity": "P0",
                    "detail": f"Summary global_paired_delta is invalid/non-finite: {raw_glob!r}.",
                })
            elif glob_val is not None:
                mean_all = glob_val

    if n_pairs > 0 and pair_trunc_count == n_pairs:
        defects.append({
            "code": "ALL_PAIRS_TRUNCATED",
            "severity": "P0",
            "detail": f"100% of pairs ({pair_trunc_count}/{n_pairs}) are truncated/length-exhausted; zero clean baseline exists.",
        })
    else:
        if totals_trunc > pair_trunc_count and clean_summary_val is None:
            defects.append({
                "code": "TRUNCATION_SENSITIVITY_UNVERIFIABLE",
                "severity": "P1",
                "detail": f"Summary reports {totals_trunc} truncated/length-exhausted call(s) (> {pair_trunc_count} pair-flagged) without valid clean_paired_delta.",
            })
        if truncated_pairs > 0 and mean_all is not None and mean_no_trunc is not None:
            scale = max(abs(mean_all), abs(mean_no_trunc))
            rel_diff_trunc = abs((mean_all / scale) - (mean_no_trunc / scale)) if scale > 0.0 else 0.0
            sign_flipped = (mean_all != 0.0 and mean_no_trunc != 0.0 and (mean_all < 0.0) != (mean_no_trunc < 0.0))
            if rel_diff_trunc > 1e-12 and (sign_flipped or rel_diff_trunc >= 0.30):
                defects.append({
                    "code": "TRUNCATION_DOMINATES_HEADLINE",
                    "severity": "P0",
                    "detail": f"Headline delta {mean_all:.4g} shifts to {mean_no_trunc:.4g} after removing {truncated_pairs} truncated/length-exhausted call(s).",
                })

    # LOO single-pair & single-scenario flip AND >50% dominance checks (overflow-safe & scale-relative)
    if n_pairs >= 2 and mean_all is not None:
        delta_vals = [d[1] for d in deltas]
        pair_loos = _loo_means_safe(delta_vals)
        max_abs_d = max((abs(v) for v in delta_vals), default=0.0)
        mean_zero_tol = 1e-12 * max_abs_d
        if abs(mean_all) > mean_zero_tol:
            sign = 1.0 if mean_all >= 0 else -1.0
            worst_pair_loo = min(pair_loos, key=lambda x: x * sign)
            if (worst_pair_loo * sign) <= 0:
                defects.append({
                    "code": "SINGLE_PAIR_LOO_FLIP",
                    "severity": "P0",
                    "detail": f"Headline delta {mean_all:.4g} flips or collapses to {worst_pair_loo:.4g} when removing 1 pair.",
                })
            else:
                # Overflow- and subnormal-safe share: normalize by max_abs_d BEFORE dividing by n_pairs
                denom_s = abs(mean_all) / max_abs_d
                max_pair_share = max((((v / max_abs_d) * sign) / n_pairs) / denom_s for v in delta_vals)
                if max_pair_share > 0.50:
                    defects.append({
                        "code": "SINGLE_PAIR_DOMINANCE_GT50",
                        "severity": "P0",
                        "detail": f"Single pair accounts for {100.0 * max_pair_share:.1f}% (>50%) of total net delta.",
                    })

            by_scen: dict[str, list[float]] = collections.defaultdict(list)
            for sc, dv, _ in deltas:
                by_scen[sc].append(dv)
            if len(by_scen) >= 2:
                scen_loos: list[tuple[str, float]] = []
                scen_shares: list[tuple[str, float]] = []
                denom_s = abs(mean_all) / max_abs_d
                for sc, vals in by_scen.items():
                    sc_share = (((_safe_mean(vals) / max_abs_d) * sign) * (len(vals) / n_pairs)) / denom_s
                    scen_shares.append((sc, sc_share))
                    rem = [dv for s2, dv, _ in deltas if s2 != sc]
                    if rem:
                        scen_loos.append((sc, _safe_mean(rem)))
                if scen_loos:
                    w_sc, w_val = min(scen_loos, key=lambda kv: kv[1] * sign)
                    if (w_val * sign) <= 0:
                        defects.append({
                            "code": "SINGLE_SCENARIO_LOO_FLIP",
                            "severity": "P0",
                            "detail": f"Headline delta {mean_all:.4g} flips/collapses to {w_val:.4g} when dropping scenario '{w_sc}'.",
                        })
                    else:
                        dom_sc, dom_share = max(scen_shares, key=lambda kv: kv[1])
                        if dom_share > 0.50:
                            defects.append({
                                "code": "SINGLE_SCENARIO_DOMINANCE_GT50",
                                "severity": "P0",
                                "detail": f"Single scenario '{dom_sc}' accounts for {100.0 * dom_share:.1f}% (>50%) of total net delta.",
                            })
        else:
            # Exact-cancellation check (mean_all == 0 while single pair or scenario hides large swing >= mde_f)
            max_abs_loo = max((abs(v) for v in pair_loos), default=0.0)
            if max_abs_loo >= mde_f:
                defects.append({
                    "code": "SINGLE_PAIR_LOO_FLIP",
                    "severity": "P0",
                    "detail": f"Exact-cancellation headline 0.00 swings to |LOO|={max_abs_loo:.2f} (>= MDE {mde_f:.1f}) when dropping 1 pair.",
                })
            by_scen_z: dict[str, list[float]] = collections.defaultdict(list)
            for sc, dv, _ in deltas:
                by_scen_z[sc].append(dv)
            if len(by_scen_z) >= 2:
                scen_z_loos = [
                    (sc, abs(_safe_mean([dv for s2, dv, _ in deltas if s2 != sc])))
                    for sc in by_scen_z
                    if any(s2 != sc for s2, _, _ in deltas)
                ]
                if scen_z_loos:
                    w_sc, w_abs = max(scen_z_loos, key=lambda kv: kv[1])
                    if w_abs >= mde_f:
                        defects.append({
                            "code": "SINGLE_SCENARIO_LOO_FLIP",
                            "severity": "P0",
                            "detail": f"Exact-cancellation headline 0.00 swings to |LOO|={w_abs:.2f} (>= MDE {mde_f:.1f}) when dropping scenario '{w_sc}'.",
                        })

    # Power / MDE check using exact small-sample Student-t adjusted N
    sd_pairs: float | None = None
    sd_overflowed = False
    if n_pairs >= 2:
        try:
            sd_pairs = _safe_stdev(d[1] for d in deltas)
        except ValueError:
            sd_pairs = None
            sd_overflowed = True

    req_n: int | None = None
    if sd_overflowed:
        s0 = max((abs(d[1]) for d in deltas), default=0.0)
        sd_unit = _safe_stdev(d[1] / s0 for d in deltas) if s0 > 0.0 else 0.0
        s0_over_mde = (s0 / mde_f) if s0 > 0.0 else 0.0
        ratio_est = (sd_unit * s0_over_mde) if (math.isfinite(s0_over_mde) and sd_unit > 0.0) else math.inf
        if math.isfinite(ratio_est) and ratio_est > 0.0:
            try:
                req_n = required_paired_n_t_adjusted(ratio_est, 1.0, alpha=alpha_f, power=power_f)
            except (ValueError, OverflowError):
                req_n = None
        if req_n is None or n_pairs < req_n:
            defects.append({
                "code": "UNDERPOWERED_FOR_MDE",
                "severity": "P1",
                "detail": (
                    f"Observed paired SD exceeded float64 range vs MDE={mde_f:.4g} "
                    f"(required N={'overflow' if req_n is None else f'>={req_n}'}, actual N={n_pairs})."
                ),
            })
        else:
            defects.append({
                "code": "VARIANCE_FLOAT64_OVERFLOW",
                "severity": "P1",
                "detail": f"Observed paired SD exceeded float64 range across N={n_pairs} extreme-magnitude pairs.",
            })
    elif sd_pairs is not None:
        if sd_pairs == 0.0:
            if all(d[1] == 0.0 for d in deltas):
                defects.append({
                    "code": "ZERO_VARIANCE_DEGENERATE",
                    "severity": "P1",
                    "detail": f"Observed paired SD=0.0 with all-zero deltas across N={n_pairs} pairs (degenerate or copied-baseline).",
                })
        else:
            try:
                req_n = required_paired_n_t_adjusted(sd_pairs, mde_f, alpha=alpha_f, power=power_f)
            except (ValueError, OverflowError):
                req_n = None
                defects.append({
                    "code": "UNDERPOWERED_FOR_MDE",
                    "severity": "P1",
                    "detail": (
                        f"Observed paired SD={sd_pairs:.4g} vs MDE={mde_f:.4g} requires astronomically large N "
                        f"(exceeds float64 square range) at {int(power_f * 100)}% power (actual N={n_pairs})."
                    ),
                })
            else:
                if n_pairs < req_n:
                    defects.append({
                        "code": "UNDERPOWERED_FOR_MDE",
                        "severity": "P1",
                        "detail": (
                            f"Observed paired SD={sd_pairs:.2f} requires N>={req_n} pairs (Student-t adjusted) "
                            f"to detect MDE={mde_f:.1f} at {int(power_f * 100)}% power (actual N={n_pairs})."
                        ),
                    })

    return {
        "ok": len(defects) == 0,
        "verdict": "VALID_EXPERIMENT" if not defects else "INVALID_OR_UNDERPOWERED",
        "n_pairs": n_pairs,
        "copied_abstain_pairs": copied_abstain,
        "truncated_pairs": truncated_pairs,
        "mean_delta_all": round(mean_all, 4) if mean_all is not None else None,
        "mean_delta_no_trunc": round(mean_no_trunc, 4) if mean_no_trunc is not None else None,
        "paired_sd": round(sd_pairs, 4) if sd_pairs is not None else None,
        "required_n_for_mde": req_n,
        "defects": defects,
    }
