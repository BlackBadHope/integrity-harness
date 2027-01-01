#!/usr/bin/env python3
"""Causal Influence Graph & Attribution Ranker v2 ("term term term term term term").

Evaluates a pre-registered battery of cognitive-depth hypotheses using BOTH:
  - Within-session fixed effects (same chat, same model, same task; filtered for clean tool streams)
  - Stratified session-level ATE matched STRICTLY on PRE-TREATMENT `prompt_task_type`
    (never post-treatment tool-derived task profiles -> eliminates collider bias!)

Observational epistemic honesty invariants:
  1. Never emits `PROVEN_CAUSAL` for observational data; grades are honestly named:
       - `ASSOCIATED_WITHIN_SESSION_FE`
       - `ASSOCIATED_STRATIFIED`
       - `INTERRUPTED_TIME_SERIES_UNADJUSTED`
       - `UNESTABLISHED`
  2. Eliminates reverse-causality edges (uses `pre_first_step_injected_chars` BEFORE step 1,
     step-normalized `thinking_chars_per_step` / `repeat_fail_per_10steps`, and restricts
     context saturation to `turn_index >= 2`).
  3. Applies global Benjamini-Hochberg FDR (`apply_bh_fdr`) across ALL tested hypotheses.
  4. Runs a Dec 08 placebo cut-date sensitivity check inside the pre-Dec-15 Neon window.
"""
from __future__ import annotations

import datetime as dt
import math
import re
from typing import Any

from causal_stats import (
    apply_bh_fdr,
    stratified_session_ate,
    within_session_fixed_effects,
)

_ISO_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _valid_iso_day(val: Any) -> str:
    s = str(val or "").strip()
    if not _ISO_DAY_RE.fullmatch(s):
        return ""
    try:
        dt.date.fromisoformat(s)
    except ValueError:
        return ""
    return s


def _opt_nonneg_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return None
    return val


def _safe_count(val: Any) -> int:
    v = _opt_nonneg_int(val)
    return v if v is not None else 0


def _safe_num(val: Any) -> float | None:
    if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        f = float(val)
    except OverflowError:
        return None
    return f if math.isfinite(f) else None


def _safe_scaled_val(val: float | None, scale: float) -> float | None:
    if val is None:
        return None
    out = val * scale
    return out if math.isfinite(out) else None


def _safe_scaled_ratio(num: int | None, den: int, scale: float = 1.0) -> float | None:
    if num is None or den <= 0:
        return None
    try:
        out = (num / den) * scale
    except (OverflowError, ZeroDivisionError):
        return None
    return out if math.isfinite(out) else None


def _eval_pushback_rate(s: dict[str, Any]) -> float | None:
    ev = _safe_count(s.get("owner_eval_turns"))
    return _safe_scaled_ratio(_opt_nonneg_int(s.get("owner_pushback_turns")), ev, 100.0)


def _eval_blind_edit_rate(s: dict[str, Any]) -> float | None:
    ed = _safe_count(s.get("edits_attempted"))
    return _safe_scaled_ratio(_opt_nonneg_int(s.get("blind_edits")), ed, 100.0)


def _eval_target_miss_rate(s: dict[str, Any]) -> float | None:
    ed = _safe_count(s.get("edits_attempted"))
    return _safe_scaled_ratio(_opt_nonneg_int(s.get("edits_missed_target")), ed, 100.0)


def _eval_verify_after_edit_rate(s: dict[str, Any]) -> float | None:
    et = _safe_count(s.get("edit_turns_total"))
    return _safe_scaled_ratio(_opt_nonneg_int(s.get("verified_edit_turns")), et, 100.0)


def _in_nonneg_band_or_above(val: Any, lo_max: float, hi_min: float) -> bool:
    """Return True iff val is finite and either > hi_min (treated) or in [0, lo_max] (control); preserves 0.0."""
    v = _safe_num(val)
    return v is not None and (v > hi_min or 0.0 <= v <= lo_max)


def _gt_threshold(val: Any, hi_min: float) -> bool:
    v = _safe_num(val)
    return v is not None and v > hi_min


def _eval_turn_think_per_step(t: dict[str, Any]) -> float | None:
    ps = _safe_count(t.get("planner_steps"))
    if ps <= 0:
        return None
    tps = _safe_num(t.get("thinking_chars_per_step"))
    if tps is not None:
        return tps
    return _safe_scaled_ratio(_opt_nonneg_int(t.get("thinking_chars")), ps, 1.0)


def _eval_turn_think_ratio_pct(t: dict[str, Any]) -> float | None:
    ps = _safe_count(t.get("planner_steps"))
    if ps <= 0:
        return None
    tr = _safe_num(t.get("thinking_step_ratio"))
    if tr is not None:
        return _safe_scaled_val(tr, 100.0)
    return _safe_scaled_ratio(_opt_nonneg_int(t.get("thinking_steps")), ps, 100.0)


def _eval_turn_falsify_per_10steps(t: dict[str, Any]) -> float | None:
    ps = _safe_count(t.get("planner_steps"))
    return _safe_scaled_ratio(_opt_nonneg_int(t.get("falsification_signals")), ps, 10.0)


def _eval_turn_repeat_fail_per_10steps(t: dict[str, Any]) -> float | None:
    ps = _safe_count(t.get("planner_steps"))
    return _safe_scaled_ratio(_opt_nonneg_int(t.get("repeat_fail_loops")), ps, 10.0)


def _eval_turn_target_miss_pct(t: dict[str, Any]) -> float | None:
    ed = _safe_count(t.get("edits_attempted"))
    return _safe_scaled_ratio(_opt_nonneg_int(t.get("edits_missed_target")), ed, 100.0)


def _eval_turn_pushback_next_pct(t: dict[str, Any]) -> float | None:
    return _safe_scaled_val(_safe_num(t.get("owner_pushback_next")), 100.0)


def _eval_sess_step_weighted_depth(s: dict[str, Any]) -> float | None:
    sw = _safe_num(s.get("step_weighted_depth_score"))
    if sw is not None:
        return sw
    return _safe_num(s.get("mean_depth_score"))


def _eval_sess_think_per_step(s: dict[str, Any]) -> float | None:
    ps = _safe_count(s.get("planner_steps"))
    if ps <= 0:
        return None
    tps = _safe_num(s.get("thinking_chars_per_step"))
    if tps is not None:
        return tps
    return _safe_scaled_ratio(_opt_nonneg_int(s.get("thinking_chars_total")), ps, 1.0)


def _eval_sess_think_ratio_pct(s: dict[str, Any]) -> float | None:
    ps = _safe_count(s.get("planner_steps"))
    if ps <= 0:
        return None
    return _safe_scaled_val(_safe_num(s.get("thinking_step_ratio")), 100.0)


def _eval_sess_falsify_per_10steps(s: dict[str, Any]) -> float | None:
    ps = _safe_count(s.get("planner_steps"))
    if ps <= 0:
        return None
    fp10 = _safe_num(s.get("falsification_per_10steps"))
    if fp10 is not None:
        return fp10
    return _safe_scaled_ratio(_opt_nonneg_int(s.get("falsification_signals_total")), ps, 10.0)


def _is_clean_fifo_turn(t: dict[str, Any]) -> bool:
    """Fail closed on bool/float/str/non-zero fifo_drift_tainted; allow explicit int 0 or absent key."""
    v = t.get("fifo_drift_tainted")
    if v is None:
        return True
    return isinstance(v, int) and not isinstance(v, bool) and v == 0


def build_causal_attribution_map(
    sessions: list[dict[str, Any]],
    turns: list[dict[str, Any]],
    *,
    n_boot: int = 1000,
    seed: int = 42,
    fdr_alpha: float = 0.05,
) -> dict[str, Any]:
    """Run pre-registered observational attribution battery with global BH-FDR & placebo check."""
    clean_turns = [t for t in turns if _is_clean_fifo_turn(t)]
    edges: list[dict[str, Any]] = []

    def add_edge(
        *,
        factor_id: str,
        factor_label: str,
        outcome_id: str,
        outcome_label: str,
        mechanism: str,
        res: dict[str, Any],
        higher_is_better: bool,
        design_grade: str,
        endogeneity_warning: str = "",
    ) -> None:
        edges.append({
            "factor_id": factor_id,
            "factor_label": factor_label,
            "outcome_id": outcome_id,
            "outcome_label": outcome_label,
            "mechanism": mechanism,
            "estimator": res.get("estimator"),
            "design_grade": design_grade,
            "grade": "UNESTABLISHED",
            "direction": "UNESTABLISHED",
            "higher_is_better": higher_is_better,
            "endogeneity_warning": endogeneity_warning,
            "result": dict(res),
        })

    # --- 1. WITHIN-SESSION FIXED EFFECTS (same chat, clean non-drifted turns) ---
    # 1a. High context saturation (>150k vs <=80k tokens) restricted to turn_index >= 2 active turns
    add_edge(
        factor_id="high_context_saturation",
        factor_label="High context load (>150k vs <=80k tokens, turn>=2 same chat)",
        outcome_id="thinking_chars_per_step",
        outcome_label="Thinking chars per planner step",
        mechanism="Context saturation compresses per-step reasoning trace length.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: _gt_threshold(t.get("context_tokens_start"), 150000.0),
            control_filter_fn=lambda t: (
                _safe_count(t.get("turn_index")) >= 2
                and _safe_count(t.get("planner_steps")) >= 1
                and _in_nonneg_band_or_above(t.get("context_tokens_start"), 80000.0, 150000.0)
            ),
            outcome_fn=_eval_turn_think_per_step,
            n_boot=n_boot,
            seed=seed,
            alpha=fdr_alpha,
        ),
        higher_is_better=True,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Late-turn task exhaustion may co-vary with context growth despite turn>=2 filter.",
    )
    add_edge(
        factor_id="high_context_saturation",
        factor_label="High context load (>150k vs <=80k tokens, turn>=2 same chat)",
        outcome_id="thinking_step_ratio_pct",
        outcome_label="Steps with active thinking trace (%)",
        mechanism="Context saturation increases silent zero-thinking planner steps.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: _gt_threshold(t.get("context_tokens_start"), 150000.0),
            control_filter_fn=lambda t: (
                _safe_count(t.get("turn_index")) >= 2
                and _safe_count(t.get("planner_steps")) >= 1
                and _in_nonneg_band_or_above(t.get("context_tokens_start"), 80000.0, 150000.0)
            ),
            outcome_fn=_eval_turn_think_ratio_pct,
            n_boot=n_boot,
            seed=seed + 1,
            alpha=fdr_alpha,
        ),
        higher_is_better=True,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Late-turn task exhaustion may co-vary with context growth despite turn>=2 filter.",
    )
    add_edge(
        factor_id="high_context_saturation",
        factor_label="High context load (>150k vs <=80k tokens, turn>=2 same chat)",
        outcome_id="turn_target_miss_pct",
        outcome_label="Edit target-not-found miss rate on edit turns (%)",
        mechanism="Context rot degrades exact file-state recall during edits.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: _gt_threshold(t.get("context_tokens_start"), 150000.0),
            control_filter_fn=lambda t: (
                _safe_count(t.get("turn_index")) >= 2
                and _safe_count(t.get("edits_attempted")) >= 1
                and _in_nonneg_band_or_above(t.get("context_tokens_start"), 80000.0, 150000.0)
            ),
            outcome_fn=_eval_turn_target_miss_pct,
            n_boot=n_boot,
            seed=seed + 2,
            alpha=fdr_alpha,
        ),
        higher_is_better=False,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Late-turn task exhaustion and multi-edit file drift may co-vary with context growth despite turn>=2 filter.",
    )

    # 1b. Pre-first-step system injection load (>3KB vs <=1.5KB strictly BEFORE step 1 -> ZERO Stop-hook reverse causality!)
    add_edge(
        factor_id="pre_step1_system_bloat",
        factor_label="Pre-step-1 system/hook injection (>3KB vs <=1.5KB, same chat)",
        outcome_id="thinking_chars_per_step",
        outcome_label="Thinking chars per planner step",
        mechanism="Heavy boilerplate injected before first reasoning step may dilute attention.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: _gt_threshold(t.get("pre_first_step_injected_chars"), 3000.0),
            control_filter_fn=lambda t: (
                _safe_count(t.get("planner_steps")) >= 1
                and _in_nonneg_band_or_above(t.get("pre_first_step_injected_chars"), 1500.0, 3000.0)
            ),
            outcome_fn=_eval_turn_think_per_step,
            n_boot=n_boot,
            seed=seed + 3,
            alpha=fdr_alpha,
        ),
        higher_is_better=True,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Pre-step-1 memory/hook/advisory injections trigger selectively on turns with richer task context.",
    )
    add_edge(
        factor_id="pre_step1_system_bloat",
        factor_label="Pre-step-1 system/hook injection (>3KB vs <=1.5KB, same chat)",
        outcome_id="thinking_step_ratio_pct",
        outcome_label="Steps with active thinking trace (%)",
        mechanism="Pre-step-1 boilerplate may shift models toward shallow tool reflexes.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: _gt_threshold(t.get("pre_first_step_injected_chars"), 3000.0),
            control_filter_fn=lambda t: (
                _safe_count(t.get("planner_steps")) >= 1
                and _in_nonneg_band_or_above(t.get("pre_first_step_injected_chars"), 1500.0, 3000.0)
            ),
            outcome_fn=_eval_turn_think_ratio_pct,
            n_boot=n_boot,
            seed=seed + 4,
            alpha=fdr_alpha,
        ),
        higher_is_better=True,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Pre-step-1 memory/hook/advisory injections trigger selectively on turns with richer task context.",
    )

    # 1c. Peephole fragmentation on ACTIVE turns (tool_calls >= 3) -> step-normalized retry loops & pushback
    add_edge(
        factor_id="peephole_fragmentation",
        factor_label="Token-Guard peephole read blocking (active turns >=3 tools)",
        outcome_id="repeat_fail_per_10steps",
        outcome_label="Identical failing retry loops per 10 steps",
        mechanism="Blocked full-file reads trigger repetitive thrashing retries.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: (_opt_nonneg_int(t.get("peephole_fragmentation_events")) or 0) > 0,
            control_filter_fn=lambda t: (
                _safe_count(t.get("tool_calls")) >= 3
                and _opt_nonneg_int(t.get("peephole_fragmentation_events")) is not None
            ),
            outcome_fn=_eval_turn_repeat_fail_per_10steps,
            n_boot=n_boot,
            seed=seed + 5,
            alpha=fdr_alpha,
        ),
        higher_is_better=False,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Complex multi-file turns both trigger peephole guards and carry higher intrinsic difficulty.",
    )
    add_edge(
        factor_id="peephole_fragmentation",
        factor_label="Token-Guard peephole read blocking (active turns >=3 tools)",
        outcome_id="owner_pushback_next",
        outcome_label="Owner quality/depth pushback on next turn (%)",
        mechanism="Fragmented file reads degrade synthesis quality seen by owner.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: (_opt_nonneg_int(t.get("peephole_fragmentation_events")) or 0) > 0,
            control_filter_fn=lambda t: (
                _safe_count(t.get("tool_calls")) >= 3
                and _opt_nonneg_int(t.get("peephole_fragmentation_events")) is not None
            ),
            outcome_fn=_eval_turn_pushback_next_pct,
            n_boot=n_boot,
            seed=seed + 6,
            alpha=fdr_alpha,
        ),
        higher_is_better=False,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Complex multi-file turns both trigger peephole guards and carry higher intrinsic difficulty.",
    )

    # 1d. Scope-lock / P0-3 / admission mid-turn interruptions on ACTIVE turns (tool_calls >= 3)
    add_edge(
        factor_id="scope_lock_interrupts",
        factor_label="Mid-turn G3 scope-lock / P0-3 / admission blocks (active turns >=3 tools)",
        outcome_id="repeat_fail_per_10steps",
        outcome_label="Identical failing retry loops per 10 steps",
        mechanism="Mid-reasoning hook denials derail verification chains into retry loops.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: (_opt_nonneg_int(t.get("scope_lock_interrupts")) or 0) > 0,
            control_filter_fn=lambda t: (
                _safe_count(t.get("tool_calls")) >= 3
                and _opt_nonneg_int(t.get("scope_lock_interrupts")) is not None
            ),
            outcome_fn=_eval_turn_repeat_fail_per_10steps,
            n_boot=n_boot,
            seed=seed + 7,
            alpha=fdr_alpha,
        ),
        higher_is_better=False,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Turns attempting sensitive/cross-repo operations trigger scope locks more often.",
    )
    add_edge(
        factor_id="scope_lock_interrupts",
        factor_label="Mid-turn G3 scope-lock / P0-3 / admission blocks (active turns >=3 tools)",
        outcome_id="owner_pushback_next",
        outcome_label="Owner quality/depth pushback on next turn (%)",
        mechanism="Interrupted turns produce partial or noisy answers.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: (_opt_nonneg_int(t.get("scope_lock_interrupts")) or 0) > 0,
            control_filter_fn=lambda t: (
                _safe_count(t.get("tool_calls")) >= 3
                and _opt_nonneg_int(t.get("scope_lock_interrupts")) is not None
            ),
            outcome_fn=_eval_turn_pushback_next_pct,
            n_boot=n_boot,
            seed=seed + 8,
            alpha=fdr_alpha,
        ),
        higher_is_better=False,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Turns attempting sensitive/cross-repo operations trigger scope locks more often.",
    )

    # 1e. Pantheon pre-step-1 injections (OMNI_WORLD misroute vs clean none; PLANETARY vs none)
    add_edge(
        factor_id="pantheon_omni_misroute",
        factor_label="Pantheon OMNI_WORLD off-domain injection vs none in technical turn",
        outcome_id="thinking_chars_per_step",
        outcome_label="Thinking chars per planner step",
        mechanism="Irrelevant civil persona prompt injects distracting framing before reasoning.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: _opt_nonneg_int(t.get("pantheon_misroute_flag")) == 1,
            control_filter_fn=lambda t: (
                _safe_count(t.get("planner_steps")) >= 1
                and (
                    _opt_nonneg_int(t.get("pantheon_misroute_flag")) == 1
                    or (t.get("pantheon_mode") == "none" and _opt_nonneg_int(t.get("pantheon_misroute_flag")) == 0)
                )
            ),
            outcome_fn=_eval_turn_think_per_step,
            n_boot=n_boot,
            seed=seed + 9,
            alpha=fdr_alpha,
        ),
        higher_is_better=True,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Router activation depends on turn prompt wording, so turn complexity may co-vary with injection.",
    )
    add_edge(
        factor_id="pantheon_planetary_injection",
        factor_label="Pantheon PLANETARY technical lens injection vs none (same chat)",
        outcome_id="falsification_per_10steps",
        outcome_label="Strict thinking falsification probes per 10 steps",
        mechanism="Relevant engineering specialist lens may raise explicit falsification.",
        res=within_session_fixed_effects(
            clean_turns,
            treatment_fn=lambda t: t.get("pantheon_mode") == "planetary",
            control_filter_fn=lambda t: _safe_count(t.get("planner_steps")) >= 1 and t.get("pantheon_mode") in ("planetary", "none"),
            outcome_fn=_eval_turn_falsify_per_10steps,
            n_boot=n_boot,
            seed=seed + 10,
            alpha=fdr_alpha,
        ),
        higher_is_better=True,
        design_grade="ASSOCIATED_WITHIN_SESSION_FE",
        endogeneity_warning="Router activation depends on turn prompt wording, so turn complexity may co-vary with injection.",
    )

    # --- 2. STRATIFIED SESSION-LEVEL ATE (STRICTLY PRE-TREATMENT `prompt_task_type`!) ---
    hn_sessions = [s for s in sessions if s.get("model") in ("gemini-helium", "gemini-4-neon")]
    for oid, olabel, ofn, hib, s_off in (
        ("step_weighted_depth_score", "Step-weighted session cognitive depth score (0-100)", _eval_sess_step_weighted_depth, True, 20),
        ("thinking_chars_per_step", "Thinking chars per planner step", _eval_sess_think_per_step, True, 21),
        ("thinking_step_ratio_pct", "Steps with active thinking trace (%)", _eval_sess_think_ratio_pct, True, 22),
        ("falsification_per_10steps", "Strict thinking falsification probes per 10 steps", _eval_sess_falsify_per_10steps, True, 23),
        ("blind_edit_rate_pct", "Blind edits without prior read (%)", _eval_blind_edit_rate, False, 24),
        ("target_miss_rate_pct", "Pure target-not-found edit miss rate (%)", _eval_target_miss_rate, False, 25),
        ("verify_after_edit_pct", "Edit turns followed by successful live verification (%)", _eval_verify_after_edit_rate, True, 26),
        ("owner_pushback_pct", "Owner depth/quality pushback rate (%)", _eval_pushback_rate, False, 27),
    ):
        add_edge(
            factor_id="model_helium_vs_neon",
            factor_label="Model choice: Helium vs Neon (matched role x prompt_task x week x effort)",
            outcome_id=oid,
            outcome_label=olabel,
            mechanism="Model-level reasoning depth, thinking frequency, grounding, and edit precision.",
            res=stratified_session_ate(
                hn_sessions,
                treatment_fn=lambda s: s.get("model") == "gemini-helium",
                outcome_fn=ofn,
                stratum_keys=("role", "prompt_task_type", "iso_week", "effort"),
                n_boot=n_boot,
                seed=seed + s_off,
                alpha=fdr_alpha,
            ),
            higher_is_better=hib,
            design_grade="ASSOCIATED_STRATIFIED",
            endogeneity_warning="Observational model selection inside strata (owner may pick Neon on harder tasks).",
        )

    # 2b. 0k-Rotation vs Human Root (matched model x effort x prompt_task_type x week)
    hr_rot_sessions = [s for s in sessions if s.get("role") in ("human_root", "rotation")]
    for oid, olabel, ofn, hib, s_off in (
        ("step_weighted_depth_score", "Step-weighted session cognitive depth score (0-100)", _eval_sess_step_weighted_depth, True, 30),
        ("thinking_chars_per_step", "Thinking chars per planner step", _eval_sess_think_per_step, True, 31),
        ("blind_edit_rate_pct", "Blind edits without prior read (%)", _eval_blind_edit_rate, False, 32),
        ("target_miss_rate_pct", "Pure target-not-found edit miss rate (%)", _eval_target_miss_rate, False, 33),
    ):
        add_edge(
            factor_id="rotation_0k_loss",
            factor_label="0k-Rotation vs Human Root (matched model x effort x prompt_task x week)",
            outcome_id=oid,
            outcome_label=olabel,
            mechanism="Compressed handoff drops live file state unless agent re-grounds primary sources.",
            res=stratified_session_ate(
                hr_rot_sessions,
                treatment_fn=lambda s: s.get("role") == "rotation",
                outcome_fn=ofn,
                stratum_keys=("model", "effort", "prompt_task_type", "iso_week"),
                n_boot=n_boot,
                seed=seed + s_off,
                alpha=fdr_alpha,
            ),
            higher_is_better=hib,
            design_grade="ASSOCIATED_STRATIFIED",
            endogeneity_warning="Rotations occur predominantly on longer/harder multi-stage projects.",
        )

    # 2c. Pre-Dec-15 vs Post-Dec-15 interrupted time series holding model=gemini-4-neon fixed
    neon_dated = [s for s in sessions if s.get("model") == "gemini-4-neon" and _valid_iso_day(s.get("day"))]
    for oid, olabel, ofn, hib, s_off in (
        ("step_weighted_depth_score", "Step-weighted session cognitive depth score (0-100)", _eval_sess_step_weighted_depth, True, 40),
        ("thinking_chars_per_step", "Thinking chars per planner step", _eval_sess_think_per_step, True, 41),
        ("verify_after_edit_pct", "Edit turns followed by successful live verification (%)", _eval_verify_after_edit_rate, True, 42),
        ("owner_pushback_pct", "Owner depth/quality pushback rate (%)", _eval_pushback_rate, False, 43),
    ):
        add_edge(
            factor_id="post_dec15_harness_shift_neon_only",
            factor_label="Harness regime >= Dec 15 vs < Dec 15 (Neon ONLY, matched role x prompt_task x effort)",
            outcome_id=oid,
            outcome_label=olabel,
            mechanism="Isolates harness/hook/rule regime change from model switch by holding model=Neon fixed.",
            res=stratified_session_ate(
                neon_dated,
                treatment_fn=lambda s: _valid_iso_day(s.get("day")) >= "2026-12-15",
                outcome_fn=ofn,
                stratum_keys=("role", "prompt_task_type", "effort"),
                n_boot=n_boot,
                seed=seed + s_off,
                alpha=fdr_alpha,
            ),
            higher_is_better=hib,
            design_grade="INTERRUPTED_TIME_SERIES_UNADJUSTED",
            endogeneity_warning="Before/after time cut cannot exclude secular workload drift or upstream model updates.",
        )

    # --- 3. GLOBAL BENJAMINI-HOCHBERG FDR ADJUSTMENT ACROSS FULL HYPOTHESIS BATTERY ---
    p_vals = [
        e["result"]["p_value_raw"] if e["result"].get("p_value_raw") is not None else e["result"].get("p_value")
        for e in edges
    ]
    fdr = apply_bh_fdr(p_vals, alpha=fdr_alpha)
    for idx, edge in enumerate(edges):
        q_val = fdr["q_values"][idx]
        q_rej = fdr["rejected"][idx]
        edge["result"]["fdr_q_value"] = q_val
        edge["result"]["fdr_rejected"] = q_rej
        base_verdict = edge["result"].get("verdict", "UNESTABLISHED")
        eff_raw = edge["result"].get("effect_raw")
        eff = eff_raw if eff_raw is not None else edge["result"].get("effect")
        if base_verdict == "ESTABLISHED" and eff is not None and abs(float(eff)) > 0.0:
            if q_rej:
                edge["grade"] = edge["design_grade"]
                edge["direction"] = "IMPROVES" if (float(eff) > 0.0) == edge["higher_is_better"] else "DEGRADES"
            else:
                edge["result"]["verdict"] = "UNESTABLISHED"
                edge["result"]["reason"] = f"failed_bh_fdr(q={q_val}>alpha={fdr_alpha})"
                edge["grade"] = "UNESTABLISHED"
                edge["direction"] = "UNESTABLISHED"
        else:
            edge["grade"] = "UNESTABLISHED"
            edge["direction"] = "UNESTABLISHED"

    # --- 4. PLACEBO CUT-DATE SENSITIVITY CHECK (Dec 08 inside Pre-Dec-15 Neon window) ---
    neon_pre15 = [s for s in neon_dated if _valid_iso_day(s.get("day")) < "2026-12-15"]
    placebo_dec08 = stratified_session_ate(
        neon_pre15,
        treatment_fn=lambda s: _valid_iso_day(s.get("day")) >= "2026-12-08",
        outcome_fn=_eval_sess_think_per_step,
        stratum_keys=("role", "prompt_task_type", "effort"),
        n_boot=n_boot,
        seed=seed + 99,
        alpha=fdr_alpha,
    )

    established = [e for e in edges if e["grade"] != "UNESTABLISHED"]
    unestablished = [e for e in edges if e["grade"] == "UNESTABLISHED"]
    grade_rank = {
        "ASSOCIATED_WITHIN_SESSION_FE": 0,
        "ASSOCIATED_STRATIFIED": 1,
        "INTERRUPTED_TIME_SERIES_UNADJUSTED": 2,
    }
    established.sort(key=lambda e: (
        grade_rank.get(e["grade"], 9),
        float(e["result"].get("fdr_q_value") if e["result"].get("fdr_q_value") is not None else 1.0),
        str(e.get("factor_id") or ""),
        str(e.get("outcome_id") or ""),
    ))

    return {
        "schema": "causal_attribution_map.v2",
        "fdr_alpha": fdr_alpha,
        "tested_hypotheses": fdr["m_tested"],
        "established_count": len(established),
        "unestablished_count": len(unestablished),
        "established_edges": established,
        "unestablished_edges": unestablished,
        "placebo_dec08_neon_thinking_per_step": placebo_dec08,
    }
