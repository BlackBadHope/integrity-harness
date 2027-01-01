"""Campaign schema validator (`xyz.campaign.v1`), canonical vector hashing, and constraint evaluation."""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

from .security import HardWallError, assert_no_secrets_in_obj, sha256_canonical

CAMPAIGN_SCHEMA = "xyz.campaign.v1"
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VALID_ADAPTERS = frozenset({"python_callable", "cli_command", "http_ro_probe"})
VALID_DIRECTIONS = frozenset({"min", "max", "constraint"})
VALID_HARD_OPS = frozenset({">", ">=", "<", "<=", "==", "!="})
VALID_RISK_CLASSES = frozenset({"reversible_local", "read_only", "concurrent_rw", "security_boundary", "prod_gated"})
VALID_DRIFT_POLICIES = frozenset({"halt", "quarantine_confirm_retry"})


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant disallowed in campaign.json: {token!r}")


def canonical_vector(vector: dict[str, str], factor_ids: list[str] | None = None) -> dict[str, str]:
    if factor_ids is not None:
        return {fid: str(vector[fid]) for fid in factor_ids}
    return {str(k): str(v) for k, v in sorted(vector.items())}


def vector_id(vector: dict[str, str]) -> str:
    return sha256_canonical(sorted((str(k), str(v)) for k, v in vector.items()))[:16]


def vector_run_hash(
    *,
    campaign_id: str,
    spec_sha256: str,
    vector: dict[str, str],
    category_id: str,
    replicate: int,
    stage: str = "",
) -> str:
    payload = {
        "campaign_id": str(campaign_id),
        "spec_sha256": str(spec_sha256),
        "vector": sorted((str(k), str(v)) for k, v in vector.items()),
        "category_id": str(category_id),
        "replicate": int(replicate),
        "stage": str(stage),
    }
    return sha256_canonical(payload)[:24]


def baseline_vector(campaign: dict[str, Any]) -> dict[str, str]:
    return {f["id"]: str(f.get("baseline", "0")) for f in campaign["factors"]}


def eval_hard_fail(value: float, rule: dict[str, Any] | None) -> bool:
    """Return True if a metric value triggers its hard_fail threshold (fail-closed on NaN/Inf)."""
    if not rule:
        return False
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(float(value)):
        return True
    op = str(rule.get("op") or "").strip()
    thresh = float(rule["value"])
    v = float(value)
    if op == ">":
        return v > thresh
    if op == ">=":
        return v >= thresh
    if op == "<":
        return v < thresh
    if op == "<=":
        return v <= thresh
    if op == "==":
        return v == thresh
    if op == "!=":
        return v != thresh
    return True


def is_vector_feasible(vector: dict[str, str], constraints: list[dict[str, Any]] | None) -> tuple[bool, str]:
    """Evaluate all `forbid_combo` and `requires` constraints fail-closed."""
    for c in constraints or []:
        cid = str(c.get("id") or "constraint")
        ctype = str(c.get("type") or "").strip().lower()
        if ctype == "forbid_combo":
            when = c.get("when") or {}
            if when and all(str(vector.get(fid, "")) in {str(x) for x in vals} for fid, vals in when.items()):
                return False, f"{cid}:{c.get('reason', 'forbidden_combo')}"
        elif ctype == "requires":
            cond = c.get("if") or {}
            req = c.get("then") or {}
            if cond and all(str(vector.get(fid, "")) in {str(x) for x in vals} for fid, vals in cond.items()):
                if not all(str(vector.get(fid, "")) in {str(x) for x in vals} for fid, vals in req.items()):
                    return False, f"{cid}:{c.get('reason', 'missing_required_level')}"
    return True, ""


def validate_campaign(campaign: Any) -> dict[str, Any]:
    """Validate an xyz.campaign.v1 dict; returns {ok, errors, warnings, spec_sha256, factor_count, category_count}."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(campaign, dict):
        return {"ok": False, "errors": ["campaign_not_dict"], "warnings": []}

    try:
        assert_no_secrets_in_obj(campaign, context="campaign.json")
    except HardWallError as exc:
        errors.append(str(exc))

    if campaign.get("schema") != CAMPAIGN_SCHEMA:
        errors.append(f"schema must be {CAMPAIGN_SCHEMA!r}, got {campaign.get('schema')!r}")
    cid = str(campaign.get("campaign_id") or "").strip()
    if not cid:
        errors.append("campaign_id is required")
    target_sys = str(campaign.get("target_system") or "").strip()
    if not target_sys:
        errors.append("target_system is required")

    probe = campaign.get("probe")
    if not isinstance(probe, dict):
        errors.append("probe object is required")
    else:
        adapter = str(probe.get("adapter") or "").strip()
        if adapter not in VALID_ADAPTERS:
            errors.append(f"probe.adapter must be one of {sorted(VALID_ADAPTERS)}, got {adapter!r}")
        if "warm_worker" in probe and not isinstance(probe["warm_worker"], bool):
            errors.append(f"probe.warm_worker must be a bool, got {probe['warm_worker']!r}")
        if "warm_max_calls" in probe:
            wmc = probe["warm_max_calls"]
            if isinstance(wmc, bool) or not isinstance(wmc, int) or wmc < 1:
                errors.append(f"probe.warm_max_calls must be an int >= 1, got {wmc!r}")

    factors = campaign.get("factors")
    factor_ids: list[str] = []
    factor_levels: dict[str, set[str]] = {}
    if not isinstance(factors, list) or not factors:
        errors.append("factors must be a non-empty list")
    else:
        for i, f in enumerate(factors):
            if not isinstance(f, dict):
                errors.append(f"factors[{i}] must be a dict")
                continue
            fid = str(f.get("id") or "").strip()
            if not fid:
                errors.append(f"factors[{i}].id is required")
                continue
            if fid in factor_levels:
                errors.append(f"duplicate factor id: {fid}")
                continue
            factor_ids.append(fid)
            levels = f.get("levels")
            base = str(f.get("baseline", "0"))
            if not isinstance(levels, dict) or len(levels) < 2:
                errors.append(f"factor {fid} must define at least 2 levels (baseline + >=1 variant)")
                continue
            level_keys = {str(k) for k in levels.keys()}
            if len(level_keys) != len(levels):
                errors.append(f"factor {fid} has colliding level keys after string normalization")
            if base not in level_keys:
                errors.append(f"factor {fid} baseline {base!r} missing from levels")
            if "cost_weight" in f:
                cw = f["cost_weight"]
                if isinstance(cw, bool) or not isinstance(cw, (int, float)) or not math.isfinite(float(cw)) or float(cw) < 0.0:
                    errors.append(f"factor {fid} cost_weight must be a non-negative finite number, got {cw!r}")
            if "pin_for_interactions" in f and not isinstance(f["pin_for_interactions"], bool):
                errors.append(f"factor {fid} pin_for_interactions must be a bool, got {f['pin_for_interactions']!r}")
            factor_levels[fid] = level_keys

    categories = campaign.get("categories")
    cat_ids: set[str] = set()
    if not isinstance(categories, list) or not categories:
        errors.append("categories must be a non-empty list")
    else:
        for i, c in enumerate(categories):
            if not isinstance(c, dict):
                errors.append(f"categories[{i}] must be a dict")
                continue
            cat_id = str(c.get("id") or "").strip()
            if not cat_id:
                errors.append(f"categories[{i}].id is required")
            elif not _SAFE_SLUG_RE.match(cat_id) or ".." in cat_id:
                errors.append(f"categories[{i}].id must be a safe slug (no path traversal): {cat_id!r}")
            elif cat_id in cat_ids:
                errors.append(f"duplicate category id: {cat_id}")
            else:
                cat_ids.add(cat_id)
            rc = str(c.get("risk_class") or "reversible_local")
            if rc not in VALID_RISK_CLASSES:
                errors.append(f"category {cat_id}: invalid risk_class {rc!r} (allowed: {sorted(VALID_RISK_CLASSES)})")

    metrics = campaign.get("metrics")
    metric_ids: set[str] = set()
    objective_count = 0
    if not isinstance(metrics, list) or not metrics:
        errors.append("metrics must be a non-empty list")
    else:
        for i, m in enumerate(metrics):
            if not isinstance(m, dict):
                errors.append(f"metrics[{i}] must be a dict")
                continue
            mid = str(m.get("id") or "").strip()
            if not mid:
                errors.append(f"metrics[{i}].id is required")
            elif mid in metric_ids:
                errors.append(f"duplicate metric id: {mid}")
            else:
                metric_ids.add(mid)
            direction = str(m.get("direction") or "").strip()
            if direction not in VALID_DIRECTIONS:
                errors.append(f"metric {mid} direction must be min|max|constraint, got {direction!r}")
            elif direction in ("min", "max"):
                objective_count += 1
            if "weight" in m:
                w_raw = m["weight"]
                if isinstance(w_raw, bool) or not isinstance(w_raw, (int, float)) or not math.isfinite(float(w_raw)) or float(w_raw) <= 0.0:
                    errors.append(f"metric {mid} weight must be a positive finite number, got {w_raw!r}")
            for nf_key in ("noise_floor_abs", "noise_floor_rel"):
                if nf_key in m:
                    nf_raw = m[nf_key]
                    if isinstance(nf_raw, bool) or not isinstance(nf_raw, (int, float)) or not math.isfinite(float(nf_raw)) or float(nf_raw) < 0.0:
                        errors.append(f"metric {mid} {nf_key} must be a non-negative finite number, got {nf_raw!r}")
            hf = m.get("hard_fail")
            if hf is not None:
                if not isinstance(hf, dict) or str(hf.get("op")) not in VALID_HARD_OPS or "value" not in hf:
                    errors.append(f"metric {mid} invalid hard_fail rule: {hf!r}")
                else:
                    hv = hf["value"]
                    if isinstance(hv, bool) or not isinstance(hv, (int, float)) or not math.isfinite(float(hv)):
                        errors.append(f"metric {mid} hard_fail.value must be a finite number, got {hv!r}")
    if objective_count == 0:
        errors.append("at least one metric with direction min or max is required")

    constraints = campaign.get("constraints") or []
    if not isinstance(constraints, list):
        errors.append("constraints must be a list")
    else:
        for idx, c in enumerate(constraints):
            if not isinstance(c, dict):
                errors.append(f"constraints[{idx}] must be a dict")
                continue
            ctype = str(c.get("type") or "").strip().lower()
            if ctype not in ("forbid_combo", "requires"):
                errors.append(f"constraints[{idx}].type must be forbid_combo|requires")
                continue
            blocks = [c.get("when")] if ctype == "forbid_combo" else [c.get("if"), c.get("then")]
            for blk in blocks:
                if not isinstance(blk, dict) or not blk:
                    errors.append(f"constraints[{idx}] missing condition dict")
                    continue
                for fid, vals in blk.items():
                    if fid not in factor_levels:
                        errors.append(f"constraints[{idx}] references unknown factor {fid!r}")
                    elif not isinstance(vals, list) or len(vals) == 0 or not all(str(v) in factor_levels[fid] for v in vals):
                        errors.append(f"constraints[{idx}] invalid or empty level(s) for {fid}: {vals!r}")
            if ctype == "requires" and isinstance(c.get("if"), dict) and isinstance(c.get("then"), dict):
                if_blk = c["if"]
                then_blk = c["then"]
                for shared_fid in set(if_blk.keys()) & set(then_blk.keys()):
                    iv = if_blk[shared_fid]
                    tv = then_blk[shared_fid]
                    if isinstance(iv, list) and isinstance(tv, list):
                        if not ({str(x) for x in iv} & {str(x) for x in tv}):
                            errors.append(
                                f"constraints[{idx}] unsatisfiable requires rule: factor {shared_fid!r} has disjoint levels in 'if' and 'then'"
                            )

    if not errors:
        b0 = baseline_vector(campaign)
        ok_b0, reason_b0 = is_vector_feasible(b0, constraints)
        if not ok_b0:
            errors.append(f"baseline B0 violates constraint: {reason_b0}")

    raw_budget = campaign.get("budget")
    if raw_budget is not None and not isinstance(raw_budget, dict):
        errors.append(f"budget must be a dict, got {type(raw_budget).__name__}")
    budget = raw_budget if isinstance(raw_budget, dict) else {}
    if budget:
        if "replicates" in budget:
            reps_raw = budget["replicates"]
            if isinstance(reps_raw, bool) or not isinstance(reps_raw, int) or reps_raw < 1:
                errors.append(f"budget.replicates must be an int >= 1, got {reps_raw!r}")
            elif reps_raw == 1:
                warnings.append("budget.replicates=1 disables IQR noise floor estimation; recommend >=2")
        for int_key in ("max_evals", "pacer_60m_cap", "rtb_every_factors", "hv_plateau_waves", "max_tier2_pairs", "max_tier3_waves", "beam_width", "max_drift_events"):
            if int_key in budget:
                v = budget[int_key]
                if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                    errors.append(f"budget.{int_key} must be an int >= 1, got {v!r}")
        for flt_key in ("max_wall_s", "hv_plateau_eps"):
            if flt_key in budget:
                v = budget[flt_key]
                if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) or float(v) <= 0.0:
                    errors.append(f"budget.{flt_key} must be a positive finite number, got {v!r}")
        if "rtb_rel_tol" in budget:
            rv = budget["rtb_rel_tol"]
            if isinstance(rv, bool) or not isinstance(rv, (int, float)) or not math.isfinite(float(rv)) or float(rv) < 0.0:
                errors.append(f"budget.rtb_rel_tol must be a non-negative finite number, got {rv!r}")
        if "rtb_drift_policy" in budget:
            dp = str(budget["rtb_drift_policy"] or "").strip().lower()
            if dp not in VALID_DRIFT_POLICIES:
                errors.append(f"budget.rtb_drift_policy must be one of {sorted(VALID_DRIFT_POLICIES)}, got {budget['rtb_drift_policy']!r}")
        if "include_inactive_in_pairs" in budget and not isinstance(budget["include_inactive_in_pairs"], bool):
            errors.append(f"budget.include_inactive_in_pairs must be a bool, got {budget['include_inactive_in_pairs']!r}")
        if "randomize_order" in budget and not isinstance(budget["randomize_order"], bool):
            errors.append(f"budget.randomize_order must be a bool, got {budget['randomize_order']!r}")
        if "rtb_in_factorial" in budget and not isinstance(budget["rtb_in_factorial"], bool):
            errors.append(f"budget.rtb_in_factorial must be a bool, got {budget['rtb_in_factorial']!r}")
        if "seed" in budget:
            sv = budget["seed"]
            if isinstance(sv, bool) or not isinstance(sv, int):
                errors.append(f"budget.seed must be an int, got {sv!r}")

    def _norm_keys(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {str(k): _norm_keys(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_norm_keys(x) for x in obj]
        return obj

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "spec_sha256": sha256_canonical(_norm_keys(campaign)) if not errors else "",
        "factor_count": len(factor_ids),
        "category_count": len(cat_ids),
        "metric_count": len(metric_ids),
    }


def load_campaign(campaign_dir: Path) -> tuple[dict[str, Any], Path, str]:
    """Load and validate campaign.json from campaign_dir (binding python_callable probe script SHA-256 into spec_sha256)."""
    import os
    from .security import assert_no_reparse_in_chain, hash_file_raw, strip_win_long_prefix

    p = campaign_dir if campaign_dir.is_file() else (campaign_dir / "campaign.json")
    assert_no_reparse_in_chain(p, label="campaign_json")
    if not p.exists():
        raise FileNotFoundError(f"campaign.json not found at {p}")
    data = json.loads(p.read_text(encoding="utf-8"), parse_constant=_reject_non_finite)
    res = validate_campaign(data)
    if not res["ok"]:
        raise ValueError("Invalid campaign.json: " + "; ".join(res["errors"]))
    spec_sha = res["spec_sha256"]
    probe = data.get("probe") or {}
    if probe.get("adapter") == "python_callable":
        cdir = p.parent
        raw_cdir = Path(strip_win_long_prefix(os.path.abspath(str(cdir))))
        assert_no_reparse_in_chain(raw_cdir, label="campaign_dir")
        script_rel = str(probe.get("script") or "probe.py")
        unnorm_sp = Path(script_rel) if Path(script_rel).is_absolute() else (raw_cdir / script_rel)
        assert_no_reparse_in_chain(unnorm_sp, label="probe_script")
        raw_sp = Path(strip_win_long_prefix(os.path.abspath(str(unnorm_sp))))
        assert_no_reparse_in_chain(raw_sp, label="probe_script")
        if raw_sp.exists() and raw_sp.is_file():
            try:
                raw_sp.resolve().relative_to(raw_cdir.resolve())
                _, probe_sha, _ = hash_file_raw(raw_sp)
                spec_sha = sha256_canonical({"campaign_sha256": spec_sha, "probe_script_sha256": probe_sha})
            except ValueError:
                pass
    return data, p, spec_sha
