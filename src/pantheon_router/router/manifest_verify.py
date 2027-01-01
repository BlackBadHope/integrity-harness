#!/usr/bin/env python3
"""Fail-closed Model Manifest Verifier (`single` and `factored_2head`) & Card Budget Selector.

Zero external dependencies (Python 3.10+ stdlib only).
Validates:
  - `head_mode` in {"single", "factored_2head"}
  - SHA-256 integrity for primary weights, `archetype_index_map.json`, and (for `factored_2head`)
    `arch_head_file` (`arch_head_sha256`) + `arch_index_map_file` (`archetype_head_index_map_sha256`)
  - Exact evaluation split denominators (`n_val`, `n_test_id`, `n_test_ru`, `n_ood >= min_n_ood`)
  - Calibration gates (`test_id_ece <= 0.08`, `test_ru_ece <= 0.18`) and `min_ablation_lift >= 0.15`
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import pathlib
import re
from typing import Any, Literal

from integration.router_bm25 import RouteCandidate

MAX_TOTAL_CONTEXT_BYTES = 20480
PROMPT_WRAPPER_RESERVE_BYTES = 4608
MAX_MOE_OVERHEAD_BYTES = 4500
DEFAULT_MAX_CARDS = 2

HeadMode = Literal["single", "factored_2head"]
RouterMode = Literal["model2vec_active", "model2vec_shadow", "onnx_active", "onnx_shadow", "bm25_fallback"]

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_HEAD_MODES = frozenset({"single", "factored_2head"})


@dataclasses.dataclass(frozen=True)
class SelectionDecision:
    selected_cards: tuple[RouteCandidate, ...]
    pruned_reasons: dict[str, str]
    router_mode: RouterMode
    total_context_bytes: int
    moe_overhead_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "selected_cards": [c.id for c in self.selected_cards],
            "pruned_reasons": dict(self.pruned_reasons),
            "router_mode": self.router_mode,
            "total_context_bytes": self.total_context_bytes,
            "moe_overhead_bytes": self.moe_overhead_bytes,
        }


def admit_cards(
    candidates: tuple[RouteCandidate, ...] | list[RouteCandidate],
    *,
    spine_bytes: int = 0,
    task_bytes: int = 0,
    max_cards: int = DEFAULT_MAX_CARDS,
    router_mode: RouterMode = "bm25_fallback",
    min_prob: float = 0.15,
    min_rel_prob_ratio: float = 0.35,
    min_second_card_prob: float = 0.35,
    min_mmr_gain: float = 0.05,
    max_moe_bytes: int = MAX_MOE_OVERHEAD_BYTES,
    max_total_bytes: int = MAX_TOTAL_CONTEXT_BYTES,
    wrapper_reserve_bytes: int = PROMPT_WRAPPER_RESERVE_BYTES,
    ood_fallback: bool = False,
    min_m2v_top1_score: float = 0.14,
) -> SelectionDecision:
    """Prune low-prob, low-diversity, or over-budget routed cards deterministically."""
    cap = max(1, int(max_cards))
    selected: list[RouteCandidate] = []
    pruned: dict[str, str] = {}
    moe_bytes = 0
    base_bytes = max(0, int(spine_bytes)) + max(0, int(task_bytes))
    reserve_bytes = max(0, int(wrapper_reserve_bytes))
    if ood_fallback:
        for c in candidates:
            pruned[c.id] = "ood_fallback"
        return SelectionDecision((), pruned, router_mode, base_bytes + reserve_bytes, 0)

    top_prob = float(candidates[0].prob) if candidates else 0.0
    top_score = float(candidates[0].score) if candidates else 0.0
    eff_top_prob: float | None = None
    eff_top_score: float | None = None
    primary_pruned_low = False
    is_m2v = str(router_mode).startswith("model2vec")

    for idx, c in enumerate(candidates):
        if len(selected) >= cap:
            pruned[c.id] = "card_cap"
            continue
        if c.prob < min_prob:
            pruned[c.id] = "low_prob"
            if idx == 0:
                primary_pruned_low = True
            continue
        if is_m2v and min_m2v_top1_score > 0.0 and not selected and c.score < min_m2v_top1_score:
            pruned[c.id] = "low_m2v_score"
            if idx == 0:
                primary_pruned_low = True
            continue
        if (selected or primary_pruned_low) and min_second_card_prob > 0.0 and c.prob < min_second_card_prob:
            pruned[c.id] = "low_second_card_prob"
            continue
        ref_prob = eff_top_prob if eff_top_prob is not None else top_prob
        ref_score = eff_top_score if eff_top_score is not None else top_score
        if min_rel_prob_ratio > 0.0 and ref_prob > 0.0 and selected and c.prob < (ref_prob * min_rel_prob_ratio):
            pruned[c.id] = "low_rel_prob"
            continue
        if is_m2v and ref_score > 0.0 and selected and c.score < (ref_score * 0.55):
            pruned[c.id] = "low_rel_prob"
            continue
        if c.mmr_gain < min_mmr_gain and selected:
            pruned[c.id] = "low_diversity"
            continue
        if base_bytes + c.compiled_bytes + reserve_bytes > max_total_bytes:
            pruned[c.id] = "budget"
            continue
        if moe_bytes + c.compiled_bytes > max_moe_bytes and selected:
            pruned[c.id] = "budget"
            continue
        if not selected:
            eff_top_prob = float(c.prob)
            eff_top_score = float(c.score)
        selected.append(c)
        moe_bytes += c.compiled_bytes

    max_ctx = base_bytes + max((c.compiled_bytes for c in selected), default=0) + reserve_bytes
    return SelectionDecision(tuple(selected), pruned, router_mode, max_ctx, moe_bytes)


def _fail(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "router_mode": "bm25_fallback", "reason": reason}
    out.update(extra)
    return out


def _parse_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    fv = float(val)
    return fv if math.isfinite(fv) else None


def _parse_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    return val if val >= 0 else None


def _resolve_jailed_child(parent_dir: pathlib.Path, rel_name: str) -> pathlib.Path | None:
    clean = str(rel_name or "").strip()
    if not clean or "/" in clean and clean.startswith("/"):
        return None
    root = parent_dir.resolve()
    cand = (root / clean).resolve()
    if not cand.is_relative_to(root):
        return None
    return cand


def _verify_sha256(path: pathlib.Path, expected_hex: str) -> bool:
    exp = str(expected_hex or "").strip().lower()
    if not _SHA256_RE.fullmatch(exp) or not path.is_file():
        return False
    return hashlib.sha256(path.read_bytes()).hexdigest() == exp


def verify_model_manifest(
    manifest_path: pathlib.Path,
    *,
    expected_registry_sha256: str,
    artifact_path: pathlib.Path | None = None,
    onnx_path: pathlib.Path | None = None,
    index_map_path: pathlib.Path | None = None,
    min_required_lift: float = 0.15,
    max_allowed_ece: float = 0.08,
    max_allowed_ru_ece: float = 0.18,
    min_n_ood: int = 100,
) -> dict[str, Any]:
    """Fail-closed supply-chain verifier for `single` and `factored_2head` router releases."""
    mp = pathlib.Path(manifest_path)
    if not mp.is_file():
        return _fail("manifest_missing")
    try:
        m = json.loads(mp.read_text(encoding="utf-8"))
    except Exception as exc:
        return _fail(f"manifest_invalid_json:{type(exc).__name__}")
    if not isinstance(m, dict):
        return _fail(f"manifest_not_object:{type(m).__name__}")

    req_keys = (
        "model_version",
        "head_mode",
        "registry_sha256",
        "archetype_index_map_sha256",
        "min_ablation_lift",
        "ece_score",
        "test_id_ece",
        "n_val",
        "n_test_id",
        "n_test_ru",
        "n_ood",
    )
    missing = [k for k in req_keys if k not in m or m.get(k) is None]
    if missing:
        return _fail(f"manifest_missing_keys:{','.join(missing)}")

    head_mode = str(m["head_mode"]).strip()
    if head_mode not in _VALID_HEAD_MODES:
        return _fail(f"invalid_head_mode:{head_mode}")

    expected_art_sha = str(m.get("artifact_sha256") or m.get("onnx_sha256") or "").strip().lower()
    if not _SHA256_RE.fullmatch(expected_art_sha):
        return _fail("invalid_artifact_sha256")

    if str(m["registry_sha256"]).strip().lower() != str(expected_registry_sha256).strip().lower():
        return _fail("registry_sha256_mismatch")

    # Split denominators (required exact N)
    n_val = _parse_nonneg_int(m["n_val"])
    n_test_id = _parse_nonneg_int(m["n_test_id"])
    n_test_ru = _parse_nonneg_int(m["n_test_ru"])
    n_ood = _parse_nonneg_int(m["n_ood"])
    if n_val is None or n_val < 1:
        return _fail("invalid_n_val")
    if n_test_id is None or n_test_id < 1:
        return _fail("invalid_n_test_id")
    if n_test_ru is None:
        return _fail("invalid_n_test_ru")
    if n_ood is None or n_ood < int(min_n_ood):
        return _fail(f"n_ood_below_gate:{n_ood}<{min_n_ood}")

    # Calibration and ablation lift gates
    lift_val = _parse_finite_float(m["min_ablation_lift"])
    ece_val = _parse_finite_float(m["ece_score"])
    id_ece_val = _parse_finite_float(m["test_id_ece"])
    if lift_val is None or ece_val is None or id_ece_val is None:
        return _fail("invalid_manifest_metric_value")
    if lift_val < min_required_lift:
        return _fail("ablation_lift_below_gate")
    if ece_val > max_allowed_ece or id_ece_val > max_allowed_ece:
        return _fail("test_id_ece_above_gate")

    ru_ece_raw = m.get("test_ru_ece")
    if n_test_ru > 0 or ru_ece_raw is not None:
        ru_ece_val = _parse_finite_float(ru_ece_raw)
        if ru_ece_val is None:
            return _fail("missing_or_invalid_test_ru_ece")
        if ru_ece_val > max_allowed_ru_ece:
            return _fail("test_ru_ece_above_gate")
    else:
        ru_ece_val = None

    rel_dir = mp.parent.resolve()

    # Primary artifact SHA-256 verification
    primary_path = artifact_path if artifact_path is not None else onnx_path
    if primary_path is None:
        art_name = str(m.get("artifact_file") or m.get("onnx_file") or "").strip()
        if not art_name:
            return _fail("artifact_file_missing_in_manifest")
        primary_path = _resolve_jailed_child(rel_dir, art_name)
        if primary_path is None:
            return _fail("artifact_path_escape")
    if not primary_path.is_file():
        return _fail("artifact_file_missing")
    if not _verify_sha256(primary_path, expected_art_sha):
        return _fail("artifact_sha256_mismatch")

    # Index map SHA-256 verification
    imap_path = index_map_path if index_map_path is not None else (rel_dir / "archetype_index_map.json")
    if not imap_path.is_file():
        return _fail("archetype_index_map_missing")
    if not _verify_sha256(imap_path, str(m["archetype_index_map_sha256"])):
        return _fail("archetype_index_map_sha256_mismatch")

    # Mode-specific second head verification
    arch_head_sha: str | None = None
    if head_mode == "factored_2head":
        ah_name = str(m.get("arch_head_file") or "").strip()
        ah_sha = str(m.get("arch_head_sha256") or "").strip().lower()
        ai_name = str(m.get("arch_index_map_file") or "").strip()
        ai_sha = str(m.get("archetype_head_index_map_sha256") or "").strip().lower()
        if not ah_name or not _SHA256_RE.fullmatch(ah_sha):
            return _fail("missing_or_invalid_arch_head_sha256")
        if not ai_name or not _SHA256_RE.fullmatch(ai_sha):
            return _fail("missing_or_invalid_arch_index_map_sha256")
        ah_path = _resolve_jailed_child(rel_dir, ah_name)
        ai_path = _resolve_jailed_child(rel_dir, ai_name)
        if ah_path is None or not ah_path.is_file():
            return _fail("arch_head_file_missing")
        if ai_path is None or not ai_path.is_file():
            return _fail("arch_index_map_file_missing")
        if not _verify_sha256(ah_path, ah_sha):
            return _fail("arch_head_sha256_mismatch")
        if not _verify_sha256(ai_path, ai_sha):
            return _fail("archetype_head_index_map_sha256_mismatch")
        arch_head_sha = ah_sha
    else:
        if str(m.get("arch_head_file") or "").strip():
            return _fail("unexpected_arch_head_in_single_mode")

    is_m2v = str(m.get("runtime", "")).startswith("model2vec")
    shadow = bool(m.get("shadow_only", True))
    mode: RouterMode = (
        ("model2vec_shadow" if shadow else "model2vec_active")
        if is_m2v
        else ("onnx_shadow" if shadow else "onnx_active")
    )
    return {
        "ok": True,
        "router_mode": mode,
        "head_mode": head_mode,
        "runtime": str(m.get("runtime", "model2vec_stdlib_v2")),
        "model_version": str(m["model_version"]),
        "registry_sha256": str(m["registry_sha256"]),
        "artifact_sha256": expected_art_sha,
        "arch_head_sha256": arch_head_sha,
        "splits": {
            "n_val": n_val,
            "n_test_id": n_test_id,
            "n_test_ru": n_test_ru,
            "n_ood": n_ood,
        },
        "calibration": {
            "test_id_ece": id_ece_val,
            "test_ru_ece": ru_ece_val,
        },
    }
