#!/usr/bin/env python3
"""Deterministic Hybrid Lexical-Semantic Domain Anchor Fusion & Non-Tech Misroute Shield.

Pure-Python stdlib (<0.2 ms CPU, 0 MiB VRAM, zero external deps).
Loads multi-section `router/anchors_generic.json` lazily via `schemas.compiler.resolve_bank_root()`
so `tech_domain_anchors`, `non_tech_required_anchors`, and `pair_overrides` remain strictly separated
without silent overwrites of duplicate domain IDs.
"""
from __future__ import annotations

import json
import pathlib
import re
import threading
from typing import Any

from schemas.compiler import resolve_bank_root

_CACHE_LOCK = threading.RLock()
_COMPILED_CACHE: dict[tuple[str, int], dict[str, Any]] = {}


def _load_compiled_anchors(bank_root: pathlib.Path | str | None = None) -> dict[str, Any]:
    root = resolve_bank_root(bank_root)
    anchor_path = (root / "router" / "anchors_generic.json").resolve()
    st = anchor_path.stat()
    cache_key = (str(anchor_path), int(st.st_mtime_ns))
    with _CACHE_LOCK:
        cached = _COMPILED_CACHE.get(cache_key)
        if cached is not None:
            return cached

    raw = json.loads(anchor_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("anchors_generic.json root must be a JSON object")
    for req in ("tech_domain_anchors", "non_tech_required_anchors", "pair_overrides"):
        if req not in raw:
            raise ValueError(f"anchors_generic.json missing required section: {req}")

    tech_compiled = {
        str(dom_id): re.compile(str(pat))
        for dom_id, pat in dict(raw["tech_domain_anchors"]).items()
    }
    non_tech_compiled = {
        str(dom_id): re.compile(str(pat))
        for dom_id, pat in dict(raw["non_tech_required_anchors"]).items()
    }
    overrides_compiled: list[dict[str, Any]] = []
    for item in list(raw["pair_overrides"]):
        ov = dict(item)
        for rx_key in ("unless_regex", "match_regex", "guard_regex"):
            if rx_key in ov and ov[rx_key]:
                ov[f"_{rx_key}"] = re.compile(str(ov[rx_key]))
        if "loser_subset_terms" in ov:
            ov["_loser_subset"] = {str(t).lower() for t in ov["loser_subset_terms"]}
        overrides_compiled.append(ov)

    bundle = {
        "path": str(anchor_path),
        "tech": tech_compiled,
        "non_tech": non_tech_compiled,
        "overrides": overrides_compiled,
    }
    with _CACHE_LOCK:
        if len(_COMPILED_CACHE) > 16:
            _COMPILED_CACHE.clear()
        _COMPILED_CACHE[cache_key] = bundle
    return bundle


def compute_domain_anchor_adjustments(
    task_text: str,
    *,
    bank_root: pathlib.Path | str | None = None,
) -> dict[str, float]:
    """Return bounded additive ranking adjustments per domain_id from deterministic lexical anchors.

    Applied strictly to ranking score (NEVER pre-Platt) in Model2VecProfessionRouter.
    """
    text = str(task_text or "")
    if not text.strip():
        return {}

    bundle = _load_compiled_anchors(bank_root)
    tech_map: dict[str, re.Pattern[str]] = bundle["tech"]
    non_tech_map: dict[str, re.Pattern[str]] = bundle["non_tech"]
    overrides: list[dict[str, Any]] = bundle["overrides"]

    adjustments: dict[str, float] = {}
    tech_hits: dict[str, int] = {}
    matched_terms: dict[str, set[str]] = {}
    for dom_id, rx in tech_map.items():
        matches = {m.group(0).strip().lower() for m in rx.finditer(text)}
        if matches:
            tech_hits[dom_id] = len(matches)
            matched_terms[dom_id] = matches

    # Phase 1: Hit-dropping disambiguation overrides
    for ov in overrides:
        kind = str(ov.get("kind") or "")
        if kind == "drop_hit_if_subset":
            w_min = int(ov.get("winner_min_hits", 1))
            if not any(tech_hits.get(w, 0) >= w_min for w in ov.get("winner_domains", [])):
                continue
            unless_rx = ov.get("_unless_regex")
            if unless_rx is not None and unless_rx.search(text):
                continue
            loser = str(ov["loser_domain"])
            max_h = ov.get("loser_max_hits")
            if max_h is not None and tech_hits.get(loser, 0) > int(max_h):
                continue
            terms = matched_terms.get(loser)
            if terms and terms.issubset(ov.get("_loser_subset", set())):
                tech_hits.pop(loser, None)
        elif kind == "drop_hit_if_max":
            w_min = int(ov.get("winner_min_hits", 1))
            if not any(tech_hits.get(w, 0) >= w_min for w in ov.get("winner_domains", [])):
                continue
            loser = str(ov["loser_domain"])
            if tech_hits.get(loser, 0) <= int(ov.get("loser_max_hits", 1)):
                tech_hits.pop(loser, None)
        elif kind == "drop_hit_if_regex":
            loser = str(ov["loser_domain"])
            m_rx = ov.get("_match_regex")
            if tech_hits.get(loser, 0) >= 1 and m_rx is not None and m_rx.search(text):
                tech_hits.pop(loser, None)

    for dom_id, n_hits in tech_hits.items():
        boost = min(0.28, 0.02 + 0.07 * n_hits)
        adjustments[dom_id] = round(boost, 4)

    # Phase 2: Cross-domain anti-hijack penalties
    for ov in overrides:
        kind = str(ov.get("kind") or "")
        if kind not in ("penalize_when_absent", "penalize_when_all_absent", "penalize_when_regex_absent"):
            continue
        t_min = int(ov.get("trigger_min_hits", 1))
        if not any(tech_hits.get(d, 0) >= t_min for d in ov.get("trigger_any_domains", [])):
            continue
        target = str(ov["target_domain"])
        pen = float(ov.get("penalty", -0.18))
        if kind == "penalize_when_absent":
            if tech_hits.get(target, 0) == 0:
                adjustments[target] = pen
        elif kind == "penalize_when_all_absent":
            if all(tech_hits.get(d, 0) == 0 for d in ov.get("absent_domains", [])):
                adjustments[target] = pen
        elif kind == "penalize_when_regex_absent":
            g_rx = ov.get("_guard_regex")
            if g_rx is None or not g_rx.search(text):
                adjustments[target] = pen

    # Phase 3: Non-tech required lexical shield
    for dom_id, rx in non_tech_map.items():
        if not rx.search(text):
            adjustments[dom_id] = -0.25

    return adjustments
