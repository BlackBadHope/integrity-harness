"""Stage 2 reply-brigading scorer and bot_radar v2.1.0 adapter wrapper (spec v4.3 §2, App A)."""

from __future__ import annotations

from collections import Counter
import importlib.util
from pathlib import Path
import sys
from typing import Any

from constants import REPO_ROOT

import os
BOT_RADAR_PATH = Path(os.environ.get("INTEGRITY_BOT_RADAR_PATH", "")) if os.environ.get("INTEGRITY_BOT_RADAR_PATH") else REPO_ROOT / "bot_radar.py"
MIN_REPLIES = 10
MIN_UNIQUE_AUTHORS = 5
MIN_POSTS_PER_ACTOR = 5


def score_thread_brigading(replies: list[dict[str, Any]]) -> dict[str, Any]:
    """Heuristic reply-brigade indicator with strict sample floor (never emits fake 0 below threshold)."""
    unique_authors = {str(r.get("author", "")).strip().lower() for r in replies if str(r.get("author", "")).strip()}
    if len(replies) < MIN_REPLIES or len(unique_authors) < MIN_UNIQUE_AUTHORS:
        return {
            "module": "thread_brigade_score",
            "stage": 2,
            "status": "SKIPPED_INSUFFICIENT_SAMPLE",
            "analyzed_replies": len(replies),
            "unique_authors": len(unique_authors),
            "min_replies": MIN_REPLIES,
            "min_unique_authors": MIN_UNIQUE_AUTHORS,
        }

    texts = [" ".join(str(r.get("text", "")).lower().split()) for r in replies if str(r.get("text", "")).strip()]
    counts = Counter(texts)
    dup_ratio = (sum(c - 1 for c in counts.values() if c > 1) / len(texts)) if texts else 0.0
    timestamps = sorted(float(r["epoch_s"]) for r in replies if isinstance(r.get("epoch_s"), (int, float)))
    burst_ratio = 0.0
    if len(timestamps) >= 2:
        close = sum(1 for i in range(1, len(timestamps)) if (timestamps[i] - timestamps[i - 1]) <= 15.0)
        burst_ratio = close / (len(timestamps) - 1)
    score = round(min(1.0, 0.55 * dup_ratio + 0.45 * burst_ratio), 4)
    return {
        "module": "thread_brigade_score",
        "stage": 2,
        "status": "OBSERVED_LIVE",
        "analyzed_replies": len(replies),
        "unique_authors": len(unique_authors),
        "min_replies": MIN_REPLIES,
        "min_unique_authors": MIN_UNIQUE_AUTHORS,
        "duplicate_ratio": round(dup_ratio, 4),
        "burst_ratio": round(burst_ratio, 4),
        "brigade_score": score,
    }


def load_bot_radar_module() -> Any | None:
    if not BOT_RADAR_PATH.is_file():
        return None
    spec = importlib.util.spec_from_file_location("_lev_bot_radar", str(BOT_RADAR_PATH))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(spec.name, None)
        raise
    return mod


def summarize_actors_with_bot_radar(actors: list[Any], *, inbound_text: str = "") -> dict[str, Any]:
    """Run reused bot_radar.py v2.1.0 (S1/S3/S4/S5; S2_NA_X on X)."""
    base: dict[str, Any] = {
        "engine_version": "2.1.0",
        "mode": "actor_timeline_only",
        "scorers_available": ["S1", "S3", "S4", "S5"],
        "s2_status": "S2_NA_X",
        "language_support_status": "SKIPPED_NO_ACTORS",
        "sample_status": "SKIPPED_INSUFFICIENT_SAMPLE",
        "analyzed_actors": 0,
        "min_posts_per_actor": MIN_POSTS_PER_ACTOR,
        "caveat": "S1/S3 insufficient_data below n=4; S4 EN/ASCII (S4.7/S4.10 n>=4, S4.6/S4.8 n>=5, S4.1-S4.5 n>=6..10)",
    }
    if not actors:
        return base
    mod = load_bot_radar_module()
    if mod is None:
        base["sample_status"] = "OPTIONAL_UNCONFIGURED"
        return base

    results = []
    for actor in actors:
        posts = getattr(actor, "posts", []) or []
        if len(posts) < MIN_POSTS_PER_ACTOR:
            continue
        results.append(mod.analyze_actor(actor, inbound_text=inbound_text))
    if not results:
        base["language_support_status"] = "SKIPPED_INSUFFICIENT_SAMPLE"
        return base
    base["analyzed_actors"] = len(results)
    base["sample_status"] = "OBSERVED_LIVE"
    base["language_support_status"] = "EN_ASCII_PRIMARY"
    base["actor_results"] = results
    return base
