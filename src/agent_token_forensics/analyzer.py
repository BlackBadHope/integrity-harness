"""Token burn, prompt-cache busting, compaction inflection, and retry-loop forensics."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from agent_token_forensics.parser import TurnRecord, collect_jsonl_entries, parse_jsonl_file

# Indicative USD per 1M tokens: (input, output, cache_read, cache_write)
DEFAULT_PRICING_PER_M: dict[str, tuple[float, float, float, float]] = {
    "opus": (15.0, 75.0, 1.5, 18.75),
    "sonnet": (3.0, 15.0, 0.3, 3.75),
    "haiku": (0.8, 4.0, 0.08, 1.0),
    "gpt-4o": (2.5, 10.0, 1.25, 2.5),
    "codex": (2.0, 8.0, 0.5, 2.0),
    "o3": (2.0, 8.0, 0.5, 2.0),
    "gemini": (1.25, 10.0, 0.31, 1.25),
    "default": (3.0, 15.0, 0.3, 3.75),
}


def resolve_pricing(
    model: str,
    pricing: dict[str, tuple[float, float, float, float]] | None = None,
) -> tuple[float, float, float, float]:
    table = pricing or DEFAULT_PRICING_PER_M
    low = model.lower()
    for key, rates in table.items():
        if key != "default" and key in low:
            return rates
    return table.get("default", DEFAULT_PRICING_PER_M["default"])


def estimate_turn_cost(
    turn: TurnRecord,
    pricing: dict[str, tuple[float, float, float, float]] | None = None,
) -> float:
    in_r, out_r, cr_r, cw_r = resolve_pricing(turn.model, pricing)
    return (
        turn.input_tokens * in_r
        + turn.output_tokens * out_r
        + turn.cache_read_tokens * cr_r
        + turn.cache_write_tokens * cw_r
    ) / 1_000_000.0


def analyze_turns(
    turns: list[TurnRecord],
    *,
    compact_threshold: int = 80_000,
    post_compact_target: int = 20_000,
    loop_threshold: int = 3,
    pricing: dict[str, tuple[float, float, float, float]] | None = None,
) -> dict[str, Any]:
    """Run full token, prompt-cache, compaction, and retry-loop forensics on normalized turns."""
    if compact_threshold <= 0:
        raise ValueError("compact_threshold must be positive")
    if post_compact_target < 0:
        raise ValueError("post_compact_target must be non-negative")

    total_in = sum(t.input_tokens for t in turns)
    total_out = sum(t.output_tokens for t in turns)
    total_cr = sum(t.cache_read_tokens for t in turns)
    total_cw = sum(t.cache_write_tokens for t in turns)
    total_ctx = total_in + total_cr + total_cw
    cache_hit_ratio = round(total_cr / total_ctx, 4) if total_ctx > 0 else 0.0
    total_cost = round(sum(estimate_turn_cost(t, pricing) for t in turns), 4)

    by_model: dict[str, dict[str, Any]] = {}
    tool_tokens: dict[str, int] = defaultdict(int)
    tool_calls: dict[str, int] = defaultdict(int)

    for t in turns:
        bucket = by_model.setdefault(
            t.model,
            {"turns": 0, "input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "est_usd": 0.0},
        )
        bucket["turns"] += 1
        bucket["input_tokens"] += t.input_tokens
        bucket["output_tokens"] += t.output_tokens
        bucket["cache_read_tokens"] += t.cache_read_tokens
        bucket["est_usd"] = round(bucket["est_usd"] + estimate_turn_cost(t, pricing), 4)
        for tool in t.tools:
            tool_calls[tool] += 1
            tool_tokens[tool] += t.total_context + t.output_tokens

    # Per-file sequential forensics: compaction inflection, cache busts, retry loops.
    by_file: dict[str, list[TurnRecord]] = defaultdict(list)
    for t in turns:
        by_file[t.source_file].append(t)

    cache_busts: list[dict[str, Any]] = []
    retry_loops: list[dict[str, Any]] = []
    compaction_recommendations: list[dict[str, Any]] = []
    total_saveable_ctx = 0
    total_saveable_usd = 0.0

    for fname, fturns in sorted(by_file.items()):
        prev_warm = False
        first_over_idx: int | None = None
        run_sig: tuple[str, ...] | None = None
        run_len = 0
        run_start = 0

        for pos, t in enumerate(fturns):
            ctx = t.total_context
            ratio = t.cache_hit_ratio
            if prev_warm and ctx >= 10_000 and ratio < 0.30:
                cache_busts.append(
                    {
                        "file": fname,
                        "turn": t.turn_index,
                        "line": t.line_number,
                        "context_tokens": ctx,
                        "cache_hit_ratio": round(ratio, 3),
                    }
                )
            prev_warm = ctx >= 10_000 and ratio >= 0.70

            if first_over_idx is None and ctx >= compact_threshold:
                first_over_idx = pos

            sig = t.tools
            if sig and sig == run_sig:
                run_len += 1
            else:
                if run_sig and run_len >= loop_threshold:
                    retry_loops.append(
                        {
                            "file": fname,
                            "start_turn": run_start,
                            "repeats": run_len,
                            "tools": list(run_sig),
                        }
                    )
                run_sig = sig if sig else None
                run_len = 1 if sig else 0
                run_start = t.turn_index

        if run_sig and run_len >= loop_threshold:
            retry_loops.append(
                {
                    "file": fname,
                    "start_turn": run_start,
                    "repeats": run_len,
                    "tools": list(run_sig),
                }
            )

        if first_over_idx is not None:
            tail = fturns[first_over_idx + 1 :]
            if tail:
                excess_ctx = sum(max(0, t.total_context - post_compact_target) for t in tail)
                tail_cost = sum(estimate_turn_cost(t, pricing) for t in tail)
                tail_ctx = sum(t.total_context for t in tail)
                save_frac = (excess_ctx / tail_ctx) if tail_ctx > 0 else 0.0
                est_usd_saved = round(tail_cost * save_frac * 0.85, 4)
                total_saveable_ctx += excess_ctx
                total_saveable_usd += est_usd_saved
                inflection = fturns[first_over_idx]
                compaction_recommendations.append(
                    {
                        "file": fname,
                        "compact_after_turn": inflection.turn_index,
                        "context_at_inflection": inflection.total_context,
                        "tail_turns": len(tail),
                        "saveable_context_tokens": excess_ctx,
                        "est_savings_usd": est_usd_saved,
                    }
                )

    est_savings_pct = round((total_saveable_ctx / total_ctx) * 100.0, 1) if total_ctx > 0 else 0.0
    top_tools = [
        {"tool": name, "calls": tool_calls[name], "attributed_tokens": tok}
        for name, tok in sorted(tool_tokens.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    ]

    return {
        "files_analyzed": len(by_file),
        "turns": len(turns),
        "uncached_input_tokens": total_in,
        "output_tokens": total_out,
        "cache_read_tokens": total_cr,
        "cache_write_tokens": total_cw,
        "total_context_tokens": total_ctx,
        "cache_hit_ratio": cache_hit_ratio,
        "estimated_cost_usd": total_cost,
        "compact_threshold": compact_threshold,
        "estimated_compaction_savings_pct": est_savings_pct,
        "estimated_compaction_savings_usd": round(total_saveable_usd, 4),
        "cache_bust_events": cache_busts,
        "retry_loops": retry_loops,
        "compaction_recommendations": compaction_recommendations,
        "top_tools_by_tokens": top_tools,
        "by_model": by_model,
    }


def analyze_files(
    raw_paths: Iterable[str],
    *,
    compact_threshold: int = 80_000,
    post_compact_target: int = 20_000,
    loop_threshold: int = 3,
    pricing: dict[str, tuple[float, float, float, float]] | None = None,
) -> dict[str, Any]:
    entries = collect_jsonl_entries(raw_paths)
    all_turns: list[TurnRecord] = []
    for fpath, source_label in entries:
        all_turns.extend(parse_jsonl_file(fpath, source_label=source_label))
    return analyze_turns(
        all_turns,
        compact_threshold=compact_threshold,
        post_compact_target=post_compact_target,
        loop_threshold=loop_threshold,
        pricing=pricing,
    )


def format_text(report: dict[str, Any]) -> str:
    lines = [
        "=== Agent Token & Quota Burn Forensics ===",
        f"Files: {report['files_analyzed']} | Turns: {report['turns']} | "
        f"Est. Cost: ${report['estimated_cost_usd']:.4f}",
        f"Context Tokens: {report['total_context_tokens']:,} "
        f"(cache_read={report['cache_read_tokens']:,}, uncached={report['uncached_input_tokens']:,}, "
        f"hit_ratio={report['cache_hit_ratio'] * 100:.1f}%)",
        f"Output Tokens: {report['output_tokens']:,}",
        f"Estimated Compaction Savings (threshold={report['compact_threshold']:,}): "
        f"{report['estimated_compaction_savings_pct']:.1f}% (~${report['estimated_compaction_savings_usd']:.4f})",
        f"Cache Busts Detected: {len(report['cache_bust_events'])} | Retry Loops: {len(report['retry_loops'])}",
    ]
    if report["compaction_recommendations"]:
        lines.append("\nCompaction Inflection Points:")
        for rec in report["compaction_recommendations"][:5]:
            lines.append(
                f"  - {rec['file']}: compact after turn {rec['compact_after_turn']} "
                f"(ctx={rec['context_at_inflection']:,}, tail={rec['tail_turns']} turns, "
                f"saveable={rec['saveable_context_tokens']:,} tok)"
            )
    if report["retry_loops"]:
        lines.append("\nRetry Loops Detected:")
        for lp in report["retry_loops"][:5]:
            lines.append(
                f"  - {lp['file']} turn {lp['start_turn']}: {lp['repeats']}x repeated {lp['tools']}"
            )
    return "\n".join(lines)


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Agent Token & Quota Burn Forensics",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Files analyzed | {report['files_analyzed']} |",
        f"| Model turns | {report['turns']} |",
        f"| Total context tokens | {report['total_context_tokens']:,} |",
        f"| Prompt cache hit ratio | {report['cache_hit_ratio'] * 100:.1f}% |",
        f"| Output tokens | {report['output_tokens']:,} |",
        f"| Estimated cost | ${report['estimated_cost_usd']:.4f} |",
        f"| Est. compaction savings | {report['estimated_compaction_savings_pct']:.1f}% "
        f"(${report['estimated_compaction_savings_usd']:.4f}) |",
        f"| Cache bust events | {len(report['cache_bust_events'])} |",
        f"| Retry loops | {len(report['retry_loops'])} |",
    ]
    return "\n".join(lines)
