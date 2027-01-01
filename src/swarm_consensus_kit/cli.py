"""Unified CLI for `swarm-consensus-kit` (`consensus` and `heartbeat`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from swarm_consensus_kit.consensus import DEFAULT_PROFILES, evaluate_observations
from swarm_consensus_kit.heartbeat import SENSOR_VERSION, run_tick
from swarm_consensus_kit.isolation import DEFAULT_MAX_EVIDENCE_BYTES, compact_packet_evidence


def _ensure_utf8_streams() -> None:
    """Ensure stdout/stderr never crash on Windows legacy codepages."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass


def _default_state_dir() -> Path:
    raw = os.environ.get("SWARM_HEARTBEAT_STATE") or "~/.swarm-consensus-kit/heartbeat"
    return Path(raw).expanduser()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="swarm-consensus-kit",
        description="Zero-LLM swarm heartbeat sensor and orthogonal multi-plane consensus engine.",
    )
    sub = parser.add_subparsers(dest="group", required=True)

    # consensus subcommands
    c_parser = sub.add_parser("consensus", help="Orthogonal multi-plane consensus verification.")
    c_sub = c_parser.add_subparsers(dest="cmd", required=True)
    c_sub.add_parser("profiles", help="Print built-in orthogonal verification profiles.")
    ce = c_sub.add_parser("eval", help="Evaluate an observation spec JSON file.")
    ce.add_argument("--spec", required=True, help="Path to JSON observation spec.")
    ce.add_argument("--json", action="store_true", help="Emit full JSON report.")

    # heartbeat subcommands
    h_parser = sub.add_parser("heartbeat", help="Zero-LLM multi-agent swarm heartbeat sensor.")
    h_parser.add_argument("--swarms-root", required=True, help="Directory containing swarm subdirectories.")
    h_parser.add_argument("--state-dir", default=str(_default_state_dir()))
    h_parser.add_argument("--n-global", type=int, default=6)
    h_parser.add_argument("--n-swarm", type=int, default=4)
    h_parser.add_argument("--cooldown-sec", type=int, default=600)
    h_parser.add_argument("--stale-flush-sec", type=int, default=1800)
    h_parser.add_argument("--lock-ttl-sec", type=int, default=900)
    h_parser.add_argument("--max-age-hours", type=float, default=48.0)
    h_parser.add_argument("--init-watermark", action="store_true")
    h_parser.add_argument("--advance-on-trigger", action="store_true")
    h_parser.add_argument("--isolate-swarms", action="store_true", help="Emit isolated per-swarm trigger packets.")
    h_parser.add_argument("--dry-run", action="store_true")
    h_parser.add_argument("--json", action="store_true")

    # compact subcommand
    p_parser = sub.add_parser("compact", help="JSON-aware bounded packet compression with P0 defect reservation.")
    p_parser.add_argument("--packet", required=True, help="Path to trigger packet JSON file.")
    p_parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_EVIDENCE_BYTES)
    p_parser.add_argument("--unfenced", action="store_true", help="Emit raw JSON without evidence fence tags.")
    return parser


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.group == "consensus":
        if args.cmd == "profiles":
            print(json.dumps(DEFAULT_PROFILES, ensure_ascii=False, indent=2))
            return 0
        spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        rep = evaluate_observations(
            spec.get("observations") or [],
            min_independent_domains=int(spec.get("min_independent_domains", 3)),
            impossibility_checks=spec.get("impossibility_checks") or [],
            subject=str(spec.get("subject") or Path(args.spec).stem),
        )
        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(
                f"CONSENSUS {rep['verdict']} domains={rep['independent_domains_valid']}/"
                f"{rep['min_independent_domains']} claims={rep['distinct_claims']} "
                f"action={rep['recommended_action']} sha256={rep['evidence_sha256'][:12]}"
            )
        return int(rep["rc"])

    if args.group == "compact":
        pkt = json.loads(Path(args.packet).read_text(encoding="utf-8"))
        print(compact_packet_evidence(pkt, max_bytes=args.max_bytes, fenced=not args.unfenced))
        return 0

    out = run_tick(
        swarms_root=Path(args.swarms_root),
        state_dir=Path(args.state_dir),
        n_global=args.n_global,
        n_swarm=args.n_swarm,
        cooldown_sec=args.cooldown_sec,
        stale_flush_sec=args.stale_flush_sec,
        lock_ttl_sec=args.lock_ttl_sec,
        max_age_hours=args.max_age_hours,
        init_watermark=args.init_watermark,
        advance_on_trigger=args.advance_on_trigger,
        dry_run=args.dry_run,
        isolate_swarms=args.isolate_swarms,
    )
    if args.json:
        payload = {"pulse": out["pulse"], "packet": out["packet"]}
        if args.isolate_swarms:
            payload["isolated_packets"] = out["isolated_packets"]
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        p = out["pulse"]
        print(
            f"[swarm-heartbeat v{SENSOR_VERSION}] state={p['state']} swarms={p['swarms_scanned']} "
            f"delta_global={p['delta_done_global']} max_swarm={p['max_delta_swarm']} "
            f"urgent={p['urgent_alerts_count']} trigger={str(p['should_trigger']).lower()} "
            f"reason={p['reason']} model_calls=0 ({p['duration_ms']}ms)"
        )
    return 0
