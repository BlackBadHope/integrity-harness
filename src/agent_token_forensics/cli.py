"""CLI for `agent-token-forensics`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agent_token_forensics.analyzer import analyze_files, analyze_turns, format_markdown, format_text
from agent_token_forensics.parser import TurnRecord


def discover_recent_sessions(home: Path | None = None, limit: int = 8) -> list[Path]:
    """Read-only auto-discovery of recent Claude Code, Codex, and Antigravity JSONL logs."""
    root = home or Path.home()
    candidates: list[tuple[float, Path]] = []
    search_specs: tuple[tuple[Path, str], ...] = (
        (root / ".claude" / "projects", "*.jsonl"),
        (root / ".codex" / "sessions", "*.jsonl"),
        (root / ".gemini" / "antigravity" / "brain", "transcript.jsonl"),
    )
    for base, pattern in search_specs:
        if not base.is_dir():
            continue
        for p in base.rglob(pattern):
            try:
                if p.is_file() and p.stat().st_size > 0:
                    candidates.append((p.stat().st_mtime, p))
            except OSError:
                continue
    candidates.sort(key=lambda item: item[0], reverse=True)
    return [p for _, p in candidates[:limit]]


def build_demo_turns() -> list[TurnRecord]:
    """Built-in synthetic demo session illustrating hidden cache busts and retry loops."""
    src = "<built-in-demo-session.jsonl>"
    return [
        TurnRecord(src, 1, 1, "claude-sonnet-4", 1_500, 600, 12_000, 4_000, ("Read",)),
        TurnRecord(src, 2, 2, "claude-sonnet-4", 1_200, 700, 26_000, 1_500, ("Edit",)),
        TurnRecord(src, 3, 3, "claude-sonnet-4", 1_400, 650, 42_000, 1_200, ("Bash",)),
        TurnRecord(src, 4, 4, "claude-sonnet-4", 1_600, 680, 58_000, 1_000, ("Bash",)),
        TurnRecord(src, 5, 5, "claude-sonnet-4", 1_800, 720, 74_000, 900, ("Bash",)),
        TurnRecord(src, 6, 6, "claude-sonnet-4", 46_000, 1_100, 6_000, 38_000, ("Bash",), is_error=True),
        TurnRecord(src, 7, 7, "claude-sonnet-4", 2_200, 900, 88_000, 2_000, ("Edit",)),
    ]


def _configure_utf8_stdio() -> None:
    """Ensure stdout/stderr use UTF-8 with replacement so cp1251/cp1252 Windows consoles never crash."""
    for stream in (sys.stdout, sys.stderr):
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            try:
                reconfig(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-token-forensics",
        description="Read-only JSONL token & prompt-cache burn forensics for AI coding agents.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    pa = sub.add_parser(
        "analyze",
        help="Analyze JSONL transcript files/dirs (auto-discovers recent sessions if omitted).",
    )
    pa.add_argument("paths", nargs="*", help="JSONL file(s) or directory path(s) to scan read-only (optional).")
    pa.add_argument("--demo", action="store_true", help="Run built-in demo transcript to preview output immediately.")
    pa.add_argument("--compact-threshold", type=int, default=80_000)
    pa.add_argument("--post-compact-target", type=int, default=20_000)
    pa.add_argument("--loop-threshold", type=int, default=3)
    pa.add_argument("--json", action="store_true", help="Emit JSON output.")
    pa.add_argument("--markdown", action="store_true", help="Emit Markdown summary table.")
    pm = sub.add_parser(
        "mcp-serve",
        help="Run the strictly read-only MCP JSON-RPC 2.0 server over stdio.",
    )
    pm.add_argument(
        "--allow-root",
        action="append",
        default=[],
        help="Additional allowed transcript root directory for MCP analyze_transcripts (repeatable).",
    )
    pm.add_argument("--max-files", type=int, default=None, help="Maximum JSONL files scanned per MCP tool call.")
    pm.add_argument("--max-bytes", type=int, default=None, help="Maximum cumulative bytes scanned per MCP tool call.")
    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_stdio()
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        raw = ["analyze"]
    args = build_parser().parse_args(raw)
    if args.cmd == "mcp-serve":
        from agent_token_forensics.mcp_server import DEFAULT_MAX_FILES, DEFAULT_MAX_TOTAL_BYTES, run_stdio

        return run_stdio(
            allowed_roots=args.allow_root,
            max_files=max(1, args.max_files) if args.max_files is not None else DEFAULT_MAX_FILES,
            max_total_bytes=max(1, args.max_bytes) if args.max_bytes is not None else DEFAULT_MAX_TOTAL_BYTES,
        )
    try:
        if args.demo:
            print(
                "[demo] Analyzing built-in sample transcript. "
                "Pass a JSONL path or run without --demo to scan local logs.",
                file=sys.stderr,
            )
            report = analyze_turns(
                build_demo_turns(),
                compact_threshold=args.compact_threshold,
                post_compact_target=args.post_compact_target,
                loop_threshold=args.loop_threshold,
            )
            report["files_scanned"] = 1
            report["demo_mode"] = True
        elif args.paths:
            report = analyze_files(
                args.paths,
                compact_threshold=args.compact_threshold,
                post_compact_target=args.post_compact_target,
                loop_threshold=args.loop_threshold,
            )
        else:
            discovered = discover_recent_sessions()
            if discovered:
                print(
                    f"[auto-discovered {len(discovered)} recent local session(s); "
                    "pass explicit paths to scan a specific folder]",
                    file=sys.stderr,
                )
                report = analyze_files(
                    [str(p) for p in discovered],
                    compact_threshold=args.compact_threshold,
                    post_compact_target=args.post_compact_target,
                    loop_threshold=args.loop_threshold,
                )
            else:
                print(
                    "[no local Claude/Codex/Antigravity JSONL sessions found — showing built-in demo; "
                    "pass a path to analyze your logs]",
                    file=sys.stderr,
                )
                report = analyze_turns(
                    build_demo_turns(),
                    compact_threshold=args.compact_threshold,
                    post_compact_target=args.post_compact_target,
                    loop_threshold=args.loop_threshold,
                )
                report["files_scanned"] = 1
                report["demo_mode"] = True
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"agent-token-forensics error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    elif args.markdown:
        print(format_markdown(report))
    else:
        print(format_text(report))
    return 0
