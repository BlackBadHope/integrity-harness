"""Core CLI and execution logic for `evidence-gate` (`run` and `observe`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from evidence_gate.runner import (
    command_label,
    emit_command_output,
    emit_summary,
    execute,
    find_cached_pass,
    normalized_command,
    parse_test_count,
    safe_slug,
    validate_force,
    write_command_log,
)
from evidence_gate.storage import (
    POLICY_VERSION,
    SCHEMA_VERSION,
    BusyError,
    FileLease,
    PolicyError,
    append_jsonl,
    default_state_root,
    environment_fingerprint,
    hash_artifacts,
    json_digest,
    load_jsonl,
    parse_utc,
    read_json,
    sha256_bytes,
    utc_now,
    write_json_atomic,
)


def _validate_cwd(raw_cwd: str) -> Path:
    cwd = Path(raw_cwd).expanduser().absolute()
    if not cwd.is_dir():
        raise PolicyError(f"working directory does not exist: {cwd}")
    return cwd


def _record_cached_pass(
    args: argparse.Namespace,
    ledger: Path,
    evidence_key: str,
    cached: dict[str, Any],
) -> int:
    summary = {
        "decision": "SKIP_CACHED_PASS",
        "status": "pass",
        "kind": args.kind,
        "suite": args.suite_id,
        "executed": 0,
        "cached": 1,
        "command_calls": 0,
        "tests": cached.get("test_count"),
        "duration_seconds": 0,
        "key": evidence_key[:12],
        "log": cached.get("log_path"),
    }
    append_jsonl(
        ledger,
        {
            "schema_version": SCHEMA_VERSION,
            "policy_version": POLICY_VERSION,
            "record_id": uuid.uuid4().hex,
            "completed_utc": utc_now(),
            "completed_epoch": time.time(),
            "decision": "skipped_cached_pass",
            "status": "cached",
            "evidence_key": evidence_key,
            "cached_record_id": cached.get("record_id"),
            "kind": args.kind,
            "suite_id": args.suite_id,
            "reason": args.reason,
        },
    )
    emit_summary(summary, args.json)
    return 0


def run_evidence(args: argparse.Namespace) -> int:
    """Run a command or reuse a digest-bound PASS from the append-only ledger."""
    validate_force(args.force, args.force_reason)
    command = normalized_command(args.command)
    cwd = _validate_cwd(args.cwd)
    if args.freshness == "ttl" and args.ttl_seconds <= 0:
        raise PolicyError("--ttl-seconds must be positive with --freshness ttl")

    ledger = Path(args.ledger).expanduser().absolute()
    logs_dir = Path(args.logs_dir).expanduser().absolute()
    artifacts = list(args.artifact)
    if args.freshness != "volatile" and not artifacts:
        artifacts = [str(cwd)]

    cmd_digest = json_digest(command)
    args.kind = args.kind or "targeted"
    args.suite_id = (args.suite_id or "").strip() or f"auto-{cmd_digest[:10]}"
    args.reason = (args.reason or "").strip() or "cli-run"

    stat_cache = ledger.parent / "stat_cache.json"
    artifact_digest, artifact_files = hash_artifacts(
        artifacts,
        exclude_paths=(ledger, logs_dir, ledger.parent / "locks", stat_cache),
        stat_cache_path=stat_cache,
    )
    environment_digest, environment = environment_fingerprint(cwd)
    evidence_key = json_digest(
        {
            "policy_version": POLICY_VERSION,
            "kind": args.kind,
            "suite_id": args.suite_id,
            "artifact_digest": artifact_digest,
            "environment_digest": environment_digest,
            "command_digest": cmd_digest,
        }
    )
    lock_path = ledger.parent / "locks" / f"{evidence_key}.lock"

    with FileLease(lock_path, args.lock_stale_seconds):
        cached = (
            None
            if args.force
            else find_cached_pass(
                load_jsonl(ledger), evidence_key, args.freshness, args.ttl_seconds
            )
        )
        if cached is not None:
            return _record_cached_pass(args, ledger, evidence_key, cached)

        completed, duration = execute(command, cwd)
        status = "pass" if completed.returncode == 0 else "fail"
        test_count = parse_test_count(completed.stdout + "\n" + completed.stderr)
        log_name = (
            f"run-{safe_slug(args.suite_id)}-"
            f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-"
            f"{evidence_key[:12]}-{uuid.uuid4().hex[:8]}.log"
        )
        log_path = logs_dir / log_name
        write_command_log(
            log_path,
            command_digest=cmd_digest,
            label=command_label(command),
            stdout=completed.stdout,
            stderr=completed.stderr,
            exit_code=completed.returncode,
        )
        append_jsonl(
            ledger,
            {
                "schema_version": SCHEMA_VERSION,
                "policy_version": POLICY_VERSION,
                "record_id": uuid.uuid4().hex,
                "completed_utc": utc_now(),
                "completed_epoch": time.time(),
                "decision": "executed",
                "status": status,
                "exit_code": completed.returncode,
                "evidence_key": evidence_key,
                "kind": args.kind,
                "suite_id": args.suite_id,
                "reason": args.reason,
                "force_reason": args.force_reason if args.force else None,
                "freshness": args.freshness,
                "artifact_digest": artifact_digest,
                "artifact_files": artifact_files,
                "environment_digest": environment_digest,
                "environment": environment,
                "command_digest": cmd_digest,
                "command_label": command_label(command),
                "test_count": test_count,
                "duration_seconds": round(duration, 6),
                "log_path": str(log_path),
            },
        )
        emit_summary(
            {
                "decision": "EXECUTED",
                "status": status,
                "kind": args.kind,
                "suite": args.suite_id,
                "executed": 1,
                "cached": 0,
                "command_calls": 1,
                "tests": test_count,
                "duration_seconds": round(duration, 3),
                "key": evidence_key[:12],
                "log": str(log_path),
            },
            args.json,
        )
        emit_command_output(
            completed.stdout,
            completed.stderr,
            completed.returncode,
            verbose=args.verbose,
            failure_tail_lines=args.failure_tail_lines,
        )
        return completed.returncode


def _check_monitor_rate_limit(
    args: argparse.Namespace,
    state: dict[str, Any],
    now: float,
) -> bool:
    last_epoch = state.get("last_sample_epoch")
    if (
        args.force
        or not isinstance(last_epoch, (int, float))
        or now - float(last_epoch) >= args.min_interval_seconds
    ):
        return False
    next_in = max(
        0, int(args.min_interval_seconds - (now - float(last_epoch)) + 0.999)
    )
    emit_summary(
        {
            "decision": "SKIP_TOO_SOON",
            "status": "rate-limited",
            "monitor": args.monitor_id,
            "executed": 0,
            "command_calls": 0,
            "sample": state.get("sample_count", 0),
            "unchanged": state.get("unchanged_count", 0),
            "next_in_seconds": next_in,
        },
        args.json,
    )
    return True


def observe(args: argparse.Namespace) -> int:
    """Take one rate-limited, deadline-bounded monitor sample with loop detection."""
    validate_force(args.force, args.force_reason)
    command = normalized_command(args.command)
    cwd = _validate_cwd(args.cwd)
    if args.min_interval_seconds < 0:
        raise PolicyError("--min-interval-seconds must be non-negative")
    if args.max_unchanged <= 0:
        raise PolicyError("--max-unchanged must be positive")
    deadline_epoch = parse_utc(args.deadline_utc)
    now = time.time()
    if now >= deadline_epoch:
        emit_summary(
            {
                "decision": "STOP_DEADLINE",
                "status": "stopped",
                "monitor": args.monitor_id,
                "executed": 0,
                "command_calls": 0,
            },
            args.json,
        )
        return 0

    environment_digest, _ = environment_fingerprint(cwd)
    cmd_digest = json_digest(command)
    monitor_key = json_digest(
        {
            "policy_version": POLICY_VERSION,
            "monitor_id": args.monitor_id,
            "environment_digest": environment_digest,
            "command_digest": cmd_digest,
        }
    )
    state_dir = Path(args.state_dir).expanduser().absolute()
    logs_dir = Path(args.logs_dir).expanduser().absolute()
    ledger = Path(args.ledger).expanduser().absolute()
    state_name = f"{safe_slug(args.monitor_id)}-{json_digest(args.monitor_id)[:10]}"
    state_path = state_dir / f"{state_name}.json"
    lock_path = state_dir / "locks" / f"{state_name}.lock"

    with FileLease(lock_path, args.lock_stale_seconds):
        state = read_json(state_path) or {}
        if state.get("monitor_key") != monitor_key:
            state = {}
        if _check_monitor_rate_limit(args, state, now):
            return 0

        completed, duration = execute(command, cwd)
        combined = (
            completed.stdout
            + "\n"
            + completed.stderr
            + f"\nexit_code={completed.returncode}\n"
        )
        output_digest = sha256_bytes(combined.encode("utf-8", errors="replace"))
        same = state.get("output_digest") == output_digest and bool(state)
        unchanged_count = int(state.get("unchanged_count", 0)) + 1 if same else 0
        sample_count = int(state.get("sample_count", 0)) + 1
        stop_recommended = unchanged_count >= args.max_unchanged
        status = "pass" if completed.returncode == 0 else "fail"
        decision = (
            "STOP_UNCHANGED"
            if stop_recommended
            else ("SAMPLED" if completed.returncode == 0 else "SAMPLED_FAIL")
        )
        log_name = (
            f"monitor-{state_name}-sample-{sample_count:04d}-"
            f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.log"
        )
        log_path = logs_dir / log_name
        write_command_log(
            log_path,
            command_digest=cmd_digest,
            label=command_label(command),
            stdout=completed.stdout,
            stderr=completed.stderr,
            exit_code=completed.returncode,
        )
        write_json_atomic(
            state_path,
            {
                "schema_version": SCHEMA_VERSION,
                "policy_version": POLICY_VERSION,
                "monitor_id": args.monitor_id,
                "monitor_key": monitor_key,
                "deadline_utc": args.deadline_utc,
                "last_sample_utc": utc_now(),
                "last_sample_epoch": time.time(),
                "output_digest": output_digest,
                "sample_count": sample_count,
                "unchanged_count": unchanged_count,
                "stop_recommended": stop_recommended,
                "last_status": status,
                "last_log_path": str(log_path),
            },
        )
        append_jsonl(
            ledger,
            {
                "schema_version": SCHEMA_VERSION,
                "policy_version": POLICY_VERSION,
                "record_id": uuid.uuid4().hex,
                "completed_utc": utc_now(),
                "completed_epoch": time.time(),
                "decision": decision.lower(),
                "status": status,
                "monitor_id": args.monitor_id,
                "monitor_key": monitor_key,
                "reason": args.reason,
                "force_reason": args.force_reason if args.force else None,
                "sample_count": sample_count,
                "unchanged_count": unchanged_count,
                "output_digest": output_digest,
                "command_digest": cmd_digest,
                "duration_seconds": round(duration, 6),
                "log_path": str(log_path),
            },
        )
        emit_summary(
            {
                "decision": decision,
                "status": status,
                "monitor": args.monitor_id,
                "executed": 1,
                "command_calls": 1,
                "sample": sample_count,
                "unchanged": unchanged_count,
                "stop_recommended": stop_recommended,
                "duration_seconds": round(duration, 3),
                "key": monitor_key[:12],
                "log": str(log_path),
            },
            args.json,
        )
        emit_command_output(
            completed.stdout,
            completed.stderr,
            completed.returncode,
            verbose=args.verbose,
            failure_tail_lines=args.failure_tail_lines,
        )
        return completed.returncode


def show_status(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger).expanduser()
    entries = 0
    passes = 0
    if ledger_path.is_file():
        for raw_line in ledger_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw_line.strip():
                continue
            entries += 1
            try:
                rec = json.loads(raw_line)
                if rec.get("status") == "pass":
                    passes += 1
            except json.JSONDecodeError:
                continue
    payload = {
        "decision": "STATUS",
        "ledger": str(ledger_path),
        "entries": entries,
        "cached_passes": passes,
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, sort_keys=True))
        return 0
    print("evidence-gate — SHA-256 digest-bound test cache & loop-breaking monitor")
    print(f"Ledger:  {ledger_path} ({entries} entries, {passes} recorded PASS)")
    print("Quickstart:")
    print("  evidence-gate run -- pytest")
    print("  evidence-gate observe --monitor-id deploy --reason watch --deadline-utc 2026-12-31T23:59:59Z -- <cmd>")
    print("Run `evidence-gate --help` for full flags.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    default_root = default_state_root()
    parser = argparse.ArgumentParser(
        prog="evidence-gate",
        description="Budgeted, SHA-256 digest-bound test cache and bounded monitor gate for AI coding agents.",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    status_parser = subparsers.add_parser(
        "status", help="Show local ledger summary and 1-line quickstart."
    )
    status_parser.add_argument("--ledger", default=str(default_root / "ledger.jsonl"))
    status_parser.add_argument("--json", action="store_true")
    status_parser.set_defaults(handler=show_status)

    run_parser = subparsers.add_parser("run", help="Run or reuse a digest-bound test gate.")
    run_parser.add_argument(
        "--kind",
        default="targeted",
        choices=("targeted", "impacted", "full", "replay", "smoke", "static"),
    )
    run_parser.add_argument("--suite-id", default=None)
    run_parser.add_argument("--reason", default="cli-run")
    run_parser.add_argument("--artifact", action="append", default=[])
    run_parser.add_argument(
        "--freshness", choices=("artifact", "ttl", "volatile"), default="artifact"
    )
    run_parser.add_argument("--ttl-seconds", type=int, default=0)
    run_parser.add_argument("--cwd", default=os.getcwd())
    run_parser.add_argument("--ledger", default=str(default_root / "ledger.jsonl"))
    run_parser.add_argument("--logs-dir", default=str(default_root / "logs"))
    run_parser.add_argument("--force", action="store_true")
    run_parser.add_argument("--force-reason")
    run_parser.add_argument("--lock-stale-seconds", type=int, default=21600)
    run_parser.add_argument("--failure-tail-lines", type=int, default=12)
    run_parser.add_argument("--verbose", action="store_true")
    run_parser.add_argument("--json", action="store_true")
    run_parser.add_argument("command", nargs=argparse.REMAINDER)
    run_parser.set_defaults(handler=run_evidence)

    observe_parser = subparsers.add_parser(
        "observe", help="Take one rate-limited, deadline-bounded monitor sample."
    )
    observe_parser.add_argument("--monitor-id", required=True)
    observe_parser.add_argument("--reason", required=True)
    observe_parser.add_argument("--deadline-utc", required=True)
    observe_parser.add_argument("--min-interval-seconds", type=int, default=60)
    observe_parser.add_argument("--max-unchanged", type=int, default=3)
    observe_parser.add_argument("--cwd", default=os.getcwd())
    observe_parser.add_argument("--state-dir", default=str(default_root / "monitors"))
    observe_parser.add_argument("--ledger", default=str(default_root / "ledger.jsonl"))
    observe_parser.add_argument("--logs-dir", default=str(default_root / "logs"))
    observe_parser.add_argument("--force", action="store_true")
    observe_parser.add_argument("--force-reason")
    observe_parser.add_argument("--lock-stale-seconds", type=int, default=3600)
    observe_parser.add_argument("--failure-tail-lines", type=int, default=12)
    observe_parser.add_argument("--verbose", action="store_true")
    observe_parser.add_argument("--json", action="store_true")
    observe_parser.add_argument("command", nargs=argparse.REMAINDER)
    observe_parser.set_defaults(handler=observe)
    return parser


def _configure_utf8_stdio() -> None:
    """Ensure stdout/stderr use UTF-8 with replacement so legacy Windows consoles never crash."""
    for stream in (sys.stdout, sys.stderr):
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            try:
                reconfig(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                pass


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_stdio()
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        raw = ["status"]
    elif raw[0] == "--":
        raw = ["run", *raw]
    parser = build_parser()
    args = parser.parse_args(raw)
    try:
        return int(args.handler(args))
    except PolicyError as exc:
        print(
            f"evidence decision=REJECTED status=policy-error error={exc}",
            file=sys.stderr,
        )
        return 2
    except BusyError as exc:
        print(
            f"evidence decision=SKIP_BUSY status=busy error={exc}",
            file=sys.stderr,
        )
        return 75
    except (OSError, ValueError) as exc:
        print(f"evidence decision=ERROR status=error error={exc}", file=sys.stderr)
        return 1
