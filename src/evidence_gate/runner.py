"""Subprocess execution, cache lookup, log persistence, and compact summary output."""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path
from typing import Any

from evidence_gate.storage import (
    SCHEMA_VERSION,
    PolicyError,
    ensure_private_dir,
    make_private,
    utc_now,
)


def normalized_command(command: list[str]) -> list[str]:
    result = list(command)
    if result and result[0] == "--":
        result = result[1:]
    if not result:
        raise PolicyError("a command is required after --")
    return result


def safe_slug(value: str, limit: int = 48) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-._")
    return (slug or "evidence")[:limit]


def validate_force(force: bool, force_reason: str | None) -> None:
    if force and not (force_reason or "").strip():
        raise PolicyError("--force requires a non-empty --force-reason")


def command_label(command: list[str]) -> str:
    return Path(command[0]).name


def find_cached_pass(
    records: list[dict[str, Any]],
    evidence_key: str,
    freshness: str,
    ttl_seconds: int,
) -> dict[str, Any] | None:
    """Return the latest matching PASS record within freshness policy, or None."""
    if freshness == "volatile":
        return None
    now = time.time()
    for record in reversed(records):
        if record.get("evidence_key") != evidence_key:
            continue
        if record.get("status") != "pass":
            continue
        if freshness == "ttl":
            completed_epoch = record.get("completed_epoch")
            if not isinstance(completed_epoch, (int, float)):
                continue
            if now - float(completed_epoch) > ttl_seconds:
                continue
        return record
    return None


def parse_test_count(output: str) -> int | None:
    patterns = (
        r"\bRan\s+(\d+)\s+tests?\b",
        r"\b(\d+)\s+passed\b",
        r"\bTests run:\s*(\d+)\b",
    )
    for pattern in patterns:
        match = re.search(pattern, output, flags=re.IGNORECASE)
        if match:
            return int(match.group(1))
    return None


def write_command_log(
    path: Path,
    *,
    command_digest: str,
    label: str,
    stdout: str,
    stderr: str,
    exit_code: int,
) -> None:
    ensure_private_dir(path.parent)
    body = (
        f"schema_version={SCHEMA_VERSION}\n"
        f"created_utc={utc_now()}\n"
        f"command_label={label}\n"
        f"command_digest={command_digest}\n"
        f"exit_code={exit_code}\n"
        "\n[stdout]\n"
        f"{stdout}"
        "\n[stderr]\n"
        f"{stderr}"
    )
    path.write_text(body, encoding="utf-8", errors="replace")
    make_private(path)


def _format_kv(value: Any) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    return str(value)


def emit_summary(value: dict[str, Any], as_json: bool) -> None:
    import json

    if as_json:
        print(json.dumps(value, ensure_ascii=False, sort_keys=True))
        return
    order = (
        "decision",
        "status",
        "kind",
        "suite",
        "monitor",
        "executed",
        "cached",
        "command_calls",
        "tests",
        "sample",
        "unchanged",
        "stop_recommended",
        "duration_seconds",
        "key",
        "log",
        "next_in_seconds",
    )
    parts = [
        f"{key}={_format_kv(value[key])}"
        for key in order
        if key in value and value[key] is not None
    ]
    print("evidence " + " ".join(parts))


def emit_failure_tail(stdout: str, stderr: str, line_count: int) -> None:
    if line_count <= 0:
        return
    lines = (stdout + "\n" + stderr).splitlines()
    tail = lines[-line_count:]
    if tail:
        print("failure_tail:")
        for line in tail:
            print(line)


def emit_command_output(
    stdout: str,
    stderr: str,
    returncode: int,
    *,
    verbose: bool,
    failure_tail_lines: int,
) -> None:
    if verbose:
        if stdout:
            print(stdout, end="" if stdout.endswith("\n") else "\n")
        if stderr:
            print(stderr, end="" if stderr.endswith("\n") else "\n")
    elif returncode != 0:
        emit_failure_tail(stdout, stderr, failure_tail_lines)


def execute(command: list[str], cwd: Path) -> tuple[subprocess.CompletedProcess[str], float]:
    started = time.monotonic()
    completed = subprocess.run(
        command,
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
        shell=False,
    )
    return completed, time.monotonic() - started
