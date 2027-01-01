"""Autonomous in-process Claude Code hook runner (H1-H7).

Zero external daemon, zero broker, zero legacy scripts.
Invoked directly from Claude Code `settings.json`:
    "<python>" -m integrity_hooks.claude_hook --event PreToolUse
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback
from typing import Any

from integrity_hooks.policy import (
    VALID_HOOK_EVENTS,
    HookInputError,
    evaluate_policy,
    format_claude_response,
    normalize_claude_event,
)


def process_hook_bytes(event: str, raw_stdin: bytes) -> tuple[int, str, str]:
    """Process one hook invocation in-process. Returns (exit_code, stdout_str, stderr_str)."""
    if event not in VALID_HOOK_EVENTS:
        return 2, "", f"Unsupported hook event: {event!r}\n"
    try:
        text = raw_stdin.decode("utf-8")
    except UnicodeDecodeError as exc:
        return 2, "", f"Invalid UTF-8 stdin payload: {exc}\n"

    stripped = text.strip()
    if not stripped:
        if event == "PreToolUse":
            return 2, "", "Empty stdin payload in PreToolUse (fail-closed)\n"
        return 0, "", ""

    try:
        payload: Any = json.loads(stripped)
    except json.JSONDecodeError as exc:
        return 2, "", f"Malformed JSON stdin payload: {exc}\n"

    try:
        req = normalize_claude_event(event, payload)
        decision = evaluate_policy(req)
        response = format_claude_response(req, decision)
    except HookInputError as exc:
        return 2, "", f"Invalid hook payload: {exc}\n"

    if not response:
        return 0, "", ""
    return 0, json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n", ""


def _install_fail_closed_excepthook(event: str) -> None:
    """Guarantee ANY uncaught internal error in PreToolUse exits with code 2 (H7)."""
    if event != "PreToolUse":
        return

    def _excepthook(exc_type: type[BaseException], exc_val: BaseException, exc_tb: Any) -> None:
        traceback.print_exception(exc_type, exc_val, exc_tb, file=sys.stderr)
        sys.stderr.flush()
        raise SystemExit(2)

    sys.excepthook = _excepthook


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Autonomous Integrity hook runner for Claude Code")
    parser.add_argument("--event", required=True)
    args, _unknown = parser.parse_known_args(argv)
    _install_fail_closed_excepthook(args.event)

    raw_stdin = sys.stdin.buffer.read()
    code, out, err = process_hook_bytes(args.event, raw_stdin)
    if out:
        sys.stdout.buffer.write(out.encode("utf-8"))
        sys.stdout.buffer.flush()
    if err:
        sys.stderr.buffer.write(err.encode("utf-8"))
        sys.stderr.buffer.flush()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
