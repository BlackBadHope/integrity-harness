"""Shared fail-closed legacy hook subprocess delegation for all vendor shims.

Guarantees that shims NEVER fail open with `{"_fallback": ...}` and exit 0:
- When `INTEGRITY_USE_DAEMON!=1` or `integrityd` is unreachable, the shim
  delegates to the real vendor legacy hook script via `subprocess.run`,
  forwarding exact argv, stdin, stdout, stderr, and exit code.
- If the legacy hook script is missing, fails to spawn, or times out, the shim
  fails CLOSED with an explicit `decision="deny"` payload and non-zero exit code.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class LegacyDelegateOutcome:
    ok: bool
    returncode: int
    stdout: bytes
    stderr: bytes
    error_code: str | None = None
    error_message: str | None = None


def resolve_legacy_script(
    env_var: str,
    default_script: Path,
    *,
    env: dict[str, str] | None = None,
) -> Path:
    src = os.environ if env is None else env
    override = str(src.get(env_var) or "").strip()
    if override:
        return Path(override)
    return default_script


def make_fail_closed_response(
    vendor: str,
    event: str,
    *,
    error_code: str,
    reason: str,
) -> dict[str, Any]:
    msg = f"INTEGRITY FAIL-CLOSED ({vendor}/{event}): {reason}"
    resp: dict[str, Any] = {
        "decision": "deny",
        "fail_closed": True,
        "error_code": error_code,
        "reason": msg,
    }
    if vendor == "claude":
        resp["hookSpecificOutput"] = {
            "hookEventName": event,
            "permissionDecision": "deny",
            "permissionDecisionReason": msg,
        }
    return resp


def delegate_legacy_subprocess(
    script_path: Path,
    argv: list[str],
    stdin_bytes: bytes,
    *,
    env: dict[str, str] | None = None,
    timeout_s: float = 30.0,
) -> LegacyDelegateOutcome:
    if not script_path.is_file():
        msg = f"Legacy hook delegate not found: {script_path}"
        return LegacyDelegateOutcome(
            ok=False,
            returncode=2,
            stdout=b"",
            stderr=(msg + "\n").encode("utf-8"),
            error_code="legacy-delegate-missing",
            error_message=msg,
        )

    sub_env = dict(os.environ if env is None else env)
    sub_env["INTEGRITY_USE_DAEMON"] = "0"
    sub_env["INTEGRITY_LEGACY_DELEGATED"] = "1"

    cmd = [sys.executable, "-B", str(script_path), *argv]
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=True,
            env=sub_env,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        msg = f"Legacy hook delegate timed out after {timeout_s}s: {script_path}"
        return LegacyDelegateOutcome(
            ok=False,
            returncode=124,
            stdout=b"",
            stderr=(msg + "\n").encode("utf-8"),
            error_code="legacy-delegate-timeout",
            error_message=msg,
        )
    except OSError as exc:
        msg = f"Legacy hook delegate failed to execute ({script_path}): {exc}"
        return LegacyDelegateOutcome(
            ok=False,
            returncode=2,
            stdout=b"",
            stderr=(msg + "\n").encode("utf-8"),
            error_code="legacy-delegate-exec-error",
            error_message=msg,
        )

    return LegacyDelegateOutcome(
        ok=True,
        returncode=int(proc.returncode),
        stdout=proc.stdout or b"",
        stderr=proc.stderr or b"",
    )


def run_default_legacy_fallback(
    *,
    vendor: str,
    event: str,
    payload: dict[str, Any],
    env_var: str,
    default_script: Path,
    env: dict[str, str] | None = None,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Programmatic default legacy fallback used by `handle_hook()` when no callable is passed."""
    script = resolve_legacy_script(env_var, default_script, env=env)
    stdin_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    outcome = delegate_legacy_subprocess(
        script,
        ["--event", event],
        stdin_bytes,
        env=env,
        timeout_s=timeout_s,
    )
    if not outcome.ok:
        return make_fail_closed_response(
            vendor,
            event,
            error_code=outcome.error_code or "legacy-delegate-failed",
            reason=outcome.error_message or "legacy delegate failed",
        )

    text = outcome.stdout.decode("utf-8", errors="replace").strip()
    if text:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    if outcome.returncode != 0:
        err_detail = outcome.stderr.decode("utf-8", errors="replace").strip() or text or f"exit={outcome.returncode}"
        return make_fail_closed_response(
            vendor,
            event,
            error_code="legacy-delegate-nonzero",
            reason=f"legacy delegate exited {outcome.returncode}: {err_detail}",
        )
    return {}


def emit_cli_outcome(
    vendor: str,
    event: str,
    outcome: LegacyDelegateOutcome,
) -> int:
    """Emit exact subprocess stdout/stderr/exit code, or fail closed if delegate could not run."""
    if not outcome.ok:
        resp = make_fail_closed_response(
            vendor,
            event,
            error_code=outcome.error_code or "legacy-delegate-failed",
            reason=outcome.error_message or "legacy delegate failed",
        )
        print(json.dumps(resp, ensure_ascii=False, separators=(",", ":")), flush=True)
        if outcome.stderr:
            sys.stderr.write(outcome.stderr.decode("utf-8", errors="replace"))
            sys.stderr.flush()
        return int(outcome.returncode) if outcome.returncode != 0 else 2

    if outcome.stderr:
        sys.stderr.write(outcome.stderr.decode("utf-8", errors="replace"))
        sys.stderr.flush()
    if outcome.stdout:
        sys.stdout.write(outcome.stdout.decode("utf-8", errors="replace"))
        sys.stdout.flush()
    elif outcome.returncode != 0:
        resp = make_fail_closed_response(
            vendor,
            event,
            error_code="legacy-delegate-nonzero",
            reason=f"legacy hook exited {outcome.returncode} with empty output",
        )
        print(json.dumps(resp, ensure_ascii=False, separators=(",", ":")), flush=True)
    return int(outcome.returncode)
