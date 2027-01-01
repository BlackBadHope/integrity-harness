"""Thin unified Claude Code hook + MCP shim for integrityd (v5 Phase 1).

Replaces Claude Code's 5-Python-spawn `PreToolUse` storm:
  (integrity-client-admission.py [4,463 L] + integrity_turn_guard.py [898 L]
   + integrity_scope_synapse.py [626 L] + lock_guard_hook.py + owner_rule_guard.py
   + uroboros_repeat_hook.py)
with ONE single-RPC shim (~160 LOC), ZERO hardcoded session UUIDs, ZERO `exec()`
hijacks, and ZERO PowerShell WMI launcher overhead.
Activated behind `INTEGRITY_USE_DAEMON=1` with clean fallback to legacy quilt hooks.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable

_PKG_ROOT = Path(__file__).resolve().parents[1]
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from integrityd.ipc import DaemonUnavailableError, IntegritydClient
from shims._legacy_delegate import (
    LegacyDelegateOutcome,
    delegate_legacy_subprocess,
    emit_cli_outcome,
    make_fail_closed_response,
    resolve_legacy_script,
    run_default_legacy_fallback,
)

VENDOR = "claude"
DEFAULT_STATE_DIR = Path.home() / ".integrityd"
LEGACY_SCRIPT_ENV = "INTEGRITY_CLAUDE_LEGACY_HOOK"
DEFAULT_LEGACY_SCRIPT = (
    Path.home() / ".claude" / "integrity-memory" / "integrity-client-admission.py"
)


def use_daemon(env: dict[str, str] | None = None) -> bool:
    src = os.environ if env is None else env
    return str(src.get("INTEGRITY_USE_DAEMON", "0")).strip() == "1"


def _client_from_env(state_dir: Path | str | None = None) -> IntegritydClient:
    sd = Path(state_dir or os.environ.get("INTEGRITYD_STATE_DIR") or DEFAULT_STATE_DIR)
    return IntegritydClient.from_state_dir(sd, timeout_s=5.0)


def _session_id(payload: dict[str, Any]) -> str:
    # Isolate subagent turns cleanly by scoping to subagent_id when present (ISS-049)
    sid = str(payload.get("session_id") or payload.get("conversation_id") or "").strip()
    sub = str(payload.get("subagent_id") or payload.get("agent_id") or "").strip()
    return f"{sid}:sub:{sub}" if (sid and sub) else sid


def _model_name(payload: dict[str, Any], *, default: str = "claude-default") -> str:
    m = payload.get("model") or payload.get("model_name")
    return str(m).strip() if isinstance(m, str) and str(m).strip() else default


def handle_hook(
    event: str,
    payload: dict[str, Any],
    *,
    client: IntegritydClient | None = None,
    state_dir: Path | str | None = None,
    legacy_fallback: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Unified Claude Code hook dispatcher (1 RPC replaces 5 legacy Python spawns)."""
    if not use_daemon(env):
        if legacy_fallback is not None:
            return legacy_fallback(event, payload)
        return run_default_legacy_fallback(
            vendor=VENDOR,
            event=event,
            payload=payload,
            env_var=LEGACY_SCRIPT_ENV,
            default_script=DEFAULT_LEGACY_SCRIPT,
            env=env,
        )

    try:
        rpc = client if client is not None else _client_from_env(state_dir)
        cid = _session_id(payload)
        model = _model_name(payload)

        if event == "SessionStart":
            health = rpc.call("health/status", {})
            return {
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": (
                        f"Integrity v5 daemon active (unified 1-RPC guard pipeline, "
                        f"upstream={health.get('upstream_mode')})."
                    ),
                }
            }

        if event in {"UserPromptSubmit", "PreInvocation"}:
            prompt = str(payload.get("prompt") or "")
            res = rpc.call("turn/pre_invoke", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "model_name": model,
                "prompt": prompt,
                "step_id": str(payload.get("turn_index") or ""),
                "prewarm": True,
                "sync_admit": bool(payload.get("sync_admit", False)),
            })
            ctx = str(res.get("notice") or "")
            if res.get("compact_capsule"):
                ctx = f"{ctx}\nADMITTED_CAPSULE={json.dumps(res['compact_capsule'], ensure_ascii=False)}"
            return {
                "hookSpecificOutput": {
                    "hookEventName": event,
                    "additionalContext": ctx,
                }
            }

        if event == "PreToolUse":
            tool_name = str(payload.get("tool_name") or "")
            tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
            res = rpc.call("turn/pre_tool", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "model_name": _model_name(payload, default=""),
                "tool_name": tool_name,
                "arguments": tool_input,
            })
            if res.get("decision") != "allow":
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": str(res.get("reason") or res.get("reason_code")),
                    }
                }
            out: dict[str, Any] = {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
            }
            if isinstance(res.get("overwrite_arguments"), dict):
                out["updatedInput"] = res["overwrite_arguments"]
            return {"hookSpecificOutput": out}

        if event == "PostToolUse":
            tool_name = str(payload.get("tool_name") or "")
            rpc.call("turn/post_tool", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "tool_name": tool_name,
                "card_id": str(payload.get("tool_use_id") or ""),
            })
            return {}

        if event == "Stop":
            res = rpc.call("turn/stop", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "active_async_workers": list(payload.get("active_subagents") or []),
                "continuation_active": bool(payload.get("stop_hook_active", False)),
            })
            if res.get("decision") == "continue":
                return {"decision": "block", "reason": str(res.get("reason") or "")}
            return {}

        return {}
    except DaemonUnavailableError:
        if legacy_fallback is not None:
            return legacy_fallback(event, payload)
        return run_default_legacy_fallback(
            vendor=VENDOR,
            event=event,
            payload=payload,
            env_var=LEGACY_SCRIPT_ENV,
            default_script=DEFAULT_LEGACY_SCRIPT,
            env=env,
        )


def handle_mcp_call(
    session_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    client: IntegritydClient | None = None,
    state_dir: Path | str | None = None,
    legacy_fallback: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Forward Claude Code MCP tool call to integrityd (or delegate/fail-closed)."""
    if not use_daemon(env):
        if legacy_fallback is not None:
            return legacy_fallback(session_id, tool_name, arguments)
        return make_fail_closed_response(
            VENDOR,
            f"mcp:{tool_name}",
            error_code="daemon-disabled-no-legacy-mcp-delegate",
            reason="INTEGRITY_USE_DAEMON!=1 and no legacy MCP delegate provided",
        )
    try:
        rpc = client if client is not None else _client_from_env(state_dir)
        return rpc.call("mcp/call", {
            "vendor": VENDOR,
            "conversation_id": session_id,
            "tool_name": tool_name,
            "arguments": dict(arguments or {}),
        })
    except DaemonUnavailableError as exc:
        if legacy_fallback is not None:
            return legacy_fallback(session_id, tool_name, arguments)
        return make_fail_closed_response(
            VENDOR,
            f"mcp:{tool_name}",
            error_code="daemon-unreachable-no-legacy-mcp-delegate",
            reason=f"integrityd unreachable ({exc}) and no legacy MCP delegate provided",
        )


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="Claude Code unified thin shim for integrityd")
    parser.add_argument("--event", required=True)
    args, _extra = parser.parse_known_args(raw_argv)
    raw_stdin = sys.stdin.read()
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except ValueError:
        payload = {}

    delegated: list[LegacyDelegateOutcome] = []

    def _cli_legacy_fallback(_event: str, _payload: dict[str, Any]) -> dict[str, Any]:
        script = resolve_legacy_script(LEGACY_SCRIPT_ENV, DEFAULT_LEGACY_SCRIPT)
        outcome = delegate_legacy_subprocess(script, raw_argv, raw_stdin.encode("utf-8"))
        delegated.append(outcome)
        return {}

    out = handle_hook(args.event, payload, legacy_fallback=_cli_legacy_fallback)
    if delegated:
        return emit_cli_outcome(VENDOR, args.event, delegated[0])
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
