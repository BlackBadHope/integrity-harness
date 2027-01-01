"""Thin Codex hook + MCP adapter shim for integrityd (v5 Phase 1).

Replaces Codex's duplicated Python + PowerShell hook/broker stack:
  (integrity-client-admission.py [2,052 L] + integrity-client-admission.ps1 [1,918 L]
   + integrity_scope_synapse.py [418 L] + integrity-client-turn-broker.py [365 L])
with ONE ~150-LOC thin shim behind `INTEGRITY_USE_DAEMON=1`, falling back cleanly
to the legacy native provider when unset or when `integrityd` is unreachable.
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

VENDOR = "codex"
DEFAULT_STATE_DIR = Path.home() / ".integrityd"
LEGACY_SCRIPT_ENV = "INTEGRITY_CODEX_LEGACY_HOOK"
DEFAULT_LEGACY_SCRIPT = (
    Path.home() / ".codex" / "integrity-memory" / "integrity-client-admission.py"
)


def use_daemon(env: dict[str, str] | None = None) -> bool:
    src = os.environ if env is None else env
    return str(src.get("INTEGRITY_USE_DAEMON", "0")).strip() == "1"


def _client_from_env(state_dir: Path | str | None = None) -> IntegritydClient:
    sd = Path(state_dir or os.environ.get("INTEGRITYD_STATE_DIR") or DEFAULT_STATE_DIR)
    return IntegritydClient.from_state_dir(sd, timeout_s=5.0)


def _thread_id(payload: dict[str, Any]) -> str:
    return str(
        payload.get("thread_id")
        or payload.get("session_id")
        or payload.get("conversation_id")
        or ""
    ).strip()


def _model_name(payload: dict[str, Any], *, default: str = "codex-default") -> str:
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
    """Handle a Codex hook event via integrityd or fall back cleanly."""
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
        cid = _thread_id(payload)
        model = _model_name(payload)

        if event == "SessionStart":
            health = rpc.call("health/status", {})
            return {
                "systemMessage": (
                    f"Integrity v5 daemon active for Codex (upstream={health.get('upstream_mode')}, "
                    "server-bound turn_ref & P0 custody)."
                )
            }

        if event in {"UserPromptSubmit", "PreInvocation"}:
            res = rpc.call("turn/pre_invoke", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "model_name": model,
                "prompt": str(payload.get("prompt") or ""),
                "step_id": str(payload.get("turn_id") or payload.get("step_id") or ""),
                "prewarm": True,
                "sync_admit": bool(payload.get("sync_admit", False)),
            })
            return {
                "systemMessage": str(res.get("notice") or ""),
                "turn_id": res.get("turn_id"),
                "admission_verified": bool(res.get("admission_verified", False)),
            }

        if event == "PreToolUse":
            tool_name = str(payload.get("tool_name") or payload.get("tool") or "")
            tool_args = payload.get("tool_input") or payload.get("arguments") or {}
            res = rpc.call("turn/pre_tool", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "model_name": _model_name(payload, default=""),
                "tool_name": tool_name,
                "arguments": tool_args if isinstance(tool_args, dict) else {},
            })
            if res.get("decision") != "allow":
                return {
                    "decision": "deny",
                    "reason": str(res.get("reason") or res.get("reason_code")),
                }
            out: dict[str, Any] = {"decision": "allow"}
            if isinstance(res.get("overwrite_arguments"), dict):
                out["updated_arguments"] = res["overwrite_arguments"]
            return out

        if event == "PostToolUse":
            tool_name = str(payload.get("tool_name") or payload.get("tool") or "")
            rpc.call("turn/post_tool", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "tool_name": tool_name,
                "card_id": str(payload.get("call_id") or ""),
            })
            return {}

        if event == "Stop":
            res = rpc.call("turn/stop", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "active_async_workers": list(payload.get("active_workers") or []),
                "continuation_active": bool(payload.get("continuation_active", False)),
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
    thread_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    client: IntegritydClient | None = None,
    state_dir: Path | str | None = None,
    legacy_fallback: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Forward Codex MCP tool call to integrityd (or delegate/fail-closed)."""
    if not use_daemon(env):
        if legacy_fallback is not None:
            return legacy_fallback(thread_id, tool_name, arguments)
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
            "conversation_id": thread_id,
            "tool_name": tool_name,
            "arguments": dict(arguments or {}),
        })
    except DaemonUnavailableError as exc:
        if legacy_fallback is not None:
            return legacy_fallback(thread_id, tool_name, arguments)
        return make_fail_closed_response(
            VENDOR,
            f"mcp:{tool_name}",
            error_code="daemon-unreachable-no-legacy-mcp-delegate",
            reason=f"integrityd unreachable ({exc}) and no legacy MCP delegate provided",
        )


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="Codex thin shim for integrityd")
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
