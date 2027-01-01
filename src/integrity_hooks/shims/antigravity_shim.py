"""Thin IDE-Host hook + MCP adapter shim for integrityd (v5 Phase 1).

Activated behind `INTEGRITY_USE_DAEMON=1`. Falls back cleanly to legacy v4.5
(`ide_host_hook.py`) whenever the flag is unset/0 or `integrityd` is unreachable.
Eliminates 8 MB `transcript_full.jsonl` regex scraping for `ask_question` by
calling `turn/post_tool` lease extension directly, and removes model-as-courier
`turn_ref` choreography via daemon-attached `overwrite.Arguments`.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable

_PKG_ROOT = Path(__file__).resolve().parents[1]
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))
_PLUGIN_ROOT = _PKG_ROOT.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.append(str(_PLUGIN_ROOT))

_TOUCH_LEDGER_UNSET = object()
touch_ledger: Any = _TOUCH_LEDGER_UNSET


def _get_touch_ledger() -> Any:
    global touch_ledger
    if touch_ledger is _TOUCH_LEDGER_UNSET:
        try:
            import touch_ledger as _tl
            touch_ledger = _tl
        except Exception:
            touch_ledger = None
    return touch_ledger

from integrityd.ipc import DaemonUnavailableError, IntegritydClient
from shims._legacy_delegate import (
    LegacyDelegateOutcome,
    delegate_legacy_subprocess,
    emit_cli_outcome,
    make_fail_closed_response,
    resolve_legacy_script,
    run_default_legacy_fallback,
)

VENDOR = "ide_host"
USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
DEFAULT_STATE_DIR = Path.home() / ".integrityd"
LEGACY_SCRIPT_ENV = "INTEGRITY_ANTIGRAVITY_LEGACY_HOOK"
DEFAULT_LEGACY_SCRIPT = (
    Path.home() / ".gemini" / "config" / "plugins" / "integrity-workstation" / "ide_host_hook.py"
)
MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_TRANSCRIPT_BYTES = 8 * 1024 * 1024
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_BG_TASK_START_RE = re.compile(r'Tool is running as a background task with task id:\s*([^\s"\'<>]+)', re.IGNORECASE)
_BG_TASK_FINISH_RE = re.compile(r"Background task\s+([A-Za-z0-9._-]+)\s+(?:finished|exited|completed|failed)", re.IGNORECASE)
_BG_TASK_CANCEL_RE = re.compile(r"(?:Cancelled|Killed|Stopped)\s+task\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
_SUBAGENT_CREATED_RE = re.compile(r'"conversationId"\s*:\s*"([0-9a-f-]{36})"', re.IGNORECASE)
_STATE_CHANGING_TOOLS = frozenset({
    "run_command", "bash", "command", "write_to_file", "write_file",
    "replace_file_content", "multi_replace_file_content", "edit_file",
    "send_message", "schedule", "manage_task", "invoke_subagent",
    "define_subagent", "manage_subagents", "call_mcp_tool",
})


def use_daemon(env: dict[str, str] | None = None) -> bool:
    src = os.environ if env is None else env
    return str(src.get("INTEGRITY_USE_DAEMON", "0")).strip() == "1"


def _clean_prompt(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    if "<USER_REQUEST>" in raw:
        m = USER_REQ_RE.search(raw)
        if m:
            inner = m.group(1).strip()
            if inner:
                return inner
    return raw.strip()


def _effective_model(payload: dict[str, Any], *, default: str = "gemini-default") -> str:
    m = payload.get("modelName")
    if isinstance(m, str):
        ms = m.strip()
        if ms and ms != "auto":
            return ms
    return default


_MAX_NON_OWNER_FLUSH_JITTER = 16
_MAX_REVERT_EPOCHS = 16
_UI_CONTROL_SLASH_RE = re.compile(r"^/(?:compact|clear|reset)\s*$", re.IGNORECASE)
_SAFE_DIAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{1,48}$")


def _safe_shim_diag(exc: BaseException) -> str:
    cls = type(exc).__name__
    msg = str(exc).strip()
    return f"{cls}:{msg}" if _SAFE_DIAG_RE.fullmatch(msg) else cls


def _is_ui_control_only_row(row: Any) -> bool:
    if not isinstance(row, dict) or any(row.get(k) for k in ("images", "attachments", "media", "parts")): return False
    txt = row.get("content")
    return isinstance(txt, str) and bool(_UI_CONTROL_SLASH_RE.fullmatch(_clean_prompt(txt).strip()))

def _parse_transcript_ts(raw: Any) -> float | None:
    if raw is None: return None
    if isinstance(raw, str):
        s = raw.strip()
        if not s: return None
        if s.endswith("Z"): s = s[:-1] + "+00:00"
        try:
            from datetime import datetime, timezone
            dt = datetime.fromisoformat(s)
            return (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt).timestamp()
        except Exception: raise ValueError("transcript-step-order-invalid") from None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        import math
        try:
            v = float(raw)
        except OverflowError:
            raise ValueError("transcript-step-order-invalid") from None
        if not math.isfinite(v): raise ValueError("transcript-step-order-invalid")
        return v
    raise ValueError("transcript-step-order-invalid")

def _format_transcript_created_at(raw: Any) -> str:
    if isinstance(raw, str): return raw.strip()
    if isinstance(raw, (int, float)) and not isinstance(raw, bool): return str(raw)
    return ""

def _validate_single_transcript_epoch(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fail-closed custody validator matching v4.5: rejects duplicates, non-int/negative
    step_index, USER_EXPLICIT reordering, or turn-boundary crossings, while tolerating
    bounded local parallel tool-batch crash-flush inversions (non-owner only)."""
    indices: list[int] = []
    for r in rows:
        if not isinstance(r, dict):
            raise ValueError("transcript-step-order-invalid")
        idx = r.get("step_index")
        if type(idx) is not int or idx < 0:
            raise ValueError("transcript-step-order-invalid")
        indices.append(idx)
    if len(indices) != len(set(indices)):
        raise ValueError("transcript-step-order-invalid")
    if indices == sorted(indices):
        return rows
    is_owner = lambda r: r.get("source") == "USER_EXPLICIT" and r.get("type") == "USER_INPUT" and not _is_ui_control_only_row(r)
    owner_indices = [r["step_index"] for r in rows if is_owner(r)]
    if owner_indices != sorted(owner_indices):
        raise ValueError("transcript-step-order-invalid")
    sorted_rows = sorted(rows, key=lambda r: r["step_index"])
    pos_by_idx = {r["step_index"]: i for i, r in enumerate(sorted_rows)}
    owner_positions = {i for i, r in enumerate(rows) if is_owner(r)}
    for raw_pos, r in enumerate(rows):
        sorted_pos = pos_by_idx[r["step_index"]]
        if raw_pos != sorted_pos:
            if is_owner(r) or abs(raw_pos - sorted_pos) > _MAX_NON_OWNER_FLUSH_JITTER:
                raise ValueError("transcript-step-order-invalid")
            lo, hi = (raw_pos, sorted_pos) if raw_pos < sorted_pos else (sorted_pos, raw_pos)
            if any(lo <= op <= hi for op in owner_positions):
                raise ValueError("transcript-step-order-invalid")
    return sorted_rows

def _fold_revert_epochs_with_map(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int, dict[int, int]]:
    is_user_input = lambda r: r.get("source") == "USER_EXPLICIT" and r.get("type") == "USER_INPUT"
    is_owner = lambda r: is_user_input(r) and not _is_ui_control_only_row(r)
    active: list[dict[str, Any]] = []; active_by_idx: dict[int, dict[str, Any]] = {}; step_epochs: dict[int, int] = {}
    max_idx, max_ts, revert_floor_ts, revert_count = -1, None, None, 0
    for r in rows:
        if not isinstance(r, dict): raise ValueError("transcript-step-order-invalid")
        idx = r.get("step_index")
        if type(idx) is not int or idx < 0: raise ValueError("transcript-step-order-invalid")
        ts = _parse_transcript_ts(r.get("created_at"))
        if idx in active_by_idx:
            if is_owner(r) and is_user_input(active_by_idx[idx]):
                if ts is None or max_ts is None or ts <= max_ts or revert_count >= _MAX_REVERT_EPOCHS:
                    raise ValueError("transcript-step-order-invalid")
                _validate_single_transcript_epoch(active)
                active = [x for x in active if x["step_index"] < idx]
                active_by_idx = {x["step_index"]: x for x in active}
                step_epochs = {k: v for k, v in step_epochs.items() if k < idx}
                revert_count += 1; revert_floor_ts = ts
                active.append(r); active_by_idx[idx] = r; step_epochs[idx] = revert_count; max_idx, max_ts = idx, ts
                continue
            raise ValueError("transcript-step-order-invalid")
        if is_owner(r) and idx <= max_idx: raise ValueError("transcript-step-order-invalid")
        if revert_floor_ts is not None and (ts is None or ts < revert_floor_ts): raise ValueError("transcript-step-order-invalid")
        active.append(r); active_by_idx[idx] = r; step_epochs[idx] = revert_count
        if idx > max_idx: max_idx = idx
        if ts is not None and (max_ts is None or ts > max_ts): max_ts = ts
    return _validate_single_transcript_epoch(active), revert_count, step_epochs

def _fold_revert_epochs(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    ordered, revert_count, _ = _fold_revert_epochs_with_map(rows)
    return ordered, revert_count

def _validate_and_order_transcript_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return _fold_revert_epochs_with_map(rows)[0]


def _validated_transcript_rows_with_epochs(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[int, int]] | None:
    """RT-HK-03: strict single-read custody-validated reader for transcript_full.jsonl (matches v4.5 custody checks)."""
    cid = str(payload.get("conversationId") or "").strip()
    dir_raw = payload.get("artifactDirectoryPath") or ""
    path_raw = payload.get("transcriptPath") or ""
    if not cid or not isinstance(dir_raw, str) or not dir_raw or not isinstance(path_raw, str) or not path_raw:
        return None
    directory = Path(dir_raw)
    path = Path(path_raw)
    expected = directory / ".system_generated" / "logs" / "transcript_full.jsonl"
    if directory.name != cid or os.path.normcase(str(path.absolute())) != os.path.normcase(str(expected.absolute())):
        raise ValueError("transcript-custody-path-mismatch")
    if path.is_symlink() or directory.is_symlink():
        raise ValueError("transcript-custody-symlink-or-missing")
    if not path.exists():
        # Fresh cold-start subagent / swarm worker boot before transcript_full.jsonl is flushed.
        return None
    if not path.is_file() or os.path.normcase(str(path.resolve())) != os.path.normcase(str(expected.resolve())):
        raise ValueError("transcript-custody-symlink-or-missing")
    before = path.stat()
    with path.open("rb") as stream:
        start = max(0, before.st_size - MAX_TRANSCRIPT_BYTES)
        stream.seek(start)
        if start:
            stream.readline()
        raw = stream.read(MAX_TRANSCRIPT_BYTES + 1)
    after = path.stat()
    if len(raw) > MAX_TRANSCRIPT_BYTES or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError("transcript-custody-mutated-or-oversize")
    try:
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    except Exception:
        raise ValueError("transcript-corrupt-json") from None
    ordered, _, step_epochs = _fold_revert_epochs_with_map(rows)
    return ordered, step_epochs


def _validated_transcript_rows(payload: dict[str, Any]) -> list[dict[str, Any]] | None:
    res = _validated_transcript_rows_with_epochs(payload)
    return None if res is None else res[0]


def _extract_prompt_with_meta(payload: dict[str, Any]) -> tuple[str, str, str, int]:
    """RT-HK-03: Custody-validated prompt + revert epoch extraction matching v4.5 parity."""
    if payload.get("transcriptPath") or payload.get("artifactDirectoryPath"):
        res = _validated_transcript_rows_with_epochs(payload)
        if res is None:
            return "", "", "", 0
        rows, step_epochs = res
        if not rows:
            return "", "", "", 0
        limit = payload.get("initialNumSteps")
        has_limit = type(limit) is int and limit >= 1
        row: dict[str, Any] | None = None
        fallback_row: dict[str, Any] | None = None
        for r in reversed(rows):
            if r.get("source") == "USER_EXPLICIT" and r.get("type") == "USER_INPUT" and not _is_ui_control_only_row(r):
                if not has_limit or r["step_index"] < limit:
                    row = r
                    break
                if fallback_row is None:
                    fallback_row = r
        if row is None:
            row = fallback_row
        if row is None:
            return "", "", "", 0
        text = row.get("content")
        if (not isinstance(text, str) or not text.strip()) and any(row.get(k) for k in ("images", "attachments", "media", "parts")):
            text = "[image-only user request]"
        created_at = _format_transcript_created_at(row.get("created_at"))
        return str(row["step_index"]), _clean_prompt(text), created_at, step_epochs.get(row["step_index"], 0)
    direct = payload.get("prompt") or payload.get("userPrompt") or ""
    step_id = str(payload.get("stepIdx") or payload.get("initialNumSteps") or "")
    return step_id, _clean_prompt(direct), "", 0


def _extract_prompt(payload: dict[str, Any]) -> tuple[str, str]:
    step_id, prompt, _, _ = _extract_prompt_with_meta(payload)
    return step_id, prompt


TERMINAL_ABORT_STOP_REASONS = frozenset({
    "ERROR", "MAX_TOKENS", "CANCELLED", "CANCELED", "ABORTED", "TIMEOUT",
    "USER_CANCEL", "USER_CANCELLED", "USER_CANCELED",
    "SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "MALFORMED_FUNCTION_CALL",
})


def _swarm_board_head_seq(swarm_dir: Path) -> int:
    bpath = swarm_dir / "board.jsonl"
    if not bpath.is_file() or bpath.is_symlink():
        return 0
    try:
        sz = bpath.stat().st_size
        if sz <= 0:
            return 0
        with bpath.open("rb") as fh:
            if sz > 8192:
                fh.seek(sz - 8192)
            tail = fh.read(8192).decode("utf-8", errors="replace")
        for ln in reversed(tail.splitlines()):
            ln = ln.strip()
            if not ln.startswith("{"):
                continue
            try:
                rec = json.loads(ln)
            except Exception:
                continue
            seq = rec.get("seq")
            if isinstance(seq, int) and seq > 0:
                return seq
        return 0
    except Exception:
        return 0


def _detect_active_async_workers(payload: dict[str, Any]) -> list[str]:
    """RT-HK-03: Detect active /swarm workers (members.json), unread swarm board messages,
    running non-daemon background tasks, and SUBAGENT_STATE_ALIVE subagents — matching v4.5 parity."""
    active: list[str] = [str(w) for w in (payload.get("activeAsyncWorkers") or []) if str(w).strip()]
    adir = payload.get("artifactDirectoryPath")
    if isinstance(adir, str) and adir:
        sdir = Path(adir) / ".system_generated" / "swarm"
        mpath = sdir / "members.json"
        try:
            if mpath.is_file() and not mpath.is_symlink() and mpath.stat().st_size <= 256 * 1024:
                data = json.loads(mpath.read_text(encoding="utf-8"))
                members = data.get("members") if isinstance(data, dict) else None
                if isinstance(members, dict):
                    coord_last_read: int | None = None
                    has_working_swarm = False
                    for name, info in members.items():
                        if not isinstance(info, dict):
                            continue
                        if info.get("role") == "coordinator":
                            if info.get("killed") is not True and isinstance(info.get("last_read_seq"), int):
                                coord_last_read = info["last_read_seq"]
                            continue
                        if info.get("killed") is True:
                            continue
                        phase = str(info.get("phase") or "").upper()
                        wake = str(info.get("wake_mode") or "").lower()
                        if phase == "STARTING" or (phase in {"RUNNING", "WORKING"} and wake == "working"):
                            has_working_swarm = True
                            tag = f"swarm:{name}"
                            if tag not in active:
                                active.append(tag)
                    if not has_working_swarm and coord_last_read is not None:
                        if _swarm_board_head_seq(sdir) > coord_last_read:
                            if "swarm:unread-board" not in active:
                                active.append("swarm:unread-board")
        except Exception:
            pass
    try:
        rows = _validated_transcript_rows(payload) if (payload.get("transcriptPath") and adir) else None
    except Exception:
        rows = None
    if rows:
        owner_steps = [
            r["step_index"] for r in rows
            if type(r.get("step_index")) is int and r.get("source") == "USER_EXPLICIT" and r.get("type") == "USER_INPUT" and not _is_ui_control_only_row(r)
        ]
        if owner_steps:
            last_owner = owner_steps[-1]
            running_tasks: set[str] = set()
            subagent_cids: set[str] = set()
            cmd_daemon_q: list[bool] = []
            for r in rows:
                si = r.get("step_index")
                if type(si) is not int or si <= last_owner:
                    continue
                rtype = r.get("type")
                if rtype == "PLANNER_RESPONSE":
                    cmd_daemon_q = []
                    for tc in (r.get("tool_calls") or []):
                        if not isinstance(tc, dict):
                            continue
                        if tc.get("name") in {"run_command", "schedule"}:
                            targs = tc.get("args")
                            is_d = isinstance(targs, dict) and str(targs.get("IsDaemon", "")).lower() == "true"
                            cmd_daemon_q.append(is_d)
                    continue
                content = r.get("content")
                if not isinstance(content, str) or not content:
                    continue
                if rtype == "GENERIC":
                    if r.get("status") == "RUNNING":
                        m = _BG_TASK_START_RE.search(content)
                        if m:
                            is_d = cmd_daemon_q.pop(0) if cmd_daemon_q else False
                            if not is_d:
                                running_tasks.add(m.group(1))
                    for m in _BG_TASK_CANCEL_RE.finditer(content):
                        running_tasks.discard(m.group(1))
                    if "Created the following subagent:" in content:
                        sm = _SUBAGENT_CREATED_RE.search(content)
                        if sm:
                            subagent_cids.add(sm.group(1))
                elif rtype == "SYSTEM_MESSAGE":
                    for m in _BG_TASK_FINISH_RE.finditer(content):
                        running_tasks.discard(m.group(1))
            for tid in sorted(running_tasks):
                tag = f"task:{tid}"
                if tag not in active:
                    active.append(tag)
            if isinstance(adir, str) and adir:
                sdir = Path(adir) / ".system_generated" / "subagents"
                if sdir.is_dir() and not sdir.is_symlink():
                    for scid in sorted(subagent_cids):
                        fp = sdir / f"{scid}.json"
                        try:
                            if fp.is_file() and not fp.is_symlink() and fp.stat().st_size <= 64 * 1024:
                                info = json.loads(fp.read_text(encoding="utf-8"))
                                if isinstance(info, dict) and str(info.get("state") or "").upper() == "SUBAGENT_STATE_ALIVE":
                                    tag = f"subagent:{scid[:8]}"
                                    if tag not in active:
                                        active.append(tag)
                        except Exception:
                            continue
    return active[:16]


def _client_from_env(state_dir: Path | str | None = None) -> IntegritydClient:
    sd = Path(state_dir or os.environ.get("INTEGRITYD_STATE_DIR") or DEFAULT_STATE_DIR)
    return IntegritydClient.from_state_dir(sd, timeout_s=5.0)


def handle_hook(
    event: str,
    payload: dict[str, Any],
    *,
    client: IntegritydClient | None = None,
    state_dir: Path | str | None = None,
    legacy_fallback: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Handle an IDE-Host lifecycle hook event via integrityd or fallback."""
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
        cid = str(payload.get("conversationId") or "").strip()
        model = _effective_model(payload)

        if event == "SessionStart":
            health = rpc.call("health/status", {})
            return {
                "injectSteps": [{
                    "ephemeralMessage": (
                        f"Integrity v5 daemon active (mode={health.get('upstream_mode')}, "
                        f"epoch={health.get('custody', {}).get('active_epoch')}); "
                        "turn_ref/admission/registration auto-bound server-side."
                    )
                }]
            }

        if event == "PreInvocation":
            step_id, prompt, created_at, rev = _extract_prompt_with_meta(payload)
            effective_step_id = f"{step_id}:r{rev}:{created_at}" if rev > 0 else step_id
            res = rpc.call("turn/pre_invoke", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "model_name": model,
                "prompt": prompt,
                "step_id": effective_step_id,
                "prewarm": True,
                "sync_admit": bool(payload.get("syncAdmit", False)),
            })
            msgs: list[str] = []
            if res.get("notice"):
                msgs.append(str(res["notice"]))
            if int(res.get("pending_appends_count", 0)) > 0:
                msgs.append(f"SWARM_PENDING_APPENDS={res['pending_appends_count']}: drain before turn close.")
            return {"injectSteps": [{"ephemeralMessage": m} for m in msgs]} if msgs else {}

        ldb = (Path(state_dir) / "touch_ledger.sqlite3") if state_dir else None
        tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else None

        if event == "PreToolUse":
            if tc is not None:
                tool_name = str(tc.get("name") or payload.get("toolName") or payload.get("tool") or "")
                tool_args = tc.get("args") if isinstance(tc.get("args"), dict) else (payload.get("toolInput") or payload.get("arguments") or {})
            else:
                tool_name = str(payload.get("toolName") or payload.get("tool") or "")
                tool_args = payload.get("toolInput") or payload.get("arguments") or {}
            norm_args = tool_args if isinstance(tool_args, dict) else {}
            res = rpc.call("turn/pre_tool", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "model_name": _effective_model(payload, default=""),
                "tool_name": tool_name,
                "arguments": norm_args,
            })
            if res.get("decision") != "allow":
                return {"decision": "deny", "reason": str(res.get("reason") or res.get("reason_code"))}
            src_env = os.environ if env is None else env
            _wg_inner = (
                str(norm_args.get('ToolName') or norm_args.get('tool_name') or '').strip()
                if (
                    tool_name == 'call_mcp_tool'
                    and str(norm_args.get('ServerName') or norm_args.get('server_name') or '').strip() == 'integrity-web-gate'
                )
                else ''
            )
            _wg_ia = norm_args.get('Arguments') if isinstance(norm_args.get('Arguments'), dict) else (norm_args.get('arguments') if isinstance(norm_args.get('arguments'), dict) else None)
            _is_ro_wg = (
                _wg_inner in {
                    'web_list_recipes', 'web_probe', 'web_fetch', 'web_extract',
                    'web_replay_cassette', 'web_fleet_scan', 'web_snapshot_refs',
                }
                or (
                    _wg_inner == 'web_plan_write'
                    and isinstance(_wg_ia, dict)
                    and not str(_wg_ia.get('out_path') or '').strip()
                    and str(_wg_ia.get('tier') or 'http').strip().lower() != 'browser'
                )
                or (
                    _wg_inner == 'web_browser_inspect'
                    and isinstance(_wg_ia, dict)
                    and not str(_wg_ia.get('screenshot_save_path') or '').strip()
                )
                or (
                    _wg_inner == 'web_browser_audit'
                    and isinstance(_wg_ia, dict)
                    and not bool(_wg_ia.get('save_artifact'))
                )
                or (
                    _wg_inner == 'web_browser_session'
                    and isinstance(_wg_ia, dict)
                    and str(_wg_ia.get('action') or '').strip().lower() in {'list_sessions', 'list_tabs'}
                )
            )
            is_mutating = (tool_name in _STATE_CHANGING_TOOLS) and not _is_ro_wg
            tl = _get_touch_ledger() if (is_mutating or os.environ.get("INTEGRITY_CROSS_SESSION_GATE", "").strip() == "1") else None
            if tl is None:
                if is_mutating:
                    return {"decision": "deny", "reason": "integrity: touch-ledger-unavailable (import-missing)"}
            else:
                gate_on = (
                    tl.is_cross_session_gate_enabled(env=src_env)
                    if hasattr(tl, "is_cross_session_gate_enabled")
                    else True
                )
                if gate_on:
                    try:
                        conflict = tl.check_contention(
                            cid,
                            tool_name,
                            norm_args,
                            artifact_dir=payload.get("artifactDirectoryPath"),
                            cwd=payload.get("cwd"),
                            env=src_env,
                            db_path=ldb,
                        )
                        if isinstance(conflict, dict) and conflict.get("reason"):
                            return {"decision": "deny", "reason": "integrity: " + str(conflict["reason"])}
                    except Exception as exc:
                        print(f"[integrity-shim] touch_ledger error: {type(exc).__name__}", file=sys.stderr)
                        if is_mutating:
                            return {"decision": "deny", "reason": f"integrity: touch-ledger-unavailable ({type(exc).__name__})"}
            overwrite = res.get("overwrite_arguments")
            if isinstance(overwrite, dict):
                return {"decision": "allow", "overwrite": {"Arguments": overwrite}}
            return {"decision": "allow"}

        if event == "PostToolUse":
            if tc is not None:
                tool_name = str(tc.get("name") or payload.get("toolName") or payload.get("tool") or "")
            else:
                tool_name = str(payload.get("toolName") or payload.get("tool") or "")
            tl = _get_touch_ledger()
            if tl is not None:
                try:
                    tl.record_post_tool(payload, db_path=ldb)
                except Exception:
                    pass
            rpc.call("turn/post_tool", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "tool_name": tool_name,
                "card_id": str(payload.get("toolCallId") or payload.get("stepIdx") or ""),
            })
            return {}

        if event == "Stop":
            # RT-HK-03 & RT-HK-07: never gap while continuationActive=True; detect live async work
            # (including non-NO_TOOL_CALL swarm_wait stops, while strictly excluding TERMINAL_ABORT_STOP_REASONS);
            # close touch_ledger on terminal stops!
            if payload.get("continuationActive") is True:
                return {}
            term_reason = payload.get("terminationReason")
            term_upper = term_reason.strip().upper() if isinstance(term_reason, str) and term_reason.strip() else ""
            is_normal_stop = term_reason in {None, "", "NO_TOOL_CALL"}
            is_terminal_abort = term_upper in TERMINAL_ABORT_STOP_REASONS
            active_workers = _detect_active_async_workers(payload) if (not is_terminal_abort) else []
            res = rpc.call("turn/stop", {
                "vendor": VENDOR,
                "conversation_id": cid,
                "active_async_workers": active_workers,
                "continuation_active": False,
                "termination_reason": str(term_reason or "NO_TOOL_CALL"),
            })
            if is_normal_stop and res.get("decision") == "continue":
                return {"decision": "continue", "reason": str(res.get("reason") or "")}
            if not active_workers:
                tl = _get_touch_ledger()
                if tl is not None:
                    try:
                        tl.close_root_session(cid, artifact_dir=payload.get("artifactDirectoryPath"), db_path=ldb)
                    except Exception:
                        pass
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
    except Exception as exc:
        # RT-HK-03: Fail-CLOSED on any unexpected RPC/custody/protocol error — never crash unhandled!
        diag = _safe_shim_diag(exc)
        print(f"[integrity-shim] {event} error: {diag}", file=sys.stderr)
        if event == "PreToolUse":
            return {"decision": "deny", "reason": f"integrity: shim-error ({diag})"}
        if event in {"PreInvocation", "SessionStart", "PostInvocation"}:
            return {
                "injectSteps": [{
                    "ephemeralMessage": f"INTEGRITY DEGRADED: shim-error ({diag}); writes gated."
                }]
            }
        if event == "Stop":
            if legacy_fallback is not None:
                try:
                    return legacy_fallback(event, payload)
                except Exception:
                    return {}
            try:
                return run_default_legacy_fallback(
                    vendor=VENDOR,
                    event=event,
                    payload=payload,
                    env_var=LEGACY_SCRIPT_ENV,
                    default_script=DEFAULT_LEGACY_SCRIPT,
                    env=env,
                )
            except Exception:
                return {}
        return {}


def handle_mcp_call(
    conversation_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    client: IntegritydClient | None = None,
    state_dir: Path | str | None = None,
    legacy_fallback: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Forward an IDE-Host MCP tool call to integrityd (or delegate/fail-closed)."""
    if not use_daemon(env):
        if legacy_fallback is not None:
            return legacy_fallback(conversation_id, tool_name, arguments)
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
            "conversation_id": conversation_id,
            "tool_name": tool_name,
            "arguments": dict(arguments or {}),
        })
    except DaemonUnavailableError as exc:
        if legacy_fallback is not None:
            return legacy_fallback(conversation_id, tool_name, arguments)
        return make_fail_closed_response(
            VENDOR,
            f"mcp:{tool_name}",
            error_code="daemon-unreachable-no-legacy-mcp-delegate",
            reason=f"integrityd unreachable ({exc}) and no legacy MCP delegate provided",
        )


def _parse_event_arg(raw_argv: list[str]) -> str:
    for i, tok in enumerate(raw_argv):
        if tok == "--event" and i + 1 < len(raw_argv):
            return raw_argv[i + 1]
        if tok.startswith("--event="):
            return tok.split("=", 1)[1]
    raise SystemExit("error: the following arguments are required: --event")


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    event = _parse_event_arg(raw_argv)
    try:
        raw_bytes = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(raw_bytes) > MAX_INPUT_BYTES:
            raise ValueError("shim-input-too-large")
        raw_stdin = raw_bytes.decode("utf-8", errors="replace")
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
        if not isinstance(payload, dict):
            payload = {}

        delegated: list[LegacyDelegateOutcome] = []

        def _cli_legacy_fallback(_event: str, _payload: dict[str, Any]) -> dict[str, Any]:
            script = resolve_legacy_script(LEGACY_SCRIPT_ENV, DEFAULT_LEGACY_SCRIPT)
            outcome = delegate_legacy_subprocess(script, raw_argv, raw_stdin.encode("utf-8"))
            delegated.append(outcome)
            return {}

        out = handle_hook(event, payload, legacy_fallback=_cli_legacy_fallback)
        if delegated:
            return emit_cli_outcome(VENDOR, event, delegated[0])
    except Exception as exc:
        print(f"[integrity-shim] main error: {type(exc).__name__}", file=sys.stderr)
        if event == "PreToolUse":
            out = {"decision": "deny", "reason": f"integrity: shim-error ({type(exc).__name__})"}
        elif event in {"PreInvocation", "SessionStart", "PostInvocation"}:
            out = {"injectSteps": [{"ephemeralMessage": f"INTEGRITY DEGRADED: shim-error ({type(exc).__name__}); writes gated."}]}
        else:
            out = {}
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
