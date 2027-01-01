"""Unified declarative tool-risk classifier and fail-closed P0 custody policy.

Consolidates tool classification and guard rules across IDE-Host, Claude Code,
and Codex into ONE declarative module with:
- Zero hardcoded session UUIDs
- Zero `exec()` / dynamic code hijacks
- Strict fail-closed P0 write custody & ISS-109 reconciliation policy
- Single-pass evaluation replacing Claude's 5-process PreToolUse storm
  (admission + scope_synapse + uroboros_repeat + lock_guard + owner_rule_guard)
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .crypto_custody import canonical_json

APPEND_SUMMARY_LIMIT = 2000
MAX_ADMISSION_TRIES = 6
MAX_SWARM_STOP_PAUSES = 1024
MAX_SWARM_STOP_WAIT_S = 86400

INTEGRITY_SERVER_ALIASES = frozenset({
    "integrity-workstation-memory",
    "integrity-memory",
    "integrity_client_memory",
    "integrityd",
})

CURRENT_TURN_CANONICAL = "integrity_context_admission_current_turn"
CURRENT_TURN_ALIAS = "integrity_admission_current_turn"
SWARM_MINT_TOOL = "integrity_swarm_mint_lease"
SWARM_DRAIN_TOOL = "integrity_swarm_drain_pending"

# Fields owned exclusively by integrityd / broker; model MUST NEVER inject them.
RESERVED_BROKER_ARG_FIELDS = frozenset({
    "_ide_host_route",
    "_integrity_route",
    "_integrity_read_session",
    "_integrity_turn_binding",
    "_integrity_thread_delta",
    "_integrity_replay_id",
    "prior_snapshot_id",
    "prior_catalog_digest",
    "prior_max_event_id",
    "prior_event_count",
    "prior_delivered_event_ids",
    "prior_rules_digest",
    "prior_invariants_digest",
    "thread_delta",
})

WORKER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
GO_REF_RE = re.compile(r"^(?:go|owner|event|ev|card|msg)[:#][A-Za-z0-9._:/-]{2,128}$", re.IGNORECASE)


class ToolRisk(str, Enum):
    READ = "read"
    WRITE = "write"
    UI = "ui"
    INTEGRITY = "integrity"


# ---------------------------------------------------------------------------
# Declarative cross-vendor tool table (IDE-Host + Claude Code + Codex)
# ---------------------------------------------------------------------------

UI_TOOLS = frozenset({
    "update_focus",
    "update_steps",
    "update_plan",
    "exit_plan_mode",
    "enter_plan_mode",
    "ask_question",
    "AskUserQuestion",
    "TodoWrite",
    "TaskCreate",
    "TaskUpdate",
    "TaskList",
    "TaskGet",
})

READ_ONLY_TOOLS = frozenset({
    # IDE-Host
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "grep_search",
    "find_by_name",
    "list_dir",
    "list_resources",
    "read_resource",
    "search_web",
    "web_search",
    "read_url_content",
    "read_url",
    "read_browser_page",
    "read_board",
    "swarm_wait",
    "list_plugin_accounts",
    "search_marketplace",
    # Claude Code
    "Read",
    "Grep",
    "Glob",
    "LS",
    "WebFetch",
    "WebSearch",
    "NotebookRead",
    "ToolSearch",
    # Codex
    "read_mcp_resource",
    "list_mcp_resources",
    "view_image",
})

ALWAYS_WRITE_TOOLS = frozenset({
    # IDE-Host
    "write_file",
    "write_to_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "schedule",
    "manage_task",
    "invoke_subagent",
    "define_subagent",
    "manage_subagents",
    "send_message",
    "post_message",
    "swarm",
    "run_workflow",
    # Claude Code
    "Write",
    "Edit",
    "MultiEdit",
    "NotebookEdit",
    "Agent",
    # Codex
    "apply_patch",
    "write_stdin",
})

SHELL_TOOLS = frozenset({
    "run_command",
    "bash",
    "Bash",
    "PowerShell",
    "powershell",
    "command",
    "shell",
    "exec_command",
    "local_shell",
    "unified_exec",
})

INTEGRITY_TOOLS = frozenset({
    CURRENT_TURN_CANONICAL,
    CURRENT_TURN_ALIAS,
    "integrity_context_admission",
    "integrity_memory_capabilities",
    "integrity_seed_snapshot",
    "integrity_mind_graph",
    "integrity_architecture_admission",
    "integrity_seed_recall",
    "integrity_seed_event_uid",
    "integrity_seed_tasks",
    "integrity_seed_connections",
    "integrity_seed_replay",
    "integrity_read_events",
    "integrity_memory_entity_brief",
    "integrity_memory_link_audit",
    "integrity_memory_ttt_autofill",
    "integrity_archive_read",
    "integrity_archive_import",
    "integrity_turn_memory_open",
    "integrity_turn_memory_close",
    "integrity_turn_memory_gap",
    "integrity_turn_memory_coverage",
    "integrity_turn_memory_reconcile",
    "integrity_append_event",
    SWARM_MINT_TOOL,
    SWARM_DRAIN_TOOL,
    # v5 short profile aliases
    "recall",
    "event_uid",
    "tasks",
    "graph_brief",
    "append_event",
    "turn_memory_close",
    "swarm_mint_lease",
    "swarm_drain_pending",
})

INTEGRITY_READ_ONLY_TOOLS = frozenset({
    "integrity_memory_capabilities",
    "integrity_seed_snapshot",
    "integrity_mind_graph",
    "integrity_architecture_admission",
    "integrity_seed_recall",
    "integrity_seed_event_uid",
    "integrity_seed_tasks",
    "integrity_seed_connections",
    "integrity_seed_replay",
    "integrity_read_events",
    "integrity_memory_entity_brief",
    "integrity_memory_link_audit",
    "integrity_archive_read",
    "integrity_turn_memory_coverage",
    # v5 short profile aliases
    "recall",
    "event_uid",
    "tasks",
    "graph_brief",
})

INTEGRITY_MUTATING_TOOLS = frozenset({
    "integrity_archive_import",
    "integrity_turn_memory_open",
    "integrity_turn_memory_reconcile",
    "integrity_memory_ttt_autofill",
})

INTEGRITY_WRITE_OR_TERMINAL_TOOLS = frozenset({
    "integrity_append_event",
    "append_event",
    "integrity_turn_memory_close",
    "turn_memory_close",
    "integrity_turn_memory_gap",
    SWARM_MINT_TOOL,
    "swarm_mint_lease",
    SWARM_DRAIN_TOOL,
    "swarm_drain_pending",
}) | INTEGRITY_MUTATING_TOOLS

# Conservative read-only shell command prefixes (must ALSO have zero write/shell metacharacters).
_READONLY_SHELL_HEAD_RE = re.compile(
    r"^\s*(?:Get-ChildItem|Get-Content|Get-Item|Get-Location|Test-Path|Select-String|"
    r"ls|dir|cat|head|tail|pwd|whoami|hostname|uname|rg|grep|find|wc|stat|file|"
    r"git\s+(?:status|log|diff|show|rev-parse|ls-files|branch(?:\s+(?:--show-current|--list)\b|\s*$)))\b",
    re.IGNORECASE,
)

# Any shell control / substitution / redirection / piping / chaining character forces WRITE.
_SHELL_FORBIDDEN_READ_CHARS_RE = re.compile(r"[\r\n\x00`|&<>{};]|\$\(")

# Dangerous find flags that execute arbitrary commands or delete/write files.
_FIND_DANGEROUS_FLAGS_RE = re.compile(
    r"\bfind\b.*\s-(?:exec|execdir|ok|okdir|delete|fls|fprint|fprintf|fprint0)\b",
    re.IGNORECASE,
)

# Dangerous flags on otherwise read-only commands (file write, subprocess exec, ref mutation).
_READONLY_DANGEROUS_FLAGS_RE = re.compile(
    r"(?:"
    r"(?:^|\s)(?:--output(?:=|\s)|--ext-diff\b|--pre(?:=|\s)|--pre-glob(?:=|\s))|"
    r"\bgit\b.*(?:\s-o(?:\s|=|$)|\s-c(?:\s|=))|"
    r"\bgit\s+branch\b.*(?:\s-[dDfFmMcC]\b|\s--(?:delete|force|move|copy|set-upstream-to|unset-upstream|edit-description)\b)"
    r")",
    re.IGNORECASE,
)

# Any shell metacharacter / write / remote execution pattern forces WRITE (fail-closed).
_SHELL_MUTATION_RE = re.compile(
    r"(?:>>?|\|\s*(?:tee|Set-Content|Out-File|Add-Content|xargs|iex|Invoke-Expression|"
    r"ForEach-Object|%|python(?:\.exe)?|pwsh|powershell|sh|bash|cmd|Invoke-RestMethod|Invoke-WebRequest)|"
    r"\b(?:rm|del|rmdir|rd|Remove-Item|ri|Move-Item|Copy-Item|Set-Content|Add-Content|"
    r"Out-File|New-Item|mkdir|mv|cp|chmod|chown|touch|sed\s+-i|tee|iex|Invoke-Expression|"
    r"ssh|plink|scp|rsync|curl\s+.*-X\s*(?:POST|PUT|PATCH|DELETE)|"
    r"git\s+(?:commit|push|reset|checkout|merge|rebase|clean|stash|add)|"
    r"systemctl|service|restart|stop|kill|Stop-Process|Start-Process|"
    r"pip\s+install|npm\s+install|winget|choco|reg\s+add)\b)",
    re.IGNORECASE,
)

# Secret / credential path guard pattern (unified owner_rule_guard for shell + read tools).
_SECRET_PATH_RE = re.compile(
    r"(?:"
    r"\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|\bid_dsa\b|"
    r"(?:^|[/\\\"\'\s])\.ssh[/\\]|"
    r"\.(?:pem|key|pfx|p12|jks|kdbx)\b|"
    r"(?:^|[/\\\"\'\s])\.env(?:\.[A-Za-z0-9._-]+)?(?=$|[/\\\"\'\s])|"
    r"\bcustody-keyring(?:\.dpapi|\.json)?\b|"
    r"(?:^|[/\\\"\'\s])secrets[/\\]|"
    r"\bcredentials(?:\.json|\.ya?ml|\.toml)?\b|"
    r"(?:^|[/\\\"\'\s])\.aws[/\\]credentials\b|"
    r"(?:^|[/\\\"\'\s])\.(?:netrc|pgpass)\b"
    r")",
    re.IGNORECASE,
)

# Keep alias for backwards compatibility
_SECRET_LEAK_RE = _SECRET_PATH_RE

# Destructive production guard patterns (unified lock_guard / owner_rule_guard).
_DESTRUCTIVE_GUARD_RE = re.compile(
    r"(?:"
    r"\brm\s+(?:-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*|-[A-Za-z]*f[A-Za-z]*r[A-Za-z]*|(?:--recursive|-r|-R)\s+(?:--force|-f)|(?:--force|-f)\s+(?:--recursive|-r|-R))\s+(?:/\b|~|\*|[A-Za-z]:\\)|\brm\s+-rf\s+/|"
    r"\b(?:Remove-Item|ri|del|erase)\b(?=.*\s-(?:Recurse|r)\b)(?=.*\s-(?:Force|fo)\b)|"
    r"\b(?:rd|rmdir)\s+/s\s+/q\b|"
    r"\bFormat-Volume\b|\bClear-Disk\b|\bmkfs\.[A-Za-z0-9_]+\b|\bdd\s+if=.*\bof=/dev/|"
    r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b|"
    r"\bDELETE\s+FROM\s+[A-Za-z0-9_.\"`\[\]]+\s*(?:;|$)"
    r")",
    re.IGNORECASE,
)


def normalize_tool_name(tool_name: str, arguments: dict[str, Any] | None = None) -> tuple[str, dict[str, Any]]:
    """Normalize harness-specific tool envelopes into canonical `(tool_name, args)`.

    Handles:
    - IDE-Host `call_mcp_tool(ServerName=..., ToolName=..., Arguments=...)`
    - Claude Code `mcp__integrity-workstation-memory__integrity_append_event`
    - Codex `integrity_admission_current_turn` -> `integrity_context_admission_current_turn`
    """
    args = dict(arguments or {})
    name = (tool_name or "").strip()

    if name == "call_mcp_tool":
        server = str(args.get("ServerName") or args.get("server_name") or "").strip()
        inner_tool = str(args.get("ToolName") or args.get("tool_name") or "").strip()
        inner_args = args.get("Arguments") or args.get("arguments") or {}
        if server in INTEGRITY_SERVER_ALIASES and inner_tool:
            name = inner_tool
            args = dict(inner_args) if isinstance(inner_args, dict) else {}
    elif name.startswith("mcp__"):
        parts = name.split("__", 2)
        if len(parts) == 3 and parts[1] in INTEGRITY_SERVER_ALIASES:
            name = parts[2]

    if name == CURRENT_TURN_ALIAS:
        name = CURRENT_TURN_CANONICAL
    elif name == "append_event":
        name = "integrity_append_event"
    elif name == "turn_memory_close":
        name = "integrity_turn_memory_close"
    elif name == "swarm_mint_lease":
        name = SWARM_MINT_TOOL
    elif name == "swarm_drain_pending":
        name = SWARM_DRAIN_TOOL

    return name, args


def _extract_shell_command(arguments: dict[str, Any] | None) -> str:
    if not isinstance(arguments, dict):
        return ""
    for key in ("CommandLine", "command", "cmd", "script", "input"):
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_read_paths(arguments: dict[str, Any] | None) -> list[str]:
    if not isinstance(arguments, dict):
        return []
    out: list[str] = []
    for key in (
        "Path", "path", "file_path", "AbsolutePath", "TargetFile",
        "SearchPath", "DirectoryPath", "SearchDirectory", "uri", "file", "pattern",
    ):
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            out.append(val.strip())
    return out


def classify_tool(tool_name: str, arguments: dict[str, Any] | None = None) -> ToolRisk:
    """Declaratively classify any tool across IDE-Host, Claude Code, and Codex.

    Fail-closed: unknown tools (including unknown `integrity_*` third-party tools)
    default to `ToolRisk.WRITE`.
    """
    norm_name, norm_args = normalize_tool_name(tool_name, arguments)
    if norm_name in INTEGRITY_TOOLS:
        return ToolRisk.INTEGRITY
    if norm_name in UI_TOOLS:
        return ToolRisk.UI
    if norm_name in READ_ONLY_TOOLS:
        return ToolRisk.READ
    if norm_name in ALWAYS_WRITE_TOOLS:
        return ToolRisk.WRITE
    if norm_name in SHELL_TOOLS:
        cmd = _extract_shell_command(norm_args)
        if not cmd:
            return ToolRisk.WRITE
        if (
            _SHELL_FORBIDDEN_READ_CHARS_RE.search(cmd)
            or _SHELL_MUTATION_RE.search(cmd)
            or _FIND_DANGEROUS_FLAGS_RE.search(cmd)
            or _READONLY_DANGEROUS_FLAGS_RE.search(cmd)
        ):
            return ToolRisk.WRITE
        if _READONLY_SHELL_HEAD_RE.search(cmd):
            return ToolRisk.READ
        return ToolRisk.WRITE
    # Strict fail-closed allowlist for read-only integrity-web-gate MCP tools (IDE-Host + Claude Code)
    _wg_ro = {
        'web_list_recipes', 'web_probe', 'web_fetch', 'web_extract',
        'web_replay_cassette', 'web_fleet_scan', 'web_snapshot_refs',
    }
    _t_clean = (tool_name or '').strip()
    _wg_inner = ''
    _wg_inner_args: Any = None
    if _t_clean == 'call_mcp_tool' and isinstance(arguments, dict):
        _srv = str(arguments.get('ServerName') or arguments.get('server_name') or '').strip()
        if _srv == 'integrity-web-gate':
            _wg_inner = str(arguments.get('ToolName') or arguments.get('tool_name') or '').strip()
            _wg_inner_args = arguments.get('Arguments') if isinstance(arguments.get('Arguments'), dict) else arguments.get('arguments')
    elif _t_clean.startswith('mcp__integrity-web-gate__'):
        _wg_inner = _t_clean[len('mcp__integrity-web-gate__'):]
        _wg_inner_args = arguments if isinstance(arguments, dict) else None
    if _wg_inner:
        if _wg_inner in _wg_ro:
            return ToolRisk.READ
        if _wg_inner == 'web_plan_write':
            if (
                isinstance(_wg_inner_args, dict)
                and not str(_wg_inner_args.get('out_path') or '').strip()
                and str(_wg_inner_args.get('tier') or 'http').strip().lower() != 'browser'
            ):
                return ToolRisk.READ
        if _wg_inner == 'web_browser_inspect':
            if (
                isinstance(_wg_inner_args, dict)
                and not str(_wg_inner_args.get('screenshot_save_path') or '').strip()
            ):
                return ToolRisk.READ
        if _wg_inner == 'web_browser_audit':
            if isinstance(_wg_inner_args, dict) and not bool(_wg_inner_args.get('save_artifact')):
                return ToolRisk.READ
        if _wg_inner == 'web_browser_session':
            if (
                isinstance(_wg_inner_args, dict)
                and str(_wg_inner_args.get('action') or '').strip().lower() in {'list_sessions', 'list_tabs'}
            ):
                return ToolRisk.READ
    # Unknown third-party MCP tools or harness tools default fail-closed to WRITE.
    return ToolRisk.WRITE


def arguments_digest(arguments: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(arguments)).hexdigest()


def operation_key(tool_name: str, arguments: dict[str, Any]) -> str:
    norm, _ = normalize_tool_name(tool_name, arguments)
    if norm == "integrity_append_event":
        uid = arguments.get("event_uid")
        if not isinstance(uid, str) or not uid.strip():
            raise ValueError("append-event-uid-missing")
        return f"append:{uid.strip()}"
    if norm == "integrity_turn_memory_close":
        rid = arguments.get("registration_id")
        if not isinstance(rid, str) or not rid.strip():
            raise ValueError("close-registration-id-missing")
        return f"close:{rid.strip()}"
    raise ValueError(f"unsupported-op-key-tool:{norm}")


def compute_append_request_sha256(arguments: dict[str, Any]) -> str:
    """Matches upstream `recovery_client.py` normalized append request digest."""
    tags = list(dict.fromkeys([
        *(str(t).strip() for t in arguments.get("tags", []) if str(t).strip()),
        "client-workstation",
        "arbiter",
        "remote-append",
        arguments.get("kind"),
    ]))
    normalized = {
        "event_uid": arguments.get("event_uid"),
        "kind": arguments.get("kind"),
        "summary": str(arguments.get("summary", "")).strip(),
        "details": arguments.get("details", {}),
        "tags": tags,
    }
    return hashlib.sha256(canonical_json(normalized)).hexdigest()


@dataclass
class PolicyDecision:
    decision: str  # "allow" | "deny"
    risk: ToolRisk
    reason_code: str = "ok"
    reason: str = ""
    overwrite_arguments: dict[str, Any] | None = None
    advisories: list[str] = field(default_factory=list)
    needs_route: bool = False
    is_write: bool = False


def evaluate_pre_tool(
    *,
    vendor: str,
    tool_name: str,
    arguments: dict[str, Any],
    model_name: str,
    turn: dict[str, Any] | None,
    unresolved_ops: list[dict[str, Any]] | None = None,
    pending_appends_count: int = 0,
    gate_mode: str = "block",
) -> PolicyDecision:
    """Unified fail-closed PreToolUse evaluation across all vendors.

    Enforces:
    1. Reserved broker field rejection.
    2. Secret-leak & destructive-command guardrails (replacing Claude's separate
       `owner_rule_guard` & `lock_guard` subprocesses).
    3. Automatic server-side attachment of `turn_ref`, `context_admission_id`,
       and `registration_id` (killing model-as-courier choreography!).
    4. Fail-closed P0 write custody:
       - Blocks writes when turn is unadmitted, closed, stopped, gapped, or has
         unresolved ISS-109 append faults.
       - Refuses `no-event` close after any write tool, any appended event, any
         failed/unknown append, or any post-commit fault.
       - Enforces `summary <= 2000` chars.
       - Enforces ISS-109 no blind retry on sent append.
    """
    norm_name, norm_args = normalize_tool_name(tool_name, arguments)
    risk = classify_tool(tool_name, arguments)
    unresolved = unresolved_ops or []
    advisories: list[str] = []

    # 1. Unified guard checks on shell & read-only tools (replaces owner_rule_guard + lock_guard)
    if norm_name in SHELL_TOOLS:
        cmd = _extract_shell_command(norm_args)
        if _SECRET_PATH_RE.search(cmd):
            return PolicyDecision(
                decision="deny",
                risk=risk,
                reason_code="secret-access-refused",
                reason="integrity: secret/private-key content read refused by unified policy",
            )
        if _DESTRUCTIVE_GUARD_RE.search(cmd):
            return PolicyDecision(
                decision="deny",
                risk=risk,
                reason_code="destructive-command-refused",
                reason="integrity: destructive command blocked by unified lock/owner guard",
            )
    elif norm_name in READ_ONLY_TOOLS:
        for candidate_path in _extract_read_paths(norm_args):
            if _SECRET_PATH_RE.search(candidate_path):
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="secret-access-refused",
                    reason="integrity: secret/private-key path read refused by unified policy",
                )

    # 2. UI tools are always allowed (ask_question, update_focus, update_steps, etc.)
    if risk == ToolRisk.UI:
        return PolicyDecision(decision="allow", risk=risk, reason_code="ui-allowed")

    # 3. Integrity MCP tool rules
    if risk == ToolRisk.INTEGRITY:
        if RESERVED_BROKER_ARG_FIELDS.intersection(norm_args):
            return PolicyDecision(
                decision="deny",
                risk=risk,
                reason_code="reserved-broker-field-refused",
                reason="integrity: reserved-broker-field-refused",
            )
        if norm_name == "integrity_context_admission":
            return PolicyDecision(
                decision="deny",
                risk=risk,
                reason_code="raw-context-admission-refused",
                reason="integrity: use integrity_admission_current_turn (daemon-bound prompt custody)",
            )
        if turn is None or turn.get("status") == "stopped":
            return PolicyDecision(
                decision="deny",
                risk=risk,
                reason_code="current-owner-turn-required",
                reason="integrity: current-owner-turn-required",
            )
        if model_name and turn.get("model_name") and model_name != turn["model_name"]:
            _cur_rid = turn.get("registration_id")
            _prov_rid = norm_args.get("registration_id")
            _allow_own_close = (
                norm_name == "integrity_turn_memory_close"
                and isinstance(_cur_rid, str)
                and bool(_cur_rid.strip())
                and _cur_rid.strip().upper() != "UNAVAILABLE"
                and bool(turn.get("admission_verified"))
                and turn.get("status") not in {"closed", "gapped", "stopped"}
                and not turn.get("gap_receipt_id")
                and (_prov_rid is None or _prov_rid == "" or _prov_rid == _cur_rid)
            )
            if not _allow_own_close:
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="model-change-needs-new-owner-turn",
                    reason="integrity: model-change-needs-new-owner-turn",
                )

        updated_args = dict(norm_args)

        # Admission current turn: auto-attach server-side turn_ref!
        if norm_name == CURRENT_TURN_CANONICAL:
            if turn.get("admission_verified"):
                # Idempotent: already admitted in daemon; allow or return cached
                updated_args["turn_ref"] = turn["turn_ref"]
            else:
                if int(turn.get("admission_tries", 0)) >= MAX_ADMISSION_TRIES:
                    return PolicyDecision(
                        decision="deny",
                        risk=risk,
                        reason_code="admission-max-tries-exceeded",
                        reason="integrity: admission-max-tries-exceeded",
                    )
                # Kill model-as-courier: daemon ALWAYS binds the canonical server-side turn_ref!
                provided_ref = updated_args.get("turn_ref")
                if provided_ref and provided_ref != turn["turn_ref"]:
                    advisories.append("server-attached-canonical-turn-ref")
                updated_args["turn_ref"] = turn["turn_ref"]
            return PolicyDecision(
                decision="allow",
                risk=risk,
                reason_code="integrity-admission-allowed",
                overwrite_arguments=updated_args,
                advisories=advisories,
                needs_route=True,
            )

        # Gap-already-recorded blocks write/close/gap/swarm tools
        if norm_name in INTEGRITY_WRITE_OR_TERMINAL_TOOLS:
            if turn.get("gap_receipt_id") or turn.get("status") == "gapped":
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="turn-coverage-gap-already-recorded",
                    reason="integrity: turn-coverage-gap-already-recorded",
                )

        # Append event rules + auto-attach context_admission_id
        if norm_name == "integrity_append_event":
            if not turn.get("admission_verified") or not turn.get("registration_id") or turn.get("status") == "closed":
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="current-admission-and-live-registration-required",
                    reason="integrity: current-admission-and-live-registration-required",
                )
            # Server-side attachment of context_admission_id (model never needs to copy it!)
            cur_adm = turn.get("admission_id")
            if not updated_args.get("context_admission_id"):
                updated_args["context_admission_id"] = cur_adm
            elif updated_args["context_admission_id"] != cur_adm:
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="foreign-admission-id-refused",
                    reason=f"integrity: foreign context_admission_id refused; active={cur_adm}",
                )
            summary = updated_args.get("summary")
            if isinstance(summary, str) and len(summary) > APPEND_SUMMARY_LIMIT:
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="summary-too-long",
                    reason=(
                        f"integrity: summary is {len(summary)} chars (hard limit {APPEND_SUMMARY_LIMIT}); "
                        "move verbose diffs/hashes into details"
                    ),
                )
            # ISS-109 check: if this event_uid is already in unresolved state, forbid blind resend!
            uid = updated_args.get("event_uid")
            if isinstance(uid, str) and uid.strip():
                key = f"append:{uid.strip()}"
                for op in unresolved:
                    if op.get("op_key") == key and op.get("state") in {"sending", "unknown", "blocked"}:
                        return PolicyDecision(
                            decision="deny",
                            risk=risk,
                            reason_code="iss109-reconcile-required-before-retry",
                            reason=(
                                f"integrity: ISS-109 forbids blind retry of sent append {uid}; "
                                "reconcile via op/reconcile (operation/status) first"
                            ),
                        )
            return PolicyDecision(
                decision="allow",
                risk=risk,
                reason_code="integrity-append-allowed",
                overwrite_arguments=updated_args,
                advisories=advisories,
                needs_route=True,
            )

        # Turn memory close / gap rules + auto-attach registration_id
        if norm_name in {"integrity_turn_memory_close", "integrity_turn_memory_gap"}:
            cur_rid = turn.get("registration_id")
            if not cur_rid:
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="no-open-registration",
                    reason="integrity: no open registration_id on current turn",
                )
            if not updated_args.get("registration_id"):
                # Kill model-as-courier: attach verified registration_id server-side
                updated_args["registration_id"] = cur_rid
            elif updated_args["registration_id"] != cur_rid:
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="foreign-registration-refused",
                    reason=f"integrity: foreign registration_id refused; current={cur_rid}",
                )

            if norm_name == "integrity_turn_memory_close" and updated_args.get("outcome") == "no-event":
                # P0 + ISS-019 + ISS-109 strict fail-closed refusal of false no-event close!
                if turn.get("appended_events"):
                    uids = ",".join(str(e.get("event_uid", "?")) for e in turn["appended_events"])
                    return PolicyDecision(
                        decision="deny",
                        risk=risk,
                        reason_code="no-event-after-append-refused",
                        reason=(
                            f"integrity: no-event-after-append-refused; turn already appended [{uids}]. "
                            "Close with outcome='events'"
                        ),
                    )
                if (
                    turn.get("append_outcome") in {"not-sent", "unknown", "failed"}
                    or turn.get("post_commit_fault")
                    or bool(unresolved)
                ):
                    why = turn.get("append_failed_reason") or turn.get("append_outcome") or "unresolved-op"
                    return PolicyDecision(
                        decision="deny",
                        risk=risk,
                        reason_code="no-event-after-failed-append-refused",
                        reason=(
                            f"integrity: no-event-after-failed-append-refused ({why}); "
                            "reconcile via op/reconcile or record integrity_turn_memory_gap"
                        ),
                    )
                if int(turn.get("write_count", 0)) > 0:
                    tools = [w.get("tool", "?") for w in turn.get("write_tools", [])][:6]
                    return PolicyDecision(
                        decision="deny",
                        risk=risk,
                        reason_code="no-event-after-write-refused",
                        reason=(
                            f"integrity: P0 custody refuses no-event close after {turn['write_count']} "
                            f"state-changing tool(s) ({', '.join(tools)}). Call integrity_append_event first."
                        ),
                    )
                if pending_appends_count > 0:
                    return PolicyDecision(
                        decision="deny",
                        risk=risk,
                        reason_code="no-event-with-undrained-swarm-appends-refused",
                        reason=(
                            f"integrity: {pending_appends_count} swarm pending append(s) remain undrained; "
                            "drain before closing turn"
                        ),
                    )

            return PolicyDecision(
                decision="allow",
                risk=risk,
                reason_code="integrity-close-allowed",
                overwrite_arguments=updated_args,
                advisories=advisories,
                needs_route=True,
            )

        # Swarm mint / drain rules
        if norm_name == SWARM_MINT_TOOL:
            if not turn.get("admission_verified") or not turn.get("registration_id") or turn.get("status") == "closed":
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="current-admission-and-live-registration-required",
                    reason="integrity: current-admission-and-live-registration-required",
                )
            wcid = updated_args.get("worker_conversation_id")
            wname = updated_args.get("worker_name")
            go_ref = updated_args.get("go_ref")
            if not isinstance(wcid, str) or not wcid.strip() or wcid == turn.get("conversation_id"):
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="invalid-worker-conversation-id",
                    reason="integrity: worker_conversation_id invalid or equals parent",
                )
            if not isinstance(wname, str) or not WORKER_NAME_RE.fullmatch(wname):
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="invalid-worker-name",
                    reason="integrity: worker_name violates roster pattern",
                )
            if not isinstance(go_ref, str) or not GO_REF_RE.fullmatch(go_ref.strip()):
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="invalid-go-ref",
                    reason="integrity: explicit go_ref (e.g. go:owner-20261130) required for swarm lease",
                )
            return PolicyDecision(
                decision="allow",
                risk=risk,
                reason_code="swarm-mint-allowed",
                overwrite_arguments=updated_args,
                needs_route=True,
            )

        if norm_name == SWARM_DRAIN_TOOL:
            if not turn.get("admission_verified") or not turn.get("registration_id") or turn.get("status") == "closed":
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="current-admission-and-live-registration-required",
                    reason="integrity: current-admission-and-live-registration-required",
                )
            return PolicyDecision(
                decision="allow",
                risk=risk,
                reason_code="swarm-drain-allowed",
                overwrite_arguments=updated_args,
                needs_route=True,
            )

        # Explicit partition: mutating Integrity tools require verified admission + live non-terminal turn
        if norm_name in INTEGRITY_MUTATING_TOOLS:
            if (
                not turn.get("admission_verified")
                or not turn.get("registration_id")
                or turn.get("status") in {"closed", "gapped", "stopped"}
            ):
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="current-admission-and-live-registration-required",
                    reason="integrity: mutating Integrity tool requires active admitted non-terminal turn",
                )
            if turn.get("post_commit_fault") or unresolved:
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="write-blocked-by-unresolved-append-fault",
                    reason="integrity: mutating Integrity tool blocked by unresolved append fault",
                )
            return PolicyDecision(
                decision="allow",
                risk=risk,
                reason_code="integrity-mutating-allowed",
                overwrite_arguments=updated_args,
                needs_route=True,
                is_write=True,
            )

        # Read-only Integrity tools (explicit allowlist only; fail-closed on unknown names)
        if norm_name in INTEGRITY_READ_ONLY_TOOLS:
            return PolicyDecision(
                decision="allow",
                risk=risk,
                reason_code="integrity-read-allowed",
                overwrite_arguments=updated_args,
                needs_route=True,
            )

        return PolicyDecision(
            decision="deny",
            risk=risk,
            reason_code="unknown-integrity-tool-refused",
            reason=f"integrity: unknown Integrity tool '{norm_name}' refused (fail-closed)",
        )

    # 4. Non-Integrity READ tools
    if risk == ToolRisk.READ:
        if gate_mode == "block" and turn is not None and not turn.get("admission_verified") and not turn.get("admission_attempted"):
            # If daemon has prewarmed or turn is staged, require admission first unless read-only wakeup
            if turn.get("status") in {"staged", "prewarming"}:
                return PolicyDecision(
                    decision="deny",
                    risk=risk,
                    reason_code="admission-first-required",
                    reason="integrity: call integrity_admission_current_turn once before tools (turn_ref auto-attached)",
                )
        return PolicyDecision(decision="allow", risk=risk, reason_code="read-allowed")

    # 5. Non-Integrity WRITE tools (strict fail-closed P0 custody!)
    if turn is None:
        return PolicyDecision(
            decision="deny",
            risk=risk,
            reason_code="write-requires-owner-turn",
            reason="integrity: state-changing tool denied without verified owner turn",
        )
    if not turn.get("admission_verified") or not turn.get("registration_id"):
        return PolicyDecision(
            decision="deny",
            risk=risk,
            reason_code="write-requires-verified-admission",
            reason="integrity: state-changing tool denied until current turn admission & registration are verified",
        )
    if turn.get("status") in {"closed", "gapped", "stopped"}:
        return PolicyDecision(
            decision="deny",
            risk=risk,
            reason_code="write-after-terminal-turn-refused",
            reason=f"integrity: state-changing tool denied because turn is already {turn.get('status')}",
        )
    if turn.get("append_outcome") in {"unknown", "failed"} or turn.get("post_commit_fault") or unresolved:
        return PolicyDecision(
            decision="deny",
            risk=risk,
            reason_code="write-blocked-by-unresolved-append-fault",
            reason="integrity: P0 rule halts further changes while an append fault/unresolved op exists",
        )
    if model_name and turn.get("model_name") and model_name != turn["model_name"]:
        return PolicyDecision(
            decision="deny",
            risk=risk,
            reason_code="model-change-needs-new-owner-turn",
            reason="integrity: model changed mid-turn; new owner turn required for writes",
        )

    return PolicyDecision(
        decision="allow",
        risk=risk,
        reason_code="write-allowed",
        is_write=True,
    )


def can_auto_close_readonly(
    turn: dict[str, Any] | None,
    *,
    unresolved_ops: list[dict[str, Any]] | None = None,
    pending_appends_count: int = 0,
) -> bool:
    """Return True iff the turn is strictly read-only and safe to auto-close on Stop."""
    if turn is None:
        return False
    if turn.get("status") in {"closed", "gapped", "stopped"}:
        return False
    if not turn.get("admission_verified") or not turn.get("registration_id"):
        return False
    if int(turn.get("write_count", 0)) > 0:
        return False
    if turn.get("appended_events"):
        return False
    if turn.get("append_outcome") not in {None, "", "none"}:
        return False
    if turn.get("post_commit_fault"):
        return False
    if unresolved_ops:
        return False
    if pending_appends_count > 0:
        return False
    return True
