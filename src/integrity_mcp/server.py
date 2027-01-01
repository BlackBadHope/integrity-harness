"""server.py — Unified Integrity MCP 2025-03-26 Dual-Transport Server (stdio + Streamable HTTP).

Enforces fail-closed invariants:
- `stdio`: duplicates FD 1 for exclusive JSON-RPC output, redirects sys.stdout -> sys.stderr.
- Streamable HTTP (`127.0.0.1` loopback-only): Host + Origin DNS-rebinding guard, X-Forwarded-For
  rejection, Content-Type application/json enforcement, 4 MiB frame cap, constant-time Bearer auth,
  256-bit CSPRNG `Mcp-Session-Id`.
- Strict schema validation (`additionalProperties: false`, required keys, exact types — no bool-as-int).
- MCP Tool Annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
- Central Killswitch & Forensics middleware around every tool call.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import time
from collections.abc import Callable
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, TextIO

from integrity_mcp import MCP_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, __version__
from integrity_mcp.crypto_utils import ExternalKeyring, redact_secrets, scrub_nested, sha256_hex
from integrity_mcp.governance import GoTokenError, GovernanceEngine, KillswitchBlockedError
from integrity_mcp.http_transport import ALLOWED_LOOPBACK_HOSTS, MAX_FRAME_BYTES, create_mcp_http_server
from integrity_mcp.memory import IntegrityMemoryStore
from integrity_mcp.pantheon import PantheonRouter
from integrity_mcp.swarm import (
    AntiCaptchaPacer,
    CompanionBridge,
    evaluate_quorum_consensus,
    plan_kahn_dag,
)
from integrity_mcp.workspace import CasConflictError, PathJailError, SafeWorkspace

__all__ = ["ALLOWED_LOOPBACK_HOSTS", "MAX_FRAME_BYTES", "TOOL_DEFINITIONS", "IntegrityMCPServer"]


def _tool_def(
    name: str,
    description: str,
    properties: dict[str, Any],
    required: list[str],
    *,
    read_only: bool,
    destructive: bool = False,
    idempotent: bool = True,
    open_world: bool = False,
) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": open_world,
        },
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
    }


TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    _tool_def(
        "integrity_admission_open",
        "Open a Turn Memory admission registration and return current canonical snapshot, active claims, open contradictions, and active leases.",
        {
            "session_id": {"type": "string", "minLength": 1, "maxLength": 120},
            "vendor": {"type": "string", "enum": ["claude", "gemini", "codex", "ide_host", "browser", "system"]},
            "actor_id": {"type": "string", "minLength": 1, "maxLength": 120},
            "turn_index": {"type": "integer", "minimum": 1},
            "scope_filter": {"type": "string", "maxLength": 120},
        },
        ["session_id", "vendor", "actor_id"],
        read_only=False,
        idempotent=False,
    ),
    _tool_def(
        "integrity_append_event",
        "Append one immutable SHA-256 hash-chained event with a signed receipt bound to an OPEN context_admission_id.",
        {
            "context_admission_id": {"type": "string", "minLength": 1},
            "event_type": {"type": "string", "minLength": 1, "maxLength": 80},
            "payload": {"type": "object"},
        },
        ["context_admission_id", "event_type", "payload"],
        read_only=False,
        idempotent=False,
    ),
    _tool_def(
        "integrity_turn_close",
        "Close an OPEN Turn Memory admission with verified event_ids or an explicit no-event/gap reason.",
        {
            "context_admission_id": {"type": "string", "minLength": 1},
            "event_ids": {"type": "array", "items": {"type": "string"}},
            "close_reason_code": {
                "type": "string",
                "enum": ["EVENTS_RECORDED", "READ_ONLY", "NO_DURABLE_STATE_CHANGE", "SOCIAL_RESPONSE", "CONTEXT_GAP", "TOOL_BLOCKED", "ABORTED"],
            },
            "close_reason_detail": {"type": "string", "maxLength": 500},
        },
        ["context_admission_id"],
        read_only=False,
        idempotent=False,
    ),
    _tool_def(
        "integrity_query_events",
        "Read canonical append-only events with cursor pagination.",
        {
            "session_id": {"type": "string"},
            "context_admission_id": {"type": "string"},
            "event_type": {"type": "string"},
            "since_seq": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200},
        },
        [],
        read_only=True,
    ),
    _tool_def(
        "integrity_verify_chain",
        "Cryptographically verify SHA-256 hash-chain contiguity, payload digests, and external-keyring signatures across all canonical events.",
        {"verify_signatures": {"type": "boolean"}},
        [],
        read_only=True,
    ),
    _tool_def(
        "integrity_memory_assert",
        "Assert a cross-vendor factual claim; automatically flags contradictions or applies explicit supersession.",
        {
            "context_admission_id": {"type": "string", "minLength": 1},
            "subject": {"type": "string", "minLength": 1, "maxLength": 200},
            "predicate": {"type": "string", "minLength": 1, "maxLength": 200},
            "object": {"type": "object"},
            "scope": {"type": "string", "maxLength": 120},
            "confidence": {"type": "number"},
            "supersedes_claim_id": {"type": "string"},
            "rationale": {"type": "string", "maxLength": 500},
        },
        ["context_admission_id", "subject", "predicate", "object"],
        read_only=False,
        idempotent=False,
    ),
    _tool_def(
        "integrity_memory_query",
        "Query shared cross-vendor factual claims and open contradictions.",
        {
            "subject": {"type": "string"},
            "predicate": {"type": "string"},
            "scope": {"type": "string"},
            "include_history": {"type": "boolean"},
        },
        [],
        read_only=True,
    ),
    _tool_def(
        "integrity_lease_manage",
        "Acquire, renew, release, or list monotonic fencing-token resource leases across vendors.",
        {
            "action": {"type": "string", "enum": ["list", "acquire", "renew", "release"]},
            "context_admission_id": {"type": "string"},
            "resource_key": {"type": "string", "maxLength": 240},
            "lease_mode": {"type": "string", "enum": ["SOFT", "HARD"]},
            "intent": {"type": "string", "maxLength": 300},
            "ttl_s": {"type": "integer", "minimum": 30, "maximum": 1800},
            "lease_id": {"type": "string"},
            "fencing_token": {"type": "integer", "minimum": 1},
        },
        ["action"],
        read_only=False,
        idempotent=False,
    ),
    _tool_def(
        "integrity_killswitch",
        "Inspect killswitch posture or tighten it (READ_ONLY / LOCKDOWN / KILL). Loosening via MCP is strictly forbidden.",
        {
            "action": {"type": "string", "enum": ["status", "tighten"]},
            "target_posture": {"type": "string", "enum": ["OPEN", "READ_ONLY", "LOCKDOWN", "KILL"]},
            "reason": {"type": "string", "maxLength": 300},
        },
        ["action"],
        read_only=False,
        idempotent=False,
    ),
    _tool_def(
        "integrity_ws_read",
        "Read a line range and current SHA-256 of a workspace file (jailed, secret-redacted, zero-worktree).",
        {
            "path": {"type": "string", "minLength": 1, "maxLength": 400},
            "start_line": {"type": "integer", "minimum": 1},
            "end_line": {"type": "integer", "minimum": 1},
        },
        ["path"],
        read_only=True,
    ),
    _tool_def(
        "integrity_ws_list",
        "List non-secret entries in a jailed workspace directory.",
        {"path": {"type": "string", "maxLength": 400}},
        [],
        read_only=True,
    ),
    _tool_def(
        "integrity_ws_search",
        "Case-insensitive substring search inside jailed workspace files (secret-redacted).",
        {
            "path": {"type": "string", "maxLength": 400},
            "query": {"type": "string", "minLength": 1, "maxLength": 200},
            "max_matches": {"type": "integer", "minimum": 1, "maximum": 200},
        },
        ["query"],
        read_only=True,
    ),
    _tool_def(
        "integrity_ws_propose_patch",
        "Stage a zero-worktree CAS unified diff proposal (inbound secret airlock enforced; 0 disk writes until GO-token apply).",
        {
            "path": {"type": "string", "minLength": 1, "maxLength": 400},
            "expected_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
            "new_content": {"type": "string"},
        },
        ["path", "expected_sha256", "new_content"],
        read_only=False,
        idempotent=False,
    ),
    _tool_def(
        "integrity_ws_apply_patch",
        "Atomically apply a staged patch proposal with a single-use HMAC-bound Scoped GO-Token + CAS check + SQLite pre-image checkpoint.",
        {
            "proposal_id": {"type": "string", "minLength": 1},
            "expected_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
            "go_token": {"type": "string", "minLength": 10},
            "fencing_token": {"type": "integer", "minimum": 1},
        },
        ["proposal_id", "expected_sha256", "go_token"],
        read_only=False,
        destructive=True,
        idempotent=False,
    ),
    _tool_def(
        "integrity_ws_rewind",
        "1-click CAS-verified atomic restore of a file from a SQLite checkpoint.",
        {
            "checkpoint_id": {"type": "string", "minLength": 1},
            "expected_current_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
        },
        ["checkpoint_id", "expected_current_sha256"],
        read_only=False,
        destructive=True,
        idempotent=True,
    ),
    _tool_def(
        "integrity_audit",
        "Run T0 self-parity audit, check workspace-fingerprinted Evidence Gate cache, Token Forensics, or Turn Coverage Debt.",
        {
            "mode": {"type": "string", "enum": ["t0", "evidence", "forensics", "debt"]},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200},
        },
        ["mode"],
        read_only=True,
    ),
    _tool_def(
        "integrity_pantheon_route",
        "Route a task via zero-VRAM deterministic PANTHEON BM25F router (<5 ms CPU) to receive invariants, anti-patterns, and falsification probes.",
        {
            "task": {"type": "string", "minLength": 2, "maxLength": 1000},
            "top_k": {"type": "integer", "minimum": 1, "maximum": 5},
        },
        ["task"],
        read_only=True,
    ),
    _tool_def(
        "integrity_swarm_plan",
        "Validate a Kahn DAG (cycle-checked + anti-sharding spine) or evaluate minority-preserving quorum consensus.",
        {
            "action": {"type": "string", "enum": ["plan_dag", "consensus", "pacer_status"]},
            "nodes": {"type": "array"},
            "spine": {"type": "string"},
            "findings": {"type": "array"},
        },
        ["action"],
        read_only=True,
    ),
    _tool_def(
        "integrity_companion_dispatch",
        "Interact with the 100% ToS-compliant HITL MV3 Chrome Extension Companion (status or enqueue HITL-gated prompt).",
        {
            "action": {"type": "string", "enum": ["status", "enqueue_hitl"]},
            "origin": {"type": "string", "enum": ["https://gemini.google.com", "https://claude.ai", "https://chatgpt.com"]},
            "prompt": {"type": "string", "maxLength": 16000},
            "require_hitl_click": {"type": "boolean"},
        },
        ["action"],
        read_only=False,
        idempotent=False,
        open_world=True,
    ),
)

_TOOLS_BY_NAME: dict[str, dict[str, Any]] = {t["name"]: t for t in TOOL_DEFINITIONS}


def validate_tool_args(schema: dict[str, Any], args: dict[str, Any]) -> None:
    """Strict fail-closed JSON Schema validator (rejects unknown keys & wrong types)."""
    if not isinstance(args, dict):
        raise ValueError("arguments must be a JSON object")
    props = schema.get("properties", {})
    req = schema.get("required", [])
    if schema.get("additionalProperties") is False:
        unknown = sorted(set(args.keys()) - set(props.keys()))
        if unknown:
            raise ValueError(f"Unknown argument(s) rejected by strict schema: {unknown}")
    for key in req:
        if key not in args:
            raise ValueError(f"Missing required argument: {key!r}")
    for key, val in args.items():
        spec = props[key]
        t = spec.get("type")
        if t == "string":
            if not isinstance(val, str):
                raise ValueError(f"Argument {key!r} must be string")
            if "minLength" in spec and len(val) < int(spec["minLength"]):
                raise ValueError(f"Argument {key!r} shorter than minLength")
            if "maxLength" in spec and len(val) > int(spec["maxLength"]):
                raise ValueError(f"Argument {key!r} exceeds maxLength")
        elif t == "integer":
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError(f"Argument {key!r} must be integer")
            if "minimum" in spec and val < int(spec["minimum"]):
                raise ValueError(f"Argument {key!r} below minimum")
            if "maximum" in spec and val > int(spec["maximum"]):
                raise ValueError(f"Argument {key!r} exceeds maximum")
        elif t == "number":
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"Argument {key!r} must be number")
        elif t == "boolean":
            if not isinstance(val, bool):
                raise ValueError(f"Argument {key!r} must be boolean")
        elif t == "object":
            if not isinstance(val, dict):
                raise ValueError(f"Argument {key!r} must be object")
        elif t == "array":
            if not isinstance(val, list):
                raise ValueError(f"Argument {key!r} must be array")
        if "enum" in spec and val not in spec["enum"]:
            raise ValueError(f"Argument {key!r} value {val!r} not in allowed enum {spec['enum']}")


class IntegrityMCPServer:
    """Unified Local-First Integrity MCP 2025-03-26 Engine."""

    def __init__(
        self,
        *,
        workspace_root: Path | str,
        state_dir: Path | str,
        bearer_token: str | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).expanduser().resolve()
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.keyring = ExternalKeyring(self.state_dir / "integrity_keyring.json")
        self.memory = IntegrityMemoryStore(self.state_dir / "integrity_memory.db", self.keyring)
        self.governance = GovernanceEngine(self.state_dir / "integrity_governance.db", self.keyring)
        self.workspace = SafeWorkspace(self.workspace_root, self.state_dir / "integrity_workspace.db")
        self.pantheon = PantheonRouter()
        self.pacer = AntiCaptchaPacer()
        self.companion = CompanionBridge(self.pacer)
        self.bearer_token = bearer_token or self._load_or_create_bearer()
        self._sessions: set[str] = set()
        self._code_hashes = self._snapshot_module_hashes()
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "integrity_admission_open": self._h_admission_open,
            "integrity_append_event": self._h_append_event,
            "integrity_turn_close": self._h_turn_close,
            "integrity_query_events": self._h_query_events,
            "integrity_verify_chain": self._h_verify_chain,
            "integrity_memory_assert": self._h_memory_assert,
            "integrity_memory_query": self._h_memory_query,
            "integrity_lease_manage": self._h_lease_manage,
            "integrity_killswitch": self._h_killswitch,
            "integrity_ws_read": self._h_ws_read,
            "integrity_ws_list": self._h_ws_list,
            "integrity_ws_search": self._h_ws_search,
            "integrity_ws_propose_patch": self._h_ws_propose_patch,
            "integrity_ws_apply_patch": self._h_ws_apply_patch,
            "integrity_ws_rewind": self._h_ws_rewind,
            "integrity_audit": self._h_audit,
            "integrity_pantheon_route": self._h_pantheon_route,
            "integrity_swarm_plan": self._h_swarm_plan,
            "integrity_companion_dispatch": self._h_companion_dispatch,
        }

    def _load_or_create_bearer(self) -> str:
        bf = self.state_dir / "mcp_http.bearer"
        if bf.is_file():
            val = bf.read_text(encoding="utf-8").strip()
            if len(val) >= 32:
                return val
        val = secrets.token_urlsafe(36)
        bf.write_text(val + "\n", encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(bf, 0o600)
            except OSError:
                pass
        return val

    def _snapshot_module_hashes(self) -> dict[str, str]:
        out: dict[str, str] = {}
        pkg_dir = Path(__file__).resolve().parent
        for py in sorted(pkg_dir.glob("*.py")):
            out[py.name] = sha256_hex(py.read_bytes())[:16]
        return out

    def _run_t0_audit(self) -> dict[str, Any]:
        current = self._snapshot_module_hashes()
        drift = {k: {"boot": self._code_hashes.get(k), "disk": v} for k, v in current.items() if self._code_hashes.get(k) != v}
        chain = self.memory.verify_chain(verify_signatures=True)
        try:
            self.state_dir.relative_to(self.workspace_root)
            state_inside_ws = True
        except ValueError:
            state_inside_ws = False
        return {
            "ok": chain["ok"] and len(drift) == 0 and not state_inside_ws,
            "server_version": __version__,
            "protocol_version": MCP_PROTOCOL_VERSION,
            "module_count": len(current),
            "release_parity_drift": drift,
            "state_isolated_from_workspace": not state_inside_ws,
            "chain_ok": chain["ok"],
            "checked_events": chain["checked_events"],
            "killswitch": self.governance.killswitch_status(),
            "workspace_fp": self.workspace.workspace_fingerprint()[:16],
        }

    # ---------------- Tool Handlers ----------------

    def _h_admission_open(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.memory.admission_open(
            session_id=a["session_id"],
            vendor=a["vendor"],
            actor_id=a["actor_id"],
            turn_index=int(a.get("turn_index", 1)),
            scope_filter=a.get("scope_filter"),
        )

    def _h_append_event(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.memory.append_event(
            context_admission_id=a["context_admission_id"],
            event_type=a["event_type"],
            payload=a["payload"],
        )

    def _h_turn_close(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.memory.turn_close(
            context_admission_id=a["context_admission_id"],
            event_ids=a.get("event_ids"),
            close_reason_code=str(a.get("close_reason_code", "EVENTS_RECORDED")),
            close_reason_detail=str(a.get("close_reason_detail", "")),
        )

    def _h_query_events(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.memory.query_events(
            session_id=a.get("session_id"),
            context_admission_id=a.get("context_admission_id"),
            event_type=a.get("event_type"),
            since_seq=int(a.get("since_seq", 0)),
            limit=int(a.get("limit", 50)),
        )

    def _h_verify_chain(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.memory.verify_chain(verify_signatures=bool(a.get("verify_signatures", True)))

    def _h_memory_assert(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.memory.memory_assert(
            context_admission_id=a["context_admission_id"],
            subject=a["subject"],
            predicate=a["predicate"],
            obj=a["object"],
            scope=str(a.get("scope", "global")),
            confidence=float(a.get("confidence", 0.9)),
            supersedes_claim_id=a.get("supersedes_claim_id"),
            rationale=str(a.get("rationale", "")),
        )

    def _h_memory_query(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.memory.memory_query(
            subject=a.get("subject"),
            predicate=a.get("predicate"),
            scope=a.get("scope"),
            include_history=bool(a.get("include_history", False)),
        )

    def _h_lease_manage(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.memory.lease_manage(
            action=a["action"],
            context_admission_id=a.get("context_admission_id"),
            resource_key=a.get("resource_key"),
            lease_mode=str(a.get("lease_mode", "HARD")),
            intent=str(a.get("intent", "")),
            ttl_s=int(a.get("ttl_s", 300)),
            lease_id=a.get("lease_id"),
            fencing_token=a.get("fencing_token"),
        )

    def _h_killswitch(self, a: dict[str, Any]) -> dict[str, Any]:
        if a["action"] == "status":
            return self.governance.killswitch_status()
        res = self.governance.killswitch_tighten(
            target_posture=str(a.get("target_posture", "KILL")),
            reason=str(a.get("reason", "tripped_via_mcp")),
            actor="mcp",
        )
        self.memory.append_system_event(event_type="killswitch_tightened", payload=res)
        return res

    def _h_ws_read(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.workspace.read_file(
            path=a["path"],
            start_line=int(a.get("start_line", 1)),
            end_line=int(a.get("end_line", 200)),
        )

    def _h_ws_list(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.workspace.list_dir(path=str(a.get("path", ".")))

    def _h_ws_search(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.workspace.search_text(
            path=str(a.get("path", ".")),
            query=a["query"],
            max_matches=int(a.get("max_matches", 50)),
        )

    def _h_ws_propose_patch(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.workspace.propose_patch(
            path=a["path"],
            expected_sha256=a["expected_sha256"],
            new_content=a["new_content"],
        )

    def _h_ws_apply_patch(self, a: dict[str, Any]) -> dict[str, Any]:
        prop = self.workspace.get_proposal(a["proposal_id"])
        rel_path = str(prop["rel_path"]).replace("\\", "/").lstrip("/")
        supplied_ft = a.get("fencing_token")
        for lease in self.memory.lease_manage(action="list").get("active_leases", []):
            rk = str(lease.get("resource_key") or "").replace("\\", "/")
            if str(lease.get("lease_mode") or "").upper() == "HARD" and rk in (rel_path, f"file:{rel_path}"):
                if supplied_ft is None or int(supplied_ft) != int(lease.get("fencing_token") or -1):
                    raise PermissionError(
                        f"HARD_LEASE_CONFLICT: {rel_path} is locked by active lease {lease.get('lease_id')}"
                    )
        go_receipt = self.governance.verify_and_consume_go_token(
            token=a["go_token"],
            target_path=str(prop["rel_path"]),
            before_sha256=str(prop["before_sha256"]),
            after_sha256=str(prop["after_sha256"]),
        )
        applied = self.workspace.apply_patch_cas(
            proposal_id=a["proposal_id"],
            expected_sha256=a["expected_sha256"],
        )
        ev = self.memory.append_system_event(
            event_type="workspace_patch_applied",
            payload={"path": applied["path"], "before_sha256": applied["before_sha256"], "after_sha256": applied["after_sha256"], "checkpoint_id": applied["checkpoint_id"], "go_nonce": go_receipt["nonce"]},
        )
        return {**applied, "go_verified": True, "audit_event_id": ev["event_id"]}

    def _h_ws_rewind(self, a: dict[str, Any]) -> dict[str, Any]:
        res = self.workspace.rewind_checkpoint(
            checkpoint_id=a["checkpoint_id"],
            expected_current_sha256=a["expected_current_sha256"],
        )
        ev = self.memory.append_system_event(event_type="workspace_rewound", payload=res)
        return {**res, "audit_event_id": ev["event_id"]}

    def _h_audit(self, a: dict[str, Any]) -> dict[str, Any]:
        mode = a["mode"]
        if mode == "t0":
            return self._run_t0_audit()
        if mode == "evidence":
            return self.governance.evidence_status(limit=int(a.get("limit", 20)))
        if mode == "forensics":
            return self.governance.forensics_summary(limit=int(a.get("limit", 100)))
        return self.memory.debt_status()

    def _h_pantheon_route(self, a: dict[str, Any]) -> dict[str, Any]:
        return self.pantheon.route(task=a["task"], top_k=int(a.get("top_k", 3)))

    def _h_swarm_plan(self, a: dict[str, Any]) -> dict[str, Any]:
        act = a["action"]
        if act == "plan_dag":
            return plan_kahn_dag(list(a.get("nodes") or []), spine=str(a.get("spine", "")))
        if act == "consensus":
            return evaluate_quorum_consensus(list(a.get("findings") or []))
        return self.pacer.status()

    def _h_companion_dispatch(self, a: dict[str, Any]) -> dict[str, Any]:
        if a["action"] == "status":
            return self.companion.status()
        return self.companion.enqueue_hitl_job(
            origin=str(a.get("origin", "")),
            prompt=str(a.get("prompt", "")),
            require_hitl_click=bool(a.get("require_hitl_click", True)),
        )

    # ---------------- JSON-RPC 2.0 Core ----------------

    def handle_jsonrpc(self, req: Any, *, session_id: str = "stdio", vendor: str = "system") -> tuple[dict[str, Any] | None, str | None]:
        """Process one JSON-RPC 2.0 request. Returns (response_dict_or_None, new_mcp_session_id_or_None)."""
        if not isinstance(req, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}, None
        has_id = "id" in req
        req_id = req.get("id")
        method = req.get("method")
        if not isinstance(method, str) or not method:
            return ({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Missing method"}} if has_id else None), None
        if not has_id or method.startswith("notifications/"):
            return None, None

        if method == "initialize":
            params = req.get("params") if isinstance(req.get("params"), dict) else {}
            req_ver = str(params.get("protocolVersion", MCP_PROTOCOL_VERSION))
            if req_ver not in SUPPORTED_PROTOCOL_VERSIONS:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unsupported protocolVersion: {req_ver}"}}, None
            new_sid = secrets.token_urlsafe(32)
            self._sessions.add(new_sid)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": req_ver,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "integrity-mcp", "version": __version__},
                },
            }, new_sid

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}, None

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(TOOL_DEFINITIONS)}}, None

        if method == "tools/call":
            t0 = time.perf_counter()
            params = req.get("params")
            if not isinstance(params, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params"}}, None
            tname = params.get("name")
            if not isinstance(tname, str) or tname not in self._handlers:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown tool: {tname!r}"}}, None
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            tool_spec = _TOOLS_BY_NAME[tname]
            try:
                validate_tool_args(tool_spec["inputSchema"], targs)
            except ValueError as exc:
                self.governance.record_tool_call(
                    session_id=session_id, vendor=vendor, tool_name=tname, args=targs if isinstance(targs, dict) else {},
                    outcome="DENIED_SCHEMA", duration_ms=0, response_bytes=0,
                )
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": redact_secrets(str(exc))}}, None

            is_ro = bool(tool_spec["annotations"]["readOnlyHint"])
            is_safety = tname in ("integrity_killswitch", "integrity_verify_chain", "integrity_audit")
            try:
                self.governance.check_tool_allowed(tool_name=tname, is_read_only=is_ro, is_safety_tool=is_safety)
                result = scrub_nested(self._handlers[tname](targs))
                text = json.dumps(result, ensure_ascii=False, indent=2)
                dur_ms = int((time.perf_counter() - t0) * 1000)
                self.governance.record_tool_call(
                    session_id=session_id, vendor=vendor, tool_name=tname, args=targs,
                    outcome="OK", duration_ms=dur_ms, response_bytes=len(text.encode("utf-8")),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "structuredContent": result,
                        "isError": False,
                    },
                }, None
            except (KillswitchBlockedError, GoTokenError, PathJailError) as exc:
                dur_ms = int((time.perf_counter() - t0) * 1000)
                code_lbl = getattr(exc, "code", type(exc).__name__)
                self.governance.record_tool_call(
                    session_id=session_id, vendor=vendor, tool_name=tname, args=targs,
                    outcome=f"DENIED:{code_lbl}", duration_ms=dur_ms, response_bytes=0,
                )
                err_payload = {"error_code": code_lbl, "message": redact_secrets(str(exc))}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }, None
            except CasConflictError as exc:
                dur_ms = int((time.perf_counter() - t0) * 1000)
                self.governance.record_tool_call(
                    session_id=session_id, vendor=vendor, tool_name=tname, args=targs,
                    outcome="DENIED:CAS_CONFLICT", duration_ms=dur_ms, response_bytes=0,
                )
                err_payload = {
                    "error_code": "CAS_CONFLICT",
                    "message": redact_secrets(str(exc)),
                    "expected_sha256": exc.expected_sha256,
                    "actual_sha256": exc.actual_sha256,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }, None
            except (ValueError, KeyError, LookupError, TypeError, PermissionError, OSError, RuntimeError) as exc:
                dur_ms = int((time.perf_counter() - t0) * 1000)
                self.governance.record_tool_call(
                    session_id=session_id, vendor=vendor, tool_name=tname, args=targs,
                    outcome="ERROR", duration_ms=dur_ms, response_bytes=0,
                )
                err_payload = {"error_code": type(exc).__name__, "message": redact_secrets(str(exc))}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }, None

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}, None

    # ---------------- Transport A: stdio (FD-1 isolated) ----------------

    def serve_stdio(self, *, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        if stdin is None and stdout is None:
            rpc_fd = os.dup(1)
            os.dup2(2, 1)
            sys.stdout = sys.stderr
            out_stream: TextIO = os.fdopen(rpc_fd, "w", encoding="utf-8", buffering=1)
            in_stream: TextIO = sys.stdin
        else:
            in_stream = stdin or sys.stdin
            out_stream = stdout or sys.stdout

        for raw in in_stream:
            if len(raw.encode("utf-8")) > MAX_FRAME_BYTES:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Frame exceeds 4 MiB limit"}}
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            line = raw.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            resp, _ = self.handle_jsonrpc(req, session_id="stdio", vendor="system")
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()
        return 0

    # ---------------- Transport B: Streamable HTTP 2025-03-26 ----------------

    def make_http_server(self, *, host: str = "127.0.0.1", port: int = 18971) -> ThreadingHTTPServer:
        return create_mcp_http_server(
            self,
            tool_definitions_count=len(TOOL_DEFINITIONS),
            host=host,
            port=port,
        )
