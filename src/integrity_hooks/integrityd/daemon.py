"""integrityd — Unified Persistent Local Integrity Memory Daemon.

Core RPC surface:
  - `turn/pre_invoke`   : Stage custody-verified prompt, start async prewarm, return binding
  - `turn/pre_tool`     : Unified multi-vendor policy + server-side turn_ref/admission/reg binding
  - `turn/post_tool`    : Explicit `ask_question` turn lease extension (no 8 MB transcript scraping!)
  - `turn/stop`         : Auto-close strictly read-only turns; 1-shot Stop-block ONLY for unrecorded writes
  - `mcp/call`          : Unified MCP tool dispatch with ISS-109 op_status tracking & receipt verification
  - `swarm/mint_lease`  : DPAPI-backed epoch-signed delegated worker lease
  - `swarm/submit_pending` : Worker queues signed append under verified lease
  - `swarm/drain_pending`  : Coordinator drains verified worker appends into canonical Memory
  - `op/reconcile`      : ISS-109 deterministic reconciliation via upstream `operation/status`
  - `health/status`     : Safe daemon health, key epoch, WAL & telemetry summary
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import PROTOCOL_VERSION, __version__
from .crypto_custody import KeyCustody, canonical_json
from .ipc import (
    AuthenticatedTCPServer,
    IntegritydClient,
    UnixSocketServer,
    default_pipe_name,
    write_endpoint_descriptor,
)
from .policy import (
    APPEND_SUMMARY_LIMIT,
    CURRENT_TURN_CANONICAL,
    INTEGRITY_MUTATING_TOOLS,
    INTEGRITY_READ_ONLY_TOOLS,
    MAX_SWARM_STOP_PAUSES,
    MAX_SWARM_STOP_WAIT_S,
    RESERVED_BROKER_ARG_FIELDS,
    SWARM_DRAIN_TOOL,
    SWARM_MINT_TOOL,
    arguments_digest,
    can_auto_close_readonly,
    compute_append_request_sha256,
    evaluate_pre_tool,
    normalize_tool_name,
    operation_key,
)
from .store import StateStore
from .upstream import LegacyTurnBrokerAdapter, UpstreamAdapter, UpstreamError

if sys.platform == "win32":
    from .ipc import WindowsNamedPipeServer

DEFAULT_LEASE_TTL_S = 600.0
DEFAULT_CARD_EXTEND_TTL_S = 1800.0
DEFAULT_GC_INTERVAL_S = 1800.0
DEFAULT_PREWARM_WORKERS = 16
DEFAULT_ADMISSION_BUDGET_S = 11.5
OPEN_RETRY_BACKOFF_S = (0.4, 1.2)
_INVALID_INTEGRITY_IDS = frozenset({"", "UNAVAILABLE", "NONE", "NULL", "UNKNOWN"})


def _is_valid_integrity_id(value: Any) -> bool:
    """Fail-closed validator: NEVER treat None, empty, or UNAVAILABLE as a valid Integrity ID."""
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned or cleaned.upper() in _INVALID_INTEGRITY_IDS:
        return False
    return len(cleaned) >= 8


class DaemonRPCError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = code


class IntegrityDaemon:
    """Unified persistent local daemon shared by IDE-Host, Claude Code, and Codex."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        upstream: UpstreamAdapter | None = None,
        transport: str = "auto",
        address: str | None = None,
        pipe_name: str | None = None,
        tcp_host: str = "127.0.0.1",
        tcp_port: int = 0,
        force_posix_custody: bool = False,
        gc_interval_s: float = DEFAULT_GC_INTERVAL_S,
        gate_mode: str = "block",
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.custody = KeyCustody(self.state_dir, force_posix_file=force_posix_custody)
        self.store = StateStore(self.state_dir / "integrityd.sqlite3")
        self.upstream: UpstreamAdapter = upstream if upstream is not None else LegacyTurnBrokerAdapter()
        self.gate_mode = gate_mode
        self.gc_interval_s = float(gc_interval_s)
        self._last_gc_at = time.time()

        # Select IPC transport
        if transport == "auto":
            self.transport = "pipe" if sys.platform == "win32" else "unix"
        else:
            self.transport = transport
        self._requested_address = address or pipe_name
        self._tcp_host = tcp_host
        self._tcp_port = int(tcp_port)

        self._server: Any = None
        self.bound_address: str = ""
        self._started_at: float | None = None

        # Per-conversation in-process locks (never hold SQLite lock across upstream IO!)
        self._conv_locks_guard = threading.Lock()
        self._conv_locks: dict[tuple[str, str], threading.RLock] = {}

        # Async prewarm pool (RSI-scaled; env-overridable with floor 4, cap 64)
        try:
            _pw = int(os.environ.get("INTEGRITYD_PREWARM_WORKERS", DEFAULT_PREWARM_WORKERS))
        except ValueError:
            _pw = DEFAULT_PREWARM_WORKERS
        _pw = max(4, min(64, _pw))
        self._prewarm_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=_pw,
            thread_name_prefix="integrityd-prewarm",
        )
        self._prewarm_futures_lock = threading.Lock()
        self._prewarm_futures: dict[tuple[str, str, int], concurrent.futures.Future[dict[str, Any]]] = {}

    def _conv_lock(self, vendor: str, conversation_id: str) -> threading.RLock:
        key = (vendor, conversation_id)
        with self._conv_locks_guard:
            lock = self._conv_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                self._conv_locks[key] = lock
            return lock

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> str:
        """Start the authenticated local IPC server and write endpoint descriptor."""
        if self._server is not None:
            return self.bound_address

        if self.transport == "pipe":
            if sys.platform != "win32":
                raise RuntimeError("Windows Named Pipe transport requires win32")
            pipe = self._requested_address or default_pipe_name()
            srv = WindowsNamedPipeServer(pipe, self._handle_ipc_request)
            srv.start()
            self._server = srv
            self.bound_address = pipe
        elif self.transport == "tcp":
            host, port = self._tcp_host, self._tcp_port
            if self._requested_address and ":" in self._requested_address:
                h, p = self._requested_address.rsplit(":", 1)
                host, port = h, int(p)
            srv = AuthenticatedTCPServer(host, port, self._handle_ipc_request)
            srv.start()
            self._server = srv
            self.bound_address = srv.bound_address
        elif self.transport == "unix":
            sock_path = Path(self._requested_address) if self._requested_address else (self.state_dir / "integrityd.sock")
            srv = UnixSocketServer(sock_path, self._handle_ipc_request)
            srv.start()
            self._server = srv
            self.bound_address = str(sock_path)
        else:
            raise ValueError(f"Unsupported transport: {self.transport}")

        self._started_at = time.time()
        write_endpoint_descriptor(
            self.state_dir,
            transport=self.transport,
            address=self.bound_address,
            protocol_version=PROTOCOL_VERSION,
            custody=self.custody,
        )
        return self.bound_address

    def stop(self) -> None:
        """Stop IPC server, drain prewarm threads, and close SQLite WAL cleanly."""
        if self._server is not None:
            self._server.stop()
            self._server = None
        self._prewarm_pool.shutdown(wait=True, cancel_futures=True)
        try:
            self.upstream.close()
        finally:
            self.store.close()

    def client(self, *, timeout_s: float = 10.0) -> IntegritydClient:
        """Return an authenticated local IPC client targeting this running daemon."""
        return IntegritydClient(
            transport=self.transport,
            address=self.bound_address,
            auth_token=self.custody.ipc_token,
            timeout_s=timeout_s,
            state_dir=self.state_dir,
        )

    # ------------------------------------------------------------------
    # IPC Dispatch & Telemetry Wrapper
    # ------------------------------------------------------------------

    def _handle_ipc_request(self, req: dict[str, Any]) -> dict[str, Any]:
        token = req.get("auth_token")
        if not self.custody.verify_ipc_token(token):
            self.store.record_telemetry(
                vendor="unknown",
                rpc_method=str(req.get("method") or "unknown"),
                outcome="error",
                error_type="AuthError",
                error_code="auth-failed",
                duration_ms=0.0,
            )
            return {"ok": False, "error_code": "auth-failed", "error": "Invalid or missing IPC auth token"}

        method = str(req.get("method") or "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        return self.dispatch(method, params)

    def dispatch(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """Dispatch an authenticated RPC directly (also usable in-process)."""
        t0 = time.perf_counter()
        vendor = str(params.get("vendor") or "unknown")
        cid = params.get("conversation_id")
        tool_name = params.get("tool_name")
        cid_str = str(cid) if cid else None
        tool_str = str(tool_name) if tool_name else None
        try:
            self._maybe_gc()
            attr = self._RPC_METHOD_ATTRS.get(method)
            if attr is None:
                raise DaemonRPCError("unknown-rpc-method", f"Unknown RPC method: {method}")
            result = getattr(self, attr)(params)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            raw_outcome = result.pop("_telemetry_outcome", None)
            outcome = str(raw_outcome) if raw_outcome else "ok"
            self.store.record_telemetry(
                vendor=vendor,
                conversation_id=cid_str,
                rpc_method=method,
                tool_name=tool_str,
                outcome=outcome,
                duration_ms=elapsed_ms,
            )
            return {"ok": True, "result": result}
        except (DaemonRPCError, UpstreamError) as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.store.record_telemetry(
                vendor=vendor,
                conversation_id=cid_str,
                rpc_method=method,
                tool_name=tool_str,
                outcome="error",
                error_type=type(exc).__name__,
                error_code=exc.error_code,
                duration_ms=elapsed_ms,
            )
            return {"ok": False, "error_code": exc.error_code, "error": str(exc)}
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.store.record_telemetry(
                vendor=vendor,
                conversation_id=cid_str,
                rpc_method=method,
                tool_name=tool_str,
                outcome="error",
                error_type=type(exc).__name__,
                error_code="internal-daemon-error",
                duration_ms=elapsed_ms,
            )
            return {"ok": False, "error_code": "internal-daemon-error", "error": str(exc)}

    _RPC_METHOD_ATTRS: dict[str, str] = {
        "turn/pre_invoke": "_rpc_pre_invoke",
        "turn/pre_tool": "_rpc_pre_tool",
        "turn/post_tool": "_rpc_post_tool",
        "turn/stop": "_rpc_stop",
        "mcp/call": "_rpc_mcp_call",
        "swarm/mint_lease": "_rpc_swarm_mint_lease",
        "swarm/submit_pending": "_rpc_swarm_submit_pending",
        "swarm/drain_pending": "_rpc_swarm_drain_pending",
        "op/reconcile": "_rpc_op_reconcile",
        "health/status": "_rpc_health_status",
    }

    def _maybe_gc(self) -> None:
        now = time.time()
        if (now - self._last_gc_at) >= self.gc_interval_s:
            self._last_gc_at = now
            try:
                self.store.gc_expired(now=now)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Cryptographic Turn Binding Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _turn_binding_payload(turn: dict[str, Any]) -> dict[str, Any]:
        return {
            "vendor": turn["vendor"],
            "conversation_id": turn["conversation_id"],
            "generation": int(turn["generation"]),
            "turn_id": turn["turn_id"],
            "model_name": turn["model_name"],
            "prompt_sha256": turn["prompt_sha256"],
            "turn_ref": turn["turn_ref"],
        }

    def _verify_turn_binding(self, turn: dict[str, Any]) -> bool:
        return self.custody.verify(
            "turn-binding",
            self._turn_binding_payload(turn),
            epoch=int(turn["binding_epoch"]),
            signature=str(turn["binding_sig"]),
        )

    # ------------------------------------------------------------------
    # Prewarm & Admission Execution
    # ------------------------------------------------------------------

    def _execute_admission(
        self,
        vendor: str,
        conversation_id: str,
        generation: int,
    ) -> dict[str, Any]:
        """Run upstream admission + turn_memory_open and persist bindings atomically.

        Fail-closed RSI invariants:
        - NEVER return or persist cached admission when admission_id / snapshot_id / registration_id is UNAVAILABLE/empty.
        - Retry idempotent open/admission up to 2 times with bounded backoff (0.4s, 1.2s) within DEFAULT_ADMISSION_BUDGET_S (<12s).
        """
        deadline = time.monotonic() + DEFAULT_ADMISSION_BUDGET_S
        with self._conv_lock(vendor, conversation_id):
            turn = self.store.get_turn(vendor, conversation_id, generation)
            if turn is None:
                raise DaemonRPCError("turn-not-found", "Turn missing during admission")
            if not self._verify_turn_binding(turn):
                raise DaemonRPCError("turn-binding-signature-invalid", "Persisted turn binding failed MAC verification")
            if (
                turn["admission_verified"]
                and turn.get("admitted_capsule") is not None
                and _is_valid_integrity_id(turn.get("admission_id"))
                and _is_valid_integrity_id(turn.get("snapshot_id"))
                and _is_valid_integrity_id(turn.get("registration_id"))
            ):
                return {
                    "admitted": True,
                    "cached": True,
                    "turn_id": turn["turn_id"],
                    "generation": turn["generation"],
                    "context_admission_id": turn["admission_id"],
                    "snapshot_id": turn["snapshot_id"],
                    "registration_id": turn["registration_id"],
                    "compact_capsule": turn["admitted_capsule"],
                }

            prompt = self.custody.unseal_bytes(turn["prompt_sealed"]).decode("utf-8")
            # Release SQLite before upstream call (never hold DB lock across network!)
            res = None
            last_err: Exception | None = None
            max_attempts = 1 + len(OPEN_RETRY_BACKOFF_S)  # 1 initial + 2 retries (0.4s, 1.2s)
            for attempt in range(max_attempts):
                if time.monotonic() >= deadline:
                    last_err = TimeoutError("admission-budget-exceeded")
                    break
                try:
                    cand = self.upstream.admit_current_turn(
                        vendor=vendor,
                        conversation_id=conversation_id,
                        turn_id=turn["turn_id"],
                        generation=generation,
                        model_name=turn["model_name"],
                        prompt=prompt,
                        prompt_sha256=turn["prompt_sha256"],
                    )
                    if (
                        _is_valid_integrity_id(getattr(cand, "admission_id", None))
                        and _is_valid_integrity_id(getattr(cand, "snapshot_id", None))
                        and _is_valid_integrity_id(getattr(cand, "registration_id", None))
                    ):
                        res = cand
                        break
                    last_err = DaemonRPCError(
                        "registration-unresolved",
                        f"Upstream returned invalid/UNAVAILABLE integrity IDs on attempt {attempt + 1}",
                    )
                except (UpstreamError, TimeoutError, OSError) as exc:
                    last_err = exc
                if attempt < len(OPEN_RETRY_BACKOFF_S):
                    remaining = deadline - time.monotonic()
                    sleep_s = min(OPEN_RETRY_BACKOFF_S[attempt], max(0.0, remaining - 0.1))
                    if sleep_s <= 0.0:
                        break
                    time.sleep(sleep_s)

            if res is None:
                # Fail-closed: NEVER mark admission_verified=True or cache UNAVAILABLE registration_id!
                self.store.update_turn(
                    vendor,
                    conversation_id,
                    generation,
                    status="registration-unresolved",
                    admission_verified=False,
                    admission_attempted=True,
                )
                if isinstance(last_err, DaemonRPCError):
                    raise last_err
                raise DaemonRPCError(
                    "registration-unresolved",
                    f"Admission/open failed within {DEFAULT_ADMISSION_BUDGET_S}s budget: {type(last_err).__name__ if last_err else 'unknown'}",
                )

            updated = self.store.update_turn(
                vendor,
                conversation_id,
                generation,
                status="admitted",
                admission_verified=True,
                admission_attempted=True,
                admission_id=res.admission_id,
                snapshot_id=res.snapshot_id,
                registration_id=res.registration_id,
                replay_id=res.replay_id,
                control=res.control,
                admitted_capsule=res.compact_capsule,
            )
            return {
                "admitted": True,
                "cached": False,
                "turn_id": updated["turn_id"],
                "generation": updated["generation"],
                "context_admission_id": updated["admission_id"],
                "snapshot_id": updated["snapshot_id"],
                "registration_id": updated["registration_id"],
                "compact_capsule": updated["admitted_capsule"],
            }

    def _start_prewarm(self, vendor: str, conversation_id: str, generation: int) -> None:
        key = (vendor, conversation_id, generation)
        with self._prewarm_futures_lock:
            existing = self._prewarm_futures.get(key)
            if existing is not None and not existing.done():
                return
            self.store.update_turn(vendor, conversation_id, generation, status="prewarming")
            fut = self._prewarm_pool.submit(self._execute_admission, vendor, conversation_id, generation)
            self._prewarm_futures[key] = fut

    def _await_or_run_admission(
        self,
        vendor: str,
        conversation_id: str,
        generation: int,
        timeout_s: float = DEFAULT_ADMISSION_BUDGET_S,
    ) -> tuple[dict[str, Any], bool]:
        key = (vendor, conversation_id, generation)
        with self._prewarm_futures_lock:
            fut = self._prewarm_futures.pop(key, None)
        if fut is not None:
            try:
                res = fut.result(timeout=min(float(timeout_s), DEFAULT_ADMISSION_BUDGET_S))
                if (
                    isinstance(res, dict)
                    and _is_valid_integrity_id(res.get("context_admission_id"))
                    and _is_valid_integrity_id(res.get("registration_id"))
                ):
                    return res, True
            except concurrent.futures.TimeoutError:
                fut.cancel()
                raise DaemonRPCError(
                    "admission-timeout",
                    f"Prewarm/admission exceeded {DEFAULT_ADMISSION_BUDGET_S}s budget; cancelled future",
                )
            except Exception:
                pass
        return self._execute_admission(vendor, conversation_id, generation), False

    # ------------------------------------------------------------------
    # RPC: turn/pre_invoke
    # ------------------------------------------------------------------

    def _rpc_pre_invoke(self, params: dict[str, Any]) -> dict[str, Any]:
        vendor = str(params.get("vendor") or "").strip()
        cid = str(params.get("conversation_id") or "").strip()
        model_name = str(params.get("model_name") or "unknown").strip()
        prompt = params.get("prompt")
        step_id = str(params.get("step_id") or "")
        prewarm = bool(params.get("prewarm", True))
        sync_admit = bool(params.get("sync_admit", False))

        if not vendor or not cid:
            raise DaemonRPCError("invalid-params", "vendor and conversation_id are required")
        if not isinstance(prompt, str) or not prompt.strip():
            # Non-owner / subagent invocation without explicit user prompt
            latest = self.store.get_latest_turn(vendor, cid)
            pending = self.store.list_pending_appends(
                cid,
                status="pending",
                parent_vendor=vendor,
                parent_generation=latest["generation"] if latest is not None else None,
                exclude_expired=True,
                active_leases_only=True,
            )
            return {
                "owner_turn": False,
                "staged": False,
                "pending_appends_count": len(pending),
                "notice": (
                    "INTEGRITY: non-owner/subagent invocation; owner turn admission not staged, "
                    "writes require delegated swarm lease."
                ),
            }

        prompt_bytes = prompt.encode("utf-8")
        fp_hasher = hashlib.sha256(step_id.encode("utf-8"))
        fp_hasher.update(b"\x00")
        fp_hasher.update(prompt_bytes)
        fingerprint = fp_hasher.hexdigest()

        with self._conv_lock(vendor, cid):
            latest = self.store.get_latest_turn(vendor, cid)
            pending = self.store.list_pending_appends(
                cid,
                status="pending",
                parent_vendor=vendor,
                parent_generation=latest["generation"] if latest is not None else None,
                exclude_expired=True,
                active_leases_only=True,
            )

            # Same owner turn wakeup (e.g. after ask_question card or reactive wakeup)
            if latest is not None and latest["message_fingerprint"] == fingerprint:
                if not self._verify_turn_binding(latest):
                    raise DaemonRPCError("turn-binding-signature-invalid", "Turn binding verification failed")
                return {
                    "owner_turn": True,
                    "new_turn": False,
                    "turn_id": latest["turn_id"],
                    "generation": latest["generation"],
                    "status": latest["status"],
                    "admission_verified": latest["admission_verified"],
                    "context_admission_id": latest.get("admission_id"),
                    "registration_id": latest.get("registration_id"),
                    "compact_capsule": latest.get("admitted_capsule"),
                    "lease_expires_at": latest["lease_expires_at"],
                    "pending_appends_count": len(pending),
                    "binding_mode": "server-bound",
                }

            # New owner turn -> stage with sealed prompt & DPAPI-backed HMAC binding
            prompt_sha = hashlib.sha256(prompt_bytes).hexdigest()
            next_gen = 1 if latest is None else int(latest["generation"]) + 1
            turn_id = f"{vendor}:{cid[:12]}:g{next_gen}:{secrets.token_hex(4)}"
            turn_ref = f"srvref:{secrets.token_hex(24)}"
            prompt_sealed = self.custody.seal_bytes(prompt_bytes)

            binding_body = {
                "vendor": vendor,
                "conversation_id": cid,
                "generation": next_gen,
                "turn_id": turn_id,
                "model_name": model_name,
                "prompt_sha256": prompt_sha,
                "turn_ref": turn_ref,
            }
            epoch, sig = self.custody.sign("turn-binding", binding_body)

            turn = self.store.create_turn(
                vendor=vendor,
                conversation_id=cid,
                generation=next_gen,
                turn_id=turn_id,
                model_name=model_name,
                prompt_sha256=prompt_sha,
                prompt_sealed=prompt_sealed,
                message_fingerprint=fingerprint,
                turn_ref=turn_ref,
                lease_ttl_s=DEFAULT_LEASE_TTL_S,
                binding_epoch=epoch,
                binding_sig=sig,
            )

        capsule: dict[str, Any] | None = None
        admitted = False
        admission_id: str | None = None
        registration_id: str | None = None

        if sync_admit:
            res = self._execute_admission(vendor, cid, next_gen)
            admitted = True
            capsule = res["compact_capsule"]
            admission_id = res["context_admission_id"]
            registration_id = res["registration_id"]
        elif prewarm:
            self._start_prewarm(vendor, cid, next_gen)

        return {
            "owner_turn": True,
            "new_turn": True,
            "turn_id": turn["turn_id"],
            "generation": turn["generation"],
            "status": "admitted" if admitted else ("prewarming" if prewarm else "staged"),
            "admission_verified": admitted,
            "context_admission_id": admission_id,
            "registration_id": registration_id,
            "compact_capsule": capsule,
            "lease_expires_at": turn["lease_expires_at"],
            "pending_appends_count": len(pending),
            "binding_mode": "server-bound",
            "notice": (
                "INTEGRITY DAEMON READY (server-bound turn): call integrity_admission_current_turn "
                "with {} (turn_ref, context_admission_id, and registration_id are auto-attached by integrityd)."
                if not admitted
                else "INTEGRITY DAEMON ADMITTED (zero-tool-call): compact capsule attached."
            ),
        }

    # ------------------------------------------------------------------
    # RPC: turn/pre_tool
    # ------------------------------------------------------------------

    def _rpc_pre_tool(self, params: dict[str, Any]) -> dict[str, Any]:
        vendor = str(params.get("vendor") or "").strip()
        cid = str(params.get("conversation_id") or "").strip()
        tool_name = str(params.get("tool_name") or "").strip()
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        model_name = str(params.get("model_name") or "").strip()

        if not vendor or not cid or not tool_name:
            raise DaemonRPCError("invalid-params", "vendor, conversation_id, and tool_name are required")

        with self._conv_lock(vendor, cid):
            turn = self.store.get_latest_turn(vendor, cid)
            if turn is not None and not self._verify_turn_binding(turn):
                raise DaemonRPCError("turn-binding-signature-invalid", "Persisted turn binding failed MAC verification")

            reg_id = turn.get("registration_id") if turn else None
            unresolved = self.store.list_unresolved_ops(reg_id) if reg_id else []
            pending = self.store.list_pending_appends(
                cid,
                status="pending",
                parent_vendor=vendor,
                parent_generation=turn["generation"] if turn else None,
                exclude_expired=True,
            )

            decision = evaluate_pre_tool(
                vendor=vendor,
                tool_name=tool_name,
                arguments=arguments,
                model_name=model_name,
                turn=turn,
                unresolved_ops=unresolved,
                pending_appends_count=len(pending),
                gate_mode=self.gate_mode,
            )

            if decision.decision != "allow":
                return {
                    "decision": "deny",
                    "risk": decision.risk.value,
                    "reason_code": decision.reason_code,
                    "reason": decision.reason,
                    "advisories": decision.advisories,
                    "_telemetry_outcome": "denied",
                }

            norm_name, _ = normalize_tool_name(tool_name, arguments)
            route_token: str | None = None
            final_args = decision.overwrite_arguments

            if decision.needs_route and turn is not None:
                if norm_name == CURRENT_TURN_CANONICAL:
                    self.store.update_turn(
                        vendor,
                        cid,
                        turn["generation"],
                        admission_attempted=True,
                        admission_tries=int(turn["admission_tries"]) + 1,
                    )
                args_for_hash = dict(final_args if final_args is not None else arguments)
                route_token = self.store.stage_route(
                    vendor=vendor,
                    conversation_id=cid,
                    generation=turn["generation"],
                    tool_name=norm_name,
                    arguments_sha256=arguments_digest(args_for_hash),
                    model_name=turn["model_name"],
                )
                final_args = {**args_for_hash, "_integrity_route": route_token}

            if decision.is_write and turn is not None:
                self.store.record_write_tool(vendor, cid, turn["generation"], norm_name)

            return {
                "decision": "allow",
                "risk": decision.risk.value,
                "reason_code": decision.reason_code,
                "overwrite_arguments": final_args,
                "route_token": route_token,
                "advisories": decision.advisories,
                "turn_id": turn["turn_id"] if turn else None,
            }

    # ------------------------------------------------------------------
    # RPC: turn/post_tool (Explicit ask_question Lease Extension!)
    # ------------------------------------------------------------------

    def _rpc_post_tool(self, params: dict[str, Any]) -> dict[str, Any]:
        vendor = str(params.get("vendor") or "").strip()
        cid = str(params.get("conversation_id") or "").strip()
        tool_name = str(params.get("tool_name") or "").strip()
        extend_ttl_s = float(params.get("extend_ttl_s") or DEFAULT_CARD_EXTEND_TTL_S)
        card_id = str(params.get("card_id") or params.get("tool_call_id") or "")

        if not vendor or not cid or not tool_name:
            raise DaemonRPCError("invalid-params", "vendor, conversation_id, and tool_name are required")

        norm_name, _ = normalize_tool_name(tool_name, {})

        with self._conv_lock(vendor, cid):
            turn = self.store.get_latest_turn(vendor, cid)
            if turn is None:
                return {"handled": True, "extended": False, "reason": "no-active-turn"}

            # Explicit turn lease extension for interactive decision cards (ask_question / AskUserQuestion)
            # Completely replaces 8 MB transcript_full.jsonl scraping & pending_ask_question hacks!
            if norm_name in {"ask_question", "AskUserQuestion"}:
                if not self._verify_turn_binding(turn):
                    raise DaemonRPCError("turn-binding-signature-invalid", "Turn binding invalid on lease extend")
                if turn["status"] in {"closed", "gapped", "stopped"}:
                    return {
                        "handled": True,
                        "extended": False,
                        "reason": f"turn-already-{turn['status']}",
                        "turn_id": turn["turn_id"],
                    }

                new_expiry = max(float(turn["lease_expires_at"]), time.time()) + extend_ttl_s
                new_ext = int(turn["lease_extensions"]) + 1
                upstream_renew: dict[str, Any] | None = None
                if turn.get("registration_id"):
                    upstream_renew = self.upstream.renew_lease(
                        registration_id=turn["registration_id"],
                        turn_id=turn["turn_id"],
                        ttl_s=extend_ttl_s,
                    )
                updated = self.store.update_turn(
                    vendor,
                    cid,
                    turn["generation"],
                    lease_expires_at=new_expiry,
                    lease_extensions=new_ext,
                    last_card_id=card_id or turn.get("last_card_id"),
                )
                return {
                    "handled": True,
                    "extended": True,
                    "turn_id": updated["turn_id"],
                    "generation": updated["generation"],
                    "registration_id": updated.get("registration_id"),
                    "lease_expires_at": updated["lease_expires_at"],
                    "lease_extensions": updated["lease_extensions"],
                    "last_card_id": updated["last_card_id"],
                    "upstream_renew": upstream_renew,
                }

            return {
                "handled": True,
                "extended": False,
                "turn_id": turn["turn_id"],
                "status": turn["status"],
            }

    # ------------------------------------------------------------------
    # RPC: turn/stop (Auto-Close Read-Only Turns, 1-Shot Block for Writes)
    # ------------------------------------------------------------------

    def _rpc_stop(self, params: dict[str, Any]) -> dict[str, Any]:
        vendor = str(params.get("vendor") or "").strip()
        cid = str(params.get("conversation_id") or "").strip()
        active_async = list(params.get("active_async_workers") or [])
        continuation_active = bool(params.get("continuation_active", False))

        if not vendor or not cid:
            raise DaemonRPCError("invalid-params", "vendor and conversation_id are required")

        with self._conv_lock(vendor, cid):
            turn = self.store.get_latest_turn(vendor, cid)
            if turn is None:
                return {"action": "noop", "decision": "allow", "reason": "no-active-turn"}

            if turn["status"] in {"closed", "gapped", "stopped"}:
                return {
                    "action": "already_terminal",
                    "decision": "allow",
                    "status": turn["status"],
                    "turn_id": turn["turn_id"],
                }

            reg_id = turn.get("registration_id")
            unresolved = self.store.list_unresolved_ops(reg_id) if reg_id else []
            pending = self.store.list_pending_appends(
                cid,
                status="pending",
                parent_vendor=vendor,
                parent_generation=turn["generation"],
                exclude_expired=True,
            )

            # 1. Bounded async / swarm worker pause (only while within pause count & wall-clock budget)
            if active_async and turn["admission_verified"] and reg_id and not unresolved:
                now = time.time()
                pcount = int(turn["swarm_pause_count"])
                deadline = turn.get("swarm_pause_deadline") or (now + MAX_SWARM_STOP_WAIT_S)
                if pcount < MAX_SWARM_STOP_PAUSES and now < float(deadline):
                    self.store.update_turn(
                        vendor,
                        cid,
                        turn["generation"],
                        swarm_pause_count=pcount + 1,
                        swarm_pause_deadline=float(deadline),
                    )
                    return {
                        "action": "paused_for_async",
                        "decision": "allow",
                        "active_async_workers": active_async[:16],
                        "swarm_pause_count": pcount + 1,
                        "turn_id": turn["turn_id"],
                    }

            # 2. AUTO-CLOSE STRICTLY READ-ONLY TURNS (0 extra model turns!)
            if can_auto_close_readonly(turn, unresolved_ops=unresolved, pending_appends_count=len(pending)):
                close_args = {
                    "registration_id": reg_id,
                    "outcome": "no-event",
                    "no_event_reason": "read-only-verified",
                }
                close_resp = self.upstream.call_tool(
                    "integrity_turn_memory_close",
                    close_args,
                    registration_id=reg_id,
                    control=turn.get("control"),
                )
                receipt = close_resp.get("terminal_receipt", close_resp)
                self.store.update_turn(
                    vendor,
                    cid,
                    turn["generation"],
                    status="closed",
                    close_outcome="no-event",
                    terminal_receipt=receipt,
                )
                return {
                    "action": "auto_closed",
                    "decision": "allow",
                    "turn_id": turn["turn_id"],
                    "registration_id": reg_id,
                    "outcome": "no-event",
                    "no_event_reason": "read-only-verified",
                    "terminal_receipt": receipt,
                    "_telemetry_outcome": "auto_closed",
                }

            # 3. Unrecorded state-changing writes, unclosed appended events, append faults, or undrained swarm appends:
            # Reserve 1-shot Stop-block ONLY for turns that genuinely require model P0 action!
            if reg_id and not turn["close_reminded"] and not continuation_active:
                reasons: list[str] = []
                if int(turn["write_count"]) > 0 and not turn["appended_events"]:
                    tools = [w.get("tool", "?") for w in turn["write_tools"]][:6]
                    reasons.append(
                        f"{turn['write_count']} state-changing tool(s) ({', '.join(tools)}) have no Integrity append event"
                    )
                if unresolved or turn["append_outcome"] in {"not-sent", "unknown", "failed"}:
                    reasons.append("unresolved append fault exists — reconcile via op/reconcile or record gap")
                if pending:
                    reasons.append(f"{len(pending)} swarm pending append(s) remain undrained")
                if turn["appended_events"] and turn["status"] != "closed":
                    reasons.append(
                        f"{len(turn['appended_events'])} appended event(s) require integrity_turn_memory_close(outcome='events')"
                    )
                reminder = (
                    f"INTEGRITY P0 STOP BLOCK (registration_id={reg_id}): "
                    + ("; ".join(reasons) if reasons else "open turn requires explicit close")
                    + ". Record/close before finishing."
                )
                self.store.update_turn(vendor, cid, turn["generation"], close_reminded=True)
                return {
                    "action": "block_once",
                    "decision": "continue",
                    "reason": reminder,
                    "turn_id": turn["turn_id"],
                    "registration_id": reg_id,
                    "_telemetry_outcome": "denied",
                }

            # 4. Second Stop (or unclosable open registration): record signed coverage-debt gap!
            if reg_id:
                gap_resp = self.upstream.call_tool(
                    "integrity_turn_memory_gap",
                    {
                        "registration_id": reg_id,
                        "reason": "unclosed-write-turn-coverage-debt"
                        if int(turn["write_count"]) > 0
                        else "unclosed-turn-coverage-debt",
                    },
                    registration_id=reg_id,
                    control=turn.get("control"),
                )
                gap_receipt = gap_resp.get("gap_receipt", gap_resp)
                gap_id = str(gap_receipt.get("gap_receipt_id") or f"gap:{reg_id}")
                self.store.update_turn(
                    vendor,
                    cid,
                    turn["generation"],
                    status="gapped",
                    gap_receipt_id=gap_id,
                )
                return {
                    "action": "gap_recorded",
                    "decision": "allow",
                    "turn_id": turn["turn_id"],
                    "registration_id": reg_id,
                    "gap_receipt_id": gap_id,
                    "gap_receipt": gap_receipt,
                }

            # Unadmitted staged turn -> mark stopped cleanly
            self.store.update_turn(vendor, cid, turn["generation"], status="stopped")
            return {
                "action": "stopped_unadmitted",
                "decision": "allow",
                "turn_id": turn["turn_id"],
            }

    # ------------------------------------------------------------------
    # RPC: mcp/call (Unified Broker Dispatch + ISS-109 Op Ledger)
    # ------------------------------------------------------------------

    def _rpc_mcp_call(self, params: dict[str, Any]) -> dict[str, Any]:
        vendor = str(params.get("vendor") or "").strip()
        cid = str(params.get("conversation_id") or "").strip()
        raw_tool = str(params.get("tool_name") or "").strip()
        raw_args = dict(params.get("arguments") or {})

        if not vendor or not cid or not raw_tool:
            raise DaemonRPCError("invalid-params", "vendor, conversation_id, and tool_name are required")

        norm_tool, args = normalize_tool_name(raw_tool, raw_args)
        route_token = args.pop("_integrity_route", None) or args.pop("_ide_host_route", None)

        # P0-1: Reject reserved broker fields injected by model/caller
        injected = sorted(k for k in args if k in RESERVED_BROKER_ARG_FIELDS)
        if injected:
            raise DaemonRPCError(
                "reserved-broker-field-refused",
                f"Reserved broker argument field(s) forbidden: {', '.join(injected)}",
            )

        # P0-1: Refuse raw integrity_context_admission (must use daemon-bound current_turn)
        if norm_tool == "integrity_context_admission":
            raise DaemonRPCError(
                "raw-context-admission-refused",
                "Raw integrity_context_admission is disabled; use integrity_admission_current_turn",
            )

        # P0-1: Fail-closed if single-use _integrity_route is omitted
        if not route_token or not isinstance(route_token, str):
            raise DaemonRPCError(
                "route-required",
                "Single-use _integrity_route token from turn/pre_tool is required for mcp/call",
            )

        # Phase 1: Validate turn & consume route bound to (vendor, conversation_id, generation, tool, args)
        # P0-4: Release _conv_lock BEFORE awaiting _prewarm_pool future to prevent AB-BA deadlock!
        admission_gen: int | None = None
        is_swarm_tool = norm_tool in {SWARM_MINT_TOOL, SWARM_DRAIN_TOOL}

        with self._conv_lock(vendor, cid):
            turn = self.store.get_latest_turn(vendor, cid)
            if turn is None:
                raise DaemonRPCError("current-owner-turn-required", "No active owner turn for conversation")
            if not self._verify_turn_binding(turn):
                raise DaemonRPCError("turn-binding-signature-invalid", "Turn binding signature verification failed")

            consumed = self.store.consume_route(
                str(route_token),
                vendor=vendor,
                conversation_id=cid,
                generation=turn["generation"],
                tool_name=norm_tool,
                arguments_sha256=arguments_digest(args),
            )
            if consumed is None:
                raise DaemonRPCError(
                    "route-invalid-or-expired",
                    "Single-use route token invalid, expired, cross-conversation, or reused",
                )

            if norm_tool == CURRENT_TURN_CANONICAL:
                if turn["status"] in {"closed", "gapped", "stopped"}:
                    raise DaemonRPCError(
                        "current-owner-turn-required",
                        f"Cannot admit terminal turn (status={turn['status']})",
                    )
                admission_gen = int(turn["generation"])
            elif not is_swarm_tool:
                # Re-verify policy at execution time (defense-in-depth against TOCTOU)
                reg_id = turn.get("registration_id")
                unresolved = self.store.list_unresolved_ops(reg_id) if reg_id else []
                pending = self.store.list_pending_appends(
                    cid,
                    status="pending",
                    parent_vendor=vendor,
                    parent_generation=turn["generation"],
                    exclude_expired=True,
                )
                decision = evaluate_pre_tool(
                    vendor=vendor,
                    tool_name=norm_tool,
                    arguments=args,
                    model_name=turn["model_name"],
                    turn=turn,
                    unresolved_ops=unresolved,
                    pending_appends_count=len(pending),
                    gate_mode=self.gate_mode,
                )
                if decision.decision != "allow":
                    raise DaemonRPCError(decision.reason_code, decision.reason)

                # 2. Append event with strict ISS-109 op_status ledger!
                if norm_tool == "integrity_append_event":
                    return self._dispatch_append_with_iss109(turn, args)

                # 3. Turn memory close (re-validates P0 fail-closed policy on direct MCP calls too!)
                if norm_tool == "integrity_turn_memory_close":
                    return self._dispatch_close(turn, args)

                # 4. Turn memory gap (refuse on terminal turns)
                if norm_tool == "integrity_turn_memory_gap":
                    if turn["status"] in {"closed", "gapped", "stopped"}:
                        raise DaemonRPCError(
                            "turn-already-terminal",
                            f"Cannot record gap on terminal turn (status={turn['status']})",
                        )
                    if not reg_id:
                        raise DaemonRPCError("no-open-registration", "No open registration on current turn")
                    args["registration_id"] = reg_id
                    resp = self.upstream.call_tool(
                        "integrity_turn_memory_gap",
                        args,
                        registration_id=reg_id,
                        control=turn.get("control"),
                    )
                    gap_receipt = resp.get("gap_receipt", resp)
                    gap_id = str(gap_receipt.get("gap_receipt_id") or f"gap:{reg_id}")
                    self.store.update_turn(
                        vendor,
                        cid,
                        turn["generation"],
                        status="gapped",
                        gap_receipt_id=gap_id,
                    )
                    return resp

                # 5. Explicitly partitioned mutating Integrity tools
                if norm_tool in INTEGRITY_MUTATING_TOOLS:
                    self.store.record_write_tool(vendor, cid, turn["generation"], norm_tool)
                    return self.upstream.call_tool(
                        norm_tool,
                        args,
                        registration_id=reg_id,
                        control=turn.get("control"),
                    )

                # 6. Explicitly partitioned read-only Integrity tools
                if norm_tool in INTEGRITY_READ_ONLY_TOOLS:
                    return self.upstream.call_tool(
                        norm_tool,
                        args,
                        registration_id=reg_id,
                        control=turn.get("control"),
                    )

                # Fail-closed on any unknown Integrity tool
                raise DaemonRPCError(
                    "unknown-integrity-tool-refused",
                    f"Unknown Integrity tool refused: {norm_tool}",
                )

        # P0-4: Execute/join admission OUTSIDE _conv_lock (prevents AB-BA deadlock with _prewarm_pool)
        if admission_gen is not None:
            res, prewarm_hit = self._await_or_run_admission(vendor, cid, admission_gen)
            res["prewarm_hit"] = prewarm_hit
            if prewarm_hit:
                res["_telemetry_outcome"] = "prewarm_hit"
            return res

        # Swarm tools handled natively in daemon (after route consumption).
        # Authoritative daemon keys MUST be placed LAST so caller args cannot overwrite identity.
        if norm_tool == SWARM_MINT_TOOL:
            return self._rpc_swarm_mint_lease({**args, "vendor": vendor, "conversation_id": cid})
        if norm_tool == SWARM_DRAIN_TOOL:
            return self._rpc_swarm_drain_pending({**args, "vendor": vendor, "conversation_id": cid})

        raise DaemonRPCError("unknown-integrity-tool-refused", f"Unhandled tool: {norm_tool}")

    def _dispatch_append_with_iss109(self, turn: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        vendor = turn["vendor"]
        cid = turn["conversation_id"]
        gen = turn["generation"]
        reg_id = turn.get("registration_id")
        adm_id = turn.get("admission_id")
        if not turn["admission_verified"] or not reg_id or turn["status"] in {"closed", "gapped", "stopped"}:
            raise DaemonRPCError(
                "current-admission-and-live-registration-required",
                "Active admitted turn with open registration required for append",
            )

        injected = sorted(k for k in args if k in RESERVED_BROKER_ARG_FIELDS)
        if injected:
            raise DaemonRPCError(
                "reserved-broker-field-refused",
                f"Reserved broker argument field(s) forbidden: {', '.join(injected)}",
            )

        summary = args.get("summary")
        if isinstance(summary, str) and len(summary) > APPEND_SUMMARY_LIMIT:
            raise DaemonRPCError(
                "summary-too-long",
                f"Append summary is {len(summary)} chars (hard limit {APPEND_SUMMARY_LIMIT})",
            )

        # Server-side auto-attachment of context_admission_id (kill model-as-courier)
        final_args = dict(args)
        if not final_args.get("context_admission_id"):
            final_args["context_admission_id"] = adm_id
        elif final_args["context_admission_id"] != adm_id:
            raise DaemonRPCError("foreign-admission-id-refused", "Foreign context_admission_id refused")

        op_key = operation_key("integrity_append_event", final_args)
        req_sha = compute_append_request_sha256(final_args)

        try:
            op = self.store.prepare_op(
                op_key=op_key,
                registration_id=reg_id,
                vendor=vendor,
                conversation_id=cid,
                generation=gen,
                tool_name="integrity_append_event",
                request_sha256=req_sha,
                arguments=final_args,
            )
        except ValueError as exc:
            raise DaemonRPCError(str(exc), f"Operation preparation refused: {exc}") from exc

        if op["state"] == "committed" and op.get("receipt"):
            return {"receipt": op["receipt"], "cached_committed": True}

        if op["state"] in {"sending", "unknown", "blocked"}:
            raise DaemonRPCError(
                "iss109-reconcile-required-before-retry",
                f"ISS-109: operation {op_key} is in state '{op['state']}'; call op/reconcile instead of blind retry",
            )

        try:
            self.store.claim_op_send(op_key, max_attempts=2)
        except ValueError as exc:
            raise DaemonRPCError("iss109-send-refused", str(exc)) from exc

        try:
            resp = self.upstream.call_tool(
                "integrity_append_event",
                final_args,
                registration_id=reg_id,
                control=turn.get("control"),
            )
        except UpstreamError as exc:
            if exc.request_sent:
                # ISS-109 CRITICAL INVARIANT: request was sent -> mark UNKNOWN, NEVER auto-retry!
                self.store.mark_op(
                    op_key,
                    "unknown",
                    error_code=exc.error_code,
                    error_detail=str(exc),
                    request_sent=True,
                )
                self.store.update_turn(
                    vendor,
                    cid,
                    gen,
                    append_outcome="unknown",
                    append_failed_reason=exc.error_code,
                    append_failed_uid=str(final_args.get("event_uid") or ""),
                )
                raise DaemonRPCError(
                    "iss109-append-outcome-unknown",
                    f"Transport dropped after send for {op_key}; marked unknown — reconcile via op/reconcile (never blind-retry)",
                ) from exc
            else:
                self.store.mark_op(
                    op_key,
                    "known-unsent",
                    error_code=exc.error_code,
                    error_detail=str(exc),
                    request_sent=False,
                )
                self.store.update_turn(
                    vendor,
                    cid,
                    gen,
                    append_outcome="not-sent",
                    append_failed_reason=exc.error_code,
                    append_failed_uid=str(final_args.get("event_uid") or ""),
                )
                raise DaemonRPCError(
                    "append-transport-unsent",
                    f"Transport failed before send for {op_key}: {exc}",
                ) from exc

        receipt = resp.get("receipt", resp)
        if not isinstance(receipt, dict) or receipt.get("action_outcome") != "confirmed-success":
            self.store.mark_op(op_key, "unknown", error_code="unverified-append-receipt")
            self.store.update_turn(
                vendor,
                cid,
                gen,
                append_outcome="unknown",
                append_failed_reason="unverified-append-receipt",
                append_failed_uid=str(final_args.get("event_uid") or ""),
            )
            raise DaemonRPCError("unverified-append-receipt", "Upstream append receipt lacked confirmed-success")

        self.store.mark_op(op_key, "committed", receipt=receipt)
        self.store.record_appended_event(
            vendor,
            cid,
            gen,
            {
                "event_id": receipt.get("event_id"),
                "event_uid": receipt.get("event_uid"),
                "request_sha256": receipt.get("request_sha256"),
            },
        )
        return {"receipt": receipt, "op_key": op_key}

    def _dispatch_close(self, turn: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        vendor = turn["vendor"]
        cid = turn["conversation_id"]
        gen = turn["generation"]
        reg_id = turn.get("registration_id")
        unresolved = self.store.list_unresolved_ops(reg_id) if reg_id else []
        pending = self.store.list_pending_appends(
            cid,
            status="pending",
            parent_vendor=vendor,
            parent_generation=gen,
            exclude_expired=True,
        )

        decision = evaluate_pre_tool(
            vendor=vendor,
            tool_name="integrity_turn_memory_close",
            arguments=args,
            model_name=turn["model_name"],
            turn=turn,
            unresolved_ops=unresolved,
            pending_appends_count=len(pending),
        )
        if decision.decision != "allow":
            raise DaemonRPCError(decision.reason_code, decision.reason)

        final_args = dict(decision.overwrite_arguments or args)
        if final_args.get("outcome") == "events" and not final_args.get("events") and turn.get("appended_events"):
            final_args["events"] = list(turn["appended_events"])

        resp = self.upstream.call_tool(
            "integrity_turn_memory_close",
            final_args,
            registration_id=reg_id,
            control=turn.get("control"),
        )
        receipt = resp.get("terminal_receipt", resp)
        self.store.update_turn(
            vendor,
            cid,
            gen,
            status="closed",
            close_outcome=str(final_args.get("outcome") or ""),
            terminal_receipt=receipt,
        )
        return {"terminal_receipt": receipt}

    # ------------------------------------------------------------------
    # RPC: op/reconcile (ISS-109 Deterministic Reconciliation)
    # ------------------------------------------------------------------

    def _rpc_op_reconcile(self, params: dict[str, Any]) -> dict[str, Any]:
        op_key = str(params.get("op_key") or "").strip()
        if not op_key and params.get("event_uid"):
            op_key = f"append:{str(params['event_uid']).strip()}"
        if not op_key:
            raise DaemonRPCError("invalid-params", "op_key or event_uid required")

        op = self.store.get_op(op_key)
        if op is None:
            raise DaemonRPCError("op-not-found", f"No operation record for {op_key}")

        if op["state"] == "committed" and op.get("receipt"):
            return {
                "op_key": op_key,
                "state": "committed",
                "reconciled": True,
                "receipt": op["receipt"],
                "_telemetry_outcome": "reconciled",
            }

        turn = self.store.get_turn(op["vendor"], op["conversation_id"], op["generation"])
        if turn is None or not turn.get("control"):
            raise DaemonRPCError("turn-control-missing", "Cannot reconcile op without turn control descriptor")

        with self._conv_lock(op["vendor"], op["conversation_id"]):
            observed = self.upstream.operation_status(
                registration_id=op["registration_id"],
                tool_name=op["tool_name"],
                arguments=op["arguments"],
                request_sha256=op["request_sha256"],
                control=turn["control"],
            )
            obs_state = observed.get("state")

            if obs_state == "committed":
                res = observed.get("result") or {}
                receipt = res.get("receipt", res.get("terminal_receipt", res))
                self.store.mark_op(op_key, "committed", receipt=receipt)
                if op["tool_name"] == "integrity_append_event":
                    self.store.record_appended_event(
                        op["vendor"],
                        op["conversation_id"],
                        op["generation"],
                        {
                            "event_id": receipt.get("event_id"),
                            "event_uid": receipt.get("event_uid"),
                            "request_sha256": receipt.get("request_sha256"),
                        },
                    )
                return {
                    "op_key": op_key,
                    "state": "committed",
                    "reconciled": True,
                    "replay_safe": False,
                    "receipt": receipt,
                    "_telemetry_outcome": "reconciled",
                }

            if obs_state == "absent-authoritative" and observed.get("replay_safe") is True:
                recovery = self.upstream.recover_session(
                    registration_id=op["registration_id"],
                    control=turn["control"],
                )
                if not recovery.get("restored"):
                    self.store.mark_op(op_key, "blocked", error_code="session-recovery-denied")
                    raise DaemonRPCError("session-recovery-denied", "Upstream refused same-session recovery")
                self.store.mark_op(op_key, "reconciled-absent", error_code=None, error_detail=None)
                self.store.update_turn(
                    op["vendor"],
                    op["conversation_id"],
                    op["generation"],
                    append_outcome="none",
                    append_failed_reason=None,
                    append_failed_uid=None,
                )
                return {
                    "op_key": op_key,
                    "state": "reconciled-absent",
                    "reconciled": True,
                    "replay_safe": True,
                    "session_recovered": True,
                    "_telemetry_outcome": "reconciled",
                }

            # Ambiguous or non-authoritative -> stay fail-closed!
            self.store.mark_op(op_key, "blocked", error_code="reconciliation-inconclusive")
            return {
                "op_key": op_key,
                "state": "blocked",
                "reconciled": False,
                "replay_safe": False,
                "reason": "Upstream did not prove commit or authoritative absence; blind retry forbidden",
            }

    # ------------------------------------------------------------------
    # RPCs: swarm/mint_lease, swarm/submit_pending, swarm/drain_pending
    # ------------------------------------------------------------------

    def _lease_sign_body(self, lease_fields: dict[str, Any]) -> dict[str, Any]:
        return {
            "lease_id": lease_fields["lease_id"],
            "parent_vendor": lease_fields["parent_vendor"],
            "parent_conversation_id": lease_fields["parent_conversation_id"],
            "parent_generation": int(lease_fields["parent_generation"]),
            "parent_registration_id": lease_fields["parent_registration_id"],
            "parent_admission_id": lease_fields["parent_admission_id"],
            "worker_conversation_id": lease_fields["worker_conversation_id"],
            "worker_name": lease_fields["worker_name"],
            "go_ref": lease_fields["go_ref"],
            "max_appends": int(lease_fields["max_appends"]),
            "scope": dict(lease_fields.get("scope") or {}),
            "expires_at": round(float(lease_fields["expires_at"]), 3),
        }

    @staticmethod
    def _validate_pending_payload(payload: dict[str, Any], lease: dict[str, Any]) -> None:
        injected = sorted(k for k in payload if k in RESERVED_BROKER_ARG_FIELDS)
        if injected:
            raise DaemonRPCError(
                "reserved-broker-field-refused",
                f"Reserved broker field(s) forbidden in swarm pending payload: {', '.join(injected)}",
            )
        summary = payload.get("summary")
        if isinstance(summary, str) and len(summary) > APPEND_SUMMARY_LIMIT:
            raise DaemonRPCError(
                "summary-too-long",
                f"Swarm pending summary is {len(summary)} chars (hard limit {APPEND_SUMMARY_LIMIT})",
            )
        adm_id = payload.get("context_admission_id")
        if adm_id and adm_id != lease.get("parent_admission_id"):
            raise DaemonRPCError(
                "foreign-admission-id-refused",
                "Foreign context_admission_id refused in swarm pending payload",
            )
        scope = lease.get("scope") if isinstance(lease.get("scope"), dict) else {}
        if scope:
            allowed_types = scope.get("allowed_event_types")
            if isinstance(allowed_types, (list, tuple, set)) and allowed_types:
                if payload.get("event_type") not in allowed_types:
                    raise DaemonRPCError(
                        "lease-scope-violation",
                        f"event_type {payload.get('event_type')!r} not in lease allowed_event_types",
                    )
            allowed_domains = scope.get("allowed_domains")
            if isinstance(allowed_domains, (list, tuple, set)) and allowed_domains:
                if payload.get("domain") not in allowed_domains:
                    raise DaemonRPCError(
                        "lease-scope-violation",
                        f"domain {payload.get('domain')!r} not in lease allowed_domains",
                    )
            uid_prefix = scope.get("allowed_event_uid_prefix")
            if isinstance(uid_prefix, str) and uid_prefix:
                if not str(payload.get("event_uid") or "").startswith(uid_prefix):
                    raise DaemonRPCError(
                        "lease-scope-violation",
                        f"event_uid must start with lease prefix {uid_prefix!r}",
                    )
            allowed_keys = scope.get("allowed_keys")
            if isinstance(allowed_keys, (list, tuple, set)) and allowed_keys:
                extra = sorted(set(payload.keys()) - set(allowed_keys))
                if extra:
                    raise DaemonRPCError(
                        "lease-scope-violation",
                        f"Payload keys outside lease allowed_keys: {', '.join(extra)}",
                    )

    def _rpc_swarm_mint_lease(self, params: dict[str, Any]) -> dict[str, Any]:
        vendor = str(params.get("vendor") or "").strip()
        parent_cid = str(params.get("conversation_id") or "").strip()
        worker_cid = str(params.get("worker_conversation_id") or "").strip()
        worker_name = str(params.get("worker_name") or "").strip()
        go_ref = str(params.get("go_ref") or "").strip()
        max_appends = max(1, min(int(params.get("max_appends", 4)), 32))
        ttl_s = max(60.0, min(float(params.get("ttl_s", 3600.0)), 86400.0))
        scope = dict(params.get("scope") or {})

        with self._conv_lock(vendor, parent_cid):
            turn = self.store.get_latest_turn(vendor, parent_cid)
            if turn is not None and not self._verify_turn_binding(turn):
                raise DaemonRPCError("turn-binding-signature-invalid", "Turn binding signature verification failed")
            decision = evaluate_pre_tool(
                vendor=vendor,
                tool_name=SWARM_MINT_TOOL,
                arguments={
                    "worker_conversation_id": worker_cid,
                    "worker_name": worker_name,
                    "go_ref": go_ref,
                },
                model_name=turn["model_name"] if turn else "",
                turn=turn,
            )
            if decision.decision != "allow" or turn is None:
                raise DaemonRPCError(decision.reason_code, decision.reason)

            now_ts = time.time()
            expires_at = now_ts + ttl_s
            lease_id = f"lease:{secrets.token_hex(16)}"
            fields = {
                "lease_id": lease_id,
                "parent_vendor": vendor,
                "parent_conversation_id": parent_cid,
                "parent_generation": turn["generation"],
                "parent_registration_id": turn["registration_id"],
                "parent_admission_id": turn["admission_id"],
                "worker_conversation_id": worker_cid,
                "worker_name": worker_name,
                "go_ref": go_ref,
                "max_appends": max_appends,
            }
            sign_fields = {**fields, "scope": scope, "expires_at": expires_at}
            epoch, sig = self.custody.sign("swarm-lease", self._lease_sign_body(sign_fields))
            lease = self.store.insert_lease(
                **fields,
                scope=scope,
                key_epoch=epoch,
                signature=sig,
                ttl_s=ttl_s,
                now=now_ts,
            )
            return {"lease": lease}

    def _rpc_swarm_submit_pending(self, params: dict[str, Any]) -> dict[str, Any]:
        lease_id = str(params.get("lease_id") or "").strip()
        worker_cid = str(params.get("worker_conversation_id") or "").strip()
        payload = dict(params.get("payload") or {})

        if not lease_id or not worker_cid:
            raise DaemonRPCError("invalid-params", "lease_id and worker_conversation_id required")
        event_uid = str(payload.get("event_uid") or "").strip()
        if not event_uid:
            raise DaemonRPCError("invalid-params", "payload.event_uid required")

        lease = self.store.get_lease(lease_id)
        if lease is None:
            raise DaemonRPCError("lease-not-found", f"Unknown lease_id: {lease_id}")
        if lease["worker_conversation_id"] != worker_cid:
            raise DaemonRPCError("lease-worker-mismatch", "Worker conversation_id does not match lease")
        if not self.custody.verify(
            "swarm-lease",
            self._lease_sign_body(lease),
            epoch=int(lease["key_epoch"]),
            signature=str(lease["signature"]),
        ):
            raise DaemonRPCError("lease-signature-invalid", "Swarm lease MAC failed verification")

        # P1-3: Ensure parent coordinator turn is still active & non-terminal before consuming slot
        parent_turn = self.store.get_turn(
            str(lease["parent_vendor"]),
            str(lease["parent_conversation_id"]),
            int(lease["parent_generation"]),
        )
        if (
            parent_turn is None
            or not parent_turn["admission_verified"]
            or not parent_turn.get("registration_id")
            or parent_turn["status"] in {"closed", "gapped", "stopped"}
        ):
            raise DaemonRPCError(
                "parent-turn-terminal-or-inactive",
                "Parent coordinator turn is closed/terminal or no longer active",
            )

        # P1-2: Validate payload against reserved fields, summary limit, and lease scope BEFORE consuming slot
        self._validate_pending_payload(payload, lease)

        try:
            updated_lease = self.store.consume_lease_slot(lease_id)
        except (KeyError, ValueError) as exc:
            raise DaemonRPCError(str(exc), f"Lease cannot be used: {exc}") from exc

        pending_id = f"pend:{secrets.token_hex(12)}"
        pend_body = {
            "pending_id": pending_id,
            "lease_id": lease_id,
            "parent_conversation_id": lease["parent_conversation_id"],
            "worker_conversation_id": worker_cid,
            "event_uid": event_uid,
            "payload_sha256": hashlib.sha256(canonical_json(payload)).hexdigest(),
        }
        epoch, sig = self.custody.sign("swarm-pending", pend_body)
        pending = self.store.enqueue_pending_append(
            pending_id=pending_id,
            lease_id=lease_id,
            parent_conversation_id=lease["parent_conversation_id"],
            worker_conversation_id=worker_cid,
            worker_name=lease["worker_name"],
            event_uid=event_uid,
            payload=payload,
            key_epoch=epoch,
            signature=sig,
        )
        return {"pending": pending, "lease_remaining": updated_lease["max_appends"] - updated_lease["used_appends"]}

    def _rpc_swarm_drain_pending(self, params: dict[str, Any]) -> dict[str, Any]:
        vendor = str(params.get("vendor") or "").strip()
        parent_cid = str(params.get("conversation_id") or "").strip()

        with self._conv_lock(vendor, parent_cid):
            turn = self.store.get_latest_turn(vendor, parent_cid)
            if (
                turn is None
                or not turn["admission_verified"]
                or not turn.get("registration_id")
                or turn["status"] in {"closed", "gapped", "stopped"}
            ):
                raise DaemonRPCError(
                    "current-admission-and-live-registration-required",
                    "Coordinator must have an active non-terminal admitted turn to drain pending appends",
                )
            if not self._verify_turn_binding(turn):
                raise DaemonRPCError("turn-binding-signature-invalid", "Turn binding signature verification failed")

            rows = self.store.list_pending_appends(
                parent_cid,
                status="pending",
                parent_vendor=vendor,
                parent_generation=turn["generation"],
                exclude_expired=True,
            )
            drained: list[dict[str, Any]] = []
            rejected: list[dict[str, Any]] = []

            for row in rows:
                pend_body = {
                    "pending_id": row["pending_id"],
                    "lease_id": row["lease_id"],
                    "parent_conversation_id": row["parent_conversation_id"],
                    "worker_conversation_id": row["worker_conversation_id"],
                    "event_uid": row["event_uid"],
                    "payload_sha256": hashlib.sha256(canonical_json(row["payload"])).hexdigest(),
                }
                if not self.custody.verify(
                    "swarm-pending",
                    pend_body,
                    epoch=int(row["key_epoch"]),
                    signature=str(row["signature"]),
                ):
                    self.store.mark_pending_append(row["pending_id"], "rejected", error_code="signature-invalid")
                    rejected.append({"pending_id": row["pending_id"], "error_code": "signature-invalid"})
                    continue

                lease = self.store.get_lease(row["lease_id"])
                if lease is None or not self.custody.verify(
                    "swarm-lease",
                    self._lease_sign_body(lease),
                    epoch=int(lease["key_epoch"]),
                    signature=str(lease["signature"]),
                ):
                    self.store.mark_pending_append(row["pending_id"], "rejected", error_code="lease-signature-invalid")
                    rejected.append({"pending_id": row["pending_id"], "error_code": "lease-signature-invalid"})
                    continue
                if lease.get("status") != "active":
                    self.store.mark_pending_append(row["pending_id"], "rejected", error_code="lease-not-active")
                    rejected.append({"pending_id": row["pending_id"], "error_code": "lease-not-active"})
                    continue

                try:
                    self._validate_pending_payload(row["payload"], lease)
                except DaemonRPCError as exc:
                    self.store.mark_pending_append(row["pending_id"], "rejected", error_code=exc.error_code)
                    rejected.append({"pending_id": row["pending_id"], "error_code": exc.error_code})
                    continue

                try:
                    append_res = self._dispatch_append_with_iss109(turn, row["payload"])
                    self.store.mark_pending_append(row["pending_id"], "drained", receipt=append_res["receipt"])
                    drained.append({
                        "pending_id": row["pending_id"],
                        "event_uid": row["event_uid"],
                        "event_id": append_res["receipt"].get("event_id"),
                    })
                    # Refresh turn after each appended event
                    turn = self.store.get_turn(vendor, parent_cid, turn["generation"]) or turn
                except DaemonRPCError as exc:
                    self.store.mark_pending_append(row["pending_id"], "fault", error_code=exc.error_code)
                    rejected.append({"pending_id": row["pending_id"], "error_code": exc.error_code})

            return {
                "drained_count": len(drained),
                "rejected_count": len(rejected),
                "drained": drained,
                "rejected": rejected,
            }

    # ------------------------------------------------------------------
    # RPC: health/status
    # ------------------------------------------------------------------

    def _rpc_health_status(self, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "version": __version__,
            "protocol_version": PROTOCOL_VERSION,
            "pid": os.getpid(),
            "uptime_s": round(time.time() - self._started_at, 3) if self._started_at else 0.0,
            "transport": self.transport,
            "address": self.bound_address,
            "upstream_mode": self.upstream.mode,
            "custody": self.custody.summary(),
            "sqlite": self.store.pragma_info(),
            "stats": self.store.telemetry_stats(),
        }
