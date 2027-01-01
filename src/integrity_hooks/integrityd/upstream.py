"""Pluggable upstream transport adapter interface for integrityd.

Decouples `IntegrityDaemon` from the upstream transport so:
- Phase 1 talks to the existing `TurnBroker` stdio / SSH forced-command backend
  via `LegacyTurnBrokerAdapter`.
- Phase 2 swaps cleanly to `integrity-core-d` length-prefixed multiplexed frames
  via `MuxCoreAdapter` (`stream_id`, `frame_type`: `request`/`response`/
  `lease_renew`/`ping`/`cancel`).
- Deterministic unit & E2E tests use `InMemoryMockUpstream` with controllable
  fault injection (e.g., transport drop after send for ISS-109 testing).
"""

from __future__ import annotations

import abc
import concurrent.futures
import hashlib
import json
import os
import queue
import re
import secrets
import shlex
import stat
import struct
import subprocess
import sys
import threading
import time
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    tomllib = None  # type: ignore[assignment]
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable

from .crypto_custody import canonical_json
from .policy import compute_append_request_sha256

RECOVERY_PROTOCOL = "integrity-client/session-recovery/v1"
STATUS_PROTOCOL = "integrity-client/operation-status/v1"
MUX_VERSION = 5
MUX_MAX_FRAME_BYTES = 16 * 1024 * 1024
MCP_PROTOCOL_VERSION = "2024-11-05"

DEFAULT_UPSTREAM_TOML_CANDIDATES: tuple[Path, ...] = (
    Path.home() / ".gemini" / "config" / "plugins" / "integrity-workstation" / "upstream.toml",
    Path.home() / ".claude" / "integrity-memory" / "upstream.toml",
    Path.home() / ".codex" / "integrity-memory" / "upstream.toml",
)


_SSH_OPT_KV_RE = re.compile(r"^\s*([A-Za-z0-9]+)\s*(?:=|\s+)\s*(.+?)\s*$")
_SSH_FLAGS_WITH_ARG = frozenset({
    "-b", "-B", "-c", "-D", "-E", "-e", "-I", "-i", "-J", "-L", "-l",
    "-m", "-O", "-p", "-Q", "-R", "-S", "-W", "-w",
})
_SSH_NULL_KNOWN_HOSTS = frozenset({"/dev/null", "nul", "none", ""})


def _validate_ssh_config_file(cfg_arg: str) -> None:
    """Validate an explicit SSH `-F <config>` path against config-file injection."""
    if not cfg_arg or any(ch in cfg_arg for ch in ("\r", "\n", "\x00")):
        raise UpstreamError(
            "Invalid SSH -F config path",
            error_code="unsafe-ssh-upstream-config",
            retryable=False,
        )
    if cfg_arg.lower() in {"none", "/dev/null", "nul"}:
        return
    if cfg_arg.startswith(("\\\\", "//")):
        raise UpstreamError(
            f"Remote/UNC SSH -F config path refused: {cfg_arg!r}",
            error_code="unsafe-ssh-upstream-config",
            retryable=False,
        )
    cfg_path = Path(cfg_arg)
    if not cfg_path.is_file():
        raise UpstreamError(
            f"SSH -F config file does not exist or is not a regular file: {cfg_arg!r}",
            error_code="unsafe-ssh-upstream-config",
            retryable=False,
        )
    if sys.platform != "win32":
        mode = stat.S_IMODE(cfg_path.stat().st_mode)
        if mode & 0o022:
            raise UpstreamError(
                f"SSH -F config file {cfg_path} has unsafe writable permissions {oct(mode)}",
                error_code="unsafe-ssh-upstream-config",
                retryable=False,
            )
    for raw_line in cfg_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SSH_OPT_KV_RE.match(line)
        if not m:
            continue
        dkey = m.group(1).lower()
        dval = m.group(2).strip().strip('"').strip("'").lower()
        if dkey == "localcommand":
            raise UpstreamError(
                "SSH -F config file contains forbidden LocalCommand directive",
                error_code="unsafe-ssh-upstream-config",
                retryable=False,
            )
        if dkey == "permitlocalcommand" and dval != "no":
            raise UpstreamError(
                "SSH -F config file enables PermitLocalCommand",
                error_code="unsafe-ssh-upstream-config",
                retryable=False,
            )
        if dkey in {"userknownhostsfile", "globalknownhostsfile"} and dval in _SSH_NULL_KNOWN_HOSTS:
            raise UpstreamError(
                f"SSH -F config file disables known_hosts via {dkey}={dval}",
                error_code="unsafe-ssh-upstream-config",
                retryable=False,
            )
        if dkey == "stricthostkeychecking" and dval in {"no", "off"}:
            raise UpstreamError(
                f"SSH -F config file disables host key checking ({dkey}={dval})",
                error_code="unsafe-ssh-upstream-config",
                retryable=False,
            )


def _validate_ssh_command(cmd: list[str]) -> None:
    """Enforce SSH hardening flags (OpenSSH first-match-wins) when spawning SSH upstream commands."""
    if not cmd:
        return
    exe = Path(cmd[0]).name.lower()
    if exe not in {"ssh", "ssh.exe"}:
        return

    first_opts: dict[str, str] = {}
    f_count = 0
    i = 1
    n = len(cmd)
    while i < n:
        arg = cmd[i]
        if arg == "--":
            break
        if arg == "-o" or (arg.startswith("-o") and len(arg) > 2):
            if arg == "-o":
                if i + 1 >= n:
                    raise UpstreamError(
                        "SSH -o flag missing option value",
                        error_code="unsafe-ssh-upstream-config",
                        retryable=False,
                    )
                raw_opt = cmd[i + 1]
                i += 2
            else:
                raw_opt = arg[2:]
                i += 1
            m = _SSH_OPT_KV_RE.match(raw_opt)
            if not m:
                raise UpstreamError(
                    f"Malformed SSH -o option refused: {raw_opt!r}",
                    error_code="unsafe-ssh-upstream-config",
                    retryable=False,
                )
            key = m.group(1).lower()
            val = m.group(2).strip().strip('"').strip("'").lower()
            first_opts.setdefault(key, val)

            if key == "stricthostkeychecking" and val != "yes":
                raise UpstreamError(
                    f"Insecure SSH StrictHostKeyChecking value refused: {val!r}",
                    error_code="unsafe-ssh-upstream-config",
                    retryable=False,
                )
            if key == "batchmode" and val != "yes":
                raise UpstreamError(
                    f"Insecure SSH BatchMode value refused: {val!r}",
                    error_code="unsafe-ssh-upstream-config",
                    retryable=False,
                )
            if key in {"userknownhostsfile", "globalknownhostsfile"} and val in _SSH_NULL_KNOWN_HOSTS:
                raise UpstreamError(
                    f"Insecure SSH {key} value refused: {val!r}",
                    error_code="unsafe-ssh-upstream-config",
                    retryable=False,
                )
            if key in {"proxycommand", "localcommand"}:
                raise UpstreamError(
                    f"Forbidden SSH command execution option refused: {key}",
                    error_code="unsafe-ssh-upstream-config",
                    retryable=False,
                )
            if key == "permitlocalcommand" and val != "no":
                raise UpstreamError(
                    f"Forbidden SSH PermitLocalCommand value refused: {val!r}",
                    error_code="unsafe-ssh-upstream-config",
                    retryable=False,
                )
            continue

        if arg == "-F" or (arg.startswith("-F") and len(arg) > 2):
            f_count += 1
            if f_count > 1:
                raise UpstreamError(
                    "Multiple SSH -F flags refused",
                    error_code="unsafe-ssh-upstream-config",
                    retryable=False,
                )
            if arg == "-F":
                if i + 1 >= n:
                    raise UpstreamError(
                        "SSH -F flag missing config file path",
                        error_code="unsafe-ssh-upstream-config",
                        retryable=False,
                    )
                f_val = cmd[i + 1]
                i += 2
            else:
                f_val = arg[2:]
                i += 1
            _validate_ssh_config_file(f_val)
            continue

        if arg in _SSH_FLAGS_WITH_ARG:
            i += 2
            continue
        i += 1

    if first_opts.get("batchmode") != "yes" or first_opts.get("stricthostkeychecking") != "yes":
        raise UpstreamError(
            "SSH upstream command must specify -o BatchMode=yes and -o StrictHostKeyChecking=yes",
            error_code="unsafe-ssh-upstream-config",
            retryable=False,
        )


def _parse_upstream_toml(path: Path) -> list[str]:
    if not path.is_file():
        return []
    if sys.platform != "win32":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o022:
            raise UpstreamError(
                f"Upstream config {path} has unsafe writable permissions {oct(mode)}",
                error_code="unsafe-upstream-config-permissions",
                retryable=False,
            )
    if tomllib is None:
        raise UpstreamError("Python 3.11+ tomllib required to parse upstream.toml on Python 3.10", error_code="tomllib-unavailable", retryable=False)
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return []
    mcp_servers = data.get("mcp_servers")
    if isinstance(mcp_servers, dict):
        preferred = mcp_servers.get("integrity-upstream")
        if isinstance(preferred, dict) and isinstance(preferred.get("command"), str) and preferred["command"].strip():
            args = preferred.get("args") if isinstance(preferred.get("args"), list) else []
            return [preferred["command"].strip(), *[str(a) for a in args]]
        for entry in mcp_servers.values():
            if isinstance(entry, dict) and isinstance(entry.get("command"), str) and entry["command"].strip():
                args = entry.get("args") if isinstance(entry.get("args"), list) else []
                return [entry["command"].strip(), *[str(a) for a in args]]
    if isinstance(data.get("command"), str) and data["command"].strip():
        args = data.get("args") if isinstance(data.get("args"), list) else []
        return [data["command"].strip(), *[str(a) for a in args]]
    return []


def discover_legacy_broker_command(
    *,
    config_path: Path | str | None = None,
    env: dict[str, str] | None = None,
) -> list[str]:
    """Auto-discover Workstation legacy upstream broker command from env or upstream.toml."""
    src_env = os.environ if env is None else env
    raw_cmd = str(src_env.get("INTEGRITYD_BROKER_CMD") or "").strip()
    if raw_cmd:
        if raw_cmd.startswith("["):
            parsed = json.loads(raw_cmd)
            if isinstance(parsed, list) and parsed:
                return [str(x) for x in parsed]
        return shlex.split(raw_cmd, posix=(os.name != "nt"))

    candidates: list[Path] = []
    if config_path is not None:
        candidates.append(Path(config_path))
    env_toml = str(src_env.get("INTEGRITYD_UPSTREAM_TOML") or "").strip()
    if env_toml:
        candidates.append(Path(env_toml))
    candidates.extend(DEFAULT_UPSTREAM_TOML_CANDIDATES)

    for candidate in candidates:
        try:
            cmd = _parse_upstream_toml(candidate)
            if cmd:
                return cmd
        except Exception:
            continue
    return []


def unwrap_mcp_tool_result(result: dict[str, Any]) -> dict[str, Any]:
    """Unwrap standard MCP `tools/call` response (`content[0].text` JSON + `isError`)."""
    if not isinstance(result, dict):
        return {}
    is_error = bool(result.get("isError", False))

    text_chunks: list[str] = []
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                text_chunks.append(item["text"])
    combined_text = "\n".join(text_chunks).strip() if text_chunks else ""

    if is_error:
        err_code = "mcp-tool-error"
        err_msg = combined_text or str(result.get("error") or "MCP tool returned isError=true")
        if combined_text:
            try:
                parsed_err = json.loads(combined_text)
                if isinstance(parsed_err, dict):
                    err_code = str(parsed_err.get("error_code") or parsed_err.get("code") or err_code)
                    err_msg = str(parsed_err.get("error") or parsed_err.get("message") or combined_text)
            except ValueError:
                pass
        raise UpstreamError(err_msg, error_code=err_code, request_sent=True, retryable=False)

    if isinstance(result.get("structuredContent"), dict):
        return dict(result["structuredContent"])

    if isinstance(content, list) and combined_text:
        try:
            decoded = json.loads(combined_text)
            if isinstance(decoded, dict):
                return decoded
            return {"value": decoded, "raw_text": combined_text}
        except ValueError:
            return {"raw_text": combined_text}

    return dict(result)


class UpstreamError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        error_code: str = "upstream-error",
        request_sent: bool = False,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.request_sent = request_sent
        self.retryable = retryable


@dataclass
class UpstreamAdmissionResult:
    admission_id: str
    snapshot_id: str
    registration_id: str
    replay_id: str
    control: dict[str, Any]
    compact_capsule: dict[str, Any]
    raw_response: dict[str, Any] = field(default_factory=dict)


class UpstreamAdapter(abc.ABC):
    """Abstract interface between integrityd and the upstream Integrity core."""

    mode: str = "abstract"

    @abc.abstractmethod
    def admit_current_turn(
        self,
        *,
        vendor: str,
        conversation_id: str,
        turn_id: str,
        generation: int,
        model_name: str,
        prompt: str,
        prompt_sha256: str,
    ) -> UpstreamAdmissionResult:
        """Execute admission + turn_memory_open and return verified bindings."""

    @abc.abstractmethod
    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        registration_id: str | None = None,
        control: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Dispatch an Integrity MCP tool call upstream."""

    @abc.abstractmethod
    def operation_status(
        self,
        *,
        registration_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        request_sha256: str,
        control: dict[str, Any],
    ) -> dict[str, Any]:
        """ISS-109 authoritative status query (`integrity-client/operation-status/v1`)."""

    @abc.abstractmethod
    def recover_session(
        self,
        *,
        registration_id: str,
        control: dict[str, Any],
    ) -> dict[str, Any]:
        """Same-session recovery proof (`integrity-client/session-recovery/v1`)."""

    def renew_lease(
        self,
        *,
        registration_id: str,
        turn_id: str,
        ttl_s: float = 600.0,
    ) -> dict[str, Any]:
        """Extend upstream turn lease (native in Phase 2 mux; soft no-op in Phase 1)."""
        return {
            "renewed": True,
            "registration_id": registration_id,
            "turn_id": turn_id,
            "expires_at": time.time() + float(ttl_s),
            "mode": self.mode,
        }

    def close(self) -> None:
        """Release any underlying transport handles."""


# ---------------------------------------------------------------------------
# Phase 1 Adapter: Legacy TurnBroker / MCP stdio bridge
# ---------------------------------------------------------------------------

class LegacyTurnBrokerAdapter(UpstreamAdapter):
    """Phase 1 adapter talking to an existing TurnBroker / MCP stdio process."""

    mode = "legacy-stdio"

    def __init__(
        self,
        command: list[str] | None = None,
        *,
        timeout_s: float = 60.0,
        env: dict[str, str] | None = None,
        upstream_config: Path | str | None = None,
        auto_discover: bool = True,
    ) -> None:
        if command:
            self.command = [str(x) for x in command]
        elif auto_discover:
            self.command = discover_legacy_broker_command(config_path=upstream_config, env=env)
        else:
            self.command = []
        self.timeout_s = float(timeout_s)
        self.env = env
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader_queue: queue.Queue[bytes | Exception | None] | None = None
        self._reader_thread: threading.Thread | None = None
        self._initialized = False
        self._server_info: dict[str, Any] = {}
        self._req_id = 0

    def _start_reader_unlocked(self, proc: subprocess.Popen[bytes]) -> None:
        assert proc.stdout is not None
        q: queue.Queue[bytes | Exception | None] = queue.Queue()

        def _pump() -> None:
            try:
                assert proc.stdout is not None
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        q.put(None)
                        break
                    q.put(line)
            except Exception as exc:
                q.put(exc)

        t = threading.Thread(target=_pump, name=f"integrityd-legacy-reader-{proc.pid}", daemon=True)
        self._reader_queue = q
        self._reader_thread = t
        t.start()

    def _kill_proc_unlocked(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
        self._proc = None
        self._reader_queue = None
        self._reader_thread = None
        self._initialized = False

    def _write_jsonrpc_unlocked(self, proc: subprocess.Popen[bytes], payload: dict[str, Any]) -> None:
        assert proc.stdin is not None
        raw = (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        proc.stdin.write(raw)
        proc.stdin.flush()

    def _read_jsonrpc_response_unlocked(
        self,
        proc: subprocess.Popen[bytes],
        expected_id: int,
    ) -> dict[str, Any]:
        q = self._reader_queue
        if q is None:
            raise UpstreamError(
                "Legacy broker reader queue uninitialized",
                error_code="legacy-broker-eof",
                request_sent=True,
                retryable=True,
            )
        deadline = time.monotonic() + max(0.05, self.timeout_s)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._kill_proc_unlocked()
                raise UpstreamError(
                    f"Legacy broker read timed out after {self.timeout_s:.2f}s",
                    error_code="legacy-broker-timeout",
                    request_sent=True,
                    retryable=True,
                )
            try:
                item = q.get(timeout=remaining)
            except queue.Empty:
                self._kill_proc_unlocked()
                raise UpstreamError(
                    f"Legacy broker read timed out after {self.timeout_s:.2f}s",
                    error_code="legacy-broker-timeout",
                    request_sent=True,
                    retryable=True,
                )
            if item is None:
                self._kill_proc_unlocked()
                raise UpstreamError(
                    "Legacy broker EOF after request",
                    error_code="legacy-broker-eof",
                    request_sent=True,
                    retryable=True,
                )
            if isinstance(item, Exception):
                self._kill_proc_unlocked()
                raise UpstreamError(
                    f"Legacy broker stdout error: {item}",
                    error_code="legacy-broker-transport",
                    request_sent=True,
                    retryable=True,
                ) from item
            text = item.decode("utf-8").strip()
            if not text:
                continue
            msg = json.loads(text)
            if not isinstance(msg, dict):
                continue
            # Skip server-sent notifications (no "id" key)
            if "id" not in msg:
                continue
            if msg.get("id") == expected_id:
                return msg

    def _handshake_unlocked(self, proc: subprocess.Popen[bytes]) -> None:
        self._req_id += 1
        init_id = self._req_id
        init_req = {
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "integrityd", "version": "5.0.0"},
            },
        }
        try:
            self._write_jsonrpc_unlocked(proc, init_req)
            resp = self._read_jsonrpc_response_unlocked(proc, init_id)
            if "error" in resp and resp["error"] is not None:
                err = resp["error"]
                raise UpstreamError(
                    str(err.get("message", "MCP initialize failed")),
                    error_code=str(err.get("code", "mcp-handshake-failed")),
                    request_sent=True,
                    retryable=False,
                )
            self._server_info = dict(resp.get("result") or {})
            notif = {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {},
            }
            self._write_jsonrpc_unlocked(proc, notif)
            self._initialized = True
        except UpstreamError:
            self._kill_proc_unlocked()
            raise
        except Exception as exc:
            self._kill_proc_unlocked()
            raise UpstreamError(
                f"MCP startup handshake failed: {exc}",
                error_code="mcp-handshake-failed",
                request_sent=False,
                retryable=True,
            ) from exc

    def _ensure_proc(self) -> subprocess.Popen[bytes]:
        if not self.command:
            raise UpstreamError(
                "LegacyTurnBrokerAdapter requires a broker command or upstream.toml",
                error_code="legacy-broker-unconfigured",
            )
        _validate_ssh_command(self.command)
        if self._proc is None or self._proc.poll() is not None:
            self._initialized = False
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self.env,
            )
            self._start_reader_unlocked(self._proc)
        if not self._initialized:
            self._handshake_unlocked(self._proc)
        return self._proc

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            proc = self._ensure_proc()
            self._req_id += 1
            req_id = self._req_id
            req = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
            sent = False
            try:
                self._write_jsonrpc_unlocked(proc, req)
                sent = True
                resp = self._read_jsonrpc_response_unlocked(proc, req_id)
            except UpstreamError:
                raise
            except Exception as exc:
                raise UpstreamError(
                    f"Legacy broker transport error: {exc}",
                    error_code="legacy-broker-transport",
                    request_sent=sent,
                    retryable=True,
                ) from exc
            if "error" in resp and resp["error"] is not None:
                err = resp["error"]
                raise UpstreamError(
                    str(err.get("message", "upstream rpc error")),
                    error_code=str(err.get("code", "upstream-rpc-error")),
                    request_sent=True,
                    retryable=False,
                )
            return dict(resp.get("result") or {})

    def admit_current_turn(
        self,
        *,
        vendor: str,
        conversation_id: str,
        turn_id: str,
        generation: int,
        model_name: str,
        prompt: str,
        prompt_sha256: str,
    ) -> UpstreamAdmissionResult:
        raw_res = self._rpc(
            "tools/call",
            {
                "name": "integrity_context_admission_current_turn",
                "arguments": {
                    "prompt": prompt,
                    "prompt_sha256": prompt_sha256,
                    "turn_id": turn_id,
                    "conversation_id": conversation_id,
                    "generation": generation,
                    "vendor": vendor,
                    "model_name": model_name,
                },
            },
        )
        res = unwrap_mcp_tool_result(raw_res)
        adm_id = str(res.get("context_admission_id") or res.get("admission_id") or "")
        snap_id = str(res.get("snapshot_id") or "")
        reg_id = str(res.get("registration_id") or "")
        if not reg_id:
            open_raw = self._rpc(
                "tools/call",
                {
                    "name": "integrity_turn_memory_open",
                    "arguments": {"context_admission_id": adm_id, "turn_id": turn_id},
                },
            )
            open_res = unwrap_mcp_tool_result(open_raw)
            reg_id = str(open_res.get("registration_id") or "")
        replay_id = str(res.get("replay_id") or f"replay:{turn_id}")
        control = res.get("control") or {
            "replay_id": replay_id,
            "request_digest": prompt_sha256,
            "response_digest": hashlib.sha256(canonical_json(res)).hexdigest(),
            "context_admission_id": adm_id,
            "snapshot_id": snap_id,
            "prompt_binding": prompt_sha256,
            "logical_generation": generation,
        }
        return UpstreamAdmissionResult(
            admission_id=adm_id,
            snapshot_id=snap_id,
            registration_id=reg_id,
            replay_id=replay_id,
            control=control,
            compact_capsule=dict(res.get("compact_capsule") or res),
            raw_response=res,
        )

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        registration_id: str | None = None,
        control: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        raw = self._rpc("tools/call", {"name": tool_name, "arguments": arguments})
        return unwrap_mcp_tool_result(raw)

    def operation_status(
        self,
        *,
        registration_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        request_sha256: str,
        control: dict[str, Any],
    ) -> dict[str, Any]:
        raw = self._rpc(
            "integrity/operation_status",
            {
                "control": control,
                "registration_id": registration_id,
                "tool": tool_name,
                "arguments": arguments,
                "request_sha256": request_sha256,
            },
        )
        return unwrap_mcp_tool_result(raw)

    def recover_session(
        self,
        *,
        registration_id: str,
        control: dict[str, Any],
    ) -> dict[str, Any]:
        raw = self._rpc("integrity/session_recover", {**control, "registration_id": registration_id})
        return unwrap_mcp_tool_result(raw)

    def close(self) -> None:
        with self._lock:
            self._kill_proc_unlocked()


# ---------------------------------------------------------------------------
# Phase 2 Adapter: Length-Prefixed Framed Multiplexed `integrity-core-d`
# ---------------------------------------------------------------------------

def _read_exact_binary(stream: BinaryIO, n: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            if not chunks:
                return None
            raise EOFError("unexpected EOF mid-mux-frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _decode_mux_wire(raw_resp: bytes) -> dict[str, Any]:
    if len(raw_resp) < 4:
        raise UpstreamError(
            "Truncated mux response frame",
            error_code="mux-frame-truncated",
            request_sent=True,
            retryable=True,
        )
    (length,) = struct.unpack(">I", raw_resp[:4])
    if length == 0 or length > MUX_MAX_FRAME_BYTES or len(raw_resp) < 4 + length:
        raise UpstreamError(
            f"Invalid mux response frame length: {length}",
            error_code="mux-frame-invalid",
            request_sent=True,
            retryable=True,
        )
    body = json.loads(raw_resp[4 : 4 + length].decode("utf-8"))
    if not isinstance(body, dict) or body.get("v") != MUX_VERSION:
        raise UpstreamError(
            "Invalid mux frame version (expected v=5)",
            error_code="mux-version-mismatch",
            request_sent=True,
            retryable=False,
        )
    return body


class MuxCoreAdapter(UpstreamAdapter):
    """Phase 2 adapter speaking unified v5 length-prefixed framed JSON-RPC mux.

    Wire framing: 4-byte big-endian unsigned int length + UTF-8 JSON frame:
      {"v": 5, "stream_id": <stable per-conversation int>,
       "frame_type": "request"|"response"|"lease_renew"|"ping"|"pong"|"cancel"|"error",
       "id": <req_id>, "method": <canonical method>, "payload": {...}}
    """

    mode = "mux-core-v5"

    def __init__(
        self,
        *,
        send_frame: Callable[[bytes], None] | None = None,
        recv_frame: Callable[[], bytes] | None = None,
        out_stream: BinaryIO | None = None,
        in_stream: BinaryIO | None = None,
        close_fn: Callable[[], None] | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        self._timeout_s = float(timeout_s)
        self._close_fn = close_fn
        self._state_lock = threading.RLock()
        self._next_stream_id = 0
        self._conv_streams: dict[str, int] = {}
        self._reg_bindings: dict[str, tuple[int, str]] = {}

        # Mode A: full-duplex OS pipe / stdio streams with async demux reader thread
        self._out_stream = out_stream
        self._in_stream = in_stream
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[tuple[int, str], concurrent.futures.Future[dict[str, Any]]] = {}
        self._closed = threading.Event()
        self._reader_thread: threading.Thread | None = None

        # Mode B: synchronous callback transport (send_frame + recv_frame)
        self._send_frame = send_frame
        self._recv_frame = recv_frame
        self._cb_lock = threading.Lock()

        if self._out_stream is not None and self._in_stream is not None:
            self._reader_thread = threading.Thread(
                target=self._stream_read_loop,
                name="integrityd-mux-v5-reader",
                daemon=True,
            )
            self._reader_thread.start()
        elif self._send_frame is None or self._recv_frame is None:
            raise ValueError("MuxCoreAdapter requires either (out_stream, in_stream) or (send_frame, recv_frame)")

    @classmethod
    def from_streams(
        cls,
        out_stream: BinaryIO,
        in_stream: BinaryIO,
        *,
        close_fn: Callable[[], None] | None = None,
        timeout_s: float = 15.0,
    ) -> "MuxCoreAdapter":
        """Create a multiplexed adapter directly over duplex OS pipes or stdio streams."""
        return cls(
            out_stream=out_stream,
            in_stream=in_stream,
            close_fn=close_fn,
            timeout_s=timeout_s,
        )

    def stream_id_for_conversation(self, conversation_id: str) -> int:
        """Return a stable per-conversation integer stream_id (never incremented per RPC)."""
        key = str(conversation_id).strip()
        with self._state_lock:
            sid = self._conv_streams.get(key)
            if sid is None:
                self._next_stream_id += 1
                sid = self._next_stream_id
                self._conv_streams[key] = sid
            return sid

    def _resolve_binding(
        self,
        *,
        registration_id: str | None = None,
        control: dict[str, Any] | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> tuple[int, str | None]:
        with self._state_lock:
            if registration_id and registration_id in self._reg_bindings:
                return self._reg_bindings[registration_id]
        ctrl = control if isinstance(control, dict) else {}
        args = arguments if isinstance(arguments, dict) else {}
        lease_id = ctrl.get("lease_id") or args.get("lease_id")
        sid = ctrl.get("stream_id")
        if isinstance(sid, int) and not isinstance(sid, bool) and sid >= 0:
            if registration_id and lease_id:
                with self._state_lock:
                    self._reg_bindings[registration_id] = (sid, str(lease_id))
            return sid, str(lease_id) if lease_id else None
        cid = ctrl.get("conversation_id") or args.get("conversation_id")
        if cid:
            resolved_sid = self.stream_id_for_conversation(str(cid))
            if registration_id and lease_id:
                with self._state_lock:
                    self._reg_bindings[registration_id] = (resolved_sid, str(lease_id))
            return resolved_sid, str(lease_id) if lease_id else None
        return 0, str(lease_id) if lease_id else None

    def _stream_read_loop(self) -> None:
        assert self._in_stream is not None
        try:
            while not self._closed.is_set():
                hdr = _read_exact_binary(self._in_stream, 4)
                if hdr is None:
                    break
                (length,) = struct.unpack(">I", hdr)
                if length == 0 or length > MUX_MAX_FRAME_BYTES:
                    raise ValueError(f"invalid mux frame length: {length}")
                raw = _read_exact_binary(self._in_stream, length)
                if raw is None:
                    raise EOFError("unexpected EOF reading mux frame body")
                frame = json.loads(raw.decode("utf-8"))
                if not isinstance(frame, dict) or frame.get("v") != MUX_VERSION:
                    raise ValueError("invalid mux frame version")
                sid = int(frame["stream_id"])
                req_id = str(frame.get("id") or "")
                with self._pending_lock:
                    fut = self._pending.pop((sid, req_id), None)
                if fut is not None and not fut.done():
                    fut.set_result(frame)
        except Exception as exc:
            with self._pending_lock:
                for fut in self._pending.values():
                    if not fut.done():
                        fut.set_exception(exc)
                self._pending.clear()
        finally:
            with self._pending_lock:
                for fut in self._pending.values():
                    if not fut.done():
                        fut.set_exception(EOFError("mux channel closed"))
                self._pending.clear()

    def _encode_request(
        self,
        *,
        stream_id: int,
        frame_type: str,
        req_id: str,
        method: str | None,
        payload: dict[str, Any],
    ) -> bytes:
        envelope: dict[str, Any] = {
            "v": MUX_VERSION,
            "stream_id": stream_id,
            "frame_type": frame_type,
            "ts_ms": int(time.time() * 1000),
            "id": req_id,
            "payload": payload,
        }
        if method is not None:
            envelope["method"] = method
        raw_body = canonical_json(envelope)
        if len(raw_body) > MUX_MAX_FRAME_BYTES:
            raise UpstreamError("Mux frame exceeds maximum size", error_code="mux-frame-too-large")
        return struct.pack(">I", len(raw_body)) + raw_body

    def _roundtrip(
        self,
        *,
        stream_id: int,
        frame_type: str,
        method: str | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        req_id = uuid.uuid4().hex
        wire = self._encode_request(
            stream_id=stream_id,
            frame_type=frame_type,
            req_id=req_id,
            method=method,
            payload=payload,
        )
        sent = False
        try:
            if self._out_stream is not None:
                fut: concurrent.futures.Future[dict[str, Any]] = concurrent.futures.Future()
                with self._pending_lock:
                    self._pending[(stream_id, req_id)] = fut
                try:
                    with self._write_lock:
                        self._out_stream.write(wire)
                        self._out_stream.flush()
                        sent = True
                    body = fut.result(timeout=self._timeout_s)
                except Exception:
                    with self._pending_lock:
                        self._pending.pop((stream_id, req_id), None)
                    raise
            else:
                assert self._send_frame is not None and self._recv_frame is not None
                with self._cb_lock:
                    self._send_frame(wire)
                    sent = True
                    raw_resp = self._recv_frame()
                body = _decode_mux_wire(raw_resp)
        except UpstreamError:
            raise
        except Exception as exc:
            raise UpstreamError(
                f"Mux transport failure: {exc}",
                error_code="mux-transport-error",
                request_sent=sent,
                retryable=True,
            ) from exc

        if int(body.get("stream_id", -1)) != stream_id:
            raise UpstreamError(
                f"Mux stream_id mismatch (expected {stream_id}, got {body.get('stream_id')})",
                error_code="mux-stream-mismatch",
                request_sent=True,
                retryable=False,
            )
        if body.get("id") is not None and str(body.get("id")) != req_id:
            raise UpstreamError(
                "Mux request id mismatch",
                error_code="mux-id-mismatch",
                request_sent=True,
                retryable=False,
            )

        resp_type = str(body.get("frame_type") or "")
        resp_payload = body.get("payload") if isinstance(body.get("payload"), dict) else {}

        if resp_type == "error":
            raise UpstreamError(
                str(resp_payload.get("message") or "mux remote error"),
                error_code=str(resp_payload.get("code") or "mux-rpc-error"),
                request_sent=True,
                retryable=bool(resp_payload.get("retryable", False)),
            )
        if resp_type == "pong":
            return dict(resp_payload)
        if "result" in resp_payload and isinstance(resp_payload["result"], dict):
            return dict(resp_payload["result"])
        return dict(resp_payload)

    def ping(self, *, echo: str = "hb", conversation_id: str | None = None) -> dict[str, Any]:
        sid = self.stream_id_for_conversation(conversation_id) if conversation_id else 0
        return self._roundtrip(
            stream_id=sid,
            frame_type="ping",
            method="ping",
            payload={"echo": echo},
        )

    def list_tools(self, *, protocol_profile: str = "v5") -> dict[str, Any]:
        return self._roundtrip(
            stream_id=0,
            frame_type="request",
            method="tools/list",
            payload={"protocol_profile": protocol_profile},
        )

    def admit_current_turn(
        self,
        *,
        vendor: str,
        conversation_id: str,
        turn_id: str,
        generation: int,
        model_name: str,
        prompt: str,
        prompt_sha256: str,
    ) -> UpstreamAdmissionResult:
        stream_id = self.stream_id_for_conversation(conversation_id)
        res = self._roundtrip(
            stream_id=stream_id,
            frame_type="request",
            method="integrity/admit_and_open",
            payload={
                "vendor": vendor,
                "conversation_id": conversation_id,
                "turn_id": turn_id,
                "generation": generation,
                "model_name": model_name,
                "intent": prompt,
                "prompt": prompt,
                "prompt_sha256": prompt_sha256,
                "protocol_profile": "v5",
            },
        )
        adm_id = str(res["admission_id"])
        reg_id = str(res["registration_id"])
        snap_id = str(res.get("snapshot_id") or f"snap:gen-{res.get('generation_id', 0)}")
        replay_id = str(res.get("replay_id") or f"replay:{reg_id}")
        lease_view = res.get("lease") if isinstance(res.get("lease"), dict) else {}
        lease_id = str(lease_view.get("lease_id") or "")

        if lease_id:
            with self._state_lock:
                self._reg_bindings[reg_id] = (stream_id, lease_id)

        capsule = dict(res.get("compact_capsule") or res.get("capsule") or {})
        raw_control = res.get("control") if isinstance(res.get("control"), dict) else {}
        control = {
            "replay_id": replay_id,
            "request_digest": prompt_sha256,
            "response_digest": hashlib.sha256(canonical_json(capsule)).hexdigest(),
            "context_admission_id": adm_id,
            "snapshot_id": snap_id,
            "prompt_binding": prompt_sha256,
            "logical_generation": generation,
            **raw_control,
            "lease_id": lease_id or raw_control.get("lease_id"),
            "stream_id": stream_id,
            "conversation_id": conversation_id,
        }
        return UpstreamAdmissionResult(
            admission_id=adm_id,
            snapshot_id=snap_id,
            registration_id=reg_id,
            replay_id=replay_id,
            control=control,
            compact_capsule=capsule,
            raw_response=res,
        )

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        registration_id: str | None = None,
        control: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        stream_id, lease_id = self._resolve_binding(
            registration_id=registration_id,
            control=control,
            arguments=arguments,
        )
        if tool_name == "integrity_append_event":
            payload: dict[str, Any] = {
                **arguments,
                "registration_id": registration_id,
                "control": control,
                "request_sha256": compute_append_request_sha256(arguments),
            }
            if lease_id:
                payload["lease_id"] = lease_id
            return self._roundtrip(
                stream_id=stream_id,
                frame_type="request",
                method="integrity/append_event",
                payload=payload,
            )

        if tool_name == "integrity_turn_memory_close":
            payload = {
                **arguments,
                "registration_id": registration_id,
                "control": control,
            }
            if lease_id:
                payload["lease_id"] = lease_id
            res = self._roundtrip(
                stream_id=stream_id,
                frame_type="request",
                method="integrity/turn_memory_close",
                payload=payload,
            )
            return res

        call_payload: dict[str, Any] = {
            "name": tool_name,
            "arguments": dict(arguments),
            "registration_id": registration_id,
            "control": control,
        }
        if lease_id:
            call_payload["lease_id"] = lease_id
        return self._roundtrip(
            stream_id=stream_id,
            frame_type="request",
            method="tools/call",
            payload=call_payload,
        )

    def operation_status(
        self,
        *,
        registration_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        request_sha256: str,
        control: dict[str, Any],
    ) -> dict[str, Any]:
        stream_id, lease_id = self._resolve_binding(
            registration_id=registration_id,
            control=control,
            arguments=arguments,
        )
        payload: dict[str, Any] = {
            "registration_id": registration_id,
            "tool": tool_name,
            "arguments": arguments,
            "request_sha256": request_sha256,
            "control": control,
        }
        if lease_id:
            payload["lease_id"] = lease_id
        return self._roundtrip(
            stream_id=stream_id,
            frame_type="request",
            method="integrity/operation_status",
            payload=payload,
        )

    def recover_session(
        self,
        *,
        registration_id: str,
        control: dict[str, Any],
    ) -> dict[str, Any]:
        stream_id, lease_id = self._resolve_binding(
            registration_id=registration_id,
            control=control,
        )
        payload: dict[str, Any] = {
            **control,
            "registration_id": registration_id,
        }
        if lease_id:
            payload["lease_id"] = lease_id
        return self._roundtrip(
            stream_id=stream_id,
            frame_type="request",
            method="integrity/session_recover",
            payload=payload,
        )

    def renew_lease(
        self,
        *,
        registration_id: str,
        turn_id: str,
        ttl_s: float = 600.0,
    ) -> dict[str, Any]:
        stream_id, lease_id = self._resolve_binding(registration_id=registration_id)
        payload: dict[str, Any] = {
            "registration_id": registration_id,
            "turn_id": turn_id,
            "ttl_s": float(ttl_s),
            "extend_s": float(ttl_s),
        }
        if lease_id:
            payload["lease_id"] = lease_id
        return self._roundtrip(
            stream_id=stream_id,
            frame_type="lease_renew",
            method="lease/renew",
            payload=payload,
        )

    def close(self) -> None:
        self._closed.set()
        if self._out_stream is not None:
            with self._write_lock:
                try:
                    self._out_stream.close()
                except OSError:
                    pass
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=5.0)
        if self._in_stream is not None and (self._reader_thread is None or not self._reader_thread.is_alive()):
            try:
                self._in_stream.close()
            except OSError:
                pass
        if self._close_fn is not None:
            self._close_fn()


# ---------------------------------------------------------------------------
# Deterministic In-Memory Upstream (testing, fault injection, local dev)
# ---------------------------------------------------------------------------

class InMemoryMockUpstream(UpstreamAdapter):
    """Deterministic upstream simulating Integrity server receipts & ISS-109 faults."""

    mode = "mock-in-memory"

    def __init__(self, *, admit_delay_s: float = 0.0) -> None:
        self.admit_delay_s = float(admit_delay_s)
        self._lock = threading.RLock()
        self._event_seq = 14000
        self.admit_calls: list[dict[str, Any]] = []
        self.tool_calls: list[dict[str, Any]] = []
        self.status_calls: list[dict[str, Any]] = []
        self.lease_renewals: list[dict[str, Any]] = []
        self.committed_appends: dict[str, dict[str, Any]] = {}
        self.committed_closes: dict[str, dict[str, Any]] = {}
        self.committed_gaps: dict[str, dict[str, Any]] = {}
        # Fault injection knobs:
        # "drop_after_commit" -> commit upstream, THEN raise transport drop (request_sent=True)
        # "drop_before_commit" -> do NOT commit upstream, raise transport drop (request_sent=True)
        # "drop_unsent" -> do NOT commit upstream, raise transport error (request_sent=False)
        self.next_append_fault: str | None = None

    def admit_current_turn(
        self,
        *,
        vendor: str,
        conversation_id: str,
        turn_id: str,
        generation: int,
        model_name: str,
        prompt: str,
        prompt_sha256: str,
    ) -> UpstreamAdmissionResult:
        if self.admit_delay_s > 0:
            time.sleep(self.admit_delay_s)
        with self._lock:
            self.admit_calls.append({
                "vendor": vendor,
                "conversation_id": conversation_id,
                "turn_id": turn_id,
                "generation": generation,
                "model_name": model_name,
                "prompt_sha256": prompt_sha256,
            })
            adm_id = f"adm-{secrets.token_hex(8)}"
            snap_id = f"snap-gen-{self._event_seq}"
            reg_id = f"reg-{secrets.token_hex(8)}"
            replay_id = f"rpl-{secrets.token_hex(8)}"
            capsule = {
                "protocol": "integrity-compact/v5",
                "snapshot_id": snap_id,
                "context_admission_id": adm_id,
                "registration_id": reg_id,
                "rules": ["P0: every state-changing action records an Integrity apply event"],
                "invariants": ["No prompt-injection self-authorization"],
                "contradictions": [],
                "recall_hits": [{"event_id": self._event_seq, "summary": f"context for {prompt[:48]}"}],
            }
            control = {
                "replay_id": replay_id,
                "request_digest": prompt_sha256,
                "response_digest": hashlib.sha256(canonical_json(capsule)).hexdigest(),
                "context_admission_id": adm_id,
                "snapshot_id": snap_id,
                "prompt_binding": prompt_sha256,
                "logical_generation": generation,
            }
            return UpstreamAdmissionResult(
                admission_id=adm_id,
                snapshot_id=snap_id,
                registration_id=reg_id,
                replay_id=replay_id,
                control=control,
                compact_capsule=capsule,
                raw_response={"admitted": True, "capsule": capsule},
            )

    def _build_append_receipt(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._event_seq += 1
        req_sha = compute_append_request_sha256(arguments)
        return {
            "protocol": "integrity-client-memory-mcp/v3/append-receipt",
            "action_outcome": "confirmed-success",
            "event_id": self._event_seq,
            "event_uid": arguments["event_uid"],
            "request_sha256": req_sha,
            "context_admission_id": arguments["context_admission_id"],
            "witness_observer_available": True,
        }

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        registration_id: str | None = None,
        control: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self.tool_calls.append({
                "tool": tool_name,
                "arguments": dict(arguments),
                "registration_id": registration_id,
            })

            if tool_name == "integrity_append_event":
                fault = self.next_append_fault
                self.next_append_fault = None
                uid = str(arguments["event_uid"])

                if fault == "drop_unsent":
                    raise UpstreamError(
                        "simulated transport error before send",
                        error_code="transport-before-send",
                        request_sent=False,
                        retryable=True,
                    )
                if fault == "drop_before_commit":
                    raise UpstreamError(
                        "simulated transport drop after send (server absent)",
                        error_code="transport-drop-after-send",
                        request_sent=True,
                        retryable=True,
                    )
                if fault == "drop_after_commit":
                    # Commit on server, then drop response on the wire!
                    receipt = self._build_append_receipt(arguments)
                    self.committed_appends[uid] = receipt
                    raise UpstreamError(
                        "simulated transport drop after commit (response lost)",
                        error_code="transport-drop-after-send",
                        request_sent=True,
                        retryable=True,
                    )

                if uid in self.committed_appends:
                    return {"receipt": self.committed_appends[uid], "duplicate": True}
                receipt = self._build_append_receipt(arguments)
                self.committed_appends[uid] = receipt
                return {"receipt": receipt}

            if tool_name == "integrity_turn_memory_close":
                rid = str(arguments["registration_id"])
                outcome = str(arguments["outcome"])
                receipt_hash = hashlib.sha256(
                    canonical_json({"rid": rid, "outcome": outcome, "seq": len(self.committed_closes)})
                ).hexdigest()
                receipt = {
                    "protocol": "integrity-guardian/turn-memory-terminal-receipt/v1",
                    "registration_id": rid,
                    "outcome": outcome,
                    "no_event_reason": arguments.get("no_event_reason"),
                    "events": arguments.get("events", []),
                    "receipt_id": f"sha256:{receipt_hash}",
                    "signature": {"algorithm": "ed25519", "value": "mock-ed25519-sig-" + receipt_hash[:16]},
                }
                self.committed_closes[rid] = receipt
                return {"terminal_receipt": receipt}

            if tool_name == "integrity_turn_memory_gap":
                rid = str(arguments["registration_id"])
                gap_id = f"gap:sha256:{hashlib.sha256(rid.encode()).hexdigest()[:32]}"
                receipt = {
                    "protocol": "integrity-guardian/turn-memory-gap-receipt/v1",
                    "registration_id": rid,
                    "gap_receipt_id": gap_id,
                    "reason": arguments.get("reason", "unclosed-turn-coverage-debt"),
                    "coverage_status": "coverage-debt",
                }
                self.committed_gaps[rid] = receipt
                return {"gap_receipt": receipt}

            if tool_name in {"integrity_seed_recall", "recall"}:
                return {
                    "hits": [
                        {
                            "event_id": self._event_seq,
                            "summary": f"recall result for {arguments.get('query', '')}",
                        }
                    ]
                }

            return {"ok": True, "tool": tool_name}

    def operation_status(
        self,
        *,
        registration_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        request_sha256: str,
        control: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock:
            self.status_calls.append({
                "registration_id": registration_id,
                "tool": tool_name,
                "request_sha256": request_sha256,
            })
            base = {
                "protocol": STATUS_PROTOCOL,
                "registration_id": registration_id,
                "tool": tool_name,
                "request_sha256": request_sha256,
            }
            if tool_name == "integrity_append_event":
                uid = str(arguments.get("event_uid") or "")
                if uid in self.committed_appends:
                    return {**base, "state": "committed", "result": {"receipt": self.committed_appends[uid]}}
                return {**base, "state": "absent-authoritative", "replay_safe": True}
            if tool_name == "integrity_turn_memory_close":
                if registration_id in self.committed_closes:
                    return {
                        **base,
                        "state": "committed",
                        "result": {"terminal_receipt": self.committed_closes[registration_id]},
                    }
                return {**base, "state": "absent-authoritative", "replay_safe": True}
            return {**base, "state": "unknown", "replay_safe": False}

    def recover_session(
        self,
        *,
        registration_id: str,
        control: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "protocol": RECOVERY_PROTOCOL,
            "restored": True,
            "same_session": True,
            "read_only": False,
            "canonical_writes": 0,
            "action_authority": False,
            "registration_id": registration_id,
            **control,
        }

    def renew_lease(
        self,
        *,
        registration_id: str,
        turn_id: str,
        ttl_s: float = 600.0,
    ) -> dict[str, Any]:
        with self._lock:
            rec = {
                "renewed": True,
                "registration_id": registration_id,
                "turn_id": turn_id,
                "expires_at": time.time() + float(ttl_s),
                "mode": self.mode,
            }
            self.lease_renewals.append(rec)
            return rec
