"""Runtime toggle, CAS/scoped kill-switch, and cross-session WorkLock v3.0.0 for Kahn Swarm.

100% stdlib, Windows + POSIX safe, LEAKS=0, 100% backward-compatible with v2.3.0 callers.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import sys
import threading
import time
from typing import Any, Iterator
import unicodedata

from kahn_swarm.contracts import strict_json_loads

BRIDGE_DIR = Path(__file__).resolve().parent.parent
_REPO_ROOT = BRIDGE_DIR.parent.parent
_ARTIFACTS_DIR = Path(
    os.environ.get(
        "INTEGRITY_SWARM_ARTIFACTS_DIR",
        str(_REPO_ROOT / "artifacts" / "kahn-bridge"),
    )
)
DEFAULT_KILL_FILE = BRIDGE_DIR / ".kahn_kill"
DEFAULT_LOCK_FILE = BRIDGE_DIR / ".kahn_work.lock"
DEFAULT_SETTINGS_FILE = _ARTIFACTS_DIR / "studio_settings.json"
DEFAULT_KILL_AUDIT_LOG = _ARTIFACTS_DIR / "kahn_kill_audit.jsonl"
VALID_MODES = frozenset({"legacy", "shadow", "kahn"})

SCHEMA_KILL_V3 = "kahn_kill/v3"
SCHEMA_LOCK_V3 = "kahn_worklock/v3"

_POLICY_IMPORT_LOCK = threading.Lock()
_CACHED_ASSERT_NO_SECRETS: Any = None
_POLICY_IMPORT_ATTEMPTED = False
_TLS_MUTEX_DEPTH = threading.local()


class LeaseHealth(str, Enum):
    UNLOCKED = "unlocked"
    HEALTHY = "healthy"
    EXPIRING_SOON = "expiring_soon"
    EXPIRED = "expired"
    DEAD_OWNER = "dead_owner"
    STOLEN = "stolen"
    CORRUPT = "corrupt"

    def __str__(self) -> str:
        return self.value


class KillScope(str, Enum):
    GLOBAL = "global"
    MODE = "mode"
    TASK = "task"
    FAULT_CLASS = "fault_class"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class WorkLockSnapshot:
    exists: bool
    health: LeaseHealth
    lock_file: str
    pid: int | None
    pid_alive: bool
    run_id: str | None
    owner_token_sha256: str | None
    lease_epoch: int
    ttl_sec: float | None
    first_acquired_at: float | None
    last_heartbeat_at: float | None
    age_s: float | None
    remaining_s: float | None
    reapable: bool
    error: str | None = None


@dataclass(frozen=True)
class RenewalResult:
    ok: bool
    health: LeaseHealth
    lease_epoch: int
    ttl_sec: float
    remaining_s: float
    reason: str = ""


@dataclass(frozen=True)
class WorkLockTelemetry:
    acquire_attempts: int = 0
    acquire_successes: int = 0
    reaps_performed: int = 0
    renewals_ok: int = 0
    renewals_lost: int = 0
    releases_ok: int = 0
    releases_stolen: int = 0
    mutex_wait_ms_total: float = 0.0
    mutex_wait_ms_max: float = 0.0


@dataclass(frozen=True)
class KillSwitchStatus:
    active: bool
    schema: str | None
    scope: KillScope
    target_mode: str | None
    target_task_id: str | None
    fault_class: str | None
    reason: str | None
    pid: int | None
    pid_alive: bool
    stale_dead_pid: bool
    age_s: float | None
    sha256: str | None
    corrupt: bool
    blocks_request: bool


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write to lock file descriptor")
        written += n


def _fsync_parent_dir(path: Path) -> None:
    """Best-effort POSIX parent directory fsync after atomic rename."""
    if sys.platform == "win32":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(str(path.parent), flags)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _win_lock_file_ex(fd: int, exclusive: bool, fail_immediately: bool) -> bool:
    """Acquire Windows kernel file lock anchored to filesystem (cross-session safe)."""
    import ctypes
    from ctypes import wintypes
    import msvcrt

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.LockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    ]
    k32.LockFileEx.restype = wintypes.BOOL
    flags = 0
    if exclusive:
        flags |= 0x00000002  # LOCKFILE_EXCLUSIVE_LOCK
    if fail_immediately:
        flags |= 0x00000001  # LOCKFILE_FAIL_IMMEDIATELY
    ov = _OVERLAPPED()
    handle = msvcrt.get_osfhandle(fd)
    ok = bool(k32.LockFileEx(handle, flags, 0, 1, 0, ctypes.byref(ov)))
    return ok


def _win_unlock_file_ex(fd: int) -> None:
    import ctypes
    from ctypes import wintypes
    import msvcrt

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.UnlockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    ]
    k32.UnlockFileEx.restype = wintypes.BOOL
    ov = _OVERLAPPED()
    handle = msvcrt.get_osfhandle(fd)
    k32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(ov))


@contextmanager
def _worklock_os_mutex(lock_file: Path, timeout_s: float = 10.0) -> Iterator[None]:
    """Cross-process, cross-session filesystem-anchored OS mutex with same-thread reentrancy."""
    resolved = Path(lock_file).resolve()
    key = os.path.normcase(str(resolved))
    depth_map: dict[str, int] = getattr(_TLS_MUTEX_DEPTH, "depths", None)  # type: ignore[assignment]
    if depth_map is None:
        depth_map = {}
        _TLS_MUTEX_DEPTH.depths = depth_map

    if depth_map.get(key, 0) > 0:
        depth_map[key] += 1
        try:
            yield
        finally:
            depth_map[key] -= 1
            if depth_map[key] <= 0:
                depth_map.pop(key, None)
        return

    mtx_path = resolved.parent / f"{resolved.name}.mutex"
    mtx_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(0.05, float(timeout_s))

    if sys.platform == "win32":
        fh = None
        locked = False
        try:
            while True:
                try:
                    fh = mtx_path.open("a+b")
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out opening Windows mutex file {mtx_path}")
                    time.sleep(0.01)
            fd = fh.fileno()
            while True:
                if _win_lock_file_ex(fd, exclusive=True, fail_immediately=True):
                    locked = True
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out acquiring Windows LockFileEx mutex for {resolved}")
                time.sleep(0.01)
            depth_map[key] = 1
            try:
                yield
            finally:
                depth_map.pop(key, None)
        finally:
            if locked and fh is not None:
                try:
                    _win_unlock_file_ex(fh.fileno())
                except Exception:
                    pass
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
    else:
        import fcntl

        with mtx_path.open("a+b") as fh:
            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring POSIX flock mutex for {resolved}")
                    time.sleep(0.01)
            depth_map[key] = 1
            try:
                yield
            finally:
                depth_map.pop(key, None)
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass


def _get_assert_no_secrets_fn() -> Any:
    global _CACHED_ASSERT_NO_SECRETS, _POLICY_IMPORT_ATTEMPTED
    if _POLICY_IMPORT_ATTEMPTED:
        return _CACHED_ASSERT_NO_SECRETS
    with _POLICY_IMPORT_LOCK:
        if _POLICY_IMPORT_ATTEMPTED:
            return _CACHED_ASSERT_NO_SECRETS
        try:
            bdir = str(BRIDGE_DIR)
            if bdir not in sys.path:
                sys.path.insert(0, bdir)
            from kahn_swarm.policy import assert_no_secrets

            _CACHED_ASSERT_NO_SECRETS = assert_no_secrets
        except Exception:
            _CACHED_ASSERT_NO_SECRETS = None
        finally:
            _POLICY_IMPORT_ATTEMPTED = True
        return _CACHED_ASSERT_NO_SECRETS


def _strip_cf_cc(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch) not in ("Cc", "Cf"))


def _sanitize_policy_str(
    value: Any,
    *,
    max_len: int = 300,
    context: str = "kahn_swarm.toggle",
    placeholder: str = "<REDACTED_BY_POLICY>",
) -> str:
    """Fail-closed NFKC + control-strip secret airlock (scans BEFORE and AFTER slicing)."""
    raw_full = "" if value is None else str(value)
    if not raw_full:
        return ""
    norm_full = _strip_cf_cc(unicodedata.normalize("NFKC", raw_full))
    if not norm_full:
        return ""
    fn = _get_assert_no_secrets_fn()
    if fn is None:
        return placeholder[:max_len]
    try:
        fn(raw_full, context=context)
        fn(norm_full, context=context)
    except Exception:
        return placeholder[:max_len]
    clipped = norm_full[:max_len]
    try:
        fn(clipped, context=context)
    except Exception:
        return placeholder[:max_len]
    return clipped


def _sanitize_kill_reason(reason: str) -> str:
    return _sanitize_policy_str(
        reason,
        max_len=300,
        context="kahn_swarm.latch_kill_switch",
        placeholder="<REDACTED_KILL_REASON_BY_POLICY>",
    )


def _sanitize_meta_recursive(obj: Any, *, depth: int = 0) -> Any:
    if depth > 8:
        return "<TRUNCATED_DEPTH>"
    if isinstance(obj, str):
        return _sanitize_policy_str(obj, max_len=300, context="kahn_swarm.kill_meta")
    if isinstance(obj, bool) or obj is None:
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            sk = _sanitize_policy_str(k, max_len=120, context="kahn_swarm.kill_meta.key")
            out[sk] = _sanitize_meta_recursive(v, depth=depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [_sanitize_meta_recursive(x, depth=depth + 1) for x in obj[:64]]
    return _sanitize_policy_str(obj, max_len=200, context="kahn_swarm.kill_meta.val")


def atomic_write_text(path: Path, text: str) -> None:
    """Atomically write UTF-8 text via unique temp file + fsync + os.replace retry + POSIX dir fsync."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp"
    data = text.encode("utf-8")
    try:
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(str(tmp), open_flags, 0o600)
        try:
            _write_all(fd, data)
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)

        last_err: OSError | None = None
        for attempt in range(8):
            try:
                os.replace(str(tmp), str(target))
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.015 * (attempt + 1))
            except OSError as exc:
                if getattr(exc, "winerror", None) in (5, 32):
                    last_err = exc
                    time.sleep(0.015 * (attempt + 1))
                else:
                    raise
        if last_err is not None:
            raise last_err
        _fsync_parent_dir(target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def _norm_mode(val: Any) -> str | None:
    s = str(val or "").strip().lower()
    return s if s in VALID_MODES else None


def _resolve_requested_mode(
    *,
    cli_mode: str | None = None,
    settings_file: Path = DEFAULT_SETTINGS_FILE,
    env: dict[str, str] | None = None,
) -> str:
    env_map = os.environ if env is None else env
    m = _norm_mode(cli_mode)
    if m:
        return m
    m = _norm_mode(env_map.get("NEON_SWARM_ENGINE")) or _norm_mode(env_map.get("KAHN_SWARM_MODE"))
    if m:
        return m
    try:
        if settings_file.exists():
            raw = strict_json_loads(settings_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                m = _norm_mode(raw.get("kahn_swarm_mode"))
                if m:
                    return m
    except Exception:
        pass
    return "legacy"


def _safe_pid(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        p = int(val)
        return p if p > 0 else None
    except Exception:
        return None


def _norm_scope(val: Any) -> KillScope:
    if isinstance(val, KillScope):
        return val
    s = str(val or "global").strip().lower()
    for ks in KillScope:
        if ks.value == s:
            return ks
    return KillScope.GLOBAL


def read_kill_meta(kill_file: Path = DEFAULT_KILL_FILE) -> dict[str, Any] | None:
    """Single-open TOCTOU-free read of kill-switch metadata with strict JSON & secret airlock."""
    kf = Path(kill_file)
    st: os.stat_result | None = None
    raw_bytes: bytes | None = None
    last_os_err: OSError | None = None
    for attempt in range(6):
        try:
            with kf.open("rb") as fh:
                st = os.fstat(fh.fileno())
                raw_bytes = fh.read(65536)
            last_os_err = None
            break
        except (FileNotFoundError, NotADirectoryError):
            return None
        except PermissionError as exc:
            last_os_err = exc
            if sys.platform == "win32" and attempt < 5:
                time.sleep(0.01 * (attempt + 1))
                continue
            break
        except OSError as exc:
            last_os_err = exc
            if getattr(exc, "winerror", None) in (5, 32) and attempt < 5:
                time.sleep(0.01 * (attempt + 1))
                continue
            break
    if last_os_err is not None or st is None or raw_bytes is None:
        err_code = getattr(last_os_err, "errno", None) if last_os_err is not None else None
        err_name = type(last_os_err).__name__ if last_os_err is not None else "OSError"
        return {
            "corrupt": True,
            "error": f"{err_name}:{err_code}",
            "age_s": None,
            "sha256": None,
            "pid_alive": False,
        }

    file_sha = hashlib.sha256(raw_bytes).hexdigest()
    age_s = round(max(0.0, time.time() - st.st_mtime), 2)
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    try:
        parsed = strict_json_loads(raw_text)
        if not isinstance(parsed, dict):
            parsed = {
                "raw": _sanitize_policy_str(raw_text, max_len=300, context="kahn_swarm.read_kill_meta"),
                "corrupt": True,
            }
        else:
            parsed = _sanitize_meta_recursive(parsed)
    except Exception:
        parsed = {
            "raw": _sanitize_policy_str(raw_text, max_len=300, context="kahn_swarm.read_kill_meta"),
            "corrupt": True,
        }
    parsed["age_s"] = age_s
    parsed["sha256"] = file_sha
    pid_val = _safe_pid(parsed.get("pid"))
    if pid_val is not None:
        parsed["pid"] = pid_val
        parsed["pid_alive"] = _pid_exists(pid_val)
    else:
        parsed["pid_alive"] = False
    return parsed


def is_kill_stale(meta: dict[str, Any] | None, *, max_age_s: float = 1800.0) -> bool:
    """Return True if kill-switch was latched by a dead PID or is older than max_age_s."""
    if not meta:
        return False
    if meta.get("pid") is not None and meta.get("pid_alive") is False:
        return True
    age = meta.get("age_s")
    return isinstance(age, (int, float)) and not isinstance(age, bool) and math.isfinite(float(age)) and float(age) > float(max_age_s)


def _is_humanx_origin(origin: Any) -> bool:
    if origin is None:
        return False
    norm = _strip_cf_cc(unicodedata.normalize("NFKC", str(origin))).strip().lower()
    return norm == "humanx"


def _normalize_task_id_for_match(task_id: Any) -> str:
    if not task_id:
        return ""
    return _strip_cf_cc(unicodedata.normalize("NFKC", str(task_id)))[:300]


def _evaluate_kill_meta(
    meta: dict[str, Any] | None,
    *,
    requested_mode: str | None = None,
    task_id: str = "",
) -> KillSwitchStatus:
    if meta is None:
        return KillSwitchStatus(
            active=False,
            schema=None,
            scope=KillScope.GLOBAL,
            target_mode=None,
            target_task_id=None,
            fault_class=None,
            reason=None,
            pid=None,
            pid_alive=False,
            stale_dead_pid=False,
            age_s=None,
            sha256=None,
            corrupt=False,
            blocks_request=False,
        )

    corrupt = bool(meta.get("corrupt", False))
    scope = KillScope.GLOBAL if corrupt else _norm_scope(meta.get("scope"))
    target_mode = _norm_mode(meta.get("target_mode"))
    target_task_id = str(meta.get("task_id") or "") or None
    pid_val = _safe_pid(meta.get("pid"))
    pid_alive = bool(meta.get("pid_alive", False))
    stale_dead = pid_val is not None and not pid_alive
    req_m = _norm_mode(requested_mode)

    if corrupt or scope == KillScope.GLOBAL:
        blocks = True
    elif scope == KillScope.MODE:
        blocks = True if (target_mode is None or req_m is None or req_m == target_mode) else False
    elif scope == KillScope.TASK:
        if not target_task_id or target_task_id == "<REDACTED_BY_POLICY>":
            blocks = True
        else:
            norm_caller = _normalize_task_id_for_match(task_id)
            norm_target = _normalize_task_id_for_match(target_task_id)
            blocks = bool(norm_caller and norm_caller == norm_target)
    else:
        blocks = True

    return KillSwitchStatus(
        active=True,
        schema=str(meta.get("schema") or "") or None,
        scope=scope,
        target_mode=target_mode,
        target_task_id=target_task_id,
        fault_class=str(meta.get("fault_class") or "") or None,
        reason=str(meta.get("reason") or "") or None,
        pid=pid_val,
        pid_alive=pid_alive,
        stale_dead_pid=stale_dead,
        age_s=float(meta["age_s"]) if isinstance(meta.get("age_s"), (int, float)) else None,
        sha256=str(meta.get("sha256") or "") or None,
        corrupt=corrupt,
        blocks_request=blocks,
    )


def inspect_kill_switch(
    kill_file: Path = DEFAULT_KILL_FILE,
    *,
    requested_mode: str | None = None,
    task_id: str = "",
) -> KillSwitchStatus:
    """Inspect active kill-switch status and evaluate whether it blocks the given request."""
    meta = read_kill_meta(kill_file)
    return _evaluate_kill_meta(meta, requested_mode=requested_mode, task_id=task_id)


def resolve_mode(
    *,
    cli_mode: str | None = None,
    origin: str = "",
    kill_file: Path = DEFAULT_KILL_FILE,
    settings_file: Path = DEFAULT_SETTINGS_FILE,
    env: dict[str, str] | None = None,
    task_id: str = "",
) -> str:
    """Resolve effective Kahn Swarm mode (scoped kill-switch fails closed to legacy)."""
    if _is_humanx_origin(origin):
        return "legacy"
    requested = _resolve_requested_mode(cli_mode=cli_mode, settings_file=settings_file, env=env)
    ks = inspect_kill_switch(kill_file, requested_mode=requested, task_id=task_id)
    if ks.active and ks.blocks_request:
        return "legacy"
    return requested


def resolve_mode_with_diag(
    *,
    cli_mode: str | None = None,
    origin: str = "",
    kill_file: Path = DEFAULT_KILL_FILE,
    settings_file: Path = DEFAULT_SETTINGS_FILE,
    env: dict[str, str] | None = None,
    task_id: str = "",
) -> tuple[str, dict[str, Any]]:
    """Resolve mode alongside v2+v3 kill-switch diagnostics from one atomic snapshot."""
    requested = _resolve_requested_mode(cli_mode=cli_mode, settings_file=settings_file, env=env)
    if _is_humanx_origin(origin):
        kf = Path(kill_file)
        meta = read_kill_meta(kf)
        ks = _evaluate_kill_meta(meta, requested_mode=requested, task_id=task_id)
        return "legacy", {
            "engine_requested": requested,
            "engine_resolved": "legacy",
            "kahn_kill_active": ks.active,
            "kahn_kill_meta": meta,
            "stale_dead_pid": ks.stale_dead_pid,
            "degraded_to_legacy": requested != "legacy",
            "degrade_reason": "humanx_policy_bypass" if requested != "legacy" else None,
            "kahn_kill_scope": ks.scope.value if ks.active else None,
            "kahn_kill_sha256": ks.sha256,
        }
    kf = Path(kill_file)
    meta = read_kill_meta(kf)
    ks = _evaluate_kill_meta(meta, requested_mode=requested, task_id=task_id)
    effective = "legacy" if (ks.active and ks.blocks_request) else requested
    return effective, {
        "engine_requested": requested,
        "engine_resolved": effective,
        "kahn_kill_active": ks.active,
        "kahn_kill_meta": meta,
        "stale_dead_pid": ks.stale_dead_pid,
        "degraded_to_legacy": ks.active and ks.blocks_request and requested != "legacy",
        "kahn_kill_scope": ks.scope.value if ks.active else None,
        "kahn_kill_sha256": ks.sha256,
    }


def clear_kill_switch(
    reason: str,
    *,
    operator: str = "operator",
    kill_file: Path = DEFAULT_KILL_FILE,
    audit_log: Path | None = None,
    expected_sha256: str | None = None,
    expected_latched_utc: str | None = None,
) -> dict[str, Any]:
    """Explicitly clear kill-switch under OS mutex with optional CAS and mutex-serialized audit log."""
    kf = Path(kill_file)
    audit_path = Path(audit_log) if audit_log is not None else DEFAULT_KILL_AUDIT_LOG
    safe_reason = _sanitize_policy_str(
        reason or "manual_clear",
        max_len=300,
        context="kahn_swarm.clear_kill_switch.reason",
    )
    safe_operator = _sanitize_policy_str(
        operator or "operator",
        max_len=120,
        context="kahn_swarm.clear_kill_switch.operator",
    )

    with _worklock_os_mutex(kf):
        meta = read_kill_meta(kf)
        if meta is None:
            existed = False
            cleared = False
            cas_mismatch = False
        else:
            existed = True
            cur_sha = str(meta.get("sha256") or "")
            cur_utc = str(meta.get("latched_utc") or "")
            sha_ok = expected_sha256 is None or hmac.compare_digest(
                cur_sha.encode("utf-8"), str(expected_sha256).encode("utf-8")
            )
            utc_ok = expected_latched_utc is None or (cur_utc == str(expected_latched_utc))
            if not (sha_ok and utc_ok):
                return {
                    "cleared_utc": _utc_now(),
                    "operator": safe_operator,
                    "reason": safe_reason,
                    "kill_file": str(kf),
                    "existed": True,
                    "cleared": False,
                    "cas_mismatch": True,
                    "current_sha256": cur_sha,
                    "cleared_meta": _sanitize_meta_recursive(meta) if meta is not None else None,
                }

            cas_mismatch = False
            clearing_tmp = kf.parent / f".{kf.name}.clearing.{os.getpid()}.{secrets.token_hex(4)}"
            replaced = False
            last_err: OSError | None = None
            for attempt in range(8):
                try:
                    os.replace(str(kf), str(clearing_tmp))
                    replaced = True
                    break
                except FileNotFoundError:
                    existed = False
                    replaced = False
                    break
                except PermissionError as exc:
                    last_err = exc
                    time.sleep(0.015 * (attempt + 1))
                except OSError as exc:
                    if getattr(exc, "winerror", None) in (5, 32):
                        last_err = exc
                        time.sleep(0.015 * (attempt + 1))
                    else:
                        raise
            if replaced:
                try:
                    clearing_tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                _fsync_parent_dir(kf)
                cleared = True
            elif not existed:
                cleared = False
            else:
                # Never blindly unlink on failed replace; fail closed and preserve kill switch
                return {
                    "cleared_utc": _utc_now(),
                    "operator": safe_operator,
                    "reason": safe_reason,
                    "kill_file": str(kf),
                    "existed": True,
                    "cleared": False,
                    "cas_mismatch": False,
                    "error": f"replace_failed:{last_err}",
                    "cleared_meta": _sanitize_meta_recursive(meta) if meta is not None else None,
                }

    entry: dict[str, Any] = {
        "event": "kahn_kill_cleared",
        "cleared_utc": _utc_now(),
        "operator": safe_operator,
        "reason": safe_reason,
        "kill_file": str(kf),
        "existed": existed,
        "cleared": cleared,
        "cas_mismatch": cas_mismatch,
        "cleared_meta": _sanitize_meta_recursive(meta) if meta is not None else None,
    }
    try:
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        with _worklock_os_mutex(audit_path):
            with audit_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
    except Exception as exc:
        entry["audit_error"] = f"{type(exc).__name__}:{exc}"
    return entry


def latch_kill_switch(
    reason: str,
    *,
    task_id: str = "",
    kill_file: Path = DEFAULT_KILL_FILE,
    fault_class: str = "",
    scope: KillScope | str = KillScope.GLOBAL,
    target_mode: str | None = None,
) -> Path:
    """Atomically latch kill-switch under OS mutex with strict secret airlock & optional scope."""
    kf = Path(kill_file)
    safe_reason = _sanitize_kill_reason(reason)
    safe_task_id = _sanitize_policy_str(
        task_id,
        max_len=300,
        context="kahn_swarm.latch_kill_switch.task_id",
    )
    safe_fault_class = _sanitize_policy_str(
        fault_class,
        max_len=80,
        context="kahn_swarm.latch_kill_switch.fault_class",
    )
    norm_sc = _norm_scope(scope)
    norm_tm = _norm_mode(target_mode)
    with _worklock_os_mutex(kf):
        existing = read_kill_meta(kf)
        escalated = False
        if existing is not None:
            ex_corrupt = bool(existing.get("corrupt", False))
            ex_scope = KillScope.GLOBAL if ex_corrupt else _norm_scope(existing.get("scope"))
            ex_tm = _norm_mode(existing.get("target_mode"))
            ex_tid = str(existing.get("task_id") or "")
            ex_fc = str(existing.get("fault_class") or "")
            if ex_corrupt or ex_scope == KillScope.GLOBAL:
                if norm_sc != KillScope.GLOBAL:
                    norm_sc = KillScope.GLOBAL
                    escalated = True
            elif norm_sc != KillScope.GLOBAL:
                if ex_scope != norm_sc:
                    norm_sc = KillScope.GLOBAL
                    escalated = True
                elif ex_scope == KillScope.MODE and (ex_tm is None or ex_tm != norm_tm):
                    norm_sc = KillScope.GLOBAL
                    escalated = True
                elif ex_scope == KillScope.TASK and (not ex_tid or ex_tid != safe_task_id):
                    norm_sc = KillScope.GLOBAL
                    escalated = True
                elif ex_scope == KillScope.FAULT_CLASS and ex_fc != safe_fault_class:
                    norm_sc = KillScope.GLOBAL
                    escalated = True
        payload: dict[str, Any] = {
            "schema": SCHEMA_KILL_V3,
            "latched_utc": _utc_now(),
            "reason": safe_reason,
            "task_id": safe_task_id,
            "pid": os.getpid(),
            "process_create_time": _get_process_create_time(os.getpid()),
            "fault_class": safe_fault_class,
            "scope": norm_sc.value,
            "target_mode": norm_tm,
        }
        if escalated:
            payload["escalated_from_existing"] = True
        text = json.dumps(payload, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        atomic_write_text(kf, text)
    return kf


def _get_process_create_time(pid: int) -> float | None:
    """Return process creation identity token (Windows FILETIME seconds or Linux starttime ticks)."""
    p = _safe_pid(pid)
    if p is None:
        return None
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class _FILETIME(ctypes.Structure):
                _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetProcessTimes.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
            ]
            k32.GetProcessTimes.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, p)
            if not handle:
                return None
            try:
                ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
                if not k32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                    return None
                ticks_100ns = (ct.dwHighDateTime << 32) | ct.dwLowDateTime
                return round(ticks_100ns / 10_000_000.0, 4)
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return None
    else:
        try:
            stat_path = Path(f"/proc/{p}/stat")
            if stat_path.exists():
                raw = stat_path.read_text(encoding="utf-8", errors="replace")
                rp = raw.rfind(")")
                if rp != -1:
                    fields = raw[rp + 2 :].split()
                    if len(fields) >= 20:
                        # field 22 in /proc/pid/stat is index 19 after ') ' (immutable kernel starttime ticks)
                        return float(int(fields[19]))
            proc_dir = Path(f"/proc/{p}")
            if proc_dir.exists():
                return round(proc_dir.stat().st_ctime, 4)
        except OSError:
            pass
        return None


def _pid_exists(pid: int) -> bool:
    """Return True iff pid is currently alive (treats Linux zombies Z/X as dead)."""
    p = _safe_pid(pid)
    if p is None:
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            SYNCHRONIZE = 0x00100000
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            WAIT_TIMEOUT = 0x00000102
            STILL_ACTIVE = 259
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            k32.WaitForSingleObject.restype = wintypes.DWORD
            k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            k32.GetExitCodeProcess.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            handle = k32.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, p)
            if handle:
                try:
                    return k32.WaitForSingleObject(handle, 0) == WAIT_TIMEOUT
                finally:
                    k32.CloseHandle(handle)
            handle2 = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, p)
            if not handle2:
                return ctypes.get_last_error() == 5
            try:
                code = wintypes.DWORD(0)
                if not k32.GetExitCodeProcess(handle2, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                k32.CloseHandle(handle2)
        except Exception:
            return False
    else:
        try:
            os.kill(p, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        except OSError:
            return False
        # Check Linux /proc/{pid}/stat for zombie ('Z') or dead ('X') state
        try:
            stat_path = Path(f"/proc/{p}/stat")
            if stat_path.exists():
                raw = stat_path.read_text(encoding="utf-8", errors="replace")
                rp = raw.rfind(")")
                if rp != -1:
                    fields = raw[rp + 2 :].split()
                    if fields and fields[0] in ("Z", "X"):
                        return False
        except OSError:
            pass
        return True


def inspect_work_lock(
    lock_file: Path = DEFAULT_LOCK_FILE,
    *,
    expected_owner_token: str | None = None,
    expiring_ratio: float = 0.25,
) -> WorkLockSnapshot:
    """Inspect on-disk WorkLock health without modifying it."""
    lf = Path(lock_file)
    st: os.stat_result | None = None
    raw_bytes: bytes | None = None
    last_os_err: OSError | None = None
    for attempt in range(6):
        try:
            with lf.open("rb") as fh:
                st = os.fstat(fh.fileno())
                raw_bytes = fh.read(65536)
            last_os_err = None
            break
        except FileNotFoundError:
            return WorkLockSnapshot(
                exists=False,
                health=LeaseHealth.UNLOCKED,
                lock_file=str(lf),
                pid=None,
                pid_alive=False,
                run_id=None,
                owner_token_sha256=None,
                lease_epoch=0,
                ttl_sec=None,
                first_acquired_at=None,
                last_heartbeat_at=None,
                age_s=None,
                remaining_s=None,
                reapable=False,
            )
        except PermissionError as exc:
            last_os_err = exc
            if sys.platform == "win32" and attempt < 5:
                time.sleep(0.01 * (attempt + 1))
                continue
            break
        except OSError as exc:
            last_os_err = exc
            if getattr(exc, "winerror", None) in (5, 32) and attempt < 5:
                time.sleep(0.01 * (attempt + 1))
                continue
            break
    if last_os_err is not None or st is None or raw_bytes is None:
        return WorkLockSnapshot(
            exists=True,
            health=LeaseHealth.CORRUPT,
            lock_file=str(lf),
            pid=None,
            pid_alive=False,
            run_id=None,
            owner_token_sha256=None,
            lease_epoch=0,
            ttl_sec=None,
            first_acquired_at=None,
            last_heartbeat_at=None,
            age_s=None,
            remaining_s=None,
            reapable=False,
            error=str(last_os_err) if last_os_err is not None else "read_error",
        )

    now = time.time()
    file_age = max(0.0, now - st.st_mtime)
    raw_text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not raw_text:
        return WorkLockSnapshot(
            exists=True,
            health=LeaseHealth.CORRUPT,
            lock_file=str(lf),
            pid=None,
            pid_alive=False,
            run_id=None,
            owner_token_sha256=None,
            lease_epoch=0,
            ttl_sec=None,
            first_acquired_at=None,
            last_heartbeat_at=None,
            age_s=round(file_age, 3),
            remaining_s=0.0,
            reapable=file_age > 2.0,
            error="empty_lock_file",
        )

    try:
        meta = strict_json_loads(raw_text)
        if not isinstance(meta, dict):
            raise ValueError("lock payload is not a JSON object")
    except Exception as exc:
        return WorkLockSnapshot(
            exists=True,
            health=LeaseHealth.CORRUPT,
            lock_file=str(lf),
            pid=None,
            pid_alive=False,
            run_id=None,
            owner_token_sha256=None,
            lease_epoch=0,
            ttl_sec=None,
            first_acquired_at=None,
            last_heartbeat_at=None,
            age_s=round(file_age, 3),
            remaining_s=0.0,
            reapable=file_age > 2.0,
            error=f"corrupt_json:{exc}",
        )

    pid = _safe_pid(meta.get("pid"))
    if pid is None:
        return WorkLockSnapshot(
            exists=True,
            health=LeaseHealth.CORRUPT,
            lock_file=str(lf),
            pid=None,
            pid_alive=False,
            run_id=_sanitize_policy_str(meta.get("run_id"), max_len=120) or None,
            owner_token_sha256=None,
            lease_epoch=0,
            ttl_sec=None,
            first_acquired_at=None,
            last_heartbeat_at=None,
            age_s=round(file_age, 3),
            remaining_s=0.0,
            reapable=True,
            error="invalid_pid",
        )

    try:
        raw_s = meta.get("started_at")
        raw_hb = meta.get("last_heartbeat_at")
        raw_ttl = meta.get("ttl_sec")
        if isinstance(raw_s, bool) or isinstance(raw_hb, bool) or isinstance(raw_ttl, bool):
            raise ValueError("bool numeric field")
        if raw_s is not None and raw_hb is not None:
            started_at = min(float(raw_s), float(raw_hb))
        elif raw_s is not None:
            started_at = float(raw_s)
        else:
            started_at = float(raw_hb)
        ttl_sec = float(raw_ttl)
        if not (math.isfinite(started_at) and math.isfinite(ttl_sec) and ttl_sec > 0.0):
            raise ValueError("non-finite numeric field")
    except Exception as exc:
        return WorkLockSnapshot(
            exists=True,
            health=LeaseHealth.CORRUPT,
            lock_file=str(lf),
            pid=pid,
            pid_alive=_pid_exists(pid),
            run_id=_sanitize_policy_str(meta.get("run_id"), max_len=120) or None,
            owner_token_sha256=None,
            lease_epoch=0,
            ttl_sec=None,
            first_acquired_at=None,
            last_heartbeat_at=None,
            age_s=round(file_age, 3),
            remaining_s=0.0,
            reapable=True,
            error=f"invalid_timing:{exc}",
        )

    raw_first = meta.get("first_acquired_at", started_at)
    first_at = float(raw_first) if (not isinstance(raw_first, bool) and isinstance(raw_first, (int, float)) and math.isfinite(float(raw_first))) else started_at
    raw_epoch = meta.get("lease_epoch", 0)
    epoch = int(raw_epoch) if (not isinstance(raw_epoch, bool) and isinstance(raw_epoch, int) and raw_epoch >= 0) else 0
    owner_tok = str(meta.get("owner_token") or "")
    try:
        owner_tok_bytes = owner_tok.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        return WorkLockSnapshot(
            exists=True,
            health=LeaseHealth.CORRUPT,
            lock_file=str(lf),
            pid=pid,
            pid_alive=_pid_exists(pid),
            run_id=_sanitize_policy_str(meta.get("run_id"), max_len=120) or None,
            owner_token_sha256=None,
            lease_epoch=epoch,
            ttl_sec=ttl_sec,
            first_acquired_at=first_at,
            last_heartbeat_at=started_at,
            age_s=round(file_age, 3),
            remaining_s=0.0,
            reapable=True,
            error=f"invalid_owner_token_utf8:{exc}",
        )
    tok_sha = hashlib.sha256(owner_tok_bytes).hexdigest() if owner_tok else None
    run_id = _sanitize_policy_str(meta.get("run_id"), max_len=120) or None

    age_s = max(0.0, now - started_at)
    rem_s = max(0.0, ttl_sec - age_s)
    alive = _pid_exists(pid)
    # Check PID reuse via process_create_time
    pid_reused = False
    if alive and meta.get("process_create_time") is not None:
        try:
            saved_ct = float(meta["process_create_time"])
            cur_ct = _get_process_create_time(pid)
            if cur_ct is not None and math.isfinite(saved_ct) and abs(cur_ct - saved_ct) > 2.0:
                pid_reused = True
        except Exception:
            pass

    dead_owner = (not alive) or pid_reused
    expired = age_s > ttl_sec
    stolen = False
    if expected_owner_token:
        try:
            exp_bytes = str(expected_owner_token).encode("utf-8", errors="strict")
            stolen = not hmac.compare_digest(owner_tok_bytes, exp_bytes)
        except UnicodeEncodeError:
            stolen = True

    if stolen:
        health = LeaseHealth.STOLEN
    elif dead_owner:
        health = LeaseHealth.DEAD_OWNER
    elif expired:
        health = LeaseHealth.EXPIRED
    elif rem_s <= ttl_sec * max(0.0, min(1.0, float(expiring_ratio))):
        health = LeaseHealth.EXPIRING_SOON
    else:
        health = LeaseHealth.HEALTHY

    return WorkLockSnapshot(
        exists=True,
        health=health,
        lock_file=str(lf),
        pid=pid,
        pid_alive=alive and not pid_reused,
        run_id=run_id,
        owner_token_sha256=tok_sha,
        lease_epoch=epoch,
        ttl_sec=ttl_sec,
        first_acquired_at=first_at,
        last_heartbeat_at=started_at,
        age_s=round(age_s, 3),
        remaining_s=round(rem_s, 3),
        reapable=bool(dead_owner or expired),
    )


class WorkLock:
    """Exclusive PID+create_time+token+epoch work lock with stale reaping, fork safety & telemetry."""

    def __init__(
        self,
        lock_file: Path = DEFAULT_LOCK_FILE,
        ttl_sec: float = 240.0,
        *,
        run_id: str | None = None,
    ) -> None:
        if isinstance(ttl_sec, bool) or not isinstance(ttl_sec, (int, float)):
            raise ValueError("ttl_sec must be int or float (not bool)")
        try:
            t = float(ttl_sec)
        except OverflowError as exc:
            raise ValueError("ttl_sec must be finite and > 0") from exc
        if not math.isfinite(t) or t <= 0.0:
            raise ValueError("ttl_sec must be finite and > 0")
        self.lock_file = Path(lock_file)
        self.ttl_sec = t
        self._default_run_id = run_id
        self._lock = threading.RLock()
        self._acquired = False
        self._owner_token = ""
        self._owner_pid = 0
        self._owner_tid: int = 0
        self._reentry_depth: int = 0
        self._owner_run_id = ""
        self._owner_create_time: float | None = None
        self._first_acquired_at: float = 0.0
        self._lease_epoch: int = 0
        # Telemetry counters
        self._acquire_attempts = 0
        self._acquire_successes = 0
        self._reaps_performed = 0
        self._renewals_ok = 0
        self._renewals_lost = 0
        self._releases_ok = 0
        self._releases_stolen = 0
        self._mutex_wait_ms_total = 0.0
        self._mutex_wait_ms_max = 0.0

    def __enter__(self) -> "WorkLock":
        rid = self._default_run_id or f"lock-{os.getpid()}"
        self.acquire(rid)
        return self

    def try_acquire(self, run_id: str, *, create_time: float | None = None) -> bool:
        try:
            return self.acquire(run_id, create_time=create_time)
        except RuntimeError:
            return False

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.release()

    def _record_mutex_wait(self, wait_ms: float) -> None:
        self._mutex_wait_ms_total += wait_ms
        if wait_ms > self._mutex_wait_ms_max:
            self._mutex_wait_ms_max = wait_ms

    def _build_payload(self, now: float, ttl_val: float, epoch: int) -> str:
        payload = {
            "schema": SCHEMA_LOCK_V3,
            "pid": self._owner_pid,
            "process_create_time": self._owner_create_time,
            "first_acquired_at": self._first_acquired_at,
            "started_at": now,
            "last_heartbeat_at": now,
            "ttl_sec": ttl_val,
            "lease_epoch": epoch,
            "run_id": self._owner_run_id,
            "owner_token": self._owner_token,
        }
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"

    def acquire(self, run_id: str, *, create_time: float | None = None) -> bool:
        with self._lock:
            self._acquire_attempts += 1
            cur_pid = os.getpid()
            cur_tid = threading.get_ident()
            if self._acquired and self._owner_pid == cur_pid:
                if self._owner_tid != cur_tid:
                    raise RuntimeError(f"WorkLock already held by another thread in this process: {self.lock_file}")
                t_re = time.monotonic()
                with _worklock_os_mutex(self.lock_file):
                    self._record_mutex_wait((time.monotonic() - t_re) * 1000.0)
                    if self._is_owned_by_self():
                        self._reentry_depth = max(1, self._reentry_depth) + 1
                        self._acquire_successes += 1
                        return True
                    # Disk lock was lost/stolen/expired: clear stale local flags and re-acquire cleanly
                    self._acquired = False
                    self._owner_token = ""
                    self._owner_pid = 0
                    self._owner_tid = 0
                    self._reentry_depth = 0

            self.lock_file.parent.mkdir(parents=True, exist_ok=True)
            safe_run_id = _sanitize_policy_str(
                run_id,
                max_len=120,
                context="kahn_swarm.worklock.run_id",
            )
            self._acquired = False
            self._reentry_depth = 0
            self._owner_tid = 0
            token = secrets.token_hex(16)
            pid = cur_pid
            ct = _get_process_create_time(pid) if create_time is None else create_time
            self._owner_token = token
            self._owner_pid = pid
            self._owner_run_id = safe_run_id
            self._owner_create_time = ct
            self._lease_epoch = 0

            open_excl_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
            t0 = time.monotonic()
            with _worklock_os_mutex(self.lock_file):
                self._record_mutex_wait((time.monotonic() - t0) * 1000.0)
                for _attempt in range(2):
                    now = time.time()
                    self._first_acquired_at = now
                    payload_bytes = self._build_payload(now, self.ttl_sec, 0).encode("utf-8")
                    tmp = (
                        self.lock_file.parent
                        / f".{self.lock_file.name}.{pid}.{cur_tid}.{secrets.token_hex(4)}.tmp"
                    )
                    try:
                        fd = os.open(str(tmp), open_excl_flags, 0o600)
                        try:
                            _write_all(fd, payload_bytes)
                            try:
                                os.fsync(fd)
                            except OSError:
                                pass
                        finally:
                            os.close(fd)

                        try:
                            os.link(str(tmp), str(self.lock_file))
                            _fsync_parent_dir(self.lock_file)
                            self._acquired = True
                            self._owner_tid = cur_tid
                            self._reentry_depth = 1
                            self._acquire_successes += 1
                            return True
                        except FileExistsError:
                            pass
                        except OSError:
                            # Fallback on filesystems without hardlink support
                            created_excl = False
                            try:
                                fd2 = os.open(
                                    str(self.lock_file),
                                    open_excl_flags,
                                    0o600,
                                )
                                created_excl = True
                                try:
                                    _write_all(fd2, payload_bytes)
                                    try:
                                        os.fsync(fd2)
                                    except OSError:
                                        pass
                                finally:
                                    os.close(fd2)
                                _fsync_parent_dir(self.lock_file)
                                self._acquired = True
                                self._owner_tid = cur_tid
                                self._reentry_depth = 1
                                self._acquire_successes += 1
                                return True
                            except FileExistsError:
                                pass
                            except Exception:
                                if created_excl:
                                    try:
                                        self.lock_file.unlink(missing_ok=True)
                                    except OSError:
                                        pass
                                raise
                    finally:
                        if tmp.exists():
                            try:
                                tmp.unlink(missing_ok=True)
                            except OSError:
                                pass

                    if not self._try_reap_stale():
                        self._acquired = False
                        self._owner_token = ""
                        self._owner_pid = 0
                        self._owner_tid = 0
                        self._reentry_depth = 0
                        raise RuntimeError(f"WorkLock already held by live process: {self.lock_file}")

            self._acquired = False
            self._owner_token = ""
            self._owner_pid = 0
            self._owner_tid = 0
            self._reentry_depth = 0
            raise RuntimeError(f"WorkLock already held by live process: {self.lock_file}")

    def renew(self, *, extend_ttl_sec: float | None = None) -> RenewalResult:
        """Zero-race lease renewal with fork-safety, owner_token & epoch fencing."""
        with self._lock:
            if not self._acquired or not self._owner_token:
                self._renewals_lost += 1
                return RenewalResult(
                    ok=False,
                    health=LeaseHealth.UNLOCKED,
                    lease_epoch=self._lease_epoch,
                    ttl_sec=self.ttl_sec,
                    remaining_s=0.0,
                    reason="not_acquired",
                )
            if self._owner_pid != os.getpid():
                # Forked child must never touch parent's lock on disk
                self._acquired = False
                self._owner_token = ""
                self._owner_pid = 0
                self._owner_tid = 0
                self._reentry_depth = 0
                self._renewals_lost += 1
                return RenewalResult(
                    ok=False,
                    health=LeaseHealth.STOLEN,
                    lease_epoch=self._lease_epoch,
                    ttl_sec=self.ttl_sec,
                    remaining_s=0.0,
                    reason="fork_pid_mismatch",
                )

            new_ttl = self.ttl_sec
            if extend_ttl_sec is not None:
                if isinstance(extend_ttl_sec, bool) or not isinstance(extend_ttl_sec, (int, float)):
                    raise ValueError("extend_ttl_sec must be int or float (not bool)")
                try:
                    et = float(extend_ttl_sec)
                except OverflowError as exc:
                    raise ValueError("extend_ttl_sec must be finite and > 0") from exc
                if not math.isfinite(et) or et <= 0.0:
                    raise ValueError("extend_ttl_sec must be finite and > 0")
                new_ttl = et

            t0 = time.monotonic()
            try:
                with _worklock_os_mutex(self.lock_file):
                    self._record_mutex_wait((time.monotonic() - t0) * 1000.0)
                    if not self._is_owned_by_self():
                        self._acquired = False
                        self._owner_token = ""
                        self._owner_pid = 0
                        self._owner_tid = 0
                        self._reentry_depth = 0
                        self._renewals_lost += 1
                        snap = inspect_work_lock(self.lock_file)
                        return RenewalResult(
                            ok=False,
                            health=LeaseHealth.STOLEN if snap.exists else LeaseHealth.UNLOCKED,
                            lease_epoch=self._lease_epoch,
                            ttl_sec=self.ttl_sec,
                            remaining_s=0.0,
                            reason="lost_ownership",
                        )
                    next_epoch = self._lease_epoch + 1
                    now = time.time()
                    text = self._build_payload(now, new_ttl, next_epoch)
                    atomic_write_text(self.lock_file, text)
                    self.ttl_sec = new_ttl
                    self._lease_epoch = next_epoch
                    self._renewals_ok += 1
                    return RenewalResult(
                        ok=True,
                        health=LeaseHealth.HEALTHY,
                        lease_epoch=next_epoch,
                        ttl_sec=new_ttl,
                        remaining_s=new_ttl,
                        reason="ok",
                    )
            except Exception as exc:
                self._renewals_lost += 1
                return RenewalResult(
                    ok=False,
                    health=LeaseHealth.CORRUPT,
                    lease_epoch=self._lease_epoch,
                    ttl_sec=self.ttl_sec,
                    remaining_s=0.0,
                    reason=f"io_error:{type(exc).__name__}",
                )

    def heartbeat(self, *, extend_ttl_sec: float | None = None) -> bool:
        """Backward-compatible boolean wrapper over renew()."""
        return self.renew(extend_ttl_sec=extend_ttl_sec).ok

    def inspect(self) -> WorkLockSnapshot:
        with self._lock:
            tok = self._owner_token if (self._acquired and self._owner_pid == os.getpid()) else None
        return inspect_work_lock(self.lock_file, expected_owner_token=tok)

    def telemetry(self) -> WorkLockTelemetry:
        with self._lock:
            return WorkLockTelemetry(
                acquire_attempts=self._acquire_attempts,
                acquire_successes=self._acquire_successes,
                reaps_performed=self._reaps_performed,
                renewals_ok=self._renewals_ok,
                renewals_lost=self._renewals_lost,
                releases_ok=self._releases_ok,
                releases_stolen=self._releases_stolen,
                mutex_wait_ms_total=round(self._mutex_wait_ms_total, 3),
                mutex_wait_ms_max=round(self._mutex_wait_ms_max, 3),
            )

    def _is_owned_by_self(self) -> bool:
        if not self._owner_token:
            return False
        if self._owner_pid != os.getpid():
            self._acquired = False
            self._owner_token = ""
            return False
        try:
            raw = strict_json_loads(self.lock_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return False
        if not isinstance(raw, dict):
            return False
        tok = str(raw.get("owner_token") or "")
        if not hmac.compare_digest(tok.encode("utf-8"), self._owner_token.encode("utf-8")):
            return False
        pid_val = _safe_pid(raw.get("pid"))
        if pid_val != os.getpid():
            return False
        raw_epoch = raw.get("lease_epoch")
        if not isinstance(raw_epoch, int) or isinstance(raw_epoch, bool):
            return False
        if raw_epoch != self._lease_epoch:
            return False
        return True

    def _try_reap_stale(self) -> bool:
        snap = inspect_work_lock(self.lock_file)
        if not snap.exists:
            return True
        if not snap.reapable:
            return False
        reaping_tmp = (
            self.lock_file.parent
            / f".{self.lock_file.name}.reap.{os.getpid()}.{secrets.token_hex(4)}"
        )
        for attempt in range(8):
            try:
                os.replace(str(self.lock_file), str(reaping_tmp))
                try:
                    reaping_tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                _fsync_parent_dir(self.lock_file)
                self._reaps_performed += 1
                return True
            except FileNotFoundError:
                return True
            except PermissionError:
                time.sleep(0.015 * (attempt + 1))
            except OSError as exc:
                if getattr(exc, "winerror", None) in (5, 32):
                    time.sleep(0.015 * (attempt + 1))
                else:
                    return False
        return False

    def release(self) -> None:
        with self._lock:
            if not self._acquired:
                return
            if self._owner_pid != os.getpid():
                # Forked child: clear local flags without touching parent's on-disk lock
                self._acquired = False
                self._owner_token = ""
                self._owner_pid = 0
                self._owner_tid = 0
                self._reentry_depth = 0
                return
            if self._reentry_depth > 1:
                self._reentry_depth -= 1
                return
            t0 = time.monotonic()
            with _worklock_os_mutex(self.lock_file):
                self._record_mutex_wait((time.monotonic() - t0) * 1000.0)
                if not self._is_owned_by_self():
                    self._releases_stolen += 1
                    self._acquired = False
                    self._owner_token = ""
                    self._owner_pid = 0
                    self._owner_tid = 0
                    self._reentry_depth = 0
                    return
                released = False
                last_err: OSError | None = None
                for attempt in range(10):
                    try:
                        self.lock_file.unlink(missing_ok=True)
                        _fsync_parent_dir(self.lock_file)
                        released = True
                        break
                    except FileNotFoundError:
                        released = True
                        break
                    except PermissionError as exc:
                        last_err = exc
                        time.sleep(0.015 * (attempt + 1))
                    except OSError as exc:
                        last_err = exc
                        if getattr(exc, "winerror", None) in (5, 32):
                            time.sleep(0.015 * (attempt + 1))
                        else:
                            break
                if not released:
                    # Fallback rename-away (mirrors _try_reap_stale on Windows sharing locks)
                    rel_tmp = (
                        self.lock_file.parent
                        / f".{self.lock_file.name}.rel.{os.getpid()}.{secrets.token_hex(4)}"
                    )
                    try:
                        os.replace(str(self.lock_file), str(rel_tmp))
                        try:
                            rel_tmp.unlink(missing_ok=True)
                        except OSError:
                            pass
                        _fsync_parent_dir(self.lock_file)
                        released = True
                    except FileNotFoundError:
                        released = True
                    except OSError as exc:
                        last_err = exc
                self._acquired = False
                self._owner_token = ""
                self._owner_pid = 0
                self._owner_tid = 0
                self._reentry_depth = 0
                if released:
                    self._releases_ok += 1
                else:
                    raise (last_err or OSError(f"Failed to release WorkLock: {self.lock_file}"))