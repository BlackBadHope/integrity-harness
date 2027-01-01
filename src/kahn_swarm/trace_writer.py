"""Tamper-evident hash-chained JSONL tick trace writer v3.0.0 with 3-stage fail-closed redaction.

100% stdlib, Windows + POSIX safe, LEAKS=0, 100% backward-compatible with v2.3.0 callers.
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import stat
import sys
import threading
from typing import Any, Callable
import weakref

BRIDGE_DIR = Path(__file__).resolve().parent.parent
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

from kahn_swarm.contracts import (
    assert_safe_portable_filename,
    canonical_json_bytes,
    strict_json_loads,
)
from kahn_swarm.toggle import _worklock_os_mutex

GENESIS_SHA256: str = "0" * 64
TRACE_SCHEMA_V3: str = "kahn_trace/v3"

TRACE_ALLOWLIST = frozenset({
    "tick_id",
    "wave_id",
    "wave_index",
    "node_id",
    "generation",
    "status",
    "latency_ms",
    "error_code",
    "fault_class",
    "attempt",
    "skipped",
    "dag_deps_count",
    "payload_sha256",
    "payload_len",
    "traffic_class",
    "redacted_fields",
})

_WRITER_OWNED_FIELDS = frozenset({
    "redacted_fields",
    "seq",
    "prev_sha256",
    "entry_sha256",
    "schema",
})

_SAFE_KEEP_STR_KEYS = frozenset({"status", "traffic_class", "payload_sha256", "fault_class"})
_CACHED_ASSERT_NO_SECRETS: Callable[..., None] | None = None
_POLICY_LOCK = threading.Lock()
_HEX64 = frozenset("0123456789abcdef")


class _WeakLock:
    """Thin weak-referenceable wrapper around threading.Lock for leak-free WeakValueDictionary."""

    __slots__ = ("lock", "__weakref__")

    def __init__(self) -> None:
        self.lock = threading.Lock()


_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: weakref.WeakValueDictionary[str, _WeakLock] = weakref.WeakValueDictionary()


def _get_path_lock(path: Path) -> _WeakLock:
    key = os.path.normcase(str(Path(path).resolve()))
    with _PATH_LOCKS_GUARD:
        wl = _PATH_LOCKS.get(key)
        if wl is None:
            wl = _WeakLock()
            _PATH_LOCKS[key] = wl
        return wl


def _get_assert_no_secrets() -> Callable[..., None]:
    global _CACHED_ASSERT_NO_SECRETS
    if _CACHED_ASSERT_NO_SECRETS is not None:
        return _CACHED_ASSERT_NO_SECRETS
    with _POLICY_LOCK:
        if _CACHED_ASSERT_NO_SECRETS is None:
            from kahn_swarm.policy import assert_no_secrets

            _CACHED_ASSERT_NO_SECRETS = assert_no_secrets
        return _CACHED_ASSERT_NO_SECRETS


def _policy_check(line: str) -> bool:
    try:
        _get_assert_no_secrets()(line, context="kahn_swarm.trace_writer")
        return True
    except Exception:
        return False


def _json_safe(val: Any) -> Any:
    if isinstance(val, bool) or val is None or isinstance(val, int):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, str):
        return val
    return str(val)


_MAX_REDACT_DEPTH = 8


def _is_valid_utf8_str(s: str) -> bool:
    try:
        s.encode("utf-8", errors="strict")
        return True
    except UnicodeEncodeError:
        return False


def _reject_symlink_or_reparse(path: Path) -> None:
    try:
        lst = os.lstat(str(path))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(lst.st_mode):
        raise OSError(errno.ELOOP, f"Trace path must not be a symlink: {path}")
    if sys.platform == "win32":
        attrs = getattr(lst, "st_file_attributes", 0)
        reparse_tag = getattr(lst, "st_reparse_tag", 0)
        if (attrs & 0x0400) or reparse_tag:
            raise OSError(errno.ELOOP, f"Trace path must not be a reparse point/junction: {path}")
    if not stat.S_ISREG(lst.st_mode):
        raise OSError(errno.EINVAL, f"Trace path is not a regular file: {path}")


def _open_regular_file(path: Path, flags: int, mode: int = 0o600) -> int:
    _reject_symlink_or_reparse(path)
    open_flags = flags | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), open_flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Trace target is not a regular file: {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


def _validate_trace_path_components(p: Path) -> None:
    anchor = p.anchor
    drive = p.drive
    for part in p.parts:
        if not part or part in ("/", "\\", ".", "..", anchor, drive):
            continue
        assert_safe_portable_filename(part, field="trace_path")


def _redact_recursive(
    val: Any,
    key: str = "",
    *,
    allow_safe_keep: bool = True,
    depth: int = 0,
    seen: set[int] | None = None,
) -> tuple[Any, int]:
    if depth > _MAX_REDACT_DEPTH:
        return "<REDACTED_BY_POLICY>", 1
    if isinstance(val, str):
        if not _is_valid_utf8_str(val):
            return "<REDACTED_BY_POLICY>", 1
        if allow_safe_keep and key in _SAFE_KEEP_STR_KEYS:
            if _policy_check(val):
                return val[:128], 0
            return "<REDACTED_BY_POLICY>", 1
        if len(val) > 128 or not _policy_check(val):
            return "<REDACTED_BY_POLICY>", 1
        return val, 0
    if isinstance(val, dict):
        active = seen if seen is not None else set()
        oid = id(val)
        if oid in active:
            return "<REDACTED_BY_POLICY>", 1
        active.add(oid)
        try:
            out_d: dict[str, Any] = {}
            red = 0
            for k, v in val.items():
                ks = str(k)
                key_redacted = False
                if len(ks) > 64 or not _is_valid_utf8_str(ks) or not _policy_check(ks):
                    ks = "<REDACTED_KEY_BY_POLICY>"
                    red += 1
                    key_redacted = True
                if ks in out_d:
                    idx = 1
                    base_ks = "<REDACTED_KEY_BY_POLICY>" if key_redacted else ks
                    while f"{base_ks}_{idx}" in out_d:
                        idx += 1
                    ks = f"{base_ks}_{idx}"
                rv, rc = _redact_recursive(
                    v, ks, allow_safe_keep=allow_safe_keep, depth=depth + 1, seen=active
                )
                out_d[ks] = rv
                red += rc
            return out_d, red
        finally:
            active.discard(oid)
    if isinstance(val, (list, tuple, set, frozenset)):
        active = seen if seen is not None else set()
        oid = id(val)
        if oid in active:
            return "<REDACTED_BY_POLICY>", 1
        active.add(oid)
        try:
            items = list(val)[:32]
            out_l: list[Any] = []
            red = 0
            for item in items:
                rv, rc = _redact_recursive(
                    item, key, allow_safe_keep=allow_safe_keep, depth=depth + 1, seen=active
                )
                out_l.append(rv)
                red += rc
            return out_l, red
        finally:
            active.discard(oid)
    safe_prim = _json_safe(val)
    if isinstance(safe_prim, str):
        if len(safe_prim) > 128 or not _is_valid_utf8_str(safe_prim) or not _policy_check(safe_prim):
            return "<REDACTED_BY_POLICY>", 1
    if not _policy_check(
        json.dumps({key or "v": safe_prim}, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    ):
        return "<REDACTED_BY_POLICY>", 1
    return safe_prim, 0


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in _HEX64 for c in val)


@dataclass(frozen=True)
class TraceChainVerification:
    """Result of verifying a TraceWriter v3 hash-chained (or legacy v2) JSONL file."""

    ok: bool
    schema: str
    count: int
    head_sha256: str
    last_seq: int
    errors: tuple[str, ...]


def verify_trace_chain(
    trace_path: Path,
    *,
    allow_v2_legacy: bool = False,
    check_policy: bool = True,
) -> TraceChainVerification:
    """Verify hash-chain integrity, monotonic seq, and LEAKS=0 policy of a trace JSONL file."""
    p = Path(trace_path)
    try:
        _validate_trace_path_components(p)
    except ValueError as exc:
        return TraceChainVerification(
            ok=False,
            schema="error",
            count=0,
            head_sha256=GENESIS_SHA256,
            last_seq=-1,
            errors=(f"unsafe_path:{exc}",),
        )

    errors: list[str] = []
    try:
        fd = _open_regular_file(p, os.O_RDONLY)
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read()
    except FileNotFoundError:
        return TraceChainVerification(
            ok=True,
            schema="empty",
            count=0,
            head_sha256=GENESIS_SHA256,
            last_seq=-1,
            errors=(),
        )
    except OSError as exc:
        return TraceChainVerification(
            ok=False,
            schema="error",
            count=0,
            head_sha256=GENESIS_SHA256,
            last_seq=-1,
            errors=(f"io_error:{exc}",),
        )

    if not raw_bytes.strip():
        return TraceChainVerification(
            ok=True,
            schema="empty",
            count=0,
            head_sha256=GENESIS_SHA256,
            last_seq=-1,
            errors=(),
        )

    lines = raw_bytes.splitlines()
    saw_v3 = False
    saw_v2 = False
    expected_prev = GENESIS_SHA256
    expected_seq = 0
    last_seq = -1
    count = 0

    for lineno, raw_line in enumerate(lines, 1):
        if not raw_line.strip():
            continue
        try:
            text = raw_line.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            errors.append(f"L{lineno}:utf8_error:{exc}")
            continue
        if check_policy and not _policy_check(text):
            errors.append(f"L{lineno}:policy_violation")
        try:
            rec = strict_json_loads(text)
        except Exception as exc:
            errors.append(f"L{lineno}:json_error:{exc}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"L{lineno}:not_object")
            continue

        count += 1
        is_v3 = rec.get("schema") == TRACE_SCHEMA_V3 or "entry_sha256" in rec or "prev_sha256" in rec
        if is_v3:
            saw_v3 = True
            if rec.get("schema") != TRACE_SCHEMA_V3:
                errors.append(f"L{lineno}:bad_schema")
            seq_val = rec.get("seq")
            if isinstance(seq_val, bool) or not isinstance(seq_val, int) or seq_val != expected_seq:
                errors.append(f"L{lineno}:seq_mismatch(got={seq_val},expected={expected_seq})")
            else:
                last_seq = seq_val
            expected_seq += 1

            prev_val = rec.get("prev_sha256")
            entry_val = rec.get("entry_sha256")
            if not _is_hex64(prev_val) or not hmac.compare_digest(
                str(prev_val).encode("utf-8"), expected_prev.encode("utf-8")
            ):
                errors.append(f"L{lineno}:prev_sha256_mismatch")
            if not _is_hex64(entry_val):
                errors.append(f"L{lineno}:bad_entry_sha256")
            else:
                body = {k: v for k, v in rec.items() if k != "entry_sha256"}
                try:
                    calc = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
                    if not hmac.compare_digest(str(entry_val).encode("utf-8"), calc.encode("utf-8")):
                        errors.append(f"L{lineno}:entry_sha256_mismatch")
                except Exception as exc:
                    errors.append(f"L{lineno}:canonical_error:{exc}")
                expected_prev = str(entry_val)
        else:
            saw_v2 = True
            if not allow_v2_legacy:
                errors.append(f"L{lineno}:legacy_v2_disallowed")

    if saw_v3 and saw_v2:
        errors.append("mixed_v2_and_v3_records")
        schema = "mixed"
    elif saw_v3:
        schema = TRACE_SCHEMA_V3
    elif saw_v2:
        schema = "kahn_trace/v2_legacy"
    else:
        schema = "empty"

    return TraceChainVerification(
        ok=(len(errors) == 0),
        schema=schema,
        count=count,
        head_sha256=expected_prev,
        last_seq=last_seq,
        errors=tuple(errors),
    )


class TraceWriter:
    """Thread-safe & cross-process tamper-evident JSONL trace writer (v3.0.0)."""

    def __init__(
        self,
        trace_path: Path,
        *,
        hash_chain: bool = True,
        fsync: bool = False,
    ) -> None:
        p = Path(trace_path)
        _validate_trace_path_components(p)
        _reject_symlink_or_reparse(p)
        resolved = p.resolve()
        _validate_trace_path_components(resolved)
        self.trace_path = resolved
        self.hash_chain = bool(hash_chain)
        self.fsync = bool(fsync)
        self._lock_holder = _get_path_lock(self.trace_path)
        self._lock = self._lock_holder.lock
        self.redacted_total = 0

    def _hydrate_tail_locked(self) -> tuple[int, str]:
        """Read last non-empty line under locks; fail closed on OSError/corrupt/torn/v2 tail."""
        try:
            fd = _open_regular_file(self.trace_path, os.O_RDONLY)
        except FileNotFoundError:
            return 0, GENESIS_SHA256
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read()
        if not raw:
            return 0, GENESIS_SHA256
        if not raw.endswith(b"\n"):
            raise ValueError(f"Trace file tail missing trailing newline: {self.trace_path}")
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        if not lines:
            return 0, GENESIS_SHA256
        try:
            last = strict_json_loads(lines[-1].decode("utf-8", errors="strict"))
        except Exception as exc:
            raise ValueError(f"Corrupt trace file tail JSON: {exc}") from exc
        if not isinstance(last, dict) or last.get("schema") != TRACE_SCHEMA_V3:
            raise ValueError("Cannot append hash-chained v3 record to non-v3 trace tail")
        seq = last.get("seq")
        entry_sha = last.get("entry_sha256")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0 or not _is_hex64(entry_sha):
            raise ValueError("Corrupt v3 trace tail sequence or entry_sha256")
        return seq + 1, str(entry_sha)

    def _sanitize_body(self, record: dict[str, Any]) -> tuple[dict[str, Any], int]:
        # Strip writer-owned fields from caller input to prevent telemetry/chain spoofing
        filtered = {
            k: v
            for k, v in record.items()
            if k in TRACE_ALLOWLIST and k not in _WRITER_OWNED_FIELDS
        }

        # Stage 1: standard allowlist redaction
        clean1: dict[str, Any] = {}
        red1 = 0
        for k, v in filtered.items():
            rv, rc = _redact_recursive(v, k, allow_safe_keep=True)
            clean1[k] = rv
            red1 += rc
        if red1 > 0:
            clean1["redacted_fields"] = red1
        line1 = json.dumps(clean1, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if _policy_check(line1):
            return clean1, red1

        # Stage 2: aggressively redact _SAFE_KEEP_STR_KEYS too (defeats split-secret bypasses)
        clean2: dict[str, Any] = {}
        red2 = 0
        for k, v in filtered.items():
            rv, rc = _redact_recursive(v, k, allow_safe_keep=False)
            if isinstance(rv, str) and rv != "<REDACTED_BY_POLICY>":
                rv = "<REDACTED_BY_POLICY>"
                rc = max(1, rc)
            clean2[k] = rv
            red2 += rc
        red2 = max(1, red2)
        clean2["redacted_fields"] = red2
        line2 = json.dumps(clean2, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if _policy_check(line2):
            return clean2, red2

        # Stage 3: minimal policy-verified tombstone fallback (never crashes with SecretViolation)
        tombstone: dict[str, Any] = {
            "status": "redacted_tombstone",
            "redacted_fields": max(1, len(filtered)),
        }
        return tombstone, max(1, len(filtered))

    def write_record(self, record: dict[str, Any]) -> dict[str, Any]:
        clean, redacted = self._sanitize_body(record)
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)

        with self._lock:
            with _worklock_os_mutex(self.trace_path):
                _reject_symlink_or_reparse(self.trace_path)
                next_seq = 0
                prev_sha = GENESIS_SHA256
                if self.hash_chain:
                    next_seq, prev_sha = self._hydrate_tail_locked()
                else:
                    # Always fail-closed: enforce trailing newline, JSON-object integrity & no-v3-downgrade on every v2 append
                    try:
                        fd_chk = _open_regular_file(self.trace_path, os.O_RDONLY)
                        with os.fdopen(fd_chk, "rb") as fh_chk:
                            raw_chk = fh_chk.read()
                        if raw_chk and not raw_chk.endswith(b"\n"):
                            raise ValueError(f"Trace file tail missing trailing newline: {self.trace_path}")
                        for ln_chk in raw_chk.splitlines():
                            if not ln_chk.strip():
                                continue
                            try:
                                obj_chk = strict_json_loads(ln_chk.decode("utf-8", errors="strict"))
                            except Exception as exc_chk:
                                raise ValueError(f"Corrupt existing trace JSON before v2 append: {exc_chk}") from exc_chk
                            if not isinstance(obj_chk, dict):
                                raise ValueError("Existing trace record must be a JSON object")
                            if obj_chk.get("schema") == TRACE_SCHEMA_V3:
                                raise ValueError("Cannot append unchained v2 record to existing v3 hash-chained trace")
                    except FileNotFoundError:
                        pass

                def _assemble(body: dict[str, Any]) -> tuple[dict[str, Any], str]:
                    rec_out = dict(body)
                    if self.hash_chain:
                        rec_out["schema"] = TRACE_SCHEMA_V3
                        rec_out["seq"] = next_seq
                        rec_out["prev_sha256"] = prev_sha
                        rec_out["entry_sha256"] = hashlib.sha256(canonical_json_bytes(rec_out)).hexdigest()
                    ser = json.dumps(
                        rec_out, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
                    )
                    return rec_out, ser

                out_rec, line = _assemble(clean)
                try:
                    _get_assert_no_secrets()(line, context="kahn_swarm.trace_writer")
                except Exception:
                    # Stage-3 tombstone fallback if envelope + compact serialization tripped policy
                    redacted = max(1, redacted)
                    tomb: dict[str, Any] = {
                        "status": "redacted_tombstone",
                        "redacted_fields": redacted,
                    }
                    out_rec, line = _assemble(tomb)
                    _get_assert_no_secrets()(line, context="kahn_swarm.trace_writer")

                raw_line = (line + "\n").encode("utf-8", errors="strict")
                fd_app = _open_regular_file(
                    self.trace_path,
                    os.O_WRONLY | os.O_APPEND | os.O_CREAT,
                    0o600,
                )
                with os.fdopen(fd_app, "ab") as fh:
                    fh.write(raw_line)
                    fh.flush()
                    if self.fsync:
                        os.fsync(fh.fileno())
                self.redacted_total += redacted
                return out_rec

    def verify_chain(
        self,
        *,
        allow_v2_legacy: bool | None = None,
        check_policy: bool = True,
    ) -> TraceChainVerification:
        eff_legacy = (not self.hash_chain) if allow_v2_legacy is None else bool(allow_v2_legacy)
        with self._lock:
            with _worklock_os_mutex(self.trace_path):
                return verify_trace_chain(
                    self.trace_path,
                    allow_v2_legacy=eff_legacy,
                    check_policy=check_policy,
                )
