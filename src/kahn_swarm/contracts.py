"""Canonical immutable contracts, fault taxonomy, and priority snapshots for Kahn Swarm v3.0.0."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import json
import math
from types import MappingProxyType
from typing import Any

MAX_SNAPSHOT_BYTES = 10_000
MAX_BUNDLE_BUDGET_BYTES = 2 * 1024 * 1024

_WIN_FORBIDDEN_CHARS: frozenset[str] = frozenset('<>:"|?*')

WIN_RESERVED_STEMS: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(0, 10)}
    | {f"LPT{i}" for i in range(0, 10)}
    | {f"COM{s}" for s in ("¹", "²", "³")}
    | {f"LPT{s}" for s in ("¹", "²", "³")}
)


def strict_json_loads(raw_text: str) -> Any:
    """Parse JSON strictly: rejects NaN/Infinity constants, overflowing floats, and duplicate object keys."""

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"Non-standard JSON constant not allowed: {token}")

    def _strict_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ValueError(f"Non-finite JSON float not allowed: {token}")
        return val

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            out[k] = v
        return out

    return json.loads(
        raw_text,
        parse_constant=_reject_constant,
        parse_float=_strict_float,
        object_pairs_hook=_no_dup_pairs,
    )


def assert_safe_portable_filename(name: str, *, field: str = "filename") -> str:
    """Validate that a single path component is safe on both Windows and POSIX."""
    s = str(name or "")
    if not s or s in (".", "..") or "/" in s or "\\" in s or "\x00" in s:
        raise ValueError(f"Unsafe {field}: {s!r}")
    if any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise ValueError(f"Control characters forbidden in {field}: {s!r}")
    if any(c in _WIN_FORBIDDEN_CHARS for c in s):
        raise ValueError(f"Windows-forbidden character in {field}: {s!r}")
    if s.endswith(".") or s.endswith(" "):
        raise ValueError(f"Trailing dot/space forbidden in {field}: {s!r}")
    stem = s.split(".", 1)[0].rstrip(" ").upper()
    if stem in WIN_RESERVED_STEMS or s.rstrip(" ").upper() in WIN_RESERVED_STEMS:
        raise ValueError(f"Windows reserved device name forbidden in {field}: {s!r}")
    return s


class TrafficClass(str, Enum):
    PROD = "PROD"
    SHADOW = "SHADOW"

    def __str__(self) -> str:
        return self.value


class FaultClass(str, Enum):
    """Canonical error taxonomy separating pacer backpressure from queue timeouts, retryable and fatal faults."""

    NONE = "NONE"
    PACER_BACKPRESSURE = "PACER_BACKPRESSURE"
    PACER_QUEUE_TIMEOUT = "PACER_QUEUE_TIMEOUT"
    TRANSIENT = "TRANSIENT"
    AUTH_CONFIG = "AUTH_CONFIG"
    FATAL = "FATAL"

    def __str__(self) -> str:
        return self.value


class QuorumPolicy(str, Enum):
    """Wave completion quorum policies for QuorumWaveBarrier and Kahn DAG execution."""

    ALL = "ALL"
    MAJORITY = "MAJORITY"
    AT_LEAST = "AT_LEAST"
    FAIL_FAST = "FAIL_FAST"

    def __str__(self) -> str:
        return self.value


class ScheduleMode(str, Enum):
    """DAG execution mode (v2 default WAVES; v3 event-driven STREAMING)."""

    WAVES = "waves"
    STREAMING = "streaming"

    def __str__(self) -> str:
        return self.value


class DepFailurePolicy(str, Enum):
    """Downstream behavior when an upstream DAG dependency fails."""

    SKIP = "skip"
    FAIL_FAST = "fail_fast"
    CONTINUE = "continue"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class UpstreamContext:
    """Read-only upstream results and bounded artifacts passed to downstream DAG workers."""

    node_id: str
    results: MappingProxyType[str, dict[str, Any]]
    artifacts: MappingProxyType[str, Any]
    failed_deps: tuple[str, ...]
    skipped_deps: tuple[str, ...]
    dag_plan_sha256: str


@dataclass(frozen=True)
class NodeTiming:
    """Per-node execution timing telemetry for DAG critical-path computation."""

    node_id: str
    enqueue_mono: float
    start_mono: float
    end_mono: float
    duration_s: float
    attempts: int
    fault_class: FaultClass


class SnapshotP0OverflowError(RuntimeError):
    """Raised fail-closed when P0 core exceeds MAX_SNAPSHOT_BYTES."""


class SnapshotIntegrityError(ValueError):
    """Raised fail-closed when a serialized PrioritySnapshot fails integrity verification."""


class StaleGenerationError(RuntimeError):
    """Raised when a request arrives with generation < current_generation."""


_PACER_QUEUE_TIMEOUT_MARKERS = (
    "account_pacer_timeout",
    "pacer_queue_timeout",
    "pacer queue timeout",
    "kahn_queue_timeout",
    "kahn queue timeout",
    "kahn_lease_timeout",
    "kahn lease timeout",
    "arbiter_queue_wait_timeout",
    "arbiter_claim_timeout",
)
_PACER_MARKERS = (
    "pacer_breaker_open",
    "paused_captcha",
    "pacer_abort",
    "backpressure",
)
_AUTH_MARKERS = (
    "http 401",
    "http 403",
    "401 unauthorized",
    "403 forbidden",
    "invalid x-control-studio-token",
    "missing or invalid x-control-studio-token",
    "auth_required",
)
_TRANSIENT_MARKERS = (
    "http 429",
    "rate limit",
    "http 502",
    "http 503",
    "http 504",
    "targetclosed",
    "timeout",
    "timed out",
    "econnreset",
    "connection reset",
    "temporarily unavailable",
    "broken pipe",
    "service unavailable",
)


def classify_fault(error: str | None) -> FaultClass:
    """Deterministically classify a worker error string into a canonical FaultClass."""
    raw = str(error or "").strip()
    if not raw:
        return FaultClass.NONE
    low = raw.lower()
    for m in _PACER_QUEUE_TIMEOUT_MARKERS:
        if m in low:
            return FaultClass.PACER_QUEUE_TIMEOUT
    for m in _PACER_MARKERS:
        if m in low:
            return FaultClass.PACER_BACKPRESSURE
    for m in _AUTH_MARKERS:
        if m in low:
            return FaultClass.AUTH_CONFIG
    for m in _TRANSIENT_MARKERS:
        if m in low:
            return FaultClass.TRANSIENT
    return FaultClass.FATAL


@dataclass(frozen=True)
class RetryPolicy:
    """Bounded jittered exponential backoff retry policy (opt-in; max_retries=0 preserves legacy)."""

    max_retries: int = 0
    base_delay_s: float = 0.5
    max_delay_s: float = 15.0
    jitter_ratio: float = 0.25
    retryable_classes: tuple[FaultClass, ...] = (FaultClass.TRANSIENT,)

    def __post_init__(self) -> None:
        if self.max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if not math.isfinite(self.base_delay_s) or self.base_delay_s < 0.0:
            raise ValueError("base_delay_s must be finite and >= 0")
        if not math.isfinite(self.max_delay_s) or self.max_delay_s < self.base_delay_s:
            raise ValueError("max_delay_s must be finite and >= base_delay_s")
        if not math.isfinite(self.jitter_ratio) or not (0.0 <= self.jitter_ratio <= 1.0):
            raise ValueError("jitter_ratio must be in [0.0, 1.0]")

    def should_retry(self, fault_class: FaultClass, attempt: int) -> bool:
        """Return True if a failed attempt (0-based) should be retried."""
        return attempt < self.max_retries and fault_class in self.retryable_classes

    def delay_for_attempt(self, attempt: int, *, rng_val: float = 0.5) -> float:
        """Compute bounded jittered exponential delay for 0-based retry attempt (overflow-safe)."""
        if self.base_delay_s <= 0.0 or self.max_delay_s <= 0.0:
            return 0.0
        exp = min(max(0, int(attempt)), 62)
        scale = 2.0 ** exp
        if self.base_delay_s >= self.max_delay_s / scale:
            base = self.max_delay_s
        else:
            base = min(self.max_delay_s, self.base_delay_s * scale)
        if self.jitter_ratio <= 0.0 or base <= 0.0:
            return base
        clamped = max(0.0, min(1.0, float(rng_val)))
        span = base * self.jitter_ratio
        return max(0.0, min(self.max_delay_s, base - span + 2.0 * span * clamped))


@dataclass(frozen=True)
class SessionContract:
    session_id: str
    generation: int
    ttl_s: float
    capacity_authority: int
    traffic_class: TrafficClass = TrafficClass.PROD
    allow_mutations: bool = False
    is_compacting: bool = False

    def __post_init__(self) -> None:
        if not str(self.session_id or "").strip():
            raise ValueError("session_id must be non-empty")
        if int(self.generation) < 0:
            raise ValueError("generation must be >= 0")
        if not math.isfinite(float(self.ttl_s)) or float(self.ttl_s) <= 0.0:
            raise ValueError("ttl_s must be finite and > 0")
        if self.capacity_authority < 1:
            raise ValueError("capacity_authority must be >= 1")
        if self.traffic_class == TrafficClass.SHADOW and self.allow_mutations:
            raise ValueError("SHADOW traffic_class forbids allow_mutations=True")


@dataclass(frozen=True)
class TickEnvelope:
    session_id: str
    wave_id: str
    node_id: str
    generation: int
    dispatch_nonce: str
    mono_ts: float
    payload: dict[str, Any]
    traffic_class: TrafficClass = TrafficClass.PROD
    synthetic_fault: bool = False
    is_mutating: bool = False

    def __post_init__(self) -> None:
        if int(self.generation) < 0:
            raise ValueError("generation must be >= 0")
        if not math.isfinite(float(self.mono_ts)):
            raise ValueError("mono_ts must be finite")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def compute_p0_sha256(p0_core: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 over canonical P0 core BEFORE any P2 trimming."""
    clean = {k: v for k, v in p0_core.items() if k != "p0_sha256"}
    return hashlib.sha256(canonical_json_bytes(clean)).hexdigest()


def compute_results_p0_sha256(ordered_results: list[dict[str, Any]]) -> str:
    """Compute deterministic P0 digest over ordered results (id, ok, sha256, chars, fault_class, skipped)."""
    digest_rows = []
    for r in ordered_results:
        err = str(r.get("error") or "")
        raw_fc = r.get("fault_class")
        if isinstance(raw_fc, Enum):
            f_cls = str(raw_fc.value)
        elif raw_fc not in (None, ""):
            f_cls = str(raw_fc)
        else:
            f_cls = classify_fault(err).value
        raw_chars = r.get("chars")
        try:
            if isinstance(raw_chars, bool) or raw_chars is None:
                safe_chars = 0
            else:
                fc = float(raw_chars)
                safe_chars = int(fc) if math.isfinite(fc) else 0
        except Exception:
            safe_chars = 0
        digest_rows.append(
            {
                "id": str(r.get("id") if r.get("id") not in (None, "") else ""),
                "ok": bool(r.get("ok")),
                "skipped": bool(r.get("skipped", False)),
                "sha256": str(r.get("sha256") or ""),
                "chars": safe_chars,
                "fault_class": f_cls,
            }
        )
    return hashlib.sha256(canonical_json_bytes(digest_rows)).hexdigest()


@dataclass(frozen=True)
class PrioritySnapshot:
    """Priority-budget snapshot serializer (<=10k UTF-8 bytes, P0 never truncated)."""

    p0_core: dict[str, Any]
    p1_context: dict[str, Any] = field(default_factory=dict)
    p2_tail: dict[str, Any] = field(default_factory=dict)
    max_bytes: int = MAX_SNAPSHOT_BYTES

    def serialize(self) -> tuple[bytes, str, list[str]]:
        if self.max_bytes < 64:
            raise ValueError("max_bytes must be >= 64")

        base_p0 = copy.deepcopy(dict(self.p0_core))
        base_p1 = copy.deepcopy(dict(self.p1_context))
        base_p2 = copy.deepcopy(dict(self.p2_tail))

        p0_sha = compute_p0_sha256(base_p0)
        base_p0["p0_sha256"] = p0_sha

        p0_only = canonical_json_bytes({"p0": base_p0, "p1": {}, "p2": {}, "truncated_fields": []})
        if len(p0_only) > self.max_bytes:
            raise SnapshotP0OverflowError(
                f"P0 core ({len(p0_only)}B) exceeds max_bytes ({self.max_bytes}B); p0_sha256={p0_sha}"
            )

        p0_p1 = canonical_json_bytes({"p0": base_p0, "p1": base_p1, "p2": {}, "truncated_fields": []})
        if len(p0_p1) > self.max_bytes:
            raise SnapshotP0OverflowError(
                f"P0+P1 ({len(p0_p1)}B) exceeds max_bytes ({self.max_bytes}B); p0_sha256={p0_sha}"
            )

        truncated: list[str] = []
        p2_kept: dict[str, Any] = {}
        for k in sorted(base_p2.keys()):
            cand_p2 = dict(p2_kept)
            cand_p2[k] = base_p2[k]
            cand_env = {
                "p0": base_p0,
                "p1": base_p1,
                "p2": cand_p2,
                "truncated_fields": truncated,
            }
            if len(canonical_json_bytes(cand_env)) <= self.max_bytes:
                p2_kept[k] = base_p2[k]
            else:
                truncated.append(k)

        final_env = {
            "p0": base_p0,
            "p1": base_p1,
            "p2": p2_kept,
            "truncated_fields": sorted(truncated),
        }
        raw = canonical_json_bytes(final_env)
        while len(raw) > self.max_bytes and p2_kept:
            evict_key = max(
                p2_kept.keys(),
                key=lambda key_name: (len(canonical_json_bytes({key_name: p2_kept[key_name]})), key_name),
            )
            del p2_kept[evict_key]
            truncated.append(evict_key)
            final_env["truncated_fields"] = sorted(truncated)
            raw = canonical_json_bytes(final_env)

        if len(raw) > self.max_bytes and not p2_kept and truncated:
            for cand_marker in (
                [f"<truncated:{len(truncated)}_p2_fields>"],
                ["*"],
            ):
                final_env["truncated_fields"] = cand_marker
                raw = canonical_json_bytes(final_env)
                if len(raw) <= self.max_bytes:
                    break

        if len(raw) > self.max_bytes:
            raise SnapshotP0OverflowError(
                f"Serialized snapshot ({len(raw)}B) exceeds max_bytes ({self.max_bytes}B); p0_sha256={p0_sha}"
            )
        return raw, p0_sha, list(final_env["truncated_fields"])

    @classmethod
    def verify(
        cls,
        raw: bytes,
        *,
        max_bytes: int = MAX_SNAPSHOT_BYTES,
        require_canonical: bool = True,
    ) -> dict[str, Any]:
        """Deserialize and cryptographically verify P0 integrity and canonical schema of a PrioritySnapshot."""
        if not isinstance(raw, (bytes, bytearray)):
            raise SnapshotIntegrityError("Snapshot payload must be bytes")
        if len(raw) > max_bytes:
            raise SnapshotIntegrityError(f"Snapshot size ({len(raw)}B) exceeds max_bytes ({max_bytes}B)")
        try:
            parsed = strict_json_loads(bytes(raw).decode("utf-8"))
        except Exception as exc:
            raise SnapshotIntegrityError(f"Invalid snapshot UTF-8/JSON: {exc}") from exc
        expected_keys = {"p0", "p1", "p2", "truncated_fields"}
        if not isinstance(parsed, dict) or set(parsed.keys()) != expected_keys:
            raise SnapshotIntegrityError("Snapshot must have exact top-level keys {p0, p1, p2, truncated_fields}")
        if not isinstance(parsed["p0"], dict):
            raise SnapshotIntegrityError("Snapshot field 'p0' must be an object")
        if not isinstance(parsed["p1"], dict):
            raise SnapshotIntegrityError("Snapshot field 'p1' must be an object")
        if not isinstance(parsed["p2"], dict):
            raise SnapshotIntegrityError("Snapshot field 'p2' must be an object")
        tf = parsed["truncated_fields"]
        if not isinstance(tf, list) or not all(isinstance(x, str) for x in tf):
            raise SnapshotIntegrityError("Snapshot field 'truncated_fields' must be list[str]")
        p0 = parsed["p0"]
        claimed = p0.get("p0_sha256")
        if not isinstance(claimed, str) or not claimed:
            raise SnapshotIntegrityError("Snapshot p0 missing string 'p0_sha256'")
        try:
            expected = compute_p0_sha256(p0)
            matched = hmac.compare_digest(claimed.encode("utf-8"), expected.encode("utf-8"))
        except Exception as exc:
            raise SnapshotIntegrityError(f"Snapshot P0 verification failed: {exc}") from exc
        if not matched:
            raise SnapshotIntegrityError(
                f"Snapshot p0_sha256 mismatch: claimed={claimed[:16]} expected={expected[:16]}"
            )
        if require_canonical:
            try:
                canon = canonical_json_bytes(parsed)
            except Exception as exc:
                raise SnapshotIntegrityError(f"Snapshot canonicalization failed: {exc}") from exc
            if bytes(raw) != canon:
                raise SnapshotIntegrityError("Snapshot payload is not canonical JSON")
        return parsed
