"""Tamper-evident AuditBundle v3.0.0, DAG critical-path/fault-histogram analytics,
semantic replay diff, and Shadow Air-Gap guards for Kahn Swarm.

100% stdlib, Windows + POSIX safe, LEAKS=0, backward-compatible with v2 bundles & callers.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import random
import secrets
import shutil
import stat
import sys
import threading
from typing import Any, Callable

BRIDGE_DIR = Path(__file__).resolve().parent.parent
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

from kahn_swarm.policy import assert_no_secrets, redact_secrets_for_artifact

from kahn_swarm.contracts import (
    FaultClass,
    MAX_BUNDLE_BUDGET_BYTES,
    TickEnvelope,
    TrafficClass,
    WIN_RESERVED_STEMS,
    canonical_json_bytes,
    classify_fault,
    compute_results_p0_sha256,
    strict_json_loads,
)
from kahn_swarm.trace_writer import verify_trace_chain

SCHEMA_V2: str = "kahn_audit_bundle/v2"
SCHEMA_V3: str = "kahn_audit_bundle/v3"
_HEX64 = frozenset("0123456789abcdef")


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in _HEX64 for c in val)


def _scrub_all_strs(obj: Any, *, key_counter: list[int] | None = None) -> Any:
    """Recursively replace all strings and unsafe dict keys with deterministic placeholders."""
    ctr = key_counter if key_counter is not None else [0]
    if isinstance(obj, str):
        return "<REDACTED_BY_POLICY>"
    if isinstance(obj, bool) or obj is None or isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else 0.0
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            try:
                assert_no_secrets(ks, context="kahn_swarm.audit_bundle.scrub_key")
                safe_k = ks
            except Exception:
                ctr[0] += 1
                safe_k = f"<REDACTED_KEY_{ctr[0]}>"
            base_k = safe_k
            while safe_k in out:
                ctr[0] += 1
                safe_k = f"{base_k}_{ctr[0]}"
            out[safe_k] = _scrub_all_strs(v, key_counter=ctr)
        return out
    if isinstance(obj, (list, tuple)):
        return [_scrub_all_strs(x, key_counter=ctr) for x in obj]
    return "<REDACTED_BY_POLICY>"


def _sanitize_json_obj(obj: Any, *, context: str, strict_policy: bool = False) -> tuple[Any, int]:
    """Recursively sanitize a JSON-compatible structure with LEAKS=0 & collision-safe keys."""
    if isinstance(obj, str):
        try:
            assert_no_secrets(obj, context=context)
            return obj, 0
        except Exception:
            if strict_policy:
                raise
            red, findings = redact_secrets_for_artifact(obj)
            try:
                assert_no_secrets(red, context=context)
                return red, max(1, len(findings))
            except Exception:
                return "<REDACTED_BY_POLICY>", max(1, len(findings))
    if isinstance(obj, bool) or obj is None or isinstance(obj, int):
        return obj, 0
    if isinstance(obj, float):
        return (obj if math.isfinite(obj) else 0.0), 0
    if isinstance(obj, dict):
        out_d: dict[str, Any] = {}
        total_red = 0
        for k, v in obj.items():
            ks = str(k)
            ck_str, ck = _sanitize_json_obj(ks, context=f"{context}.key", strict_policy=strict_policy)
            cv, cr = _sanitize_json_obj(v, context=f"{context}.{ck_str}", strict_policy=strict_policy)
            # Cross-field pair check for BOTH str and primitive non-str values (e.g., {"api_key": 123456...})
            if not isinstance(cv, (dict, list, tuple)):
                pair_json = json.dumps({ck_str: cv}, ensure_ascii=False, allow_nan=False)
                try:
                    assert_no_secrets(pair_json, context=f"{context}.pair")
                except Exception:
                    if strict_policy:
                        raise
                    cv = "<REDACTED_BY_POLICY>"
                    cr = max(1, cr)
            # Always disambiguate ANY key collision (regardless of ck) so values are never silently overwritten
            if ck_str in out_d:
                idx = 1
                while f"{ck_str}_{idx}" in out_d:
                    idx += 1
                ck_str = f"{ck_str}_{idx}"
            out_d[ck_str] = cv
            total_red += ck + cr
        return out_d, total_red
    if isinstance(obj, (list, tuple)):
        out_l: list[Any] = []
        total_red = 0
        for item in obj:
            ci, cr = _sanitize_json_obj(item, context=context, strict_policy=strict_policy)
            out_l.append(ci)
            total_red += cr
        return out_l, total_red
    return _sanitize_json_obj(str(obj), context=context, strict_policy=strict_policy)


def _assert_clean_or_redact(text: str, *, context: str, strict_policy: bool = False) -> tuple[str, int]:
    try:
        assert_no_secrets(text, context=context)
        return text, 0
    except Exception:
        if strict_policy:
            raise
        redacted_text, findings = redact_secrets_for_artifact(text)
        try:
            assert_no_secrets(redacted_text, context=context)
        except Exception:
            return "<REDACTED_BY_POLICY>", max(1, len(findings))
        return redacted_text, max(1, len(findings))


def _serialize_clean_json(obj: Any, *, context: str, strict_policy: bool) -> tuple[str, int]:
    """Sanitize and serialize JSON object, guaranteeing valid clean JSON when strict_policy=False."""
    san, red = _sanitize_json_obj(obj, context=context, strict_policy=strict_policy)
    text = json.dumps(san, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
    try:
        assert_no_secrets(text, context=context)
        return text, red
    except Exception:
        if strict_policy:
            raise
        # Stage 2: scrub all strings & unsafe keys while preserving valid JSON structure
        scrubbed = _scrub_all_strs(san)
        text2 = json.dumps(scrubbed, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
        try:
            assert_no_secrets(text2, context=context)
            return text2, max(1, red)
        except Exception:
            # Stage 3: artifact redactor on serialized JSON + re-parse or minimal safe JSON object
            red_txt, findings = redact_secrets_for_artifact(text2)
            try:
                assert_no_secrets(red_txt, context=context)
                strict_json_loads(red_txt)
                return red_txt, max(1, red, len(findings))
            except Exception:
                tomb = json.dumps({"redacted_by_policy": True}, indent=2, sort_keys=True) + "\n"
                assert_no_secrets(tomb, context=context)
                return tomb, max(1, red)


class ShadowMetricsAirGap:
    """Isolated shadow telemetry counters — never touches live PROD 5m/15m windows."""

    def __init__(self) -> None:
        self.runs = 0
        self.synthetic_timeouts = 0
        self.synthetic_429 = 0
        self.compacting_pauses = 0


class LiveWindowGuard:
    """Prod 5m/15m aggregator guard: drops any non-PROD or synthetic_fault event."""

    def __init__(self) -> None:
        self.prod_events = 0
        self.prod_errors = 0
        self.dropped_shadow = 0
        self._lock = threading.Lock()

    def observe(self, env: TickEnvelope, *, is_error: bool = False) -> bool:
        with self._lock:
            if env.traffic_class != TrafficClass.PROD or env.synthetic_fault:
                self.dropped_shadow += 1
                return False
            self.prod_events += 1
            if is_error:
                self.prod_errors += 1
            return True


@dataclass
class FaultInjectingSink:
    """Shadow-only sink injecting realistic Web Neon delays, >90s timeouts, and 429s."""

    seed: int = 42
    timeout_rate: float = 0.15
    rate_429: float = 0.08
    metrics: ShadowMetricsAirGap | None = None

    def __post_init__(self) -> None:
        self._rng = random.Random(self.seed)
        self._lock = threading.Lock()
        if self.metrics is None:
            self.metrics = ShadowMetricsAirGap()

    def execute(self, env: TickEnvelope) -> dict[str, Any]:
        if env.traffic_class != TrafficClass.SHADOW or env.synthetic_fault is not True:
            raise PermissionError(
                f"FaultInjectingSink refused non-shadow envelope: class={env.traffic_class}, synthetic={env.synthetic_fault}"
            )
        assert env.traffic_class == TrafficClass.SHADOW and env.synthetic_fault is True
        with self._lock:
            if self.metrics is None:
                self.metrics = ShadowMetricsAirGap()
            self.metrics.runs += 1
            roll = self._rng.random()
            if roll < self.timeout_rate:
                self.metrics.synthetic_timeouts += 1
                return {"ok": False, "error_code": "SYNTHETIC_TIMEOUT", "simulated_s": 95.0}
            if roll < (self.timeout_rate + self.rate_429):
                self.metrics.synthetic_429 += 1
                return {"ok": False, "error_code": "SYNTHETIC_429", "simulated_s": 12.0}
            return {"ok": True, "error_code": "", "simulated_s": round(self._rng.uniform(0.5, 18.0), 2)}


def compute_dag_critical_path(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute DAG critical path via Kahn topological longest-path DP over latency_ms."""
    node_map: dict[str, dict[str, Any]] = {}
    lat: dict[str, float] = {}
    preds: dict[str, list[str]] = {}
    succs: dict[str, list[str]] = {}
    indeg: dict[str, int] = {}

    for item in nodes:
        if not isinstance(item, dict):
            continue
        raw_id = item.get("id")
        nid = "" if raw_id is None else str(raw_id).strip()
        if not nid:
            continue
        raw_ms = item.get("latency_ms", 0.0)
        try:
            ms = float(raw_ms) if not isinstance(raw_ms, bool) else 0.0
            if not math.isfinite(ms) or ms < 0.0:
                ms = 0.0
        except Exception:
            ms = 0.0
        node_map[nid] = item
        lat[nid] = ms
        preds.setdefault(nid, [])
        succs.setdefault(nid, [])
        indeg.setdefault(nid, 0)

    for nid, item in node_map.items():
        raw_deps = item.get("deps") if item.get("deps") is not None else item.get("depends_on", [])
        if not isinstance(raw_deps, (list, tuple)):
            continue
        seen_d: set[str] = set()
        for d in raw_deps:
            ds = str(d).strip()
            if ds in node_map and ds not in seen_d:
                seen_d.add(ds)
                preds[nid].append(ds)
                succs[ds].append(nid)
                indeg[nid] += 1

    ready = sorted(n for n, deg in indeg.items() if deg == 0)
    topo: list[str] = []
    while ready:
        u = ready.pop(0)
        topo.append(u)
        for v in sorted(succs[u]):
            indeg[v] -= 1
            if indeg[v] == 0:
                ready.append(v)
                ready.sort()

    has_cycle = len(topo) != len(node_map)
    if has_cycle or not topo:
        return {
            "path": [],
            "total_latency_ms": 0.0,
            "node_count": len(node_map),
            "has_cycle": has_cycle,
        }

    dist: dict[str, float] = {}
    parent: dict[str, str | None] = {}
    for v in topo:
        if not preds[v]:
            dist[v] = lat[v]
            parent[v] = None
        else:
            best_u = min(preds[v], key=lambda u: (-dist[u], u))
            dist[v] = lat[v] + dist[best_u]
            parent[v] = best_u

    end_node = min(topo, key=lambda n: (-dist[n], n))
    path_rev: list[str] = []
    cur: str | None = end_node
    while cur is not None:
        path_rev.append(cur)
        cur = parent[cur]
    path_rev.reverse()
    return {
        "path": path_rev,
        "total_latency_ms": round(dist[end_node], 3),
        "node_count": len(node_map),
        "has_cycle": False,
    }


def _resolve_fault_class(rec: dict[str, Any]) -> str:
    raw_fc = rec.get("fault_class")
    if isinstance(raw_fc, Enum):
        return str(raw_fc.value)
    if raw_fc not in (None, ""):
        return str(raw_fc)
    return classify_fault(str(rec.get("error") or rec.get("error_code") or "")).value


def _safe_int_chars(val: Any) -> int:
    if val is None or isinstance(val, bool):
        return 0
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return 0
        return int(val)
    except (ValueError, TypeError, OverflowError):
        return 0


def _row_id_str(rec: dict[str, Any]) -> str:
    raw_id = rec.get("id")
    return "" if raw_id is None else str(raw_id)


def compute_fault_histogram(records: list[dict[str, Any]]) -> dict[str, int]:
    """Compute deterministic sorted counts keyed by FaultClass.value (incl. PACER_QUEUE_TIMEOUT)."""
    counts: dict[str, int] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        fc = _resolve_fault_class(rec)
        counts[fc] = counts.get(fc, 0) + 1
    return dict(sorted(counts.items()))


def compute_semantic_replay_diff(
    baseline_rows: list[dict[str, Any]],
    replayed_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute detailed semantic diff between baseline and replayed rows (duplicate-ID safe)."""
    b_dicts = [r for r in baseline_rows if isinstance(r, dict)]
    r_dicts = [r for r in replayed_rows if isinstance(r, dict)]
    b_ids = [_row_id_str(r) for r in b_dicts]
    r_ids = [_row_id_str(r) for r in r_dicts]

    b_groups: dict[str, list[dict[str, Any]]] = {}
    for r in b_dicts:
        b_groups.setdefault(_row_id_str(r), []).append(r)
    r_groups: dict[str, list[dict[str, Any]]] = {}
    for r in r_dicts:
        r_groups.setdefault(_row_id_str(r), []).append(r)

    added_ids = sorted(set(r_groups.keys()) - set(b_groups.keys()))
    removed_ids = sorted(set(b_groups.keys()) - set(r_groups.keys()))
    order_changed = b_ids != r_ids

    status_flips: list[dict[str, Any]] = []
    fault_class_drifts: list[dict[str, Any]] = []
    payload_sha_drifts: list[dict[str, Any]] = []
    chars_deltas: dict[str, int] = {}
    count_mismatch = False

    for nid in sorted(set(b_groups.keys()) & set(r_groups.keys())):
        blist = b_groups[nid]
        rlist = r_groups[nid]
        if len(blist) != len(rlist):
            count_mismatch = True
        for occ_idx in range(min(len(blist), len(rlist))):
            br = blist[occ_idx]
            rr = rlist[occ_idx]
            label = nid if (len(blist) == 1 and len(rlist) == 1) else f"{nid}#{occ_idx}"
            if bool(br.get("ok")) != bool(rr.get("ok")):
                status_flips.append(
                    {"id": label, "baseline_ok": bool(br.get("ok")), "replayed_ok": bool(rr.get("ok"))}
                )
            b_fc = _resolve_fault_class(br)
            r_fc = _resolve_fault_class(rr)
            if b_fc != r_fc:
                fault_class_drifts.append({"id": label, "baseline": b_fc, "replayed": r_fc})
            b_sha = str(br.get("sha256") or "")
            r_sha = str(rr.get("sha256") or "")
            if b_sha != r_sha:
                payload_sha_drifts.append({"id": label, "baseline": b_sha, "replayed": r_sha})
            b_ch = _safe_int_chars(br.get("chars"))
            r_ch = _safe_int_chars(rr.get("chars"))
            if b_ch != r_ch:
                chars_deltas[label] = r_ch - b_ch

    equivalent = (
        not added_ids
        and not removed_ids
        and not order_changed
        and not count_mismatch
        and not status_flips
        and not fault_class_drifts
        and not payload_sha_drifts
        and not chars_deltas
    )
    return {
        "equivalent": equivalent,
        "added_ids": added_ids,
        "removed_ids": removed_ids,
        "order_changed": order_changed,
        "status_flips": status_flips,
        "fault_class_drifts": fault_class_drifts,
        "payload_sha_drifts": payload_sha_drifts,
        "chars_deltas": chars_deltas,
    }


def _allocate_unique_bundle_dir(base_dir: Path, ts: str, run_id: str) -> Path:
    """Create a collision-free, Windows+POSIX-safe bundle directory (slice BEFORE strip)."""
    base_dir.mkdir(parents=True, exist_ok=True)
    raw_ascii = "".join(c if (c.isascii() and (c.isalnum() or c in "-_.")) else "_" for c in str(run_id or "run"))
    # Slice [:80] FIRST, then strip trailing dots/spaces so truncation can NEVER expose a trailing '.'
    safe_run_id = raw_ascii[:80].strip(". ")
    if not safe_run_id or safe_run_id.split(".", 1)[0].upper() in WIN_RESERVED_STEMS or safe_run_id.upper() in WIN_RESERVED_STEMS:
        safe_run_id = f"run_{safe_run_id or 'id'}"
    safe_run_id = safe_run_id[:80].strip(". ") or "run_id"

    for attempt in range(16):
        suffix = "" if attempt == 0 else f"-{secrets.token_hex(3)}"
        cand = base_dir / f"{ts}-{safe_run_id}{suffix}"
        try:
            cand.mkdir(parents=False, exist_ok=False)
            return cand
        except FileExistsError:
            continue
    cand = base_dir / f"{ts}-{safe_run_id}-{secrets.token_hex(6)}"
    cand.mkdir(parents=False, exist_ok=False)
    return cand


def _compute_manifest_digest(manifest: dict[str, Any]) -> str:
    core = {k: v for k, v in manifest.items() if k not in ("manifest_sha256", "hmac_sha256")}
    return hashlib.sha256(canonical_json_bytes(core)).hexdigest()


def _compute_manifest_hmac(manifest: dict[str, Any], signing_key: bytes) -> str:
    core = {k: v for k, v in manifest.items() if k != "hmac_sha256"}
    return hmac.new(signing_key, canonical_json_bytes(core), hashlib.sha256).hexdigest()


def write_audit_bundle(
    base_dir: Path,
    *,
    run_id: str,
    mode: str,
    reason: str,
    p0_sha256: str,
    diff_legacy_vs_kahn: dict[str, Any],
    metrics: dict[str, Any],
    replay_fixture: dict[str, Any],
    strict_policy: bool = False,
    dag_nodes: list[dict[str, Any]] | None = None,
    trace_records: list[dict[str, Any]] | None = None,
    trace_path: Path | None = None,
    signing_key: bytes | None = None,
) -> Path:
    """Write a tamper-evident, policy-clean AuditBundle v3 (<=2 MiB budget, LEAKS=0)."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    diff_txt, red1 = _serialize_clean_json(
        diff_legacy_vs_kahn, context="kahn_swarm.audit_bundle.diff", strict_policy=strict_policy
    )
    met_txt, red2 = _serialize_clean_json(
        metrics, context="kahn_swarm.audit_bundle.metrics", strict_policy=strict_policy
    )
    rep_txt, red3 = _serialize_clean_json(
        replay_fixture, context="kahn_swarm.audit_bundle.replay", strict_policy=strict_policy
    )

    files: dict[str, str] = {
        "diff_legacy_vs_kahn.json": diff_txt,
        "metrics.json": met_txt,
        "replay_fixture.json": rep_txt,
    }
    total_bytes = sum(len(v.encode("utf-8")) for v in files.values())
    if total_bytes > MAX_BUNDLE_BUDGET_BYTES:
        raise ValueError(f"Audit bundle exceeds 2 MiB budget ({total_bytes}B)")

    file_sums: dict[str, str] = {}
    encoded_files: dict[str, bytes] = {}
    for fname, content in files.items():
        raw_b = content.encode("utf-8")
        encoded_files[fname] = raw_b
        file_sums[fname] = hashlib.sha256(raw_b).hexdigest()

    safe_reason, red4 = _assert_clean_or_redact(
        str(reason or ""), context="kahn_swarm.audit_bundle.reason", strict_policy=strict_policy
    )
    safe_run_id, red5 = _assert_clean_or_redact(
        str(run_id or ""), context="kahn_swarm.audit_bundle.run_id", strict_policy=strict_policy
    )
    safe_mode, red6 = _assert_clean_or_redact(
        str(mode or ""), context="kahn_swarm.audit_bundle.mode", strict_policy=strict_policy
    )
    safe_p0, red7 = _assert_clean_or_redact(
        str(p0_sha256 or ""), context="kahn_swarm.audit_bundle.p0_sha256", strict_policy=strict_policy
    )

    manifest: dict[str, Any] = {
        "schema": SCHEMA_V3,
        "created_utc": ts,
        "run_id": safe_run_id,
        "mode": safe_mode,
        "reason": safe_reason,
        "p0_sha256": safe_p0,
        "total_bytes": total_bytes,
        "policy_clean": True,
        "redacted_count": red1 + red2 + red3 + red4 + red5 + red6 + red7,
        "files_sha256": file_sums,
    }

    if dag_nodes is not None:
        manifest["dag_critical_path"] = compute_dag_critical_path(dag_nodes)
    if trace_records is not None:
        manifest["fault_histogram"] = compute_fault_histogram(trace_records)
    if trace_path is not None:
        tc = verify_trace_chain(Path(trace_path), allow_v2_legacy=True, check_policy=True)
        manifest["trace_binding"] = {
            "head_sha256": tc.head_sha256,
            "count": tc.count,
            "schema": tc.schema,
            "verified": tc.ok,
        }

    # Sanitize manifest with strict_policy-aware logic BEFORE computing manifest_sha256/hmac_sha256
    san_manifest, red_m = _sanitize_json_obj(
        manifest, context="kahn_swarm.audit_bundle.manifest", strict_policy=strict_policy
    )
    if red_m > 0:
        san_manifest["redacted_count"] = int(san_manifest.get("redacted_count", 0)) + red_m
    san_manifest["manifest_sha256"] = _compute_manifest_digest(san_manifest)
    if signing_key is not None:
        san_manifest["hmac_sha256"] = _compute_manifest_hmac(san_manifest, bytes(signing_key))

    manifest_txt, _ = _serialize_clean_json(
        san_manifest, context="kahn_swarm.audit_bundle.manifest_final", strict_policy=strict_policy
    )
    assert_no_secrets(manifest_txt, context="kahn_swarm.audit_bundle.manifest_final")
    manifest_bytes = manifest_txt.encode("utf-8")
    if total_bytes + len(manifest_bytes) > MAX_BUNDLE_BUDGET_BYTES:
        raise ValueError(
            f"Audit bundle including manifest exceeds 2 MiB budget ({total_bytes + len(manifest_bytes)}B)"
        )
    out_dir = _allocate_unique_bundle_dir(Path(base_dir), ts, safe_run_id)
    try:
        for fname, raw_b in encoded_files.items():
            (out_dir / fname).write_bytes(raw_b)
        (out_dir / "manifest.json").write_bytes(manifest_bytes)
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise
    return out_dir


def _is_win_reparse_or_junction(path: Path) -> bool:
    if getattr(path, "is_junction", lambda: False)():
        return True
    try:
        lst = os.lstat(str(path))
    except OSError:
        return False
    if stat.S_ISLNK(lst.st_mode):
        return True
    if sys.platform == "win32":
        attrs = getattr(lst, "st_file_attributes", 0)
        reparse_tag = getattr(lst, "st_reparse_tag", 0)
        if (attrs & 0x0400) or reparse_tag:
            return True
    return False


def _read_regular_bounded(
    bdir: Path,
    fname: str,
    *,
    dir_fd: int | None,
    max_bytes: int,
) -> tuple[bytes | None, str | None]:
    """TOCTOU-resistant bounded regular-file read (POSIX dir_fd+O_NOFOLLOW; Windows lstat+fstat)."""
    if dir_fd is not None:
        try:
            fd = os.open(
                fname,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                dir_fd=dir_fd,
            )
        except FileNotFoundError:
            return None, f"missing:{fname}"
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return None, f"symlink_forbidden:{fname}"
            return None, f"unreadable_or_non_utf8:{fname}:{type(exc).__name__}"
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, f"missing:{fname}"
            if st.st_size > max_bytes:
                return None, f"budget_exceeded:{fname}"
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None, f"budget_exceeded:{fname}"
            return data, None
        finally:
            if fd >= 0:
                os.close(fd)
    else:
        fp = bdir / fname
        try:
            lst = os.lstat(str(fp))
        except FileNotFoundError:
            return None, f"missing:{fname}"
        except OSError as exc:
            return None, f"unreadable_or_non_utf8:{fname}:{type(exc).__name__}"
        if stat.S_ISLNK(lst.st_mode) or (
            sys.platform == "win32"
            and ((getattr(lst, "st_file_attributes", 0) & 0x0400) or getattr(lst, "st_reparse_tag", 0))
        ):
            return None, f"symlink_forbidden:{fname}"
        if not stat.S_ISREG(lst.st_mode):
            return None, f"missing:{fname}"
        try:
            if fp.resolve().parent != bdir:
                return None, f"path_escape:{fname}"
            fd = os.open(
                str(fp),
                os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0),
            )
        except FileNotFoundError:
            return None, f"missing:{fname}"
        except OSError as exc:
            return None, f"unreadable_or_non_utf8:{fname}:{type(exc).__name__}"
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, f"missing:{fname}"
            if st.st_ino != lst.st_ino or st.st_dev != lst.st_dev:
                return None, f"symlink_forbidden:{fname}"
            if st.st_size > max_bytes:
                return None, f"budget_exceeded:{fname}"
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None, f"budget_exceeded:{fname}"
            return data, None
        finally:
            if fd >= 0:
                os.close(fd)


def _verify_and_load_bundle(
    bundle_dir: Path,
    *,
    signing_key: bytes | None = None,
    strict_extra_files: bool = True,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    """Verify bundle integrity & policy in a single bounded pass (returns (report, manifest, replay_fixture))."""
    bdir_raw = Path(bundle_dir)
    errors: list[str] = []
    try:
        if (
            not bdir_raw.exists()
            or not bdir_raw.is_dir()
            or bdir_raw.is_symlink()
            or _is_win_reparse_or_junction(bdir_raw)
        ):
            return {"ok": False, "errors": ["bundle_dir_missing_or_symlink"], "files_checked": 0}, None, None
    except OSError:
        return {"ok": False, "errors": ["bundle_dir_missing_or_symlink"], "files_checked": 0}, None, None

    try:
        assert_no_secrets(bdir_raw.name, context="kahn_swarm.verify_audit_bundle.dir_name")
    except Exception:
        errors.append("policy_violation:bundle_dir_name")

    bdir = bdir_raw.resolve()
    dir_fd: int | None = None
    if sys.platform != "win32" and hasattr(os, "O_DIRECTORY"):
        try:
            dir_fd = os.open(
                str(bdir_raw),
                os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
            )
        except OSError:
            return {"ok": False, "errors": ["bundle_dir_missing_or_symlink"], "files_checked": 0}, None, None

    try:
        required = ("manifest.json", "diff_legacy_vs_kahn.json", "metrics.json", "replay_fixture.json")
        loaded_texts: dict[str, str] = {}
        loaded_bytes: dict[str, bytes] = {}
        checked = 0
        bytes_read_total = 0

        for fname in required:
            rem = MAX_BUNDLE_BUDGET_BYTES - bytes_read_total
            if rem <= 0:
                errors.append(f"budget_exceeded:{fname}")
                continue
            raw_b, err = _read_regular_bounded(bdir, fname, dir_fd=dir_fd, max_bytes=rem)
            if err is not None or raw_b is None:
                errors.append(err or f"missing:{fname}")
                continue
            try:
                txt = raw_b.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                errors.append(f"unreadable_or_non_utf8:{fname}:{type(exc).__name__}")
                continue
            bytes_read_total += len(raw_b)
            checked += 1
            loaded_bytes[fname] = raw_b
            loaded_texts[fname] = txt
            try:
                assert_no_secrets(txt, context=f"kahn_swarm.verify_audit_bundle.{fname}")
            except Exception:
                errors.append(f"policy_violation:{fname}")

        if "manifest.json" not in loaded_texts:
            return {"ok": False, "errors": errors, "files_checked": checked}, None, None

        try:
            manifest = strict_json_loads(loaded_texts["manifest.json"])
            if not isinstance(manifest, dict):
                raise ValueError("manifest must be a JSON object")
        except Exception as exc:
            errors.append(f"invalid_manifest_json:{exc}")
            return {"ok": False, "errors": errors, "files_checked": checked}, None, None

        schema = manifest.get("schema")
        if schema not in (SCHEMA_V2, SCHEMA_V3):
            errors.append(f"unsupported_schema:{schema}")
        if manifest.get("policy_clean") is not True:
            errors.append("policy_clean_not_true")

        p0_sha = manifest.get("p0_sha256")
        if not isinstance(p0_sha, str) or (p0_sha != "" and not _is_hex64(p0_sha.lower())):
            errors.append("invalid_p0_sha256")

        # Validate v3 manifest_sha256 & optional hmac_sha256
        if schema == SCHEMA_V3:
            claimed_msha = manifest.get("manifest_sha256")
            if not _is_hex64(claimed_msha):
                errors.append("missing_or_invalid_manifest_sha256")
            else:
                calc_msha = _compute_manifest_digest(manifest)
                if not hmac.compare_digest(str(claimed_msha).encode("utf-8"), calc_msha.encode("utf-8")):
                    errors.append("manifest_sha256_mismatch")

        claimed_hmac = manifest.get("hmac_sha256")
        if signing_key is not None:
            if not _is_hex64(claimed_hmac):
                errors.append("missing_hmac_sha256")
            else:
                calc_hmac = _compute_manifest_hmac(manifest, bytes(signing_key))
                if not hmac.compare_digest(str(claimed_hmac).encode("utf-8"), calc_hmac.encode("utf-8")):
                    errors.append("hmac_mismatch")
        elif claimed_hmac is not None and not _is_hex64(claimed_hmac):
            errors.append("invalid_hmac_sha256")

        # Parse required JSON objects
        replay_fixture: dict[str, Any] | None = None
        for jname in ("diff_legacy_vs_kahn.json", "metrics.json", "replay_fixture.json"):
            if jname in loaded_texts:
                try:
                    parsed_j = strict_json_loads(loaded_texts[jname])
                    if not isinstance(parsed_j, dict):
                        errors.append(f"not_json_object:{jname}")
                    elif jname == "replay_fixture.json":
                        replay_fixture = parsed_j
                except Exception as exc:
                    errors.append(f"invalid_json:{jname}:{exc}")

        claimed_sums = manifest.get("files_sha256")
        if not isinstance(claimed_sums, dict) or not claimed_sums:
            errors.append("missing_files_sha256")
            claimed_sums = {}

        for req_f in ("diff_legacy_vs_kahn.json", "metrics.json", "replay_fixture.json"):
            if req_f not in claimed_sums:
                errors.append(f"missing_hash_entry:{req_f}")

        manifested_names: set[str] = {"manifest.json"}
        for fname, expected_sha in claimed_sums.items():
            if (
                not isinstance(fname, str)
                or not fname
                or len(fname.encode("utf-8")) > 255
                or "/" in fname
                or "\\" in fname
                or ":" in fname
                or "\x00" in fname
                or fname in (".", "..")
            ):
                errors.append(f"unsafe_path:{str(fname)[:64]}")
                continue
            manifested_names.add(fname)
            if fname in loaded_bytes:
                raw_b = loaded_bytes[fname]
            else:
                rem = MAX_BUNDLE_BUDGET_BYTES - bytes_read_total
                if rem <= 0:
                    errors.append(f"budget_exceeded:{fname}")
                    continue
                raw_b_opt, err = _read_regular_bounded(bdir, fname, dir_fd=dir_fd, max_bytes=rem)
                if err is not None or raw_b_opt is None:
                    errors.append(err if err and not err.startswith("missing:") else f"missing_hashed_file:{fname}")
                    continue
                raw_b = raw_b_opt
                try:
                    txt = raw_b.decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    errors.append(f"unreadable_or_non_utf8:{fname}:{type(exc).__name__}")
                    continue
                bytes_read_total += len(raw_b)
                checked += 1
                try:
                    assert_no_secrets(txt, context=f"kahn_swarm.verify_audit_bundle.{fname}")
                except Exception:
                    errors.append(f"policy_violation:{fname}")
            actual_sha = hashlib.sha256(raw_b).hexdigest()
            if not isinstance(expected_sha, str) or not hmac.compare_digest(
                actual_sha.encode("utf-8"), expected_sha.encode("utf-8")
            ):
                errors.append(f"sha256_mismatch:{fname}")

        if strict_extra_files:
            try:
                names = sorted(os.listdir(dir_fd)) if dir_fd is not None else sorted(
                    e.name for e in bdir.iterdir()
                )
                for ename in names:
                    if ename not in manifested_names:
                        errors.append(f"unmanifested_file:{ename}")
            except OSError as exc:
                errors.append(f"dir_scan_error:{exc}")
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    report = {
        "ok": len(errors) == 0,
        "errors": errors,
        "files_checked": checked,
        "schema": schema,
        "run_id": manifest.get("run_id"),
        "p0_sha256": manifest.get("p0_sha256"),
    }
    return report, manifest, replay_fixture


def verify_audit_bundle(
    bundle_dir: Path,
    *,
    signing_key: bytes | None = None,
    strict_extra_files: bool = True,
) -> dict[str, Any]:
    """Verify AuditBundle v2/v3 completeness, symlink safety, SHA-256, HMAC, and LEAKS=0."""
    report, _, _ = _verify_and_load_bundle(
        bundle_dir,
        signing_key=signing_key,
        strict_extra_files=strict_extra_files,
    )
    return report


def replay_and_diff(
    bundle_dir: Path,
    replay_fn: Callable[[str], dict[str, Any]],
    *,
    signing_key: bytes | None = None,
) -> dict[str, Any]:
    """Zero-TOCTOU deterministic replay from verified in-memory bundle + semantic diff."""
    ver, manifest, fixture = _verify_and_load_bundle(bundle_dir, signing_key=signing_key)
    if not ver["ok"] or manifest is None or fixture is None:
        return {
            "ok": False,
            "bundle_verified": False,
            "error": f"bundle_verification_failed:{','.join(ver['errors'])}",
            "verification": ver,
            "replayed_count": 0,
            "expected_p0_sha256": "",
            "replayed_p0_sha256": "",
            "match": False,
            "p0_match": False,
            "semantic_diff": None,
        }

    raw_ids = fixture.get("ordered_ids")
    if raw_ids is None:
        raw_ids = fixture.get("ids")
    if not isinstance(raw_ids, list) or not all(isinstance(x, (str, int)) and not isinstance(x, bool) for x in raw_ids):
        return {
            "ok": False,
            "bundle_verified": True,
            "error": "invalid_ordered_ids_schema",
            "verification": ver,
            "replayed_count": 0,
            "expected_p0_sha256": str(manifest.get("p0_sha256") or ""),
            "replayed_p0_sha256": "",
            "match": False,
            "p0_match": False,
            "semantic_diff": None,
        }

    ordered_ids = [str(x) for x in raw_ids]
    replayed_rows: list[dict[str, Any]] = []
    for wid in ordered_ids:
        res = dict(replay_fn(wid))
        res.setdefault("id", wid)
        replayed_rows.append(res)

    replayed_p0 = compute_results_p0_sha256(replayed_rows)
    expected_p0 = str(manifest.get("p0_sha256") or "").lower()
    match = bool(expected_p0) and hmac.compare_digest(
        replayed_p0.encode("utf-8"), expected_p0.encode("utf-8")
    )

    semantic_diff: dict[str, Any] | None = None
    baseline_rows = fixture.get("baseline_rows")
    if isinstance(baseline_rows, list):
        semantic_diff = compute_semantic_replay_diff(baseline_rows, replayed_rows)

    return {
        "ok": match,
        "bundle_verified": True,
        "replayed_count": len(replayed_rows),
        "expected_p0_sha256": expected_p0,
        "replayed_p0_sha256": replayed_p0,
        "match": match,
        "p0_match": match,
        "results": replayed_rows,
        "semantic_diff": semantic_diff,
    }
