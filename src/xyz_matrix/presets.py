"""Built-in zero-dependency live presets for XYZ Matrix.

Presets:
  1. sqlite-locks     — Multi-threaded SQLite WAL vs file-lock vs staging fan-in vs SHA-256 CAS stress benchmark
  2. http-service-ro  — Loopback read-only GET/HEAD latency & throughput sweep against any local HTTP service
  3. custom-template  — Clean starter scaffold (`campaign.json` + `probe.py`) for any custom system or workflow
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .security import atomic_write_bytes, atomic_write_json

PRESET_CATALOG: dict[str, dict[str, str]] = {
    "sqlite-locks": {
        "target_system": "sqlite-locks",
        "adapter": "python_callable",
        "description": "Multi-threaded lock strategy sweep (SQLite WAL shared vs file-lock vs staging fan-in vs SHA-256 CAS) x concurrency x contention.",
    },
    "http-service-ro": {
        "target_system": "http-service-ro",
        "adapter": "http_ro_probe",
        "description": "Loopback read-only HTTP sweep (concurrency x batch requests x timeout) against a local HTTP endpoint (default http://127.0.0.1:8000/health).",
    },
    "custom-template": {
        "target_system": "custom-system",
        "adapter": "python_callable",
        "description": "Starter scaffold (campaign.json + probe.py) to benchmark and optimize any Python function, CLI tool, or local service.",
    },
}

_PROBE_SQLITE_LOCKS = '''"""Live multi-threaded lock strategy probe (SQLite WAL vs File-Lock vs Staging Fan-in vs SHA-256 CAS)."""
from __future__ import annotations

import concurrent.futures
import contextlib
import gc
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path


def run_probe(payload: dict) -> dict:
    fv = payload["factor_values"]
    cat = payload["category"]
    lock_mode = str(fv["X1"]["spec"]["lock_mode"])
    k = int(fv["X2"]["spec"]["concurrency_k"])
    contention_r = float(fv["X3"]["spec"]["contention_r"])
    busy_ms = int(fv["X4"]["spec"]["busy_timeout_ms"])
    ops_per_worker = int(cat.get("ops_per_worker", 4))

    conflicts = 0
    fs_errors = 0
    failed_ops = 0
    completed_ops = 0
    lock_cnt = threading.Lock()

    with tempfile.TemporaryDirectory(prefix="xyz_sql_locks_", ignore_cleanup_errors=True) as td:
        root = Path(td)
        db_path = root / "locks.sqlite3"
        target_dir = root / "targets"
        staging_dir = root / "staging"
        target_dir.mkdir(parents=True, exist_ok=True)
        staging_dir.mkdir(parents=True, exist_ok=True)

        n_files = max(1, int(round(k * (1.0 - contention_r))))
        cas_locks = [threading.Lock() for _ in range(n_files)]
        for i in range(n_files):
            (target_dir / f"mod_{i:02d}.py").write_text(f"VAL = {i}\\n", encoding="utf-8")

        if lock_mode in ("wal_shared", "file_lock"):
            with contextlib.closing(sqlite3.connect(str(db_path), timeout=busy_ms / 1000.0)) as con:
                con.execute("PRAGMA journal_mode=WAL")
                con.execute("CREATE TABLE IF NOT EXISTS leases (scope TEXT PRIMARY KEY, owner TEXT, ts REAL)")
                con.commit()

        t0 = time.perf_counter()

        def _worker(wid: int) -> None:
            nonlocal conflicts, fs_errors, failed_ops, completed_ops
            sql_con = sqlite3.connect(str(db_path), timeout=busy_ms / 1000.0) if lock_mode in ("wal_shared", "file_lock") else None
            try:
                for op in range(ops_per_worker):
                    idx = (wid + op) % n_files if contention_r > 0 else (wid % n_files)
                    fp = target_dir / f"mod_{idx:02d}.py"
                    scope = f"file:{fp.name}" if lock_mode == "file_lock" else "dir:targets"
                    if sql_con is not None:
                        acquired = False
                        for _ in range(12):
                            try:
                                sql_con.execute("BEGIN IMMEDIATE")
                                cur = sql_con.execute("SELECT owner FROM leases WHERE scope=?", (scope,)).fetchone()
                                if cur is None:
                                    sql_con.execute("INSERT INTO leases(scope,owner,ts) VALUES(?,?,?)", (scope, f"w{wid}", time.time()))
                                    sql_con.commit()
                                    acquired = True
                                    break
                                sql_con.rollback()
                                with lock_cnt:
                                    conflicts += 1
                                time.sleep(0.002)
                            except sqlite3.OperationalError:
                                try:
                                    sql_con.rollback()
                                except sqlite3.Error:
                                    pass
                                with lock_cnt:
                                    conflicts += 1
                                time.sleep(0.002)
                        if acquired:
                            write_ok = False
                            try:
                                fp.write_text(f"VAL = {wid * 100 + op}\\n", encoding="utf-8")
                                write_ok = True
                            finally:
                                released = False
                                for _ in range(5):
                                    try:
                                        sql_con.execute("DELETE FROM leases WHERE scope=? AND owner=?", (scope, f"w{wid}"))
                                        sql_con.commit()
                                        released = True
                                        break
                                    except sqlite3.OperationalError:
                                        try:
                                            sql_con.rollback()
                                        except sqlite3.Error:
                                            pass
                                        time.sleep(0.003)
                                with lock_cnt:
                                    if write_ok and released:
                                        completed_ops += 1
                                    else:
                                        failed_ops += 1
                        else:
                            with lock_cnt:
                                failed_ops += 1
                    elif lock_mode == "staging_fanin":
                        patch_file = staging_dir / f"peer_{wid:04d}_op{op:04d}_{fp.name}.patch.json"
                        patch_file.write_text(json.dumps({"target": fp.name, "body": f"VAL = {wid * 100 + op}\\n"}), encoding="utf-8")
                    else:
                        ok_cas = False
                        for _ in range(6):
                            try:
                                pre = hashlib.sha256(fp.read_bytes()).hexdigest()
                                tmp = target_dir / f".{fp.name}.w{wid}_{op}.tmp"
                                tmp.write_text(f"VAL = {wid * 100 + op}\\n", encoding="utf-8")
                                with cas_locks[idx]:
                                    cur_h = hashlib.sha256(fp.read_bytes()).hexdigest()
                                    if cur_h == pre:
                                        os.replace(tmp, fp)
                                        ok_cas = True
                                        break
                                tmp.unlink(missing_ok=True)
                                with lock_cnt:
                                    conflicts += 1
                            except PermissionError:
                                with lock_cnt:
                                    fs_errors += 1
                                    conflicts += 1
                                time.sleep(0.001)
                        if ok_cas:
                            with lock_cnt:
                                completed_ops += 1
                        else:
                            with lock_cnt:
                                failed_ops += 1
            finally:
                if sql_con is not None:
                    sql_con.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=k) as pool:
            futs = [pool.submit(_worker, w) for w in range(k)]
            for f in futs:
                f.result()
        stage_elapsed_s = max(1e-5, time.perf_counter() - t0)

        committed_replaces = completed_ops
        t_commit0 = time.perf_counter()
        if lock_mode == "staging_fanin":
            grouped: dict[str, list[str]] = {}
            for pf in sorted(staging_dir.glob("*.patch.json")):
                obj = json.loads(pf.read_text(encoding="utf-8"))
                grouped.setdefault(obj["target"], []).append(obj["body"])
            committed_replaces = 0
            for fname, bodies in grouped.items():
                tmp = target_dir / f".{fname}.fanin.tmp"
                tmp.write_text("".join(bodies), encoding="utf-8")
                try:
                    os.replace(tmp, target_dir / fname)
                    completed_ops += len(bodies)
                    committed_replaces += 1
                except PermissionError:
                    tmp.unlink(missing_ok=True)
                    fs_errors += 1
                    failed_ops += len(bodies)
        commit_elapsed_s = max(1e-5, time.perf_counter() - t_commit0) if lock_mode == "staging_fanin" else stage_elapsed_s

        elapsed_s = max(1e-5, time.perf_counter() - t0)
        gc.collect()
        ops_s = completed_ops / elapsed_s
        commit_replaces_s = committed_replaces / elapsed_s
        total_ops = max(1, k * ops_per_worker)
        success_rate = completed_ops / total_ops
        return {
            "ok": True,
            "provenance": "LIVE_DIRECT",
            "metrics": {
                "ops_per_sec": round(ops_s, 2),
                "commit_replaces_per_sec": round(commit_replaces_s, 2),
                "stage_ms": round(stage_elapsed_s * 1000.0, 3),
                "commit_ms": round(commit_elapsed_s * 1000.0, 3),
                "conflicts": float(conflicts),
                "fs_errors": float(fs_errors),
                "failed_ops": float(failed_ops),
                "success_rate": round(success_rate, 4),
                "committed_replaces": float(committed_replaces),
            },
        }
'''

_PROBE_CUSTOM = '''"""Starter live probe template for XYZ Matrix. Replace body with your real target benchmark or check."""
from __future__ import annotations

import hashlib
import time


def run_probe(payload: dict) -> dict:
    fv = payload["factor_values"]
    chunk_kb = int(fv["X1"]["spec"]["chunk_kb"])
    rounds = int(fv["X2"]["spec"]["rounds"])
    blob = b"x" * (chunk_kb * 1024)
    t0 = time.perf_counter()
    digest = b""
    for _ in range(rounds):
        digest = hashlib.sha256(blob + digest).digest()
    elapsed_ms = max(0.05, (time.perf_counter() - t0) * 1000.0)
    throughput_mb_s = (chunk_kb * rounds / 1024.0) / (elapsed_ms / 1000.0)
    return {
        "ok": True,
        "provenance": "LIVE_DIRECT",
        "metrics": {
            "throughput_mb_s": round(throughput_mb_s, 3),
            "latency_ms": round(elapsed_ms, 3),
            "digest_ok": 1.0 if len(digest) == 32 else 0.0,
        },
    }
'''


def _build_preset_payload(preset_name: str, campaign_id: str) -> tuple[dict[str, Any], str | None]:
    if preset_name == "sqlite-locks":
        spec = {
            "schema": "xyz.campaign.v1",
            "campaign_id": campaign_id,
            "target_system": "sqlite-locks",
            "description": "Real multi-threaded write contention across SQLite WAL shared, per-file lock, staging fan-in, and SHA-256 CAS.",
            "budget": {
                "max_evals": 320,
                "max_wall_s": 300,
                "replicates": 3,
                "rtb_every_factors": 2,
                "rtb_rel_tol": 0.30,
                "rtb_in_factorial": True,
                "randomize_order": True,
                "max_tier2_pairs": 12,
                "max_tier3_waves": 2,
            },
            "probe": {
                "adapter": "python_callable",
                "script": "probe.py",
                "function": "run_probe",
                "timeout_s": 30,
                "warm_worker": True,
            },
            "factors": [
                {
                    "id": "X1", "name": "Lock Strategy", "group": "X", "baseline": "0", "zero_deploy": True,
                    "levels": {
                        "0": {"label": "wal_shared", "lock_mode": "wal_shared"},
                        "A": {"label": "file_lock", "lock_mode": "file_lock"},
                        "B": {"label": "staging_fanin", "lock_mode": "staging_fanin"},
                        "C": {"label": "cas_sha256", "lock_mode": "cas_sha256"},
                    },
                },
                {
                    "id": "X2", "name": "Writer Concurrency k", "group": "Y", "baseline": "0", "zero_deploy": True,
                    "levels": {
                        "0": {"label": "k2", "concurrency_k": 2},
                        "A": {"label": "k4", "concurrency_k": 4},
                        "B": {"label": "k8", "concurrency_k": 8},
                    },
                },
                {
                    "id": "X3", "name": "Shared File Contention r", "group": "Y", "baseline": "0", "zero_deploy": True,
                    "levels": {
                        "0": {"label": "r0_disjoint", "contention_r": 0.0},
                        "A": {"label": "r25", "contention_r": 0.25},
                        "B": {"label": "r50", "contention_r": 0.50},
                    },
                },
                {
                    "id": "X4", "name": "SQLite Busy Timeout", "group": "Z", "baseline": "0", "zero_deploy": False,
                    "cost_weight": 1.0,
                    "levels": {
                        "0": {"label": "100ms", "busy_timeout_ms": 100},
                        "A": {"label": "1000ms", "busy_timeout_ms": 1000},
                    },
                },
            ],
            "constraints": [],
            "categories": [
                {"id": "Cat-1", "name": "LOW_OPS_BURST", "risk_class": "concurrent_rw", "ops_per_worker": 3, "features": {"ops_per_worker": 3}},
                {"id": "Cat-2", "name": "HEAVY_CONTENTION", "risk_class": "concurrent_rw", "ops_per_worker": 5, "features": {"ops_per_worker": 5}},
            ],
            "metrics": [
                {"id": "ops_per_sec", "direction": "max", "weight": 0.55, "noise_floor_abs": 15.0, "noise_floor_rel": 0.08},
                {"id": "conflicts", "direction": "min", "weight": 0.25, "noise_floor_abs": 1.0, "noise_floor_rel": 0.08},
                {"id": "success_rate", "direction": "max", "weight": 0.20, "hard_fail": {"op": "<", "value": 0.95}, "noise_floor_abs": 0.01},
                {"id": "fs_errors", "direction": "constraint", "hard_fail": {"op": ">", "value": 0.0}},
            ],
        }
        return spec, _PROBE_SQLITE_LOCKS

    if preset_name == "http-service-ro":
        spec = {
            "schema": "xyz.campaign.v1",
            "campaign_id": campaign_id,
            "target_system": "http-service-ro",
            "budget": {
                "max_evals": 120,
                "max_wall_s": 180,
                "replicates": 3,
                "rtb_every_factors": 2,
                "rtb_in_factorial": True,
                "randomize_order": True,
                "max_tier2_pairs": 10,
                "max_tier3_waves": 2,
            },
            "probe": {
                "adapter": "http_ro_probe",
                "url": "http://127.0.0.1:8000/health",
                "method": "GET",
                "timeout_s": 3.0,
            },
            "factors": [
                {"id": "X1", "name": "Client Concurrency", "group": "X", "baseline": "0", "zero_deploy": True, "levels": {"0": {"concurrency": 1}, "A": {"concurrency": 2}, "B": {"concurrency": 4}}},
                {"id": "X2", "name": "Batch Requests", "group": "Y", "baseline": "0", "zero_deploy": True, "levels": {"0": {"requests": 2}, "A": {"requests": 4}, "B": {"requests": 8}}},
                {"id": "X3", "name": "Read Timeout", "group": "Z", "baseline": "0", "zero_deploy": True, "levels": {"0": {"timeout_s": 2.0}, "A": {"timeout_s": 5.0}}},
            ],
            "constraints": [],
            "categories": [
                {"id": "Cat-1", "name": "LOCAL_HEALTH_RO", "risk_class": "read_only", "url": "http://127.0.0.1:8000/health", "features": {"endpoint_id": 1}},
            ],
            "metrics": [
                {"id": "p95_ms", "direction": "min", "weight": 0.50, "noise_floor_abs": 2.0, "noise_floor_rel": 0.10},
                {"id": "throughput_rps", "direction": "max", "weight": 0.50, "noise_floor_abs": 2.0, "noise_floor_rel": 0.10},
                {"id": "http_ok_rate", "direction": "constraint", "hard_fail": {"op": "<", "value": 1.0}},
            ],
        }
        return spec, None

    spec = {
        "schema": "xyz.campaign.v1",
        "campaign_id": campaign_id,
        "target_system": campaign_id,
        "budget": {
            "max_evals": 120,
            "max_wall_s": 300,
            "replicates": 3,
            "rtb_every_factors": 2,
            "rtb_rel_tol": 0.45,
            "rtb_in_factorial": True,
            "randomize_order": True,
            "max_tier2_pairs": 12,
            "max_tier3_waves": 2,
        },
        "probe": {
            "adapter": "python_callable",
            "script": "probe.py",
            "function": "run_probe",
            "timeout_s": 30,
            "warm_worker": True,
        },
        "factors": [
            {"id": "X1", "name": "Chunk Size KB", "group": "X", "baseline": "0", "zero_deploy": True, "levels": {"0": {"chunk_kb": 64}, "A": {"chunk_kb": 128}, "B": {"chunk_kb": 256}}},
            {"id": "X2", "name": "Hash Rounds", "group": "Y", "baseline": "0", "zero_deploy": True, "levels": {"0": {"rounds": 32}, "A": {"rounds": 64}, "B": {"rounds": 128}}},
        ],
        "constraints": [],
        "categories": [
            {"id": "Cat-1", "name": "DEFAULT_WORKLOAD", "risk_class": "reversible_local", "features": {"size": 1}},
        ],
        "metrics": [
            {"id": "throughput_mb_s", "direction": "max", "weight": 0.65, "noise_floor_abs": 5.0, "noise_floor_rel": 0.10},
            {"id": "latency_ms", "direction": "min", "weight": 0.35, "noise_floor_abs": 0.2, "noise_floor_rel": 0.10},
            {"id": "digest_ok", "direction": "constraint", "hard_fail": {"op": "<", "value": 1.0}},
        ],
    }
    return spec, _PROBE_CUSTOM


def init_campaign_dir(
    target_dir: Path,
    *,
    preset: str = "sqlite-locks",
    campaign_id: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Scaffold a runnable XYZ Matrix campaign directory (`campaign.json` + live `probe.py`)."""
    if preset not in PRESET_CATALOG:
        raise ValueError(f"Unknown preset {preset!r}. Available: {', '.join(sorted(PRESET_CATALOG))}")
    target_dir.mkdir(parents=True, exist_ok=True)
    spec_path = target_dir / "campaign.json"
    if spec_path.exists() and not force:
        raise FileExistsError(f"campaign.json already exists at {spec_path} (use --force to overwrite)")

    cid = (campaign_id or target_dir.name or preset).strip()
    spec, probe_src = _build_preset_payload(preset, cid)
    atomic_write_json(spec_path, spec, allowed_root=target_dir)
    created = [str(spec_path)]
    if probe_src is not None:
        probe_path = target_dir / "probe.py"
        atomic_write_bytes(probe_path, probe_src.encode("utf-8"), allowed_root=target_dir)
        created.append(str(probe_path))
    return {"ok": True, "preset": preset, "campaign_id": cid, "dir": str(target_dir), "created": created}
