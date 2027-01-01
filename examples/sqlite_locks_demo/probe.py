"""Live multi-threaded lock strategy probe (SQLite WAL vs File-Lock vs Staging Fan-in vs SHA-256 CAS)."""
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
            (target_dir / f"mod_{i:02d}.py").write_text(f"VAL = {i}\n", encoding="utf-8")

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
                                fp.write_text(f"VAL = {wid * 100 + op}\n", encoding="utf-8")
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
                        patch_file.write_text(json.dumps({"target": fp.name, "body": f"VAL = {wid * 100 + op}\n"}), encoding="utf-8")
                    else:
                        ok_cas = False
                        for _ in range(6):
                            try:
                                pre = hashlib.sha256(fp.read_bytes()).hexdigest()
                                tmp = target_dir / f".{fp.name}.w{wid}_{op}.tmp"
                                tmp.write_text(f"VAL = {wid * 100 + op}\n", encoding="utf-8")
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
