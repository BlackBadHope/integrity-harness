"""Three fail-closed live probe adapters (`python_callable`, `cli_command`, `http_ro_probe`).

No fallback/placeholder metrics on error: any timeout, exception, redirect block, or parse failure
returns `status='error', provenance='ERROR', metrics={}`.
"""
from __future__ import annotations

import atexit
import collections
import concurrent.futures
import json
import os
import queue
import re
import secrets
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .security import (
    HardWallError,
    assert_no_reparse_in_chain,
    assert_safe_write_path,
    compute_tree_hashes,
    extract_local_cli_files,
    hash_file_raw,
    redact_secrets,
    sanitize_subprocess_env,
    sha256_bytes,
    sha256_text,
    validate_cli_argv,
    validate_loopback_ro_url,
)

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MAX_HTTP_BODY_BYTES = 262144
_SAFE_CAT_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant disallowed: {token!r}")


def _watched_campaign_files(
    res_cdir: Path,
    *,
    extra: list[Path] | None = None,
    ignore_subdirs: tuple[str, ...] = (),
) -> list[Path]:
    """Enumerate canonical state files plus ALL existing files in campaign_dir (full tree mutation snapshot)."""
    files = list(extra or [])
    for fname in (
        "campaign.json",
        "ledger.jsonl",
        "waves.jsonl",
        "xyz_certificate.json",
        "optimal_interaction_matrix.json",
        "FINAL_OPTIMAL_INTERACTION_REPORT.md",
    ):
        files.append(res_cdir / fname)
    skip_dirs = {"__pycache__", ".pytest_cache", *ignore_subdirs}
    if res_cdir.exists():
        for root_s, dirs, fnames in os.walk(str(res_cdir), followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
            root_p = Path(root_s)
            for fn in sorted(fnames):
                if fn.endswith(".lock"):
                    continue
                files.append(root_p / fn)
    return list(dict.fromkeys(files))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker to prevent SSRF bounce off loopback services."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise HardWallError("WALL_1_HTTP_REDIRECT_BLOCKED", f"HTTP {code} redirect blocked fail-closed")


def resolve_factor_values(campaign: dict[str, Any], vector: dict[str, str]) -> dict[str, Any]:
    """Resolve symbolic factor levels ('0','A','B'...) into concrete level dicts from campaign.json."""
    resolved: dict[str, Any] = {}
    for f in campaign.get("factors", []):
        fid = f["id"]
        lvl = str(vector.get(fid, f.get("baseline", "0")))
        lv_obj = (f.get("levels") or {}).get(lvl)
        resolved[fid] = {"level": lvl, "spec": lv_obj}
    return resolved


def _extract_last_json_dict(text: str) -> dict[str, Any] | None:
    lines = [ln.strip() for ln in str(text or "").splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.startswith("{") and ln.endswith("}"):
            try:
                obj = json.loads(ln, parse_constant=_reject_non_finite)
                if isinstance(obj, dict):
                    return obj
            except (json.JSONDecodeError, ValueError):
                continue
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        try:
            obj = json.loads(text[start : end + 1], parse_constant=_reject_non_finite)
            if isinstance(obj, dict):
                return obj
        except (json.JSONDecodeError, ValueError):
            return None
    return None


_WARM_WORKER_SCRIPT = (
    "import contextlib, importlib.util, io, json, os, pathlib, sys\n"
    "script_path = pathlib.Path(sys.argv[1])\n"
    "func_name = sys.argv[2]\n"
    "frame_tag = sys.argv[3]\n"
    "real_out = sys.stdout\n"
    "base_env = dict(os.environ)\n"
    "base_cwd = os.getcwd()\n"
    "spec = importlib.util.spec_from_file_location('_xyz_warm_probe_mod', str(script_path))\n"
    "mod = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(mod)\n"
    "fn = getattr(mod, func_name)\n"
    "real_out.write(frame_tag + ' READY\\n')\n"
    "real_out.flush()\n"
    "for line in sys.stdin:\n"
    "    line = line.strip()\n"
    "    if not line:\n"
    "        continue\n"
    "    req = json.loads(line)\n"
    "    if req.get('cmd') == 'shutdown':\n"
    "        break\n"
    "    req_id = req['req_id']\n"
    "    sdir = req['sandbox_dir']\n"
    "    cap = io.StringIO()\n"
    "    err_s = ''\n"
    "    res_obj = None\n"
    "    try:\n"
    "        os.environ.clear()\n"
    "        os.environ.update(base_env)\n"
    "        os.environ['XYZ_SANDBOX_DIR'] = sdir\n"
    "        os.chdir(sdir)\n"
    "        with contextlib.redirect_stdout(cap):\n"
    "            res_obj = fn(req['payload'])\n"
    "    except Exception as exc:\n"
    "        err_s = f'{type(exc).__name__}: {exc}'\n"
    "    finally:\n"
    "        try:\n"
    "            os.chdir(base_cwd)\n"
    "        except OSError:\n"
    "            pass\n"
    "        os.environ.clear()\n"
    "        os.environ.update(base_env)\n"
    "    wire = {'req_id': req_id, 'ok': err_s == '', 'result': res_obj, 'captured_stdout': cap.getvalue()[:65536], 'error': err_s}\n"
    "    real_out.write(frame_tag + ' ' + json.dumps(wire, ensure_ascii=True, allow_nan=False) + '\\n')\n"
    "    real_out.flush()\n"
)


class _WarmPythonWorker:
    """Persistent subprocess worker for `python_callable` with nonce framing, stderr drain, SHA pin & clean kill."""

    def __init__(self, script_path: Path, func_name: str, script_sha: str, max_calls: int = 256) -> None:
        self.script_path = script_path
        self.func_name = func_name
        self.script_sha = script_sha
        self.max_calls = max(1, int(max_calls))
        self.calls = 0
        self.frame_tag = f"__XYZF_{secrets.token_hex(8)}__"
        self._stderr_buf: collections.deque[str] = collections.deque(maxlen=64)
        self._out_q: queue.Queue[str | None] = queue.Queue()
        self._proc: subprocess.Popen[str] | None = None
        self._start()

    def _start(self) -> None:
        env = sanitize_subprocess_env({"PYTHONUTF8": "1"})
        self._proc = subprocess.Popen(
            [sys.executable, "-c", _WARM_WORKER_SCRIPT, str(self.script_path), self.func_name, self.frame_tag],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            creationflags=_NO_WINDOW,
        )

        def _drain_stderr(pipe: Any) -> None:
            try:
                for ln in pipe:
                    self._stderr_buf.append(ln[:512])
            except Exception:
                pass

        def _read_stdout(pipe: Any) -> None:
            try:
                for ln in pipe:
                    self._out_q.put(ln)
            except Exception:
                pass
            finally:
                self._out_q.put(None)

        threading.Thread(target=_drain_stderr, args=(self._proc.stderr,), daemon=True).start()
        threading.Thread(target=_read_stdout, args=(self._proc.stdout,), daemon=True).start()

        deadline = time.monotonic() + 30.0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                self.close()
                raise RuntimeError("warm_worker_startup_timeout")
            try:
                ln = self._out_q.get(timeout=min(1.0, rem))
            except queue.Empty:
                continue
            if ln is None:
                err = "".join(self._stderr_buf)[-300:]
                self.close()
                raise RuntimeError(f"warm_worker_exited_during_startup: {err}")
            if ln.strip() == f"{self.frame_tag} READY":
                return

    def is_alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None and self.calls < self.max_calls

    def call(self, payload: dict[str, Any], sandbox_dir: str, timeout_s: float) -> tuple[bool, dict[str, Any] | None, str]:
        if not self.is_alive() or self._proc is None or self._proc.stdin is None:
            return False, None, "warm_worker_not_alive"
        req_id = secrets.token_hex(8)
        wire = json.dumps({"req_id": req_id, "sandbox_dir": sandbox_dir, "payload": payload}, ensure_ascii=True)
        try:
            self._proc.stdin.write(wire + "\n")
            self._proc.stdin.flush()
        except Exception as exc:
            self.close()
            return False, None, f"warm_worker_stdin_error: {exc}"
        prefix = self.frame_tag + " "
        deadline = time.monotonic() + float(timeout_s)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                self.close()
                return False, None, f"python_callable timeout after {timeout_s}s"
            try:
                ln = self._out_q.get(timeout=min(0.5, rem))
            except queue.Empty:
                continue
            if ln is None:
                err = "".join(self._stderr_buf)[-300:]
                self.close()
                return False, None, f"warm_worker_eof: {err}"
            if ln.startswith(prefix):
                raw_json = ln[len(prefix):].strip()
                try:
                    msg = json.loads(raw_json, parse_constant=_reject_non_finite)
                except Exception as exc:
                    self.close()
                    return False, None, f"warm_worker_corrupt_frame: {exc}"
                if msg.get("req_id") != req_id:
                    self.close()
                    return False, None, "warm_worker_req_id_mismatch"
                self.calls += 1
                return True, msg, "".join(self._stderr_buf)[-300:]

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None and proc.stdin is not None:
                try:
                    proc.stdin.write('{"cmd":"shutdown"}\n')
                    proc.stdin.flush()
                    proc.stdin.close()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    pass
            if proc.poll() is None:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                        capture_output=True,
                        timeout=5.0,
                        creationflags=_NO_WINDOW,
                    )
                else:
                    proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
        except Exception:
            pass


_WARM_LOCK = threading.Lock()
_WARM_WORKERS: dict[tuple[str, str], _WarmPythonWorker] = {}


def close_warm_workers() -> None:
    """Cleanly terminate all active persistent warm python_callable workers."""
    with _WARM_LOCK:
        workers = list(_WARM_WORKERS.values())
        _WARM_WORKERS.clear()
    for w in workers:
        w.close()


atexit.register(close_warm_workers)


def _get_or_spawn_warm_worker(script_path: Path, func_name: str, max_calls: int) -> _WarmPythonWorker:
    _, cur_sha, _ = hash_file_raw(script_path)
    key = (str(script_path), func_name)
    with _WARM_LOCK:
        existing = _WARM_WORKERS.get(key)
        if existing is not None and existing.is_alive() and existing.script_sha == cur_sha:
            return existing
        if existing is not None:
            existing.close()
            _WARM_WORKERS.pop(key, None)
        worker = _WarmPythonWorker(script_path, func_name, cur_sha, max_calls=max_calls)
        _WARM_WORKERS[key] = worker
        return worker


def _run_python_callable(
    campaign: dict[str, Any],
    campaign_dir: Path,
    vector: dict[str, str],
    category: dict[str, Any],
    replicate: int,
) -> dict[str, Any]:
    """Execute a probe function in a separate subprocess + temp working dir with pre/post campaign-folder hash check."""
    probe = campaign["probe"]
    script_rel = str(probe.get("script") or "probe.py")
    func_name = str(probe.get("function") or "run_probe")
    timeout_s = float(probe.get("timeout_s", 60.0))
    use_warm = bool(probe.get("warm_worker", False))
    warm_max_calls = int(probe.get("warm_max_calls", 256))

    assert_no_reparse_in_chain(campaign_dir, label="campaign_dir")
    raw_cdir = Path(os.path.abspath(str(campaign_dir)))
    assert_no_reparse_in_chain(raw_cdir, label="campaign_dir")
    unnorm_script = Path(script_rel) if Path(script_rel).is_absolute() else (raw_cdir / script_rel)
    assert_no_reparse_in_chain(unnorm_script, label="probe_script")
    raw_script = Path(os.path.abspath(str(unnorm_script)))
    assert_no_reparse_in_chain(raw_script, label="probe_script")
    script_path = raw_script.resolve()
    try:
        script_path.relative_to(raw_cdir.resolve())
    except ValueError as exc:
        raise HardWallError("WALL_3_PROBE_ESCAPE", f"python_callable script must reside inside campaign_dir: {script_path}") from exc
    if not script_path.exists():
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": sha256_text("MISSING_PROBE_SCRIPT"),
            "error": f"probe script not found: {script_path}",
            "wall_s": 0.0,
            "dispatch_units": 0,
        }

    # Unconditionally watch canonical state & tracked report files (including MISSING tombstones)
    res_cdir = raw_cdir.resolve()
    watched_files = _watched_campaign_files(res_cdir, extra=[script_path])
    pre_tree_sha, _, _ = compute_tree_hashes(res_cdir, watched_files)
    factor_values = resolve_factor_values(campaign, vector)
    payload = {
        "campaign_id": campaign["campaign_id"],
        "target_system": campaign["target_system"],
        "vector": vector,
        "factor_values": factor_values,
        "category": category,
        "replicate": replicate,
        "campaign_dir": str(res_cdir),
        "probe_config": probe.get("config") or {},
    }

    if use_warm:
        t0 = time.perf_counter()
        ok_call = False
        msg: dict[str, Any] | None = None
        err_note = ""
        try:
            with tempfile.TemporaryDirectory(prefix="xyz_probe_") as tmp_dir:
                worker = _get_or_spawn_warm_worker(script_path, func_name, warm_max_calls)
                ok_call, msg, err_note = worker.call(payload, tmp_dir, timeout_s)
        except Exception as exc:
            err_note = str(exc)
        finally:
            post_watched = _watched_campaign_files(res_cdir, extra=[script_path])
            post_tree_sha, _, _ = compute_tree_hashes(res_cdir, post_watched)
            if pre_tree_sha != post_tree_sha:
                close_warm_workers()
                raise HardWallError("WALL_3_PROBE_MUTATED_SOURCE", f"Probe mutated script or campaign directory during run: {script_path}")
        wall_s = round(time.perf_counter() - t0, 4)
        if not ok_call or not isinstance(msg, dict):
            return {
                "status": "error",
                "provenance": "ERROR",
                "metrics": {},
                "raw_out_sha256": sha256_text(err_note or "WARM_ERROR"),
                "error": (err_note or "warm_worker_failed")[:400],
                "wall_s": wall_s,
                "dispatch_units": 0,
            }
        raw_wire = json.dumps(msg.get("result"), ensure_ascii=True, sort_keys=True) if msg.get("ok") else str(msg.get("error") or "")
        stdout_clean, red_hits = redact_secrets((msg.get("captured_stdout") or "") + "\n" + raw_wire)
        stderr_clean, err_hits = redact_secrets(err_note or "")
        raw_sha = sha256_text(stdout_clean)
        if not msg.get("ok"):
            return {
                "status": "error",
                "provenance": "ERROR",
                "metrics": {},
                "raw_out_sha256": raw_sha,
                "redacted": bool(red_hits or err_hits),
                "error": (str(msg.get("error") or stderr_clean or "warm_probe_exception"))[:400],
                "wall_s": wall_s,
                "dispatch_units": 0,
            }
        parsed = msg.get("result")
        if not isinstance(parsed, dict) or not isinstance(parsed.get("metrics"), dict):
            return {
                "status": "error",
                "provenance": "ERROR",
                "metrics": {},
                "raw_out_sha256": raw_sha,
                "redacted": bool(red_hits or err_hits),
                "error": "probe output missing JSON object with 'metrics' dict",
                "wall_s": wall_s,
                "dispatch_units": 0,
            }
        raw_prov = parsed.get("provenance")
        prov = str(raw_prov).strip().upper() if isinstance(raw_prov, str) else ""
        if prov not in ("LIVE_DIRECT", "GROUNDED_MODEL"):
            return {
                "status": "error",
                "provenance": "ERROR",
                "metrics": {},
                "raw_out_sha256": raw_sha,
                "redacted": bool(red_hits or err_hits),
                "error": f"probe output missing explicit provenance (LIVE_DIRECT|GROUNDED_MODEL), got {raw_prov!r}",
                "wall_s": wall_s,
                "dispatch_units": 0,
            }
        return {
            "status": "ok" if bool(parsed.get("ok", True)) else "error",
            "provenance": prov,
            "metrics": parsed["metrics"] if bool(parsed.get("ok", True)) else {},
            "raw_out_sha256": raw_sha,
            "redacted": bool(red_hits or err_hits),
            "notes": str(parsed.get("notes") or "")[:300],
            "anomalies": list(parsed.get("anomalies") or []),
            "wall_s": wall_s,
            "dispatch_units": int(parsed.get("dispatch_units", 0)),
        }

    bootstrap = (
        "import importlib.util, json, sys, pathlib\n"
        "script_path = pathlib.Path(sys.argv[1])\n"
        "func_name = sys.argv[2]\n"
        "payload = json.loads(sys.stdin.read())\n"
        "spec = importlib.util.spec_from_file_location('_xyz_probe_mod', str(script_path))\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "fn = getattr(mod, func_name)\n"
        "res = fn(payload)\n"
        "print(json.dumps(res, ensure_ascii=True, allow_nan=False))\n"
    )

    t0 = time.perf_counter()
    timed_out = False
    proc = None
    try:
        with tempfile.TemporaryDirectory(prefix="xyz_probe_") as tmp_dir:
            env = sanitize_subprocess_env({"XYZ_SANDBOX_DIR": tmp_dir, "PYTHONUTF8": "1"})
            try:
                proc = subprocess.run(
                    [sys.executable, "-c", bootstrap, str(script_path), func_name],
                    input=json.dumps(payload, ensure_ascii=True),
                    capture_output=True,
                    text=True,
                    cwd=tmp_dir,
                    env=env,
                    timeout=timeout_s,
                    creationflags=_NO_WINDOW,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        # Always verify full pre/post directory snapshot even on timeout (catches new/deleted/modified files!)
        post_watched = _watched_campaign_files(res_cdir, extra=[script_path])
        post_tree_sha, _, _ = compute_tree_hashes(res_cdir, post_watched)
        if pre_tree_sha != post_tree_sha:
            raise HardWallError("WALL_3_PROBE_MUTATED_SOURCE", f"Probe mutated script or campaign directory during run: {script_path}")
    wall_s = round(time.perf_counter() - t0, 4)
    if timed_out or proc is None:
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": sha256_text("TIMEOUT"),
            "error": f"python_callable timeout after {timeout_s}s",
            "wall_s": wall_s,
            "dispatch_units": 0,
        }

    stdout_clean, red_hits = redact_secrets(proc.stdout or "")
    stderr_clean, err_hits = redact_secrets(proc.stderr or "")
    raw_sha = sha256_text(stdout_clean)

    if proc.returncode != 0:
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": raw_sha,
            "redacted": bool(red_hits or err_hits),
            "error": (stderr_clean or stdout_clean or f"rc={proc.returncode}")[:400],
            "wall_s": wall_s,
            "dispatch_units": 0,
        }

    parsed = _extract_last_json_dict(stdout_clean)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("metrics"), dict):
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": raw_sha,
            "redacted": bool(red_hits or err_hits),
            "error": "probe output missing JSON object with 'metrics' dict",
            "wall_s": wall_s,
            "dispatch_units": 0,
        }

    raw_prov = parsed.get("provenance")
    prov = str(raw_prov).strip().upper() if isinstance(raw_prov, str) else ""
    if prov not in ("LIVE_DIRECT", "GROUNDED_MODEL"):
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": raw_sha,
            "redacted": bool(red_hits or err_hits),
            "error": f"probe output missing explicit provenance (LIVE_DIRECT|GROUNDED_MODEL), got {raw_prov!r}",
            "wall_s": wall_s,
            "dispatch_units": 0,
        }
    return {
        "status": "ok" if bool(parsed.get("ok", True)) else "error",
        "provenance": prov,
        "metrics": parsed["metrics"] if bool(parsed.get("ok", True)) else {},
        "raw_out_sha256": raw_sha,
        "redacted": bool(red_hits or err_hits),
        "notes": str(parsed.get("notes") or "")[:300],
        "anomalies": list(parsed.get("anomalies") or []),
        "wall_s": wall_s,
        "dispatch_units": int(parsed.get("dispatch_units", 0)),
    }


def _render_template_token(tok: str, subs: dict[str, str]) -> str:
    out = tok
    for k, v in subs.items():
        out = out.replace("{" + k + "}", str(v))
    return out


def _run_cli_command(
    campaign: dict[str, Any],
    campaign_dir: Path,
    vector: dict[str, str],
    category: dict[str, Any],
    replicate: int,
) -> dict[str, Any]:
    """Fail-closed CLI command probe (`shell=False`, allowlist argv, secret env stripped, JSON metrics)."""
    probe = campaign["probe"]
    argv_tmpl = probe.get("argv")
    if not isinstance(argv_tmpl, list) or not argv_tmpl:
        raise HardWallError("WALL_3_INVALID_ARGV", "cli_command probe requires non-empty 'argv' list")
    timeout_s = float(probe.get("timeout_s", 60.0))

    assert_no_reparse_in_chain(campaign_dir, label="cli_campaign_dir")
    raw_cdir = Path(os.path.abspath(str(campaign_dir)))
    assert_no_reparse_in_chain(raw_cdir, label="cli_campaign_dir")
    res_cdir = raw_cdir.resolve()

    subs: dict[str, str] = {
        "python": sys.executable,
        "category": str(category["id"]),
        "replicate": str(replicate),
        "campaign_dir": str(res_cdir),
    }
    for fid, info in resolve_factor_values(campaign, vector).items():
        subs[fid] = str(info["level"])
        spec = info.get("spec")
        if isinstance(spec, dict) and "val" in spec:
            subs[f"{fid}_val"] = str(spec["val"])

    argv = [_render_template_token(str(t), subs) for t in argv_tmpl]
    safe_argv = validate_cli_argv(argv)

    cli_local_files = extract_local_cli_files(safe_argv, raw_cdir)
    watched_files = _watched_campaign_files(res_cdir, extra=cli_local_files)
    pre_tree_sha, _, _ = compute_tree_hashes(res_cdir, watched_files)

    t0 = time.perf_counter()
    timed_out = False
    proc = None
    try:
        with tempfile.TemporaryDirectory(prefix="xyz_cli_") as tmp_dir:
            env = sanitize_subprocess_env({"XYZ_SANDBOX_DIR": tmp_dir, "PYTHONUTF8": "1"})
            try:
                proc = subprocess.run(
                    safe_argv,
                    capture_output=True,
                    text=True,
                    cwd=tmp_dir,
                    env=env,
                    timeout=timeout_s,
                    shell=False,
                    creationflags=_NO_WINDOW,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        post_watched = _watched_campaign_files(res_cdir, extra=cli_local_files)
        post_tree_sha, _, _ = compute_tree_hashes(res_cdir, post_watched)
        if pre_tree_sha != post_tree_sha:
            raise HardWallError("WALL_3_PROBE_MUTATED_SOURCE", "cli_command mutated campaign directory files during run")
    wall_s = round(time.perf_counter() - t0, 4)
    if timed_out or proc is None:
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": sha256_text("TIMEOUT"),
            "error": f"cli_command timeout after {timeout_s}s",
            "wall_s": wall_s,
            "dispatch_units": 0,
        }
    stdout_clean, red_hits = redact_secrets(proc.stdout or "")
    stderr_clean, err_hits = redact_secrets(proc.stderr or "")
    raw_sha = sha256_text(stdout_clean)
    if proc.returncode != 0:
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": raw_sha,
            "redacted": bool(red_hits or err_hits),
            "error": (stderr_clean or f"rc={proc.returncode}")[:400],
            "wall_s": wall_s,
            "dispatch_units": 0,
        }
    parsed = _extract_last_json_dict(stdout_clean)
    if isinstance(parsed, dict) and parsed.get("ok") is False:
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": raw_sha,
            "redacted": bool(red_hits or err_hits),
            "error": str(parsed.get("error") or "cli_command reported ok=false")[:400],
            "wall_s": wall_s,
            "dispatch_units": 0,
        }
    require_json = bool(probe.get("require_json", True))
    if require_json and not isinstance(parsed, dict):
        return {
            "status": "error",
            "provenance": "ERROR",
            "metrics": {},
            "raw_out_sha256": raw_sha,
            "redacted": bool(red_hits or err_hits),
            "error": "cli_command stdout missing JSON object (fail-closed)",
            "wall_s": wall_s,
            "dispatch_units": 0,
        }
    metrics: dict[str, Any] = {}
    if isinstance(parsed, dict) and isinstance(parsed.get("metrics"), dict):
        metrics = dict(parsed["metrics"])
    elif isinstance(parsed, dict):
        for k, v in parsed.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                metrics[k] = v
    metrics.setdefault("wall_ms", round(wall_s * 1000.0, 3))
    metrics.setdefault("rc_ok", 1.0)
    return {
        "status": "ok",
        "provenance": "LIVE_DIRECT",
        "metrics": metrics,
        "raw_out_sha256": raw_sha,
        "redacted": bool(red_hits or err_hits),
        "wall_s": wall_s,
        "dispatch_units": 0,
    }


def _run_http_ro_probe(
    campaign: dict[str, Any],
    vector: dict[str, str],
    category: dict[str, Any],
) -> dict[str, Any]:
    """Loopback-only GET/HEAD HTTP latency & throughput probe with fail-closed SSRF/redirect defense."""
    probe = campaign["probe"]
    factor_values = resolve_factor_values(campaign, vector)

    url_tmpl = str(category.get("url") or probe.get("url") or "http://127.0.0.1:8000/health")
    method = str(probe.get("method") or "GET").upper()
    concurrency = int(probe.get("concurrency", 1))
    requests_n = int(probe.get("requests", 4))
    timeout_s = float(probe.get("timeout_s", 4.0))

    for info in factor_values.values():
        spec = info.get("spec")
        if not isinstance(spec, dict):
            continue
        if "url" in spec:
            url_tmpl = str(spec["url"])
        if "port" in spec:
            url_tmpl = url_tmpl.replace("{port}", str(spec["port"]))
        if "concurrency" in spec:
            concurrency = max(1, min(32, int(spec["concurrency"])))
        if "requests" in spec:
            requests_n = max(1, min(128, int(spec["requests"])))
        if "timeout_s" in spec:
            timeout_s = max(0.2, min(30.0, float(spec["timeout_s"])))

    safe_url, safe_method = validate_loopback_ro_url(url_tmpl, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())

    def _one_req(_idx: int) -> tuple[bool, float, int, str]:
        req = urllib.request.Request(safe_url, method=safe_method)
        t_req = time.perf_counter()
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                body = resp.read(MAX_HTTP_BODY_BYTES)
                ms = (time.perf_counter() - t_req) * 1000.0
                return (200 <= int(resp.status) < 300), ms, int(resp.status), sha256_bytes(body)[:16]
        except HardWallError:
            raise
        except Exception as exc:
            ms = (time.perf_counter() - t_req) * 1000.0
            return False, ms, 0, str(exc)[:80]

    t0 = time.perf_counter()
    latencies: list[float] = []
    ok_count = 0
    digests: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futs = [pool.submit(_one_req, i) for i in range(requests_n)]
        for fut in futs:
            ok_req, ms, _code, tag = fut.result()
            latencies.append(ms)
            if ok_req:
                ok_count += 1
            digests.append(tag)
    wall_s = max(1e-6, time.perf_counter() - t0)

    lat_sorted = sorted(latencies)
    p50 = statistics.median(lat_sorted) if lat_sorted else 0.0
    p95_idx = min(len(lat_sorted) - 1, max(0, int(round(0.95 * (len(lat_sorted) - 1)))))
    p95 = lat_sorted[p95_idx] if lat_sorted else 0.0
    ok_rate = ok_count / max(1, requests_n)
    rps = requests_n / wall_s

    return {
        "status": "ok" if ok_count > 0 else "error",
        "provenance": "LIVE_DIRECT" if ok_count > 0 else "ERROR",
        "metrics": (
            {
                "p50_ms": round(p50, 3),
                "p95_ms": round(p95, 3),
                "throughput_rps": round(rps, 3),
                "http_ok_rate": round(ok_rate, 4),
            }
            if ok_count > 0
            else {}
        ),
        "raw_out_sha256": sha256_text("|".join(digests)),
        "redacted": False,
        "wall_s": round(wall_s, 4),
        "dispatch_units": 0,
    }


def execute_probe(
    campaign: dict[str, Any],
    campaign_dir: Path,
    vector: dict[str, str],
    category: dict[str, Any],
    replicate: int,
) -> dict[str, Any]:
    """Dispatch to the configured fail-closed probe adapter."""
    adapter = str(campaign["probe"]["adapter"]).strip()
    if adapter == "python_callable":
        return _run_python_callable(campaign, campaign_dir, vector, category, replicate)
    if adapter == "cli_command":
        return _run_cli_command(campaign, campaign_dir, vector, category, replicate)
    if adapter == "http_ro_probe":
        return _run_http_ro_probe(campaign, vector, category)
    raise HardWallError("WALL_3_UNKNOWN_ADAPTER", f"Unsupported adapter: {adapter}")
