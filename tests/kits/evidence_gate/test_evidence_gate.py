"""Unit and end-to-end tests for evidence-gate and its Agensi Skill Pack."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from evidence_gate.core import main
from evidence_gate.runner import find_cached_pass, parse_test_count
from evidence_gate.storage import (
    BusyError,
    FileLease,
    PolicyError,
    append_jsonl,
    environment_fingerprint,
    hash_artifacts,
    json_digest,
    load_jsonl,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_PACK_DIR = REPO_ROOT / "agensi-skill-pack"
AGENSI_TEST_SCRIPT = SKILL_PACK_DIR / "evidence-test-gate" / "scripts" / "evidence_test.py"
AGENSI_MONITOR_SCRIPT = SKILL_PACK_DIR / "evidence-monitor-gate" / "scripts" / "evidence_monitor.py"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        rc = main(argv)
    return rc, stdout_buf.getvalue(), stderr_buf.getvalue()


def _future_utc(seconds: int = 3600) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def _past_utc(seconds: int = 60) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


class TestStorageAndHelpers(unittest.TestCase):
    def test_hash_artifacts_file_determinism_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app.py"
            target.write_text("x = 1\n", encoding="utf-8")
            d1, c1 = hash_artifacts([str(target)])
            d2, c2 = hash_artifacts([str(target), str(target)])
            self.assertEqual(d1, d2)
            self.assertEqual(c1, 1)
            self.assertEqual(c2, 1)

            target.write_text("x = 2\n", encoding="utf-8")
            d3, c3 = hash_artifacts([str(target)])
            self.assertNotEqual(d1, d3)
            self.assertEqual(c3, 1)

    def test_hash_artifacts_directory_ignores_cache_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            (root / "__pycache__").mkdir(parents=True)
            (root / ".git").mkdir(parents=True)
            (root / "node_modules").mkdir(parents=True)
            (root / "core.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "__pycache__" / "core.pyc").write_bytes(b"\x00\x01")
            (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (root / "node_modules" / "a.js").write_text("module.exports = 1;\n", encoding="utf-8")

            d1, c1 = hash_artifacts([str(root)])
            self.assertEqual(c1, 1)

            # Mutating ignored cache dirs must not alter the digest.
            (root / "__pycache__" / "core.pyc").write_bytes(b"\xff\xfe\xfd")
            d2, c2 = hash_artifacts([str(root)])
            self.assertEqual(d1, d2)
            self.assertEqual(c2, 1)

    def test_expanded_ignored_names_and_stat_cache_one_byte_invalidation(self) -> None:
        from unittest import mock

        from evidence_gate import storage

        expected_ignored = {
            "dist", "build", "target", "vendor", ".next", ".nuxt", "coverage",
            ".terraform", ".tox", ".cache", "venv", ".venv", ".evidence-gate",
            "node_modules", ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
        }
        self.assertTrue(expected_ignored.issubset(storage.IGNORED_NAMES))

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "repo"
            repo.mkdir()
            ignored_samples = (
                "dist", "build", "target", "vendor", ".next", ".nuxt", "coverage", ".terraform", ".tox", "venv",
            )
            for name in ignored_samples:
                (repo / name).mkdir()
                (repo / name / "ignored.txt").write_text("noise\n", encoding="utf-8")
            target = repo / "app.py"
            target.write_text("value = 'aaaaaa'\n", encoding="utf-8")
            past = time.time() - 5.0
            os.utime(target, (past, past))
            cache_file = tmp / "stat_cache.json"

            # Cold pass populates stat_cache.json
            d1, c1 = hash_artifacts([str(repo)], stat_cache_path=cache_file)
            self.assertEqual(c1, 1)
            self.assertTrue(cache_file.is_file())

            # Warm pass must reuse stat cache without reading file bytes!
            with mock.patch.object(storage, "_sha256_file", wraps=storage._sha256_file) as spy:
                d2, c2 = hash_artifacts([str(repo)], stat_cache_path=cache_file)
                self.assertEqual(d1, d2)
                self.assertEqual(c2, 1)
                self.assertEqual(spy.call_count, 0)

            # 1-byte edit (same length!) MUST invalidate cached digest
            target.write_text("value = 'aaaaab'\n", encoding="utf-8")
            d3, c3 = hash_artifacts([str(repo)], stat_cache_path=cache_file)
            self.assertEqual(c3, 1)
            self.assertNotEqual(d1, d3)

            # Racy-mtime window (<10ms from cache write) forces rehash even if mtime & size unchanged
            raw_cache = json.loads(cache_file.read_text(encoding="utf-8"))
            target_mtime_ns = target.stat().st_mtime_ns
            raw_cache["written_ns"] = target_mtime_ns + 2_000_000  # 2ms < 10ms racy window
            cache_file.write_text(json.dumps(raw_cache), encoding="utf-8")
            # Overwrite 1 byte and restore exact previous mtime_ns
            target.write_text("value = 'aaaaac'\n", encoding="utf-8")
            os.utime(target, ns=(target_mtime_ns, target_mtime_ns))
            d4, _ = hash_artifacts([str(repo)], stat_cache_path=cache_file)
            self.assertNotEqual(d3, d4)

    def test_stat_cache_monorepo_2500_files_warm_hit_speedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            repo = tmp / "monorepo"
            past = time.time() - 5.0
            payload = ("x" * 2048 + "\n").encode("ascii")
            for sub_i in range(25):
                sub = repo / f"pkg_{sub_i:02d}"
                sub.mkdir(parents=True)
                for file_i in range(100):
                    fp = sub / f"mod_{file_i:03d}.py"
                    fp.write_bytes(payload)
                    os.utime(fp, (past, past))
            # Add ignored build output that should be skipped completely
            (repo / "dist").mkdir()
            for idx in range(50):
                (repo / "dist" / f"bundle_{idx}.js").write_bytes(payload)

            cache_file = tmp / "stat_cache.json"
            t0 = time.perf_counter()
            d_cold, c_cold = hash_artifacts([str(repo)], stat_cache_path=cache_file)
            t_cold = time.perf_counter() - t0

            t1 = time.perf_counter()
            d_warm, c_warm = hash_artifacts([str(repo)], stat_cache_path=cache_file)
            t_warm = time.perf_counter() - t1

            self.assertEqual(c_cold, 2500)
            self.assertEqual(c_warm, 2500)
            self.assertEqual(d_cold, d_warm)
            self.assertLess(t_warm, t_cold, f"Expected warm hit ({t_warm*1000:.1f}ms) < cold ({t_cold*1000:.1f}ms)")
            self.assertLess(t_warm, 1.0, f"Warm hit on 2,500 files took too long: {t_warm*1000:.1f}ms")

    def test_hash_artifacts_missing_raises_policy_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.py"
            with self.assertRaises(PolicyError):
                hash_artifacts([str(missing)])

    def test_hash_artifacts_symlink_does_not_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            root.mkdir()
            (root / "real.txt").write_text("hello", encoding="utf-8")
            link = root / "self_loop"
            try:
                os.symlink(root, link, target_is_directory=True)
            except OSError:
                self.skipTest("OS/user lacks symlink creation privilege")
            digest, count = hash_artifacts([str(root)])
            self.assertEqual(len(digest), 64)
            self.assertEqual(count, 2)

    def test_environment_fingerprint_depends_on_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            d1, env1 = environment_fingerprint(Path(tmp1))
            d2, _ = environment_fingerprint(Path(tmp1))
            d3, _ = environment_fingerprint(Path(tmp2))
            self.assertEqual(d1, d2)
            self.assertNotEqual(d1, d3)
            self.assertIn("python", env1)

    def test_parse_test_count_formats(self) -> None:
        self.assertEqual(parse_test_count("Ran 15 tests in 0.123s\nOK"), 15)
        self.assertEqual(parse_test_count("Ran 1 test in 0.01s"), 1)
        self.assertEqual(parse_test_count("===== 23 passed in 1.2s ====="), 23)
        self.assertEqual(parse_test_count("Tests run: 8, Failures: 0"), 8)
        self.assertIsNone(parse_test_count("all green, no counter here"))

    def test_file_lease_acquire_busy_and_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "locks" / "job.lock"
            with FileLease(lock_path, stale_seconds=60):
                self.assertTrue(lock_path.exists())
                with self.assertRaises(BusyError):
                    with FileLease(lock_path, stale_seconds=60):
                        pass
            self.assertFalse(lock_path.exists())

    def test_file_lease_reclaims_stale_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "locks" / "stale.lock"
            lock_path.parent.mkdir(parents=True)
            lock_path.write_text('{"pid":999999}', encoding="utf-8")
            old_time = time.time() - 120
            os.utime(lock_path, (old_time, old_time))

            with FileLease(lock_path, stale_seconds=30):
                self.assertTrue(lock_path.exists())
            self.assertFalse(lock_path.exists())

    def test_find_cached_pass_volatile_returns_none(self) -> None:
        recs = [{"evidence_key": "abc", "status": "pass", "completed_epoch": time.time()}]
        self.assertIsNone(find_cached_pass(recs, "abc", "volatile", 0))


class TestRunEvidence(unittest.TestCase):
    def _base_args(self, tmp: Path, artifact: Path, extra: list[str] | None = None) -> list[str]:
        args = [
            "run",
            "--kind",
            "targeted",
            "--suite-id",
            "unit-sample",
            "--reason",
            "verify sample",
            "--artifact",
            str(artifact),
            "--cwd",
            str(tmp),
            "--ledger",
            str(tmp / "ledger.jsonl"),
            "--logs-dir",
            str(tmp / "logs"),
            "--json",
        ]
        if extra:
            args.extend(extra)
        return args

    def test_run_executes_then_hits_cache_without_reexecuting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "module.py"
            art.write_text("VALUE = 1\n", encoding="utf-8")
            counter = tmp / "counter.txt"
            script = (
                f"from pathlib import Path; p = Path({str(counter)!r}); "
                "n = int(p.read_text()) + 1 if p.exists() else 1; "
                "p.write_text(str(n)); print('Ran 4 tests in 0.01s')"
            )
            cmd = ["--", sys.executable, "-c", script]

            rc1, out1, err1 = _run_cli(self._base_args(tmp, art) + cmd)
            self.assertEqual(rc1, 0, err1)
            j1 = json.loads(out1.strip())
            self.assertEqual(j1["decision"], "EXECUTED")
            self.assertEqual(j1["executed"], 1)
            self.assertEqual(j1["cached"], 0)
            self.assertEqual(j1["tests"], 4)
            self.assertEqual(counter.read_text(encoding="utf-8"), "1")
            self.assertTrue(Path(j1["log"]).exists())

            # Second identical run must hit cache and NOT increment counter.
            rc2, out2, err2 = _run_cli(self._base_args(tmp, art) + cmd)
            self.assertEqual(rc2, 0, err2)
            j2 = json.loads(out2.strip())
            self.assertEqual(j2["decision"], "SKIP_CACHED_PASS")
            self.assertEqual(j2["executed"], 0)
            self.assertEqual(j2["cached"], 1)
            self.assertEqual(j2["command_calls"], 0)
            self.assertEqual(j2["tests"], 4)
            self.assertEqual(counter.read_text(encoding="utf-8"), "1")

            # Ledger has both executed and skipped_cached_pass records.
            records = load_jsonl(tmp / "ledger.jsonl")
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0]["decision"], "executed")
            self.assertEqual(records[1]["decision"], "skipped_cached_pass")

    def test_run_invalidates_cache_when_artifact_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "module.py"
            art.write_text("VALUE = 1\n", encoding="utf-8")
            cmd = ["--", sys.executable, "-c", "print('2 passed')"]

            rc1, out1, _ = _run_cli(self._base_args(tmp, art) + cmd)
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out1.strip())["decision"], "EXECUTED")

            art.write_text("VALUE = 2\n", encoding="utf-8")
            rc2, out2, _ = _run_cli(self._base_args(tmp, art) + cmd)
            self.assertEqual(rc2, 0)
            j2 = json.loads(out2.strip())
            self.assertEqual(j2["decision"], "EXECUTED")
            self.assertNotEqual(json.loads(out1.strip())["key"], j2["key"])

    def test_run_failure_is_not_cached_and_prints_tail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "module.py"
            art.write_text("VALUE = 1\n", encoding="utf-8")
            cmd = [
                "--",
                sys.executable,
                "-c",
                "import sys; print('line1'); print('boom_error', file=sys.stderr); sys.exit(4)",
            ]

            rc1, out1, _ = _run_cli(self._base_args(tmp, art, ["--failure-tail-lines", "5"]) + cmd)
            self.assertEqual(rc1, 4)
            self.assertIn("failure_tail:", out1)
            self.assertIn("boom_error", out1)

            rc2, out2, _ = _run_cli(self._base_args(tmp, art, ["--failure-tail-lines", "5"]) + cmd)
            self.assertEqual(rc2, 4)
            first_line = out2.splitlines()[0]
            self.assertEqual(json.loads(first_line)["decision"], "EXECUTED")

    def test_run_force_requires_force_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "module.py"
            art.write_text("x = 1\n", encoding="utf-8")
            rc, _, err = _run_cli(
                [*self._base_args(tmp, art, ["--force"]), "--", sys.executable, "-c", "print('ok')"]
            )
            self.assertEqual(rc, 2)
            self.assertIn("REJECTED", err)

    def test_run_force_with_reason_bypasses_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "module.py"
            art.write_text("x = 1\n", encoding="utf-8")
            cmd = ["--", sys.executable, "-c", "print('ok')"]

            rc1, _, _ = _run_cli(self._base_args(tmp, art) + cmd)
            self.assertEqual(rc1, 0)

            rc2, out2, _ = _run_cli(
                self._base_args(tmp, art, ["--force", "--force-reason", "reverify after restart"]) + cmd
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2.strip())["decision"], "EXECUTED")
            records = load_jsonl(tmp / "ledger.jsonl")
            self.assertEqual(records[-1]["force_reason"], "reverify after restart")

    def test_run_ttl_freshness_caches_and_expires(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "smoke.py"
            art.write_text("print('ok')\n", encoding="utf-8")
            cmd = ["--", sys.executable, "-c", "print('ok')"]

            rc1, out1, _ = _run_cli(
                self._base_args(tmp, art, ["--freshness", "ttl", "--ttl-seconds", "60"]) + cmd
            )
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out1.strip())["decision"], "EXECUTED")

            # Still fresh within 60s TTL.
            rc2, out2, _ = _run_cli(
                self._base_args(tmp, art, ["--freshness", "ttl", "--ttl-seconds", "60"]) + cmd
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2.strip())["decision"], "SKIP_CACHED_PASS")

            # Backdate ledger entries to simulate TTL expiry.
            ledger = tmp / "ledger.jsonl"
            records = load_jsonl(ledger)
            ledger.unlink()
            for rec in records:
                rec["completed_epoch"] = time.time() - 120
                append_jsonl(ledger, rec)

            rc3, out3, _ = _run_cli(
                self._base_args(tmp, art, ["--freshness", "ttl", "--ttl-seconds", "60"]) + cmd
            )
            self.assertEqual(rc3, 0)
            self.assertEqual(json.loads(out3.strip())["decision"], "EXECUTED")

    def test_run_ttl_non_positive_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "a.py"
            art.write_text("x = 1\n", encoding="utf-8")
            rc, _, err = _run_cli(
                [
                    *self._base_args(tmp, art, ["--freshness", "ttl", "--ttl-seconds", "0"]),
                    "--",
                    sys.executable,
                    "-c",
                    "print('ok')",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertIn("--ttl-seconds", err)

    def test_run_volatile_does_not_require_artifact_and_never_caches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            args = [
                "run",
                "--kind",
                "smoke",
                "--suite-id",
                "volatile-smoke",
                "--reason",
                "live check",
                "--freshness",
                "volatile",
                "--cwd",
                str(tmp),
                "--ledger",
                str(tmp / "ledger.jsonl"),
                "--logs-dir",
                str(tmp / "logs"),
                "--json",
                "--",
                sys.executable,
                "-c",
                "print('live')",
            ]
            rc1, out1, _ = _run_cli(args)
            rc2, out2, _ = _run_cli(args)
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out1.strip())["decision"], "EXECUTED")
            self.assertEqual(json.loads(out2.strip())["decision"], "EXECUTED")

    def test_run_nonexistent_artifact_and_missing_command_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            rc1, _, err1 = _run_cli(
                [
                    "run",
                    "--artifact",
                    str(tmp / "does-not-exist.py"),
                    "--cwd",
                    str(tmp),
                    "--",
                    sys.executable,
                    "-c",
                    "print(1)",
                ]
            )
            self.assertEqual(rc1, 2)
            self.assertIn("artifact does not exist", err1)

            rc2, _, err2 = _run_cli(
                [
                    "run",
                    "--kind",
                    "smoke",
                    "--suite-id",
                    "s1",
                    "--reason",
                    "r1",
                    "--freshness",
                    "volatile",
                    "--cwd",
                    str(tmp),
                ]
            )
            self.assertEqual(rc2, 2)
            self.assertIn("command is required", err2)

    def test_run_zero_flag_defaults_cold_then_warm_and_invalidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            src = tmp / "app.py"
            src.write_text("VALUE = 1\n", encoding="utf-8")
            cmd_list = [sys.executable, "-c", "print('ok')"]
            expected_suite = f"auto-{json_digest(cmd_list)[:10]}"

            # Minimal flags (no --kind, --suite-id, --reason, --artifact) -> cold EXECUTED, then warm SKIP_CACHED_PASS.
            base = [
                "run",
                "--cwd",
                str(tmp),
                "--ledger",
                str(tmp / "ledger.jsonl"),
                "--logs-dir",
                str(tmp / "logs"),
                "--json",
                "--",
                *cmd_list,
            ]
            rc1, out1, err1 = _run_cli(base)
            self.assertEqual(rc1, 0, err1)
            j1 = json.loads(out1.strip())
            self.assertEqual(j1["decision"], "EXECUTED")
            self.assertEqual(j1["kind"], "targeted")
            self.assertEqual(j1["suite"], expected_suite)

            rc2, out2, err2 = _run_cli(base)
            self.assertEqual(rc2, 0, err2)
            j2 = json.loads(out2.strip())
            self.assertEqual(j2["decision"], "SKIP_CACHED_PASS")
            self.assertEqual(j2["command_calls"], 0)
            self.assertEqual(j2["suite"], expected_suite)

            records = load_jsonl(tmp / "ledger.jsonl")
            self.assertEqual(records[0]["reason"], "cli-run")
            self.assertEqual(records[0]["suite_id"], expected_suite)

            # Mutating any file inside default cwd invalidates the cache.
            src.write_text("VALUE = 2\n", encoding="utf-8")
            rc3, out3, err3 = _run_cli(base)
            self.assertEqual(rc3, 0, err3)
            self.assertEqual(json.loads(out3.strip())["decision"], "EXECUTED")

    def test_run_pure_zero_flag_cli_invocation_cold_to_warm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            proj = tmp / "proj"
            proj.mkdir()
            (proj / "mod.py").write_text("x = 1\n", encoding="utf-8")
            state_dir = tmp / "state"
            env = {**os.environ, "EVIDENCE_GATE_HOME": str(state_dir)}
            shim = REPO_ROOT / "evidence_gate_cli.py"
            cmd = [sys.executable, str(shim), "run", "--", sys.executable, "-c", "print('ok')"]

            r1 = subprocess.run(cmd, cwd=proj, env=env, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("decision=EXECUTED", r1.stdout)
            self.assertIn("kind=targeted", r1.stdout)

            r2 = subprocess.run(cmd, cwd=proj, env=env, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("decision=SKIP_CACHED_PASS", r2.stdout)

            # Shorthand without `run` (`evidence_gate_cli.py -- ...`) hits the exact same cache key.
            shorthand = [sys.executable, str(shim), "--", sys.executable, "-c", "print('ok')"]
            r3 = subprocess.run(shorthand, cwd=proj, env=env, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertIn("decision=SKIP_CACHED_PASS", r3.stdout)

    def test_run_busy_lock_returns_exit_75(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "a.py"
            art.write_text("x = 1\n", encoding="utf-8")
            cmd_list = [sys.executable, "-c", "print('ok')"]
            art_digest, _ = hash_artifacts([str(art)])
            env_digest, _ = environment_fingerprint(tmp.absolute())
            cmd_digest = json_digest(cmd_list)
            evidence_key = json_digest(
                {
                    "policy_version": 1,
                    "kind": "targeted",
                    "suite_id": "unit-sample",
                    "artifact_digest": art_digest,
                    "environment_digest": env_digest,
                    "command_digest": cmd_digest,
                }
            )
            lock_file = tmp / "locks" / f"{evidence_key}.lock"
            lock_file.parent.mkdir(parents=True)
            lock_file.write_text('{"pid":1234}', encoding="utf-8")

            rc, _, err = _run_cli([*self._base_args(tmp, art), "--", *cmd_list])
            self.assertEqual(rc, 75)
            self.assertIn("SKIP_BUSY", err)

    def test_run_verbose_and_text_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "a.py"
            art.write_text("x = 1\n", encoding="utf-8")
            rc, out, _ = _run_cli(
                [
                    "run",
                    "--kind",
                    "static",
                    "--suite-id",
                    "lint-check",
                    "--reason",
                    "check verbose",
                    "--artifact",
                    str(art),
                    "--cwd",
                    str(tmp),
                    "--ledger",
                    str(tmp / "ledger.jsonl"),
                    "--logs-dir",
                    str(tmp / "logs"),
                    "--verbose",
                    "--",
                    sys.executable,
                    "-c",
                    "print('VERBOSE_MARKER_OK')",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertIn("evidence decision=EXECUTED status=pass", out)
            self.assertIn("VERBOSE_MARKER_OK", out)


class TestObserveMonitor(unittest.TestCase):
    def _obs_args(
        self,
        tmp: Path,
        deadline: str,
        extra: list[str] | None = None,
        monitor_id: str = "ci-watch",
    ) -> list[str]:
        args = [
            "observe",
            "--monitor-id",
            monitor_id,
            "--reason",
            "watch job",
            "--deadline-utc",
            deadline,
            "--cwd",
            str(tmp),
            "--state-dir",
            str(tmp / "monitors"),
            "--ledger",
            str(tmp / "ledger.jsonl"),
            "--logs-dir",
            str(tmp / "logs"),
            "--json",
        ]
        if extra:
            args.extend(extra)
        return args

    def test_observe_rate_limits_and_force_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            dl = _future_utc()
            cmd = ["--", sys.executable, "-c", "print('pending')"]

            rc1, out1, _ = _run_cli(self._obs_args(tmp, dl, ["--min-interval-seconds", "300"]) + cmd)
            self.assertEqual(rc1, 0)
            j1 = json.loads(out1.strip())
            self.assertEqual(j1["decision"], "SAMPLED")
            self.assertEqual(j1["sample"], 1)
            self.assertEqual(j1["unchanged"], 0)

            rc2, out2, _ = _run_cli(self._obs_args(tmp, dl, ["--min-interval-seconds", "300"]) + cmd)
            self.assertEqual(rc2, 0)
            j2 = json.loads(out2.strip())
            self.assertEqual(j2["decision"], "SKIP_TOO_SOON")
            self.assertEqual(j2["executed"], 0)
            self.assertGreaterEqual(j2["next_in_seconds"], 1)

            rc3, out3, _ = _run_cli(
                self._obs_args(
                    tmp,
                    dl,
                    ["--min-interval-seconds", "300", "--force", "--force-reason", "manual recheck"],
                )
                + cmd
            )
            self.assertEqual(rc3, 0)
            j3 = json.loads(out3.strip())
            self.assertEqual(j3["decision"], "SAMPLED")
            self.assertEqual(j3["sample"], 2)
            self.assertEqual(j3["unchanged"], 1)

    def test_observe_stops_after_max_unchanged_and_resets_on_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            dl = _future_utc()
            state_file = tmp / "probe.txt"
            state_file.write_text("STATE_A", encoding="utf-8")
            cmd = [
                "--",
                sys.executable,
                "-c",
                f"from pathlib import Path; print(Path({str(state_file)!r}).read_text())",
            ]
            opts = ["--min-interval-seconds", "0", "--max-unchanged", "2"]

            # Sample 1: initial (unchanged=0)
            _, out1, _ = _run_cli(self._obs_args(tmp, dl, opts) + cmd)
            self.assertEqual(json.loads(out1.strip())["decision"], "SAMPLED")
            # Sample 2: unchanged=1
            _, out2, _ = _run_cli(self._obs_args(tmp, dl, opts) + cmd)
            j2 = json.loads(out2.strip())
            self.assertEqual(j2["decision"], "SAMPLED")
            self.assertEqual(j2["unchanged"], 1)
            self.assertFalse(j2["stop_recommended"])
            # Sample 3: unchanged=2 -> STOP_UNCHANGED
            _, out3, _ = _run_cli(self._obs_args(tmp, dl, opts) + cmd)
            j3 = json.loads(out3.strip())
            self.assertEqual(j3["decision"], "STOP_UNCHANGED")
            self.assertEqual(j3["unchanged"], 2)
            self.assertTrue(j3["stop_recommended"])

            # Output changes -> unchanged resets to 0
            state_file.write_text("STATE_B", encoding="utf-8")
            _, out4, _ = _run_cli(self._obs_args(tmp, dl, opts) + cmd)
            j4 = json.loads(out4.strip())
            self.assertEqual(j4["decision"], "SAMPLED")
            self.assertEqual(j4["unchanged"], 0)
            self.assertFalse(j4["stop_recommended"])

    def test_observe_deadline_stops_without_executing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            marker = tmp / "ran.txt"
            cmd = [
                "--",
                sys.executable,
                "-c",
                f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
            ]
            rc, out, _ = _run_cli(self._obs_args(tmp, _past_utc()) + cmd)
            self.assertEqual(rc, 0)
            j = json.loads(out.strip())
            self.assertEqual(j["decision"], "STOP_DEADLINE")
            self.assertEqual(j["command_calls"], 0)
            self.assertFalse(marker.exists())

    def test_observe_failing_probe_returns_sampled_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            rc, out, _ = _run_cli(
                [
                    *self._obs_args(tmp, _future_utc(), ["--min-interval-seconds", "0"]),
                    "--",
                    sys.executable,
                    "-c",
                    "import sys; print('err_line'); sys.exit(3)",
                ]
            )
            self.assertEqual(rc, 3)
            j = json.loads(out.splitlines()[0])
            self.assertEqual(j["decision"], "SAMPLED_FAIL")
            self.assertEqual(j["status"], "fail")

    def test_observe_different_command_resets_monitor_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            dl = _future_utc()
            opts = ["--min-interval-seconds", "0", "--max-unchanged", "3"]
            _, out1, _ = _run_cli([*self._obs_args(tmp, dl, opts), "--", sys.executable, "-c", "print('a')"])
            self.assertEqual(json.loads(out1.strip())["sample"], 1)
            _, out2, _ = _run_cli([*self._obs_args(tmp, dl, opts), "--", sys.executable, "-c", "print('b')"])
            self.assertEqual(json.loads(out2.strip())["sample"], 1)


class TestAgensiSkillPack(unittest.TestCase):
    def test_agensi_scripts_under_20kb_and_security_clean(self) -> None:
        forbidden_code = ("shell=True", "os.system", "eval(", "exec(", "chmod 777", "urllib", "socket", "http.client")
        for script in (AGENSI_TEST_SCRIPT, AGENSI_MONITOR_SCRIPT):
            self.assertTrue(script.is_file(), f"missing script: {script}")
            size = script.stat().st_size
            self.assertLess(size, 20_000, f"{script.name} exceeds 20,000 bytes ({size} bytes)")
            text = script.read_text(encoding="utf-8")
            for pattern in forbidden_code:
                self.assertNotIn(pattern, text, f"forbidden pattern {pattern!r} in {script.name}")

        # Agensi Terms §6.3a: zero external URLs in SKILL.md files.
        for skill_md in SKILL_PACK_DIR.rglob("SKILL.md"):
            content = skill_md.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"https?://", content), f"URL found in {skill_md}")
            self.assertTrue(content.startswith("---\nname:"), f"missing YAML frontmatter in {skill_md}")

    def test_agensi_standalone_test_script_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            art = tmp / "demo.py"
            art.write_text("a = 1\n", encoding="utf-8")
            base = [
                sys.executable,
                str(AGENSI_TEST_SCRIPT),
                "--kind",
                "targeted",
                "--suite-id",
                "agensi-smoke",
                "--reason",
                "standalone test",
                "--artifact",
                str(art),
                "--cwd",
                str(tmp),
                "--ledger",
                str(tmp / "ledger.jsonl"),
                "--logs-dir",
                str(tmp / "logs"),
                "--json",
                "--",
                sys.executable,
                "-c",
                "print('Ran 3 tests in 0.01s')",
            ]
            r1 = subprocess.run(base, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(json.loads(r1.stdout.strip())["decision"], "EXECUTED")

            r2 = subprocess.run(base, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(json.loads(r2.stdout.strip())["decision"], "SKIP_CACHED_PASS")

    def test_agensi_standalone_zero_flag_and_leading_run_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            proj = tmp / "proj"
            proj.mkdir()
            (proj / "demo.py").write_text("a = 1\n", encoding="utf-8")
            state_dir = tmp / "state"
            env = {**os.environ, "EVIDENCE_GATE_HOME": str(state_dir)}
            cmd_list = [sys.executable, "-c", "print('ok')"]
            expected_suite = f"auto-{json_digest(cmd_list)[:10]}"

            # Pure zero-flag invocation: `python evidence_test.py -- python -c "print('ok')"`
            zero_flag = [sys.executable, str(AGENSI_TEST_SCRIPT), "--", *cmd_list]
            r1 = subprocess.run(zero_flag, cwd=proj, env=env, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("decision=EXECUTED", r1.stdout)
            self.assertIn(f"suite={expected_suite}", r1.stdout)

            r2 = subprocess.run(zero_flag, cwd=proj, env=env, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("decision=SKIP_CACHED_PASS", r2.stdout)

            # Optional leading `run` token hits the exact same cache key.
            with_run = [sys.executable, str(AGENSI_TEST_SCRIPT), "run", "--json", "--", *cmd_list]
            r3 = subprocess.run(with_run, cwd=proj, env=env, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            j3 = json.loads(r3.stdout.strip())
            self.assertEqual(j3["decision"], "SKIP_CACHED_PASS")
            self.assertEqual(j3["suite"], expected_suite)
            self.assertEqual(j3["kind"], "targeted")

    def test_agensi_standalone_monitor_script_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            dl = _future_utc()
            base = [
                sys.executable,
                str(AGENSI_MONITOR_SCRIPT),
                "--monitor-id",
                "agensi-mon",
                "--reason",
                "standalone monitor",
                "--deadline-utc",
                dl,
                "--min-interval-seconds",
                "0",
                "--max-unchanged",
                "1",
                "--cwd",
                str(tmp),
                "--state-dir",
                str(tmp / "monitors"),
                "--ledger",
                str(tmp / "ledger.jsonl"),
                "--logs-dir",
                str(tmp / "logs"),
                "--json",
                "--",
                sys.executable,
                "-c",
                "print('steady')",
            ]
            r1 = subprocess.run(base, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(json.loads(r1.stdout.strip())["decision"], "SAMPLED")

            r2 = subprocess.run(base, capture_output=True, text=True, check=False, shell=False)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            j2 = json.loads(r2.stdout.strip())
            self.assertEqual(j2["decision"], "STOP_UNCHANGED")
            self.assertTrue(j2["stop_recommended"])


if __name__ == "__main__":
    unittest.main()
