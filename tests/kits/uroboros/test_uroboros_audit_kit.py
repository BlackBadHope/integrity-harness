"""Unit and E2E tests for uroboros-audit-kit and its 4-Skill Agensi Pack."""

from __future__ import annotations

import datetime as dt
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from uroboros_audit_kit.cli import main
from uroboros_audit_kit.lint import expect_anchor_errors, expect_anchor_why, go_object_path_check
from uroboros_audit_kit.pedigree import (
    blast_radius,
    build_index,
    quarantine_cascade,
    quarantined_route_ids,
    unquarantine_cascade,
)
from uroboros_audit_kit.redact import out_tail, redact, tail
from uroboros_audit_kit.t0_audit import collect_state, evaluate, write_snapshot

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_ROUTES = REPO_ROOT / "examples" / "routes"
PACK_DIR = REPO_ROOT / "agensi-skill-pack"
T0_SCRIPT = PACK_DIR / "t0-anti-glass-cage" / "scripts" / "t0_audit.py"
PEDIGREE_SCRIPT = PACK_DIR / "pedigree-quarantine" / "scripts" / "pedigree_quarantine.py"
LINT_SCRIPT = PACK_DIR / "route-policy-linter" / "scripts" / "route_lint.py"
REDACT_SCRIPT = PACK_DIR / "secret-redacting-failtail" / "scripts" / "redact_failtail.py"


class TestT0AntiGlassCage(unittest.TestCase):
    def _write_metrics(self, mdir: Path, kinds: list[str], *, fail_count: int = 0) -> None:
        mdir.mkdir(parents=True, exist_ok=True)
        day = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        rows = [{"kind": k} for k in kinds]
        for i in range(fail_count):
            rows[i]["selfmatch_fail"] = True
        (mdir / f"{day}.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    def test_healthy_corridor_70_to_85_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            mdir = Path(tmp_str) / "metrics"
            self._write_metrics(mdir, ["route"] * 8 + ["raw", "bypass"])  # 80% share, 20% novelty
            cur = collect_state(EXAMPLES_ROUTES, mdir, days=7)
            rep = evaluate(cur, None)
            self.assertEqual(rep["verdict"], "HEALTHY_CLASS2_CORRIDOR")
            self.assertEqual(rep["alerts"], [])

    def test_class3_ossification_glass_cage_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            mdir = Path(tmp_str) / "metrics"
            self._write_metrics(mdir, ["route"] * 96 + ["raw"] * 4)  # 96% share, 4% novelty
            cur = collect_state(EXAMPLES_ROUTES, mdir, days=7)
            rep = evaluate(cur, None)
            self.assertEqual(rep["verdict"], "OSSIFICATION_WARNING_CLASS3")
            self.assertTrue(any("OSSIFICATION" in a for a in rep["alerts"]))

    def test_under_routed_below_70_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            mdir = Path(tmp_str) / "metrics"
            self._write_metrics(mdir, ["route"] * 5 + ["raw"] * 5)  # 50% share
            cur = collect_state(EXAMPLES_ROUTES, mdir, days=7)
            rep = evaluate(cur, None)
            self.assertEqual(rep["verdict"], "UNDER_ROUTED")

    def test_t0_baseline_tamper_triggers_drift_alert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            mdir = tmp / "metrics"
            self._write_metrics(mdir, ["route"] * 8 + ["raw", "bypass"])
            t0 = collect_state(EXAMPLES_ROUTES, mdir)
            t0_file = tmp / "t0.json"
            write_snapshot(t0_file, t0)
            tampered = json.loads(t0_file.read_text(encoding="utf-8"))
            tampered["catalog"]["active_routes"] = 999
            rep = evaluate(collect_state(EXAMPLES_ROUTES, mdir), tampered)
            self.assertEqual(rep["verdict"], "DRIFT_ALERT")
            self.assertFalse(rep["diff_vs_t0"]["t0_intact"])

    def test_selfmatch_regression_triggers_drift_alert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            mdir = Path(tmp_str) / "metrics"
            self._write_metrics(mdir, ["route"] * 10, fail_count=1)
            rep = evaluate(collect_state(EXAMPLES_ROUTES, mdir), None)
            self.assertEqual(rep["verdict"], "DRIFT_ALERT")
            self.assertTrue(any("SELFMATCH_REGRESSION" in a for a in rep["alerts"]))


class TestPedigreeQuarantine(unittest.TestCase):
    def test_build_index_and_transitive_blast_radius(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            state = Path(tmp_str) / "state"
            idx = build_index(EXAMPLES_ROUTES, state)
            self.assertEqual(idx["active_routes"], 5)
            # nginx-config-check is inherited by systemd-unit-audit and nginx-reload-write
            br = blast_radius("/etc/nginx/nginx.conf", idx)
            self.assertIn("nginx-config-check", br["affected_routes"])
            self.assertIn("systemd-unit-audit", br["affected_routes"])
            self.assertIn("nginx-reload-write", br["affected_routes"])
            self.assertEqual(br["by_safety"]["write"], 1)

    def test_quarantine_and_unquarantine_cascade_with_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            state = Path(tmp_str) / "state"
            res = quarantine_cascade(
                "nginx.service",
                "nginx reload regression",
                routes_dir=EXAMPLES_ROUTES,
                state_dir=state,
                actor="sre-lead",
            )
            self.assertGreaterEqual(res["count"], 3)
            qmap = quarantined_route_ids(state)
            self.assertIn("nginx-reload-write", qmap)
            qdoc = json.loads((state / "quarantine.json").read_text(encoding="utf-8"))
            self.assertEqual(len(qdoc["sha256"]), 64)

            unq = unquarantine_cascade("nginx.service", routes_dir=EXAMPLES_ROUTES, state_dir=state)
            self.assertEqual(unq["total_quarantined_now"], 0)

    def test_blast_radius_empty_query(self) -> None:
        idx = build_index(EXAMPLES_ROUTES)
        self.assertEqual(blast_radius("", idx)["count"], 0)


class TestRoutePolicyLinter(unittest.TestCase):
    def test_valid_anchors_and_multiline_scope_pass(self) -> None:
        self.assertIsNone(expect_anchor_why(r"^active$"))
        self.assertIsNone(expect_anchor_why(r"(?m)^api-gateway:Up\b"))
        self.assertIsNone(expect_anchor_why(r"^a$|^b$"))
        self.assertIsNone(expect_anchor_why(r"(?=.*ok$)"))
        self.assertIsNone(expect_anchor_why(r"ok$\n"))
        self.assertIsNone(expect_anchor_why(r"^(?:{{unit}}|other)$"))

    def test_unreachable_anchors_without_multiline_fail(self) -> None:
        self.assertIsNotNone(expect_anchor_why(r"(?s)foo.*^POST ok$"))
        self.assertIsNotNone(expect_anchor_why(r"a\Zb"))
        self.assertIsNotNone(expect_anchor_why(r"prefix^mid"))
        self.assertIsNotNone(expect_anchor_why(r"(?m)(?-m:foo^bar)"))

    def test_all_five_synthetic_demo_routes_lint_clean(self) -> None:
        for route_file in sorted(EXAMPLES_ROUTES.glob("*.json")):
            doc = json.loads(route_file.read_text(encoding="utf-8"))
            self.assertEqual(expect_anchor_errors(doc), [], f"lint failed on {route_file.name}")

    def test_go_object_path_check_catches_sibling_root_mismatch(self) -> None:
        lvl_ok, _ = go_object_path_check("Update /etc/nginx/nginx.conf", "/etc/nginx/nginx.conf on edge-1")
        self.assertIsNone(lvl_ok)

        lvl_fail, why_fail = go_object_path_check("Install to /usr/local/bin/tool", "writes /usr/local/sbin/tool")
        self.assertEqual(lvl_fail, "FAIL")
        self.assertIn("/usr/local/bin/tool", why_fail)

        lvl_warn, _ = go_object_path_check("Copy /tmp/stage.conf", "restarts nginx service")
        self.assertEqual(lvl_warn, "WARN")


class TestLinearSecretRedactor(unittest.TestCase):
    def test_redacts_pem_and_orphaned_pem_tail_without_begin(self) -> None:
        full_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234\n==\n-----END RSA PRIVATE KEY-----\n"
        self.assertEqual(redact(full_pem).strip(), "[REDACTED KEY]")

        orphan = "ok line\nMIIEpAIBAAKCAQEAsecretline\nAAAA==\n-----END PRIVATE KEY-----\nafter"
        red = redact(orphan)
        self.assertNotIn("secretline", red)
        self.assertIn("[REDACTED KEY BODY]", red)
        self.assertIn("after", red)

    def test_redacts_tokens_cli_passwords_and_urls(self) -> None:
        sample = "\n".join(
            [
                "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                "api_key=super_secret_value_123",
                "sshpass -p MySshPass123 ssh user@host",
                "curl -H 'Accept: json' -u admin:CurlPass99 https://api.example.com",
                "mysql -u root -pDbSecret77 appdb",
                "snmpwalk -v3 -A AuthPass1 -X PrivPass2 host",
                "postgres://dbuser:UrlPass55@db.internal:5432/prod",
                "token=ghp_1234567890abcdefghij",
            ]
        )
        red = redact(sample)
        for leak in (
            "eyJhbGci",
            "super_secret_value_123",
            "MySshPass123",
            "CurlPass99",
            "DbSecret77",
            "AuthPass1",
            "PrivPass2",
            "UrlPass55",
            "ghp_1234567890",
        ):
            self.assertNotIn(leak, red)

    def test_redacts_before_cutting_tail(self) -> None:
        raw = "line\n" * 50 + "token=very_secret_tail_token_999\nfinal line"
        t, cut = out_tail(raw, max_lines=5, max_bytes=500)
        self.assertTrue(cut)
        self.assertNotIn("very_secret_tail_token_999", t)
        self.assertIn("[REDACTED]", t)
        self.assertNotIn("secret_value", tail("password=secret_value_abc"))

    def test_linear_time_on_long_line_without_backtracking(self) -> None:
        huge = "curl " + ("-H x " * 4000) + "-u admin:RealSecret99 https://example.com"
        red = redact(huge)
        self.assertNotIn("RealSecret99", red)


class TestUnifiedCliAndAgensiPack(unittest.TestCase):
    def test_unified_cli_lint_and_pedigree(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "lint",
                    "--route",
                    str(EXAMPLES_ROUTES / "nginx-reload-write.json"),
                    "--approved-object",
                    "/etc/nginx/nginx.conf",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["ok"])

        with tempfile.TemporaryDirectory() as tmp_str:
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(
                    [
                        "pedigree",
                        "blast-radius",
                        "nginx.service",
                        "--routes-dir",
                        str(EXAMPLES_ROUTES),
                        "--state-dir",
                        tmp_str,
                        "--json",
                    ]
                )
            self.assertEqual(rc2, 0)
            self.assertGreaterEqual(json.loads(buf2.getvalue())["count"], 3)

    def test_all_four_agensi_scripts_under_20kb_and_zero_urls_in_skill_md(self) -> None:
        forbidden = ("shell=True", "os.system", "eval(", "exec(", "chmod 777", "urllib", "socket", "http.client")
        for script in (T0_SCRIPT, PEDIGREE_SCRIPT, LINT_SCRIPT, REDACT_SCRIPT):
            self.assertTrue(script.is_file(), f"missing {script}")
            size = script.stat().st_size
            self.assertLess(size, 20 * 1024, f"{script.name} exceeds 20 KB ({size} bytes)")
            text = script.read_text(encoding="utf-8")
            for pat in forbidden:
                self.assertNotIn(pat, text, f"forbidden {pat!r} in {script.name}")

        skill_mds = list(PACK_DIR.rglob("SKILL.md"))
        self.assertEqual(len(skill_mds), 4)
        for md in skill_mds:
            txt = md.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"https?://", txt), f"URL found in {md}")
            self.assertTrue(txt.startswith("---\nname:"))

    def test_all_four_standalone_agensi_scripts_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            # 1. T0 snapshot + check
            r1 = subprocess.run(
                [
                    sys.executable,
                    str(T0_SCRIPT),
                    "snapshot",
                    "--routes-dir",
                    str(EXAMPLES_ROUTES),
                    "--metrics-dir",
                    str(tmp / "metrics"),
                    "--t0-file",
                    str(tmp / "t0.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertTrue(json.loads(r1.stdout)["written"])

            # 2. Pedigree blast-radius
            r2 = subprocess.run(
                [
                    sys.executable,
                    str(PEDIGREE_SCRIPT),
                    "blast-radius",
                    "nginx.service",
                    "--routes-dir",
                    str(EXAMPLES_ROUTES),
                    "--state-dir",
                    str(tmp / "state"),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertGreaterEqual(json.loads(r2.stdout)["count"], 3)

            # 3. Route linter
            r3 = subprocess.run(
                [
                    sys.executable,
                    str(LINT_SCRIPT),
                    "--route",
                    str(EXAMPLES_ROUTES / "nginx-reload-write.json"),
                    "--approved-object",
                    "/etc/nginx/nginx.conf",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertTrue(json.loads(r3.stdout)["ok"])

            # 4. Secret redacting failtail
            log_file = tmp / "cmd.log"
            log_file.write_text("curl -u user:TopSecret88 https://example.com\n", encoding="utf-8")
            r4 = subprocess.run(
                [sys.executable, str(REDACT_SCRIPT), "--file", str(log_file)],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(r4.returncode, 0, r4.stderr)
            self.assertNotIn("TopSecret88", r4.stdout)
            self.assertIn("[REDACTED]", r4.stdout)

    def test_utf8_safe_stdout_and_version(self) -> None:
        import os

        from uroboros_audit_kit import __version__

        self.assertEqual(__version__, "0.1.1")
        with tempfile.TemporaryDirectory() as tmp_str:
            log_file = Path(tmp_str) / "unicode.log"
            log_file.write_text("status: \u2705 \u2014 \u65e5\u672c\u8a9e token=SecretUnicode99\n", encoding="utf-8")
            env = dict(os.environ)
            env["PYTHONIOENCODING"] = "cp1251"
            res = subprocess.run(
                [sys.executable, "-m", "uroboros_audit_kit", "redact", "--file", str(log_file)],
                capture_output=True,
                check=False,
                env=env,
                cwd=str(REPO_ROOT),
                shell=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", errors="replace"))
            out = res.stdout.decode("utf-8", errors="replace")
            self.assertNotIn("SecretUnicode99", out)
            self.assertIn("\u2705", out)


if __name__ == "__main__":
    unittest.main()
