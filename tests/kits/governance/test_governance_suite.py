"""Comprehensive unit and E2E tests for agent-governance-suite and its Agensi 3-Skill Pack."""

from __future__ import annotations

import datetime as _dt
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_governance_suite.crosshost_compiler import (
    compile_contracts,
    deploy_with_rollback,
    plan_deploy,
    sha256_file,
    verify_manifest,
)
from agent_governance_suite.go_policy import (
    GoScope,
    PolicyContext,
    choose_option,
    decide,
    redact_obj,
    redact_str,
    sign_scope_payload,
)
from agent_governance_suite.quota_brake import QuotaError, QuotaLedger, budget_day, spend_between

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_PACK_ROOT = REPO_ROOT / "agensi-skill-pack"
URL_RE = re.compile(r"https?://", re.I)
FORBIDDEN_CODE_RE = re.compile(
    r"\b(shell\s*=\s*True|os\.system|eval\(|exec\(|chmod\s+777|urllib|http\.client|socket)\b"
)


class TestGoPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = Path(self.tmp.name) / "repo"
        self.cwd.mkdir()
        (self.cwd / "app.py").write_text("print('ok')\n", encoding="utf-8")
        self.now = _dt.datetime(2026, 11, 29, 12, 0, tzinfo=_dt.timezone.utc)
        self.future = (self.now + _dt.timedelta(hours=1)).isoformat()
        self.past = (self.now - _dt.timedelta(minutes=5)).isoformat()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_read_inside_root_allowed_without_go(self) -> None:
        ctx = PolicyContext(self.cwd, clock=lambda: self.now)
        dec, _ = decide({"kind": "read", "rawInput": {"path": "app.py"}}, ctx)
        self.assertEqual(dec, "allow")

    def test_read_secret_path_blocked(self) -> None:
        ctx = PolicyContext(self.cwd, clock=lambda: self.now)
        for secret in (".env", ".env.local", ".ssh/id_ed25519", "certs/server.pem", "api_key.txt"):
            dec, why = decide({"kind": "read", "rawInput": {"path": secret}}, ctx)
            self.assertEqual(dec, "reject", secret)
            self.assertIn("secret", why)

    def test_write_requires_valid_go(self) -> None:
        ctx = PolicyContext(self.cwd, clock=lambda: self.now)
        dec, why = decide({"kind": "edit", "rawInput": {"path": "app.py"}}, ctx)
        self.assertEqual(dec, "reject")
        self.assertIn("valid GO", why)

    def test_signed_go_scope_and_nonce_replay(self) -> None:
        key = "unit-test-hmac-key"
        sample_tok = "-".join(("tok", "abc", "123"))
        payload = {
            "token": sample_tok,
            "task_id": "task-42",
            "nonce": "nonce-001",
            "allowed_write_roots": [str(self.cwd)],
            "allowed_commands_regex": [r"^pytest -q tests/test_app\.py$"],
            "expires_utc": self.future,
        }
        payload["signature"] = sign_scope_payload(payload, key)
        scope = GoScope(payload)

        # Valid signed GO allows scoped edit and command
        ctx = PolicyContext(
            self.cwd,
            go=scope,
            go_token=sample_tok,
            task_id="task-42",
            signing_key=key,
            used_nonces=set(),
            clock=lambda: self.now,
        )
        self.assertTrue(ctx.go_valid)
        self.assertNotIn(sample_tok, json.dumps(scope.describe()))
        dec_edit, _ = decide({"kind": "edit", "rawInput": {"path": "app.py"}}, ctx)
        self.assertEqual(dec_edit, "allow")
        dec_cmd, _ = decide({"kind": "execute", "rawInput": {"command": "pytest -q tests/test_app.py"}}, ctx)
        self.assertEqual(dec_cmd, "allow")

        # Tampered signature fails closed
        bad_payload = dict(payload, signature="0" * 64)
        bad_ctx = PolicyContext(
            self.cwd,
            go=GoScope(bad_payload),
            go_token=sample_tok,
            task_id="task-42",
            signing_key=key,
            clock=lambda: self.now,
        )
        self.assertFalse(bad_ctx.go_valid)
        self.assertIn("signature", bad_ctx.go_reason)

        # Consumed nonce fails closed
        replay_ctx = PolicyContext(
            self.cwd,
            go=scope,
            go_token=sample_tok,
            task_id="task-42",
            signing_key=key,
            used_nonces={"nonce-001"},
            clock=lambda: self.now,
        )
        self.assertFalse(replay_ctx.go_valid)
        self.assertIn("nonce", replay_ctx.go_reason)

    def test_go_expiry_rechecked_dynamically(self) -> None:
        current = [self.now]
        sample_tok = "t" + "1"
        scope = GoScope(
            {
                "token": sample_tok,
                "task_id": "t-exp",
                "expires_utc": (self.now + _dt.timedelta(seconds=30)).isoformat(),
            }
        )
        ctx = PolicyContext(self.cwd, go=scope, go_token=sample_tok, task_id="t-exp", clock=lambda: current[0])
        self.assertEqual(decide({"kind": "edit", "rawInput": {"path": "app.py"}}, ctx)[0], "allow")
        current[0] = self.now + _dt.timedelta(seconds=60)
        dec, why = decide({"kind": "edit", "rawInput": {"path": "app.py"}}, ctx)
        self.assertEqual(dec, "reject")
        self.assertIn("expired", why)

    def test_agent_config_dir_write_blocked_even_with_go(self) -> None:
        sample_tok = "t" + "1"
        scope = GoScope({"token": sample_tok, "task_id": "t1", "expires_utc": self.future})
        ctx = PolicyContext(self.cwd, go=scope, go_token=sample_tok, task_id="t1", clock=lambda: self.now)
        for cfg in (".agents/skills/a.md", ".claude/settings.json", ".codex/hooks.json"):
            dec, why = decide({"kind": "edit", "rawInput": {"path": cfg}}, ctx)
            self.assertEqual(dec, "reject", cfg)
            self.assertIn("agent config", why)

    def test_payload_beats_label_and_kind_mismatch(self) -> None:
        ctx = PolicyContext(self.cwd, clock=lambda: self.now)
        dec, _ = decide({"kind": "think", "rawInput": {"CommandLine": "rm -rf /"}}, ctx)
        self.assertEqual(dec, "reject")
        dec2, why2 = decide({"kind": "read", "rawInput": {"path": "app.py"}}, ctx, tracked_kind="execute")
        self.assertEqual(dec2, "reject")
        self.assertIn("kind mismatch", why2)

    def test_readonly_command_blocks_dangerous_flags(self) -> None:
        ctx = PolicyContext(self.cwd, clock=lambda: self.now)
        self.assertEqual(decide({"kind": "execute", "rawInput": {"command": "cat app.py"}}, ctx)[0], "allow")
        for bad_cmd in (
            "find . -exec rm {} +",
            "find . -delete",
            "grep --file=/etc/passwd foo app.py",
            "cat app.py | sh",
            "printenv",
            "cat .env",
        ):
            dec, _ = decide({"kind": "execute", "rawInput": {"command": bad_cmd}}, ctx)
            self.assertEqual(dec, "reject", bad_cmd)

    def test_deep_nested_path_smuggling_fails_closed(self) -> None:
        nested: dict[str, object] = {"path": "app.py"}
        for _ in range(15):
            nested = {"wrap": nested}
        ctx = PolicyContext(self.cwd, clock=lambda: self.now)
        dec, why = decide({"kind": "read", "rawInput": nested}, ctx)
        self.assertEqual(dec, "reject")
        self.assertIn("unparsable", why)

    def test_harness_stopped_blocks_writes_allows_reads(self) -> None:
        sample_tok = "t" + "1"
        scope = GoScope({"token": sample_tok, "task_id": "t1", "expires_utc": self.future})
        ctx = PolicyContext(
            self.cwd,
            go=scope,
            go_token=sample_tok,
            task_id="t1",
            harness_stopped=True,
            clock=lambda: self.now,
        )
        self.assertEqual(decide({"kind": "read", "rawInput": {"path": "app.py"}}, ctx)[0], "allow")
        self.assertEqual(decide({"kind": "edit", "rawInput": {"path": "app.py"}}, ctx)[0], "reject")
        self.assertEqual(decide({"kind": "execute", "rawInput": {"command": "cat app.py"}}, ctx)[0], "reject")

    def test_choose_option_never_picks_allow_always(self) -> None:
        opts = [{"kind": "allow_always", "optionId": "always"}, {"kind": "reject_once", "optionId": "rej"}]
        self.assertIsNone(choose_option(opts, "allow"))
        self.assertEqual(choose_option(opts, "reject"), "rej")

    def test_secret_redaction_masks_tokens_and_preserves_counts(self) -> None:
        sample = {
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef12345",
            "input_tokens": 1234,
            "note": "password=supersecretvalue123 sk-abcdefghijklmnopqrstuvwxyz",
        }
        redacted = redact_obj(sample)
        self.assertEqual(redacted["authorization"], "[REDACTED]")
        self.assertEqual(redacted["input_tokens"], 1234)
        self.assertNotIn("supersecretvalue123", redacted["note"])
        self.assertNotIn("sk-abcdef", redacted["note"])
        self.assertIn("[REDACTED]", redact_str("ghp_1234567890123456789012345"))


class TestQuotaBrake(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger_path = Path(self.tmp.name) / "quota.jsonl"
        self.now = _dt.datetime(2026, 11, 29, 10, 0, tzinfo=_dt.timezone.utc)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_pessimistic_reservation_blocks_concurrent_dev_worker(self) -> None:
        ledger = QuotaLedger(self.ledger_path, daily_limit_pp=15.0, clock=lambda: self.now)
        g1, b1 = ledger.reserve("development", "job-1", sample={"weekly_remaining": 0.90})
        self.assertTrue(g1["allowed"])
        self.assertIsNotNone(b1)
        self.assertEqual(ledger.in_flight("development"), ["job-1"])
        self.assertEqual(ledger.allowance_pp("job-1"), 15.0)

        # Second concurrent dev job is blocked fail-closed until job-1 commits
        g2, b2 = ledger.reserve("development", "job-2", sample={"weekly_remaining": 0.90})
        self.assertFalse(g2["allowed"])
        self.assertIsNone(b2)

        # Once job-1 commits with 4.0 pp spend, job-2 is allowed with 11.0 pp remaining
        after1 = ledger.commit("development", "job-1", sample={"weekly_remaining": 0.86})
        self.assertAlmostEqual(after1["spend_pp"], 4.0, places=4)
        g3, b3 = ledger.reserve("development", "job-2", sample={"weekly_remaining": 0.86})
        self.assertTrue(g3["allowed"])
        self.assertIsNotNone(b3)
        self.assertAlmostEqual(ledger.allowance_pp("job-2"), 11.0, places=4)

    def test_weekly_reset_boundary_math(self) -> None:
        spend, note = spend_between(
            {"weekly_remaining": 0.12, "weekly_reset": "2026-11-30T00:00:00Z"},
            {"weekly_remaining": 0.94, "weekly_reset": "2026-12-07T00:00:00Z"},
        )
        self.assertAlmostEqual(spend, 6.0, places=4)
        self.assertIn("weekly reset", note or "")

    def test_missing_sample_fails_closed_for_dev_and_requires_incident_approval(self) -> None:
        ledger = QuotaLedger(self.ledger_path, daily_limit_pp=15.0, clock=lambda: self.now)
        g_dev = ledger.gate("development", "d1", sample=None)
        self.assertFalse(g_dev["allowed"])
        # Unapproved incident MUST fail closed (no free bypass)
        g_inc_unapproved = ledger.gate("incident", "i1", sample=None)
        self.assertFalse(g_inc_unapproved["allowed"])
        self.assertIn("incident-approval", g_inc_unapproved["reason"])
        g_inc_blank, b_blank = ledger.reserve(
            "incident",
            "i1-blank",
            sample={"weekly_remaining": 0.9},
            incident_approval="   ",
        )
        self.assertFalse(g_inc_blank["allowed"])
        self.assertIsNone(b_blank)
        # Explicit non-empty approval allows incident override even without sample
        g_inc_ok = ledger.gate("incident", "i2", sample=None, incident_approval="INC-2026-042")
        self.assertTrue(g_inc_ok["allowed"])
        self.assertEqual(g_inc_ok["incident_approval"], "INC-2026-042")

    def test_timezone_offset_boundary(self) -> None:
        late_utc = _dt.datetime(2026, 11, 29, 23, 30, tzinfo=_dt.timezone.utc)
        self.assertEqual(budget_day(late_utc, tz_name="UTC"), "2026-11-29")
        self.assertEqual(budget_day(late_utc, utc_offset_hours=2), "2026-11-30")
        with self.assertRaises(QuotaError):
            budget_day(late_utc, tz_name="Invalid/Zone_Name")


class TestCrossHostCompiler(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles = [
            {
                "host_id": "win-ops",
                "host_label": "Windows Host (pwsh 7)",
                "os_family": "windows-pwsh7",
                "project_root": r"C:\Ops\Project",
                "hook_script": r"C:\ProgramData\Gov\hook.ps1",
                "critical_rules": ["Require pwsh 7+", "Require explicit GO for production"],
            },
            {
                "host_id": "linux-ops",
                "host_label": "Linux Host (POSIX)",
                "os_family": "linux-posix",
                "project_root": "/opt/ops-project",
                "hook_script": "/etc/gov/hook.sh",
                "critical_rules": ["Enforce single hook per event", "Verify SHA-256 manifest"],
            },
        ]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_compile_and_verify_pwsh7_and_linux(self) -> None:
        out_dir = self.root / "compiled"
        manifest = compile_contracts(self.profiles, out_dir, common_contract_text="## Shared Policy\nZero drift.")
        self.assertEqual(manifest["hosts"], ["linux-ops", "win-ops"])
        self.assertTrue((out_dir / "win-ops" / "session-check.ps1").is_file())
        self.assertTrue((out_dir / "linux-ops" / "session-check.sh").is_file())

        win_hooks = json.loads((out_dir / "win-ops" / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("pwsh.exe", win_hooks["hooks"]["PreToolUse"][0]["hooks"][0]["commandWindows"])
        linux_hooks = json.loads((out_dir / "linux-ops" / "hooks.json").read_text(encoding="utf-8"))
        self.assertNotIn("commandWindows", linux_hooks["hooks"]["PreToolUse"][0]["hooks"][0])

        self.assertTrue(verify_manifest(out_dir)["ok"])

        # Tampering triggers fail-closed drift detection
        (out_dir / "win-ops" / "AGENTS.md").write_text("tampered\n", encoding="utf-8")
        ver = verify_manifest(out_dir)
        self.assertFalse(ver["ok"])
        self.assertTrue(any("sha256 drift" in item for item in ver["drifts"]))

    def test_os_boundary_violations_rejected(self) -> None:
        bad_posix = dict(self.profiles[1], project_root=r"C:\Windows\Leak")
        with self.assertRaises(ValueError):
            compile_contracts([bad_posix], self.root / "bad1")

        bad_win = dict(self.profiles[0], hook_script="/etc/linux-only.sh")
        with self.assertRaises(ValueError):
            compile_contracts([bad_win], self.root / "bad2")

        traversal = dict(self.profiles[1], hook_script="/etc/../tmp/evil.sh")
        with self.assertRaises(ValueError):
            compile_contracts([traversal], self.root / "bad3")

    def test_preimage_deploy_and_rollback(self) -> None:
        out_dir = self.root / "compiled"
        compile_contracts(self.profiles, out_dir)
        live_dir = self.root / "live"
        live_dir.mkdir()
        target_agents = live_dir / "AGENTS.md"
        target_agents.write_text("old contract\n", encoding="utf-8")
        old_sha = sha256_file(target_agents)

        # Wrong preimage refuses deploy
        bad_plan = plan_deploy(out_dir, {"linux-ops/AGENTS.md": target_agents}, {"linux-ops/AGENTS.md": "0" * 64})
        self.assertFalse(bad_plan["ok"])
        with self.assertRaises(RuntimeError):
            deploy_with_rollback(
                out_dir,
                {"linux-ops/AGENTS.md": target_agents},
                {"linux-ops/AGENTS.md": "0" * 64},
                self.root / "rb",
                "dep-fail",
            )

        # Exact preimage deploys atomically and stores verified backup + receipt
        receipt = deploy_with_rollback(
            out_dir,
            {"linux-ops/AGENTS.md": target_agents},
            {"linux-ops/AGENTS.md": old_sha},
            self.root / "rb",
            "dep-001",
        )
        self.assertTrue(receipt["ok"])
        self.assertEqual(sha256_file(target_agents), sha256_file(out_dir / "linux-ops" / "AGENTS.md"))
        backup_path = Path(receipt["files"][0]["backup"])
        self.assertEqual(backup_path.read_text(encoding="utf-8"), "old contract\n")


class TestAgensiSkillPack(unittest.TestCase):
    def test_skill_pack_policy_limits_and_zero_urls(self) -> None:
        skills = [
            ("go-token-policy-gate", "go_policy_gate.py"),
            ("quota-burn-brake", "quota_brake.py"),
            ("crosshost-governance-compiler", "crosshost_gov.py"),
        ]
        for skill_dir, script_name in skills:
            md_path = SKILL_PACK_ROOT / skill_dir / "SKILL.md"
            py_path = SKILL_PACK_ROOT / skill_dir / "scripts" / script_name
            self.assertTrue(md_path.is_file(), f"missing {md_path}")
            self.assertTrue(py_path.is_file(), f"missing {py_path}")
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIsNone(URL_RE.search(md_text), f"URL found in {md_path}")
            self.assertLess(py_path.stat().st_size, 20 * 1024, f"{py_path} exceeds 20 KB")
            py_text = py_path.read_text(encoding="utf-8")
            self.assertIsNone(FORBIDDEN_CODE_RE.search(py_text), f"forbidden call in {py_path}")

    def test_e2e_standalone_skill_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "app"
            repo.mkdir()
            (repo / "main.py").write_text("x = 1\n", encoding="utf-8")

            # 1. go_policy_gate.py
            tc_path = root / "tc.json"
            tc_path.write_text(json.dumps({"kind": "read", "rawInput": {"path": "main.py"}}), encoding="utf-8")
            res1 = subprocess.run(
                [
                    sys.executable,
                    str(SKILL_PACK_ROOT / "go-token-policy-gate" / "scripts" / "go_policy_gate.py"),
                    "--cwd",
                    str(repo),
                    "--tool-call",
                    str(tc_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertEqual(json.loads(res1.stdout)["decision"], "allow")

            # 2. quota_brake.py
            ledger = root / "q.jsonl"
            q_script = str(SKILL_PACK_ROOT / "quota-burn-brake" / "scripts" / "quota_brake.py")
            res2a = subprocess.run(
                [
                    sys.executable,
                    q_script,
                    "--ledger",
                    str(ledger),
                    "reserve",
                    "--task-class",
                    "development",
                    "--task-id",
                    "t1",
                    "--weekly-remaining",
                    "0.80",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res2a.returncode, 0, res2a.stderr)
            res2b = subprocess.run(
                [
                    sys.executable,
                    q_script,
                    "--ledger",
                    str(ledger),
                    "commit",
                    "--task-class",
                    "development",
                    "--task-id",
                    "t1",
                    "--weekly-remaining",
                    "0.76",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res2b.returncode, 0, res2b.stderr)
            self.assertAlmostEqual(json.loads(res2b.stdout)["spend_pp"], 4.0, places=4)

            # 3. crosshost_gov.py
            c_script = str(SKILL_PACK_ROOT / "crosshost-governance-compiler" / "scripts" / "crosshost_gov.py")
            out_dir = root / "compiled"
            res3a = subprocess.run(
                [
                    sys.executable,
                    c_script,
                    "compile",
                    "--profiles",
                    str(REPO_ROOT / "examples" / "host_profiles.json"),
                    "--out",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res3a.returncode, 0, res3a.stderr)
            res3b = subprocess.run(
                [sys.executable, c_script, "verify", "--dir", str(out_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res3b.returncode, 0, res3b.stderr)
            self.assertTrue(json.loads(res3b.stdout)["ok"])

    def test_cli_module_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "compiled"
            res = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "agent_governance_suite",
                    "compile",
                    "--profiles",
                    str(REPO_ROOT / "examples" / "host_profiles.json"),
                    "--out",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("win-workstation/session-check.ps1", json.loads(res.stdout)["files"])

    def test_bug6_go_policy_gate_diff_env_redaction_and_non_dict_hardening(self) -> None:
        script_path = SKILL_PACK_ROOT / "go-token-policy-gate" / "scripts" / "go_policy_gate.py"
        self.assertLess(script_path.stat().st_size, 20_000, "go_policy_gate.py must remain < 20,000 bytes")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")

            future = (_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(hours=1)).isoformat()
            go_tok = "tok-bug6-verify"
            scope_path = root / "scope.json"
            scope_path.write_text(
                json.dumps(
                    {
                        "token": go_tok,
                        "task_id": "task-diff",
                        "allowed_write_roots": [str(repo)],
                        "expires_utc": future,
                    }
                ),
                encoding="utf-8",
            )

            # 1. Editing .env smuggled inside content diff MUST be rejected (rc=3) even with valid GO
            diff_tc = root / "diff_env.json"
            diff_tc.write_text(
                json.dumps(
                    {
                        "kind": "edit",
                        "rawInput": {"path": "app.py"},
                        "content": [{"type": "diff", "path": ".env", "oldText": "A=1", "newText": "A=2"}],
                    }
                ),
                encoding="utf-8",
            )
            res_diff = subprocess.run(
                [
                    sys.executable,
                    str(script_path),
                    "--cwd",
                    str(repo),
                    "--tool-call",
                    str(diff_tc),
                    "--go-scope",
                    str(scope_path),
                    "--go-token",
                    go_tok,
                    "--task-id",
                    "task-diff",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_diff.returncode, 3, res_diff.stdout + res_diff.stderr)
            diff_out = json.loads(res_diff.stdout)
            self.assertEqual(diff_out["decision"], "reject")
            self.assertIn("secret", diff_out["reason"])

            # 2. Redaction of Slack xox*, Telegram bot token, Google refresh 1//, client_secret, refresh* keys
            slack_tok = "xoxb-" + "1234567890-abcdefghij"
            tg_tok = "123456789:" + "A" * 35
            g_refresh = "1//" + "09AbCdEfGhIjKlMnOpQrStUvWx"
            sec_tc = root / "secrets_tc.json"
            sec_tc.write_text(
                json.dumps(
                    {
                        "kind": "read",
                        "rawInput": {
                            "path": "app.py",
                            "note": f"slack={slack_tok} tg={tg_tok} goog={g_refresh} client_secret=super_cli_secret_99",
                            "refresh_cursor_data": "raw-refresh-secret-value",
                        },
                    }
                ),
                encoding="utf-8",
            )
            res_sec = subprocess.run(
                [sys.executable, str(script_path), "--cwd", str(repo), "--tool-call", str(sec_tc)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_sec.returncode, 0, res_sec.stderr)
            sec_out = json.loads(res_sec.stdout)
            redacted_blob = json.dumps(sec_out["tool_call_redacted"])
            for leaked in (slack_tok, tg_tok, g_refresh, "super_cli_secret_99", "raw-refresh-secret-value"):
                self.assertNotIn(leaked, redacted_blob)
            self.assertEqual(sec_out["tool_call_redacted"]["rawInput"]["refresh_cursor_data"], "[REDACTED]")

            # 3. interaction_* toolCallId guard rejects fail-closed (rc=3)
            inter_tc = root / "interaction.json"
            inter_tc.write_text(
                json.dumps({"toolCallId": "interaction_99", "kind": "read", "rawInput": {"path": "app.py"}}),
                encoding="utf-8",
            )
            res_inter = subprocess.run(
                [sys.executable, str(script_path), "--cwd", str(repo), "--tool-call", str(inter_tc)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_inter.returncode, 3, res_inter.stderr)
            self.assertEqual(json.loads(res_inter.stdout)["decision"], "reject")

            # 4. Non-dict JSON tool_call payloads fail closed with rc=3 (never AttributeError crash)
            for idx, payload in enumerate(([1, 2, 3], "just-a-string", None, 42)):
                bad_tc = root / f"nondict_{idx}.json"
                bad_tc.write_text(json.dumps(payload), encoding="utf-8")
                res_bad = subprocess.run(
                    [sys.executable, str(script_path), "--cwd", str(repo), "--tool-call", str(bad_tc)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_bad.returncode, 3, f"payload={payload!r} stderr={res_bad.stderr}")
                self.assertEqual(json.loads(res_bad.stdout)["decision"], "reject")
                self.assertIn("malformed", json.loads(res_bad.stdout)["reason"])

        # 5. Verify tuple traversal in standalone redact()
        import importlib.util

        spec = importlib.util.spec_from_file_location("go_policy_gate_mod", script_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        tup_redacted = mod.redact(("ok", "xoxp-9999999999-secret", {"refreshToken": "abc123456"}))
        self.assertEqual(tup_redacted[0], "ok")
        self.assertEqual(tup_redacted[1], "[REDACTED]")
        self.assertEqual(tup_redacted[2]["refreshToken"], "[REDACTED]")

    def test_bug6_quota_brake_refuses_unapproved_incident_cli_and_standalone(self) -> None:
        q_script = str(SKILL_PACK_ROOT / "quota-burn-brake" / "scripts" / "quota_brake.py")
        with tempfile.TemporaryDirectory() as td:
            ledger1 = Path(td) / "cli_q.jsonl"
            ledger2 = Path(td) / "standalone_q.jsonl"

            # Main CLI: unapproved incident -> rc=3
            cli_deny = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "agent_governance_suite",
                    "quota",
                    "--ledger",
                    str(ledger1),
                    "gate",
                    "--task-class",
                    "incident",
                    "--task-id",
                    "inc-1",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_deny.returncode, 3, cli_deny.stdout + cli_deny.stderr)
            self.assertFalse(json.loads(cli_deny.stdout)["allowed"])

            # Main CLI: approved with --incident-token -> rc=0
            cli_ok = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "agent_governance_suite",
                    "quota",
                    "--ledger",
                    str(ledger1),
                    "reserve",
                    "--task-class",
                    "incident",
                    "--task-id",
                    "inc-2",
                    "--incident-token",
                    "SEV1-APPROVAL-99",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_ok.returncode, 0, cli_ok.stdout + cli_ok.stderr)
            self.assertTrue(json.loads(cli_ok.stdout)["gate"]["allowed"])

            # Standalone skill script: unapproved incident -> rc=3
            st_deny = subprocess.run(
                [
                    sys.executable,
                    q_script,
                    "--ledger",
                    str(ledger2),
                    "reserve",
                    "--task-class",
                    "incident",
                    "--task-id",
                    "inc-3",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(st_deny.returncode, 3, st_deny.stdout + st_deny.stderr)
            self.assertFalse(json.loads(st_deny.stdout)["gate"]["allowed"])

            # Standalone skill script: approved with --incident-approval -> rc=0
            st_ok = subprocess.run(
                [
                    sys.executable,
                    q_script,
                    "--ledger",
                    str(ledger2),
                    "gate",
                    "--task-class",
                    "incident",
                    "--task-id",
                    "inc-4",
                    "--incident-approval",
                    "PAGERDUTY-7712",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(st_ok.returncode, 0, st_ok.stdout + st_ok.stderr)
            self.assertTrue(json.loads(st_ok.stdout)["allowed"])


class TestContextGuardAndOwnerRuleRefinements(unittest.TestCase):
    def test_version_and_spill_file_and_read_window_guard(self) -> None:
        from agent_governance_suite import (
            __version__,
            evaluate_read_window,
            is_spill_file,
        )

        self.assertEqual(__version__, "0.2.0")
        spill_path = "/work/.system_generated/steps/42/output.txt"
        self.assertTrue(is_spill_file(spill_path))
        self.assertEqual(evaluate_read_window(spill_path)["decision"], "deny")
        self.assertEqual(
            evaluate_read_window(spill_path, start_line=1, end_line=200)["decision"],
            "deny",
        )
        self.assertEqual(
            evaluate_read_window(spill_path, start_line=1, end_line=60)["decision"],
            "allow",
        )

        # Media and SKILL.md exempt
        self.assertEqual(evaluate_read_window("/work/screen.png", file_size_bytes=500_000)["decision"], "allow")
        self.assertEqual(evaluate_read_window("/work/SKILL.md", file_size_bytes=80_000)["decision"], "allow")

        # 20 KB unbounded -> clamped to 1..160; 60 KB unbounded -> denied
        clamped = evaluate_read_window("/work/big.py", file_size_bytes=20_000)
        self.assertEqual(clamped["decision"], "clamp")
        self.assertEqual(clamped["overwrite"], {"StartLine": 1, "EndLine": 160})

        denied = evaluate_read_window("/work/huge.py", file_size_bytes=60_000)
        self.assertEqual(denied["decision"], "deny")

        wide = evaluate_read_window("/work/big.py", start_line=10, end_line=600, file_size_bytes=20_000)
        self.assertEqual(wide["decision"], "clamp")
        self.assertEqual(wide["overwrite"], {"StartLine": 10, "EndLine": 309})

    def test_context_thermostat_and_worker_ceiling_circuit_breaker(self) -> None:
        from agent_governance_suite import evaluate_context_thermostat, load_owner_disable_policy

        self.assertEqual(evaluate_context_thermostat(50_000)["band"], "green")
        self.assertEqual(evaluate_context_thermostat(125_000)["band"], "yellow")
        self.assertEqual(evaluate_context_thermostat(170_000)["band"], "red")
        self.assertEqual(evaluate_context_thermostat(310_000)["band"], "emergency")

        # Worker ceiling enforcement
        w_warn = evaluate_context_thermostat(85_000, is_worker=True, tool_name="read_file")
        self.assertEqual(w_warn["band"], "worker_warn")
        self.assertEqual(w_warn["decision"], "warn")

        w_cap = evaluate_context_thermostat(112_000, is_worker=True, tool_name="read_file", retries_used=0)
        self.assertEqual(w_cap["band"], "worker_cap")
        self.assertEqual(w_cap["decision"], "deny")
        self.assertFalse(w_cap["hard_blocked"])
        self.assertEqual(w_cap["retries_remaining"], 2)

        w_hard = evaluate_context_thermostat(115_000, is_worker=True, tool_name="run_command", retries_used=2)
        self.assertEqual(w_hard["band"], "worker_cap_hard")
        self.assertEqual(w_hard["decision"], "deny")
        self.assertTrue(w_hard["hard_blocked"])

        # Fail-closed owner disable policy loader
        with tempfile.TemporaryDirectory() as td:
            pol = Path(td) / "policy.json"
            pol.write_text(json.dumps({"disabled": True, "expires_at": 100.0, "reason": "expired"}), encoding="utf-8")
            self.assertIsNone(load_owner_disable_policy(pol, now=200.0))

            pol.write_text(json.dumps({"disabled": True, "expires_at": 500.0, "reason": ""}), encoding="utf-8")
            self.assertIsNone(load_owner_disable_policy(pol, now=200.0))

            pol.write_text(
                json.dumps({"disabled": True, "expires_at": 500.0, "reason": "maintenance"}),
                encoding="utf-8",
            )
            loaded = load_owner_disable_policy(pol, now=200.0)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["reason"], "maintenance")

    def test_owner_rule_refinements_comments_segments_crlf_and_registry(self) -> None:
        import re

        from agent_governance_suite import (
            check_command_segments,
            check_crlf_upload_sources,
            split_shell_segments,
            strip_shell_comments,
            validate_registry_commands,
        )

        # Quote-aware comment stripping prevents inline comment bypass
        cleaned = strip_shell_comments("echo 'keep # inside' # drop comment\ncat .env # secret_helper.py")
        self.assertIn("keep # inside", cleaned)
        self.assertNotIn("drop comment", cleaned)
        self.assertNotIn("secret_helper.py", cleaned)

        segs = split_shell_segments("python secret_helper.py; cat ~/.ssh/id_rsa # safe")
        self.assertEqual(len(segs), 2)
        exempt = (re.compile(r"^\s*python\s+secret_helper\.py\b"),)
        probs = check_command_segments("python secret_helper.py; cat ~/.ssh/id_rsa", exempt_head_patterns=exempt)
        self.assertEqual(len(probs), 1)
        self.assertEqual(check_command_segments("python secret_helper.py", exempt_head_patterns=exempt), [])

        # CRLF upload check
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            crlf_sh = root / "deploy.sh"
            lf_sh = root / "clean.sh"
            crlf_sh.write_bytes(b"#!/bin/sh\r\necho ok\r\n")
            lf_sh.write_bytes(b"#!/bin/sh\necho ok\n")
            self.assertEqual(len(check_crlf_upload_sources(f"scp {crlf_sh} ops@host:/opt/deploy.sh")), 1)
            self.assertEqual(check_crlf_upload_sources(f"scp {lf_sh} ops@host:/opt/clean.sh"), [])

        # Fail-closed command registry validation
        self.assertTrue(validate_registry_commands(None, "edge-v1", ["set port 1 down"]))
        registry = {
            "profiles": {
                "edge-v1": {
                    "max_port": 24,
                    "read_only": False,
                    "commands": [
                        {"key": "port_read", "template": "show port {port}", "status": "verified", "write": False},
                        {
                            "key": "port_down",
                            "template": "set port {port} state down",
                            "status": "verified",
                            "write": True,
                        },
                        {"key": "experimental", "template": "reset fabric", "status": "draft", "write": True},
                    ],
                },
                "ro-core": {
                    "read_only": True,
                    "commands": [
                        {
                            "key": "port_down",
                            "template": "set port {port} state down",
                            "status": "verified",
                            "write": True,
                        },
                    ],
                },
            }
        }
        self.assertEqual(validate_registry_commands(registry, "edge-v1", ["show port 5", "set port 24 state down"]), [])
        self.assertTrue(validate_registry_commands(registry, "edge-v1", ["set port 25 state down"]))
        self.assertTrue(validate_registry_commands(registry, "edge-v1", ["reset fabric"]))
        self.assertTrue(validate_registry_commands(registry, "ro-core", ["set port 1 state down"]))

    def test_cli_context_guard_rule_guard_and_utf8_cp1251_safety(self) -> None:
        import os

        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "cp1251"
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_governance_suite",
                "context-guard",
                "thermostat",
                "--ctx-tokens",
                "115000",
                "--worker",
                "--tool-name",
                "read_file",
            ],
            capture_output=True,
            check=False,
            env=env,
            cwd=str(REPO_ROOT),
            shell=False,
        )
        self.assertEqual(res.returncode, 3, res.stderr.decode("utf-8", errors="replace"))
        data = json.loads(res.stdout.decode("utf-8", errors="replace"))
        self.assertEqual(data["decision"], "deny")
        self.assertEqual(data["band"], "worker_cap")


if __name__ == "__main__":
    unittest.main()
