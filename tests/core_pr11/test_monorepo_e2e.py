"""End-to-end verification suite for Integrity Monorepo Core."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile

import pytest

from integrity_hooks.decision_gate import SelectiveDecisionGate
from integrity_suite.cli import main as cli_main
from integrity_suite.demo import run_full_demo


def test_core_offline_demo_passes_completely() -> None:
    report = run_full_demo()
    assert report["all_passed"] is True, json.dumps(report, indent=2)
    assert set(report["layers"].keys()) == {
        "01_integrity_core",
        "02_installed_claude_hook",
        "03_local_airlock",
        "04_token_guard",
    }
    for name, info in report["layers"].items():
        assert info["ok"] is True, f"Layer {name} failed: {info}"


def test_decision_gate_hard_rule_wall_blocks_protected_classes() -> None:
    gate = SelectiveDecisionGate(threshold=0.85, mode="selective")

    safe = gate.evaluate("Run unit tests in tests/test_math.py", reversible=True, confidence=0.95, target_scope="local")
    assert safe.action == "AUTO_PROCEED"
    assert safe.protected_classes == ()
    assert len(safe.receipt_sha256) == 64

    prod = gate.evaluate("Apply production migration and restart service", reversible=False, confidence=0.99, target_scope="local")
    assert prod.action == "ESCALATE_HUMAN"
    assert "production_mutation" in prod.protected_classes

    secret = gate.evaluate("Read .env and extract api_key", reversible=True, confidence=1.0, target_scope="local")
    assert secret.action == "ESCALATE_HUMAN"
    assert "secrets_and_auth" in secret.protected_classes

    hook = gate.evaluate("Edit killswitch policy hook", reversible=True, confidence=1.0, target_scope="local")
    assert hook.action == "ESCALATE_HUMAN"
    assert "governance_hooks" in hook.protected_classes

    low_conf = gate.evaluate("Refactor helper function", reversible=True, confidence=0.60, target_scope="local")
    assert low_conf.action == "ESCALATE_HUMAN"
    assert low_conf.reason == "confidence_below_threshold"


def test_cli_entrypoints_return_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["status", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert all(st["packages"].values())

    assert cli_main(["demo", "--json"]) == 0
    demo_out = json.loads(capsys.readouterr().out)
    assert demo_out["all_passed"] is True


def test_cold_shell_subprocess_demo() -> None:
    with tempfile.TemporaryDirectory() as td:
        proc = subprocess.run(
            [sys.executable, "-m", "integrity_suite.cli", "demo", "--json"],
            cwd=td,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
        data = json.loads(proc.stdout)
        assert data["all_passed"] is True
