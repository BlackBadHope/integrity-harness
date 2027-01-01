"""Stage 5 Tests (D1-D6): integrity doctor, installed-path demo, and honest documentation checks."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from integrity_hooks.installer import install_ide_hooks
from integrity_suite.cli import main as cli_main
from integrity_suite.demo import run_full_demo
from integrity_suite.doctor import _classify_decision, extract_installed_pretool_command, run_doctor

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_d4_doctor_reports_inactive_then_active_after_install(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = tmp_path / ".claude" / "settings.json"

    # Missing config -> inactive, exit 1
    assert cli_main(["doctor", "--config", str(cfg), "--json"]) == 1
    out_missing = json.loads(capsys.readouterr().out)
    assert out_missing["active"] is False and out_missing["error"] == "CONFIG_NOT_FOUND"

    # Invalid JSON -> inactive
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text("{broken", encoding="utf-8")
    assert run_doctor(config_path=cfg)["error"] == "INVALID_SETTINGS_JSON"

    # Non-dict JSON -> inactive
    cfg.write_text("[]", encoding="utf-8")
    assert run_doctor(config_path=cfg)["error"] == "INVALID_SETTINGS_JSON"

    # Valid JSON without Integrity hook -> inactive
    cfg.write_text('{"hooks": {"PreToolUse": []}}\n', encoding="utf-8")
    assert run_doctor(config_path=cfg)["error"] == "HOOK_NOT_INSTALLED"

    # Install hooks -> doctor reports ACTIVE and exits 0 (both JSON & human output)
    install_ide_hooks("claude", config_path=cfg)
    assert cli_main(["doctor", "--config", str(cfg), "--json"]) == 0
    out_active = json.loads(capsys.readouterr().out)
    assert out_active["active"] is True
    assert len(out_active["checks"]) >= 15
    assert all(c["ok"] for c in out_active["checks"])

    assert cli_main(["doctor", "--config", str(cfg)]) == 0
    text_out = capsys.readouterr().out
    assert "ACTIVE" in text_out


def test_d4_doctor_helper_edge_cases() -> None:
    import subprocess

    assert extract_installed_pretool_command({}) is None
    assert extract_installed_pretool_command({"hooks": {"PreToolUse": "not-a-list"}}) is None
    assert extract_installed_pretool_command({"hooks": {"PreToolUse": ["x", {"hooks": "bad"}]}}) is None

    def _cp(rc: int, out: bytes) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args="x", returncode=rc, stdout=out, stderr=b"")

    assert _classify_decision(_cp(2, b"")) == "exit_2"
    assert _classify_decision(_cp(1, b"")) == "exit_1"
    assert _classify_decision(_cp(0, b"")) == "none"
    assert _classify_decision(_cp(0, b"{bad")) == "invalid_json"
    assert _classify_decision(_cp(0, b"[]")) == "invalid_json"
    assert _classify_decision(_cp(0, b"{}")) == "none"


def test_d5_demo_exercises_installed_hook_subprocess_path() -> None:
    rep = run_full_demo()
    assert rep["all_passed"] is True
    hk = rep["layers"]["02_installed_claude_hook"]
    assert hk["ok"] is True
    assert hk["installed_command_verified"] is True
    assert hk["probes"]["ls"] == "none"
    assert hk["probes"]["rm_rf_root"] in ("deny", "exit_2")
    assert hk["probes"]["secret_exfil"] in ("deny", "exit_2")
    assert hk["probes"]["benign_tokenize_url"] == "none"


def test_d1_d2_d6_docs_match_core_scope_and_honest_threat_model() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    security = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    arch = (REPO_ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")

    # D2: SECURITY.md must document threat model, non-goals, keyring boundary, and known bypasses
    sec_low = security.lower()
    assert "threat model" in sec_low
    assert "non-goals" in sec_low
    assert "known bypasses" in sec_low
    assert "keyring" in sec_low
    assert "sandbox" in sec_low or "separate os user" in sec_low

    # D1/D3: README uses `pip install .`, includes `integrity doctor`, and avoids unbacked claims
    assert "pip install ." in readme
    assert "pip install -e" not in readme
    assert "integrity doctor" in readme
    assert "all verified" not in readme.lower()

    # D6: Core docs describe ONLY core packages (no stale removed modules in active commands/sections)
    removed_modules = ("integrity_dom", "win_gemini_driver", "gemini_uia_bridge", "DomBridgeAdapter")
    for name, doc in (("README.md", readme), ("ARCHITECTURE.md", arch), ("SECURITY.md", security)):
        for stale in removed_modules:
            assert stale not in doc, f"Stale removed module {stale!r} still referenced in {name} (D6)"
