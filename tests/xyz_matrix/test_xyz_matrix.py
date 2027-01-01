"""Comprehensive standalone test suite for xyz-matrix (zero external dependencies)."""
from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import socketserver
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from xyz_matrix.adapters import close_warm_workers, execute_probe
from xyz_matrix.certify import (
    ADVISORY_CERT_VERDICT,
    build_review_pack,
    certify_campaign,
    export_proposal,
    record_wave,
    verify_certificate,
)
from xyz_matrix.cli import main as cli_main
from xyz_matrix.engine import run_campaign
from xyz_matrix.ledger import append_chained_row, read_jsonl_rows, verify_hash_chain
from xyz_matrix.presets import PRESET_CATALOG, init_campaign_dir
from xyz_matrix.schema import load_campaign, validate_campaign
from xyz_matrix.security import (
    HardWallError,
    assert_no_secrets_in_obj,
    assert_safe_write_path,
    redact_secrets,
    validate_cli_argv,
    validate_loopback_ro_url,
)


def _write_json(p: Path, obj: Any) -> None:
    p.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def _make_synergy_campaign(
    cdir: Path,
    *,
    warm_worker: bool = True,
    pin_epistatic: bool = True,
    randomize_order: bool = True,
) -> Path:
    cdir.mkdir(parents=True, exist_ok=True)
    probe_src = '''"""Deterministic unit-test probe with X2*X3 epistatic synergy + X1 hard_fail."""
from __future__ import annotations

def run_probe(payload: dict) -> dict:
    fv = payload["factor_values"]
    x1 = int(fv["X1"]["spec"]["v"])
    x2 = int(fv["X2"]["spec"]["v"])
    x3 = int(fv["X3"]["spec"]["v"])
    score = 0.50 + 0.05 * x1 + (0.42 if (x2 == 1 and x3 == 1) else 0.0)
    latency = 10.0 - (2.0 if x1 == 1 else 0.0) - (4.0 if (x2 == 1 and x3 == 1) else 0.0)
    err = 0.5 if x1 == 2 else 0.0
    return {
        "ok": True,
        "provenance": "LIVE_DIRECT",
        "metrics": {
            "score": round(score, 4),
            "latency_ms": round(latency, 3),
            "error_rate": err,
        },
    }
'''
    (cdir / "probe.py").write_text(probe_src, encoding="utf-8")
    spec = {
        "schema": "xyz.campaign.v1",
        "campaign_id": "test-epistatic",
        "target_system": "test-system",
        "budget": {
            "max_evals": 140,
            "max_wall_s": 60,
            "replicates": 3,
            "rtb_every_factors": 2,
            "rtb_in_factorial": True,
            "randomize_order": randomize_order,
            "seed": 42,
            "max_tier2_pairs": 16,
            "max_tier3_waves": 2,
            "include_inactive_in_pairs": False,
        },
        "probe": {
            "adapter": "python_callable",
            "script": "probe.py",
            "function": "run_probe",
            "timeout_s": 15,
            "warm_worker": warm_worker,
        },
        "factors": [
            {"id": "X1", "name": "Knob 1", "group": "X", "baseline": "0", "zero_deploy": True, "levels": {"0": {"v": 0}, "A": {"v": 1}, "B": {"v": 2}}},
            {"id": "X2", "name": "Knob 2", "group": "Y", "baseline": "0", "zero_deploy": True, "pin_for_interactions": pin_epistatic, "levels": {"0": {"v": 0}, "A": {"v": 1}}},
            {"id": "X3", "name": "Knob 3", "group": "Z", "baseline": "0", "zero_deploy": False, "pin_for_interactions": pin_epistatic, "levels": {"0": {"v": 0}, "A": {"v": 1}}},
        ],
        "constraints": [],
        "categories": [
            {"id": "Cat-1", "name": "DEFAULT", "risk_class": "reversible_local", "features": {"n": 1}},
        ],
        "metrics": [
            {"id": "score", "direction": "max", "weight": 0.65, "noise_floor_abs": 0.01},
            {"id": "latency_ms", "direction": "min", "weight": 0.35, "noise_floor_abs": 0.1},
            {"id": "error_rate", "direction": "constraint", "hard_fail": {"op": ">", "value": 0.0}},
        ],
    }
    _write_json(cdir / "campaign.json", spec)
    return cdir


def test_presets_and_init_validate(tmp_path: Path) -> None:
    assert set(PRESET_CATALOG.keys()) == {"sqlite-locks", "http-service-ro", "custom-template"}

    for preset in PRESET_CATALOG:
        d = tmp_path / f"camp_{preset}"
        res = init_campaign_dir(d, preset=preset)
        assert res["ok"] is True
        camp, _, spec_sha = load_campaign(d)
        assert len(spec_sha) == 64
        v = validate_campaign(camp)
        assert v["ok"] is True, v["errors"]


def test_security_guardrails(tmp_path: Path) -> None:
    # Wall 1: non-loopback HTTP SSRF & mutating HTTP method
    with pytest.raises(HardWallError):
        validate_loopback_ro_url("https://example.com/api")
    with pytest.raises(HardWallError):
        validate_loopback_ro_url("http://127.0.0.1:8000/api", method="POST")
    safe_u, safe_m = validate_loopback_ro_url("http://localhost:8080/health", method="GET")
    assert safe_u == "http://127.0.0.1:8080/health"
    assert safe_m == "GET"

    # Wall 2: secret detection & redaction (build synthetic fixtures dynamically)
    fake_gh = "ghp_" + ("1234567890" * 3)
    secret_str = f"api_key={fake_gh}"
    redacted, hits = redact_secrets(secret_str)
    assert "ghp_" not in redacted
    assert hits
    fake_sk = "sk-" + ("abcdef12" * 4)
    with pytest.raises(HardWallError):
        assert_no_secrets_in_obj({"token": fake_sk})

    # Wall 3: shell wrapper & campaign-dir write escape
    with pytest.raises(HardWallError):
        validate_cli_argv(["bash", "-c", "echo hi"])
    with pytest.raises(HardWallError):
        validate_cli_argv(["python", "-c", "print(1)"])
    with pytest.raises(HardWallError):
        assert_safe_write_path(tmp_path.parent / "escape.txt", allowed_root=tmp_path)


def test_ledger_hash_chain_and_corruption_detection(tmp_path: Path) -> None:
    lp = tmp_path / "ledger.jsonl"
    append_chained_row(lp, {"k": 1, "provenance": "LIVE_DIRECT"}, allowed_root=tmp_path)
    append_chained_row(lp, {"k": 2, "provenance": "LIVE_DIRECT"}, allowed_root=tmp_path)
    v = verify_hash_chain(lp, require_non_empty=True)
    assert v["ok"] is True
    assert v["rows"] == 2

    # Corrupt row 0 payload without recomputing chain
    rows = read_jsonl_rows(lp)
    rows[0]["k"] = 999
    lp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    v2 = verify_hash_chain(lp, require_non_empty=True)
    assert v2["ok"] is False
    assert any("tamper" in e for e in v2["errors"])


def test_warm_worker_epistatic_synergy_stage3_rtb_and_fallback(tmp_path: Path) -> None:
    cdir = _make_synergy_campaign(tmp_path / "epistatic", warm_worker=True, pin_epistatic=True, randomize_order=True)
    try:
        res = run_campaign(cdir, phase="all")
        assert res["ok"] is True
        assert res["exit_code"] == 0
        assert res["cliffs_count"] >= 1

        # Verify Stage-3 RTB check ran during factorial phase
        rows = read_jsonl_rows(cdir / "ledger.jsonl")
        assert any(str(r.get("stage") or "").startswith("S3_RTB_CHECK") for r in rows)

        analysis = json.loads((cdir / "optimal_interaction_matrix.json").read_text(encoding="utf-8"))
        synergies = [it for it in analysis["interactions"] if set(it["factors"]) == {"X2", "X3"}]
        assert synergies, "Expected X2*X3 epistatic interaction to be discovered"
        assert synergies[0]["classification"] == "SUPER_LINEAR_SYNERGY"

        best_vec = analysis["global_optimal_vector"]["vector"]
        assert best_vec["X1"] != "B"
        assert best_vec["X2"] == "A" and best_vec["X3"] == "A"

        zdf = analysis["zero_deploy_fallback"]
        assert zdf is not None
        assert zdf["vector"]["X3"] == "0"
    finally:
        close_warm_workers()


def test_warm_worker_campaign_dir_guard_and_timeout_recovery(tmp_path: Path) -> None:
    cdir = tmp_path / "tamper_camp"
    cdir.mkdir(parents=True)
    (cdir / "probe.py").write_text(
        '''import pathlib, time
def run_probe(payload: dict) -> dict:
    mode = payload["factor_values"]["X1"]["spec"]["mode"]
    if mode == "mutate":
        (pathlib.Path(payload["campaign_dir"]) / "evil.txt").write_text("x", encoding="utf-8")
    elif mode == "hang":
        time.sleep(5.0)
    return {"ok": True, "provenance": "LIVE_DIRECT", "metrics": {"m": 1.0}}
''',
        encoding="utf-8",
    )
    spec = {
        "schema": "xyz.campaign.v1",
        "campaign_id": "tamper-test",
        "target_system": "tamper-test",
        "probe": {"adapter": "python_callable", "script": "probe.py", "function": "run_probe", "timeout_s": 0.4, "warm_worker": True},
        "factors": [{"id": "X1", "name": "Mode", "baseline": "0", "levels": {"0": {"mode": "ok"}, "A": {"mode": "hang"}, "B": {"mode": "mutate"}}}],
        "categories": [{"id": "Cat-1", "name": "C1"}],
        "metrics": [{"id": "m", "direction": "max"}],
    }
    _write_json(cdir / "campaign.json", spec)
    camp, _, _ = load_campaign(cdir)
    try:
        r_ok = execute_probe(camp, cdir, {"X1": "0"}, camp["categories"][0], 1)
        assert r_ok["status"] == "ok"

        r_to = execute_probe(camp, cdir, {"X1": "A"}, camp["categories"][0], 1)
        assert r_to["status"] == "error" and "timeout" in r_to["error"].lower()

        r_rec = execute_probe(camp, cdir, {"X1": "0"}, camp["categories"][0], 2)
        assert r_rec["status"] == "ok"

        with pytest.raises(HardWallError) as exc_info:
            execute_probe(camp, cdir, {"X1": "B"}, camp["categories"][0], 1)
        assert exc_info.value.wall == "WALL_3_PROBE_MUTATED_SOURCE"
    finally:
        close_warm_workers()


def test_http_ro_probe_against_local_server(tmp_path: Path) -> None:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        cdir = tmp_path / "http_camp"
        init_campaign_dir(cdir, preset="http-service-ro")
        spec = json.loads((cdir / "campaign.json").read_text(encoding="utf-8"))
        url = f"http://127.0.0.1:{port}/health"
        spec["probe"]["url"] = url
        spec["categories"][0]["url"] = url
        spec["budget"]["max_evals"] = 12
        spec["budget"]["replicates"] = 1
        _write_json(cdir / "campaign.json", spec)

        res = run_campaign(cdir, phase="baseline")
        assert res["ok"] is True
        lv = verify_hash_chain(cdir / "ledger.jsonl", require_non_empty=True)
        assert lv["ok"] is True and lv["rows"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_self_attestation_requires_issued_pack_and_supports_advisory_p2(tmp_path: Path) -> None:
    cdir = _make_synergy_campaign(tmp_path / "cert_camp", warm_worker=True, pin_epistatic=True)
    key_path = tmp_path / "local_keyring" / "signing_key.hex"
    try:
        run_res = run_campaign(cdir, phase="all")
        assert run_res["ok"] is True

        # Fail-closed by default: fabricated wave without build-review-pack MUST be rejected!
        with pytest.raises(ValueError, match="issued_packs.jsonl"):
            record_wave(
                cdir,
                wave_id="FAKE_WAVE",
                reviewer_id="alice",
                open_p0=0,
                open_p1=0,
                open_p2=0,
                nonce="fake-nonce",
                execution_plane="blind_reviewer",
                reply_sha256="a" * 64,
            )
        # Same via CLI default (no --allow-unissued-pack)
        assert cli_main([
            "record-wave", "--dir", str(cdir),
            "--wave-id", "FAKE_CLI_WAVE", "--reviewer-id", "alice",
            "--nonce", "fake", "--reply-sha256", "a" * 64,
        ]) == 2

        # Proper workflow: issue 2 distinct review packs bound to live tree + ledger hashes
        pack1 = build_review_pack(cdir, wave_num=1)
        pack2 = build_review_pack(cdir, wave_num=2)
        assert pack1["ok"] is True and pack2["ok"] is True

        w1 = record_wave(
            cdir,
            wave_id=pack1["wave_id"],
            reviewer_id="reviewer-alpha",
            open_p0=0,
            open_p1=0,
            open_p2=0,
            nonce=pack1["nonce"],
            execution_plane="blind_reviewer",
            reply_sha256=hashlib.sha256(b"wave1-clean").hexdigest(),
        )
        assert w1["ok"] is True and w1["clean_streak"] == 1

        w2 = record_wave(
            cdir,
            wave_id=pack2["wave_id"],
            reviewer_id="reviewer-beta",
            open_p0=0,
            open_p1=0,
            open_p2=0,
            nonce=pack2["nonce"],
            execution_plane="independent_ci",
            reply_sha256=hashlib.sha256(b"wave2-clean").hexdigest(),
        )
        assert w2["ok"] is True and w2["clean_streak"] == 2

        cert = certify_campaign(cdir, key_path=key_path)
        assert cert["ok"] is True and cert["verdict"] == "CERTIFIED_2_CLEAN_WAVES"
        assert cert["certificate"]["strict_zero_findings"] is True

        ver = verify_certificate(cdir, key_path=key_path)
        assert ver["ok"] is True

        prop = export_proposal(cdir, key_path=key_path)
        assert prop["ok"] is True and prop["certified"] is True

        # Advisory-P2 mode with properly issued packs
        cdir2 = _make_synergy_campaign(tmp_path / "cert_adv", warm_worker=True, pin_epistatic=True)
        run_campaign(cdir2, phase="all")
        p_adv1 = build_review_pack(cdir2, wave_num=1)
        p_adv2 = build_review_pack(cdir2, wave_num=2)
        record_wave(
            cdir2,
            wave_id=p_adv1["wave_id"],
            reviewer_id="rev-1",
            open_p0=0,
            open_p1=0,
            open_p2=1,
            nonce=p_adv1["nonce"],
            execution_plane="blind_reviewer",
            reply_sha256=hashlib.sha256(b"adv1").hexdigest(),
            p2_policy="advisory",
        )
        record_wave(
            cdir2,
            wave_id=p_adv2["wave_id"],
            reviewer_id="rev-2",
            open_p0=0,
            open_p1=0,
            open_p2=1,
            nonce=p_adv2["nonce"],
            execution_plane="human_audit",
            reply_sha256=hashlib.sha256(b"adv2").hexdigest(),
            p2_policy="advisory",
        )
        cert_adv = certify_campaign(cdir2, key_path=key_path, allow_advisory_p2=True)
        assert cert_adv["ok"] is True
        assert cert_adv["verdict"] == ADVISORY_CERT_VERDICT
        assert cert_adv["certificate"]["strict_zero_findings"] is False

        assert verify_certificate(cdir2, key_path=key_path, allow_advisory_p2=False)["ok"] is False
        assert verify_certificate(cdir2, key_path=key_path, allow_advisory_p2=True)["ok"] is True
    finally:
        close_warm_workers()


def test_cli_end_to_end_custom_template(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = tmp_path / "cli_demo"
    assert cli_main(["presets", "--json"]) == 0
    assert cli_main(["init", "--dir", str(d), "--preset", "custom-template", "--json"]) == 0
    assert cli_main(["validate", "--dir", str(d), "--json"]) == 0
    assert cli_main(["run", "all", "--dir", str(d), "--json"]) == 0
    assert cli_main(["verify-ledger", "--dir", str(d), "--require-non-empty", "--json"]) == 0
    assert cli_main(["status", "--dir", str(d), "--json"]) == 0
    assert cli_main(["analyze", "--dir", str(d), "--json"]) == 0
    assert (d / "FINAL_OPTIMAL_INTERACTION_REPORT.md").exists()
    out = capsys.readouterr().out
    assert "custom-template" in out


def test_module_entrypoint_and_committed_sqlite_locks_example() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "xyz_matrix", "--version"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "0.1.0" in proc.stdout

    repo_root = Path(__file__).resolve().parents[2]
    probe_path = repo_root / "examples" / "sqlite_locks_demo" / "probe.py"
    assert probe_path.exists()
    spec = importlib.util.spec_from_file_location("example_sqlite_probe", str(probe_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    res = mod.run_probe(
        {
            "factor_values": {
                "X1": {"level": "B", "spec": {"lock_mode": "staging_fanin"}},
                "X2": {"level": "0", "spec": {"concurrency_k": 2}},
                "X3": {"level": "0", "spec": {"contention_r": 0.0}},
                "X4": {"level": "0", "spec": {"busy_timeout_ms": 100}},
            },
            "category": {"id": "Cat-1", "ops_per_worker": 2},
        }
    )
    assert res["ok"] is True
    assert res["provenance"] == "LIVE_DIRECT"
    assert res["metrics"]["success_rate"] == 1.0
    assert res["metrics"]["fs_errors"] == 0.0
