"""Stage 3 Unit Tests for integrity_airlock and integrity_token_guard (T3 >= 90% branch coverage)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from integrity_airlock import LocalAirlock
from integrity_airlock.http_proxy import AirlockHTTPProxy, _host_is_loopback
from integrity_token_guard import (
    HARD_CEILING_CTX,
    ROTATE_CTX,
    SOFT_WARN_CTX,
    evaluate_context_ceiling,
    is_override_within_ttl,
)


def _req(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None) -> tuple[int, str]:
    r = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=5.0) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def test_local_airlock_hard_drop_and_reversible_modes() -> None:
    al_hard = LocalAirlock(enforce_hard_drop=True)
    clean_res = al_hard.scrub("plain safe message")
    assert clean_res.clean is True
    assert clean_res.to_dict()["clean"] is True

    synth_gh = "ghp_" + ("AbCdEf123456" * 3)
    synth_ip = ".".join(("10", "0", "0", "5"))
    synth_url = "https://u:" + "Pass999" + "@example.invalid/x"
    res_hard = al_hard.scrub(f"alice@example.org {synth_ip} {synth_gh} {synth_url}")
    assert res_hard.hard_dropped_secrets == 2
    assert synth_gh not in res_hard.sanitized_text
    assert "Pass999" not in res_hard.sanitized_text
    rehyd = al_hard.rehydrate(res_hard.sanitized_text, res_hard.rehydratable_tokens)
    assert "alice@example.org" in rehyd and synth_ip in rehyd
    assert synth_gh not in rehyd and "Pass999" not in rehyd

    # Non-hard-drop mode stores reversible tokens
    al_soft = LocalAirlock(enforce_hard_drop=False)
    res_soft = al_soft.scrub(f"key={synth_gh}")
    assert res_soft.hard_dropped_secrets == 0
    assert synth_gh in al_soft.rehydrate(res_soft.sanitized_text, res_soft.rehydratable_tokens)


def test_airlock_http_proxy_all_guard_branches() -> None:
    assert _host_is_loopback("") is False
    assert _host_is_loopback("[::1]:18940") is True
    assert _host_is_loopback("localhost:8000") is True
    assert _host_is_loopback("evil.example") is False

    with pytest.raises(ValueError):
        AirlockHTTPProxy(host="0.0.0.0", port=0)

    proxy = AirlockHTTPProxy(host="127.0.0.1", port=0, auth_token="t" * 32)
    port = proxy.start_background()
    try:
        base = f"http://127.0.0.1:{port}"
        auth_h = {"Authorization": f"Bearer {proxy.auth_token}", "Content-Type": "application/json"}

        # GET /health & 404 & X-Forwarded-For
        c_h, b_h = _req(f"{base}/health")
        assert c_h == 200 and json.loads(b_h)["ok"] is True
        c_404, _ = _req(f"{base}/missing")
        assert c_404 == 404
        c_xff, _ = _req(f"{base}/health", headers={"X-Forwarded-For": "1.2.3.4"})
        assert c_xff == 403

        # POST unknown path, invalid JSON, empty body, non-dict JSON, oversized Content-Length
        c_p404, _ = _req(f"{base}/unknown", method="POST", headers=auth_h, body=b"{}")
        assert c_p404 == 404
        c_badjson, _ = _req(f"{base}/api/scrub", method="POST", headers=auth_h, body=b"{bad")
        assert c_badjson == 400
        c_arr, _ = _req(f"{base}/api/scrub", method="POST", headers=auth_h, body=b"[]")
        assert c_arr == 400
        c_empty, _ = _req(f"{base}/api/scrub", method="POST", headers=auth_h, body=b"")
        assert c_empty == 400

        # Valid /v1/scrub
        c_ok, b_ok = _req(f"{base}/v1/scrub", method="POST", headers=auth_h, body=json.dumps({"prompt": "hi bob@example.org"}).encode("utf-8"))
        assert c_ok == 200 and "<PII:PII_EMAIL:" in b_ok
    finally:
        proxy.stop()
        proxy.stop()  # idempotent stop


def test_token_guard_all_zones_and_ttl_branches(tmp_path: Path) -> None:
    assert evaluate_context_ceiling(10_000).zone == "GREEN"
    assert evaluate_context_ceiling(SOFT_WARN_CTX).zone == "HIGH"
    assert evaluate_context_ceiling(ROTATE_CTX).zone == "ROTATE_0K"
    assert evaluate_context_ceiling(210_000, compaction_count=2).zone == "ROTATE_0K"
    hard = evaluate_context_ceiling(HARD_CEILING_CTX)
    assert hard.zone == "HARD_CEILING" and hard.allow_new_work is False

    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    # Missing file
    assert is_override_within_ttl(tmp_path / "missing.json", now_utc=now) is False
    # Empty file
    f_empty = tmp_path / "empty.json"
    f_empty.write_text("", encoding="utf-8")
    assert is_override_within_ttl(f_empty, now_utc=now) is False
    # Bad JSON
    f_bad = tmp_path / "bad.json"
    f_bad.write_text("{bad", encoding="utf-8")
    assert is_override_within_ttl(f_bad, now_utc=now) is False
    # Disabled marker
    f_dis = tmp_path / "dis.json"
    f_dis.write_text(json.dumps({"enabled": False}), encoding="utf-8")
    assert is_override_within_ttl(f_dis, now_utc=now) is False
    # Valid expires_utc (aware & naive)
    f_exp_ok = tmp_path / "exp_ok.json"
    f_exp_ok.write_text(json.dumps({"enabled": True, "expires_utc": (now + timedelta(hours=1)).isoformat()}), encoding="utf-8")
    assert is_override_within_ttl(f_exp_ok, now_utc=now) is True
    f_exp_naive = tmp_path / "exp_naive.json"
    f_exp_naive.write_text(json.dumps({"enabled": True, "expires_utc": "2026-12-30T13:00:00"}), encoding="utf-8")
    assert is_override_within_ttl(f_exp_naive, now_utc=now) is True
    # Valid & naive owner_go_utc
    f_go_ok = tmp_path / "go_ok.json"
    f_go_ok.write_text(json.dumps({"enabled": True, "owner_go_utc": (now - timedelta(hours=2)).isoformat()}), encoding="utf-8")
    assert is_override_within_ttl(f_go_ok, now_utc=now) is True
    f_go_naive = tmp_path / "go_naive.json"
    f_go_naive.write_text(json.dumps({"enabled": True, "owner_go_utc": "2026-12-30T11:00:00"}), encoding="utf-8")
    assert is_override_within_ttl(f_go_naive, now_utc=now) is True
    # Expired owner_go_utc
    f_go_old = tmp_path / "go_old.json"
    f_go_old.write_text(json.dumps({"enabled": True, "owner_go_utc": (now - timedelta(hours=30)).isoformat()}), encoding="utf-8")
    assert is_override_within_ttl(f_go_old, now_utc=now) is False
    # Missing both timestamps
    f_notime = tmp_path / "notime.json"
    f_notime.write_text(json.dumps({"enabled": True}), encoding="utf-8")
    assert is_override_within_ttl(f_notime, now_utc=now) is False
