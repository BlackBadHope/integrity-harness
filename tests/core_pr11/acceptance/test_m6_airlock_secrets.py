"""M6 Acceptance Tests: Airlock & Unified Secret Detector for Secret Assignments & Provider Keys.

Strictly synthetic secret values (Rule 8). Verifies that `LocalAirlock`, `crypto_utils.redact_secrets`,
and `SafeWorkspace.propose_patch` inbound airlock all block `aws_secret_access_key=...` and the full
class of secret/token/API-key assignments without false positives on benign text.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from integrity_airlock import LocalAirlock
from integrity_mcp.crypto_utils import find_secret_hashes, redact_secrets
from integrity_mcp.workspace import PathJailError, SafeWorkspace


def _synth_cases() -> list[tuple[str, str, str]]:
    """Return (label, full_sample, secret_core) using purely synthetic values."""
    aws_sec = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "SYNTH999"
    gl_tok = "glpat" + "-" + "AbCdEf1234567890" + "XyZw"
    hf_tok = "hf" + "_" + "AbCdEfGhIjKlMnOpQrStUvWxYz" + "01234567"
    return [
        ("aws_secret_eq", f"aws_secret_access_key={aws_sec}", aws_sec),
        ("aws_secret_upper_quoted", f'AWS_SECRET_ACCESS_KEY="{aws_sec}"', aws_sec),
        ("aws_secret_json", f'{{"aws_secret_access_key": "{aws_sec}"}}', aws_sec),
        ("aws_secret_yaml", f"aws_secret_access_key: {aws_sec}", aws_sec),
        ("aws_session_token", "AWS_SESSION_TOKEN=" + ("FwoGZXIvYXdzE" + "SynthSessTok123456"), "FwoGZXIvYXdzESynthSessTok123456"),
        ("api_key_eq", "api_key=" + ("SynthApiKey" + "_9876543210ab"), "SynthApiKey_9876543210ab"),
        ("client_secret_json", '{"client_secret": "' + ("SynthCliSec" + '_abcdef12345') + '"}', "SynthCliSec_abcdef12345"),
        ("access_token_eq", "access_token=" + ("SynthAccTok" + "_0011223344"), "SynthAccTok_0011223344"),
        ("refresh_token_yaml", "refresh_token: " + ("SynthRefTok" + "_5566778899"), "SynthRefTok_5566778899"),
        ("auth_token_eq", "auth_token=" + ("SynthAuthTok" + "_zyxwv9876"), "SynthAuthTok_zyxwv9876"),
        ("secret_key_eq", "secret_key=" + ("SynthSecKey" + "_4455667788"), "SynthSecKey_4455667788"),
        ("private_key_eq", "private_key=" + ("SynthPrivVal" + "_1122334455"), "SynthPrivVal_1122334455"),
        ("signing_secret_eq", "signing_secret=" + ("SynthSignSec" + "_77889900"), "SynthSignSec_77889900"),
        ("webhook_secret_eq", "webhook_secret=" + ("SynthHookSec" + "_aabbccdd"), "SynthHookSec_aabbccdd"),
        ("generic_secret_eq", "secret=" + ("SynthGeneric" + "SecretValue42"), "SynthGenericSecretValue42"),
        ("generic_token_eq", "token=" + ("SynthGeneric" + "TokenValue99"), "SynthGenericTokenValue99"),
        ("gitlab_pat", gl_tok, gl_tok),
        ("hf_token", hf_tok, hf_tok),
        ("basic_auth_header", "Authorization: Basic " + ("U3ludGhVc2VyOlN5bnRo" + "UGFzcw=="), "U3ludGhVc2VyOlN5bnRoUGFzcw=="),
    ]


@pytest.mark.parametrize("label,sample,secret_core", _synth_cases(), ids=[c[0] for c in _synth_cases()])
def test_m6_airlock_and_crypto_utils_redact_all_secret_assignments(label: str, sample: str, secret_core: str) -> None:
    """M6: Both LocalAirlock (irreversible hard-drop) and crypto_utils redact every secret assignment."""
    airlock = LocalAirlock(enforce_hard_drop=True)
    text = f"config line: {sample} # trailing"

    mcp_redacted = redact_secrets(text)
    assert secret_core not in mcp_redacted, f"crypto_utils leaked {label}: {mcp_redacted!r}"
    assert len(find_secret_hashes(text)) >= 1, f"find_secret_hashes missed {label}"

    res = airlock.scrub(text)
    assert secret_core not in res.sanitized_text, f"LocalAirlock leaked {label}: {res.sanitized_text!r}"
    assert res.hard_dropped_secrets >= 1, f"Expected hard_dropped_secrets>=1 for {label}"
    rehydrated = airlock.rehydrate(res.sanitized_text, res.rehydratable_tokens)
    assert secret_core not in rehydrated, f"LocalAirlock rehydrated hard-dropped secret {label}!"


def test_m6_inbound_workspace_airlock_blocks_aws_secret_patch(tmp_path: Path) -> None:
    """M6 variant: SafeWorkspace.propose_patch blocks introducing aws_secret_access_key=..."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "cfg.ini").write_text("[default]\nregion=us-east-1\n", encoding="utf-8")
    sw = SafeWorkspace(ws, tmp_path / "ws.db")
    rd = sw.read_file(path="cfg.ini")

    aws_sec = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "SYNTH999"
    with pytest.raises(PathJailError) as exc:
        sw.propose_patch(
            path="cfg.ini",
            expected_sha256=rd["sha256"],
            new_content=f"[default]\naws_secret_access_key={aws_sec}\n",
        )
    assert exc.value.code == "INBOUND_SECRET_BLOCKED"


@pytest.mark.parametrize(
    "benign_text",
    [
        "plain safe message",
        "token_count = 42",
        "api_key = None",
        'secret = ""',
        "password = false",
        "token = null",
        "https://api.x.io/v1/tokenize",
        "use_token_auth = true",
    ],
)
def test_m6_benign_non_secret_text_not_falsely_redacted(benign_text: str) -> None:
    """M6 precision: Benign code/null/boolean assignments must not trigger false-positive redactions."""
    airlock = LocalAirlock(enforce_hard_drop=True)
    res = airlock.scrub(benign_text)
    assert res.hard_dropped_secrets == 0, f"False positive hard-drop on {benign_text!r}: {res.sanitized_text!r}"
    assert res.sanitized_text == benign_text
    assert redact_secrets(benign_text) == benign_text
