"""M5 Acceptance Tests: Path Jail, SafeWorkspace Leak Prevention & Policy Path Hardening.

Closes the entire path-obfuscation class across Windows and POSIX:
- Trailing dots/spaces/tabs per segment (`.git./config`, `.git /config`, `secret.pem.`, `.claude./settings.json`)
- Windows 8.3 short names (`GIT~1`, `GIT~1/config`, `GIT~1.`, `ENV~1`, `SSH~1`, `NPMRC~1`, `NETRC~1`, `ID_RSA~1`, `CREDEN~1`)
- Backslash/mixed path separators on all OSes (`.git\\config`, `sub\\.env`)
- Protected credential/VCS segments & suffixes (`.npmrc`, `.netrc`, `.pypirc`, `.pgpass`, `.kube/config`, `.docker/config.json`, `id_rsa*`, `id_ed25519*`, `*.pem`, `*.key`)
- SafeWorkspace `search_text` and `list_dir` must NOT leak protected files (`id_rsa`, `.npmrc`, `credentials.json`, `secret.pem`)
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from integrity_hooks.policy import HookRequest, evaluate_policy
from integrity_mcp.workspace import PathJail, PathJailError, SafeWorkspace


@pytest.mark.parametrize(
    "obfuscated_path",
    [
        # TZ examples
        ".git./config",
        ".git /config",
        "GIT~1",
        ".npmrc",
        "id_rsa",
        # Trailing dots/spaces/tabs variants
        ".git. /config",
        ".git\t/config",
        "sub/.git../HEAD",
        ".env.",
        ".env ",
        ".npmrc.",
        "id_rsa.",
        "id_ed25519 ",
        "secret.pem.",
        "tls.key ",
        "cert.p12.",
        "auth.token.",
        # 8.3 short-name variants
        "GIT~1/config",
        "GIT~2/HEAD",
        "GIT~1./config",
        "ENV~1",
        "SSH~1/id_rsa",
        "NPMRC~1",
        "NETRC~1",
        "ID_RSA~1",
        "CREDEN~1.JSO",
        # Backslash/mixed separator variants (must block on Linux too)
        ".git\\config",
        "sub\\.env",
        ".ssh\\id_rsa",
        # Additional credential files & directories
        ".netrc",
        ".pypirc",
        ".pgpass",
        ".aws/credentials",
        ".aws/config",
        ".docker/config.json",
        ".kube/config",
        ".gnupg/secring.gpg",
        "keys/id_ecdsa",
        "credentials.json",
        # NTFS Alternate Data Streams
        "README.md:$DATA",
        ".env:hidden",
        "app.py:stream",
    ],
)
def test_m5_path_jail_blocks_full_obfuscation_and_credential_class(tmp_path: Path, obfuscated_path: str) -> None:
    """M5: PathJail rejects every obfuscated VCS/credential/suffix/8.3/separator/ADS path."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".git").mkdir()
    (ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    jail = PathJail(ws)
    with pytest.raises(PathJailError):
        jail.resolve_safe(obfuscated_path)


def test_m5_safe_workspace_search_and_list_never_leak_protected_credentials(tmp_path: Path) -> None:
    """M5 variant: SafeWorkspace.search_text and list_dir must hide id_rsa, .npmrc, .netrc, credentials, .pem."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("SAFE_MARKER = 1\n", encoding="utf-8")
    (ws / "id_rsa").write_text("SYNTH_PRIVATE_KEY_MARKER\n", encoding="utf-8")
    (ws / ".npmrc").write_text("//registry/:_authToken=SYNTH_NPM_MARKER\n", encoding="utf-8")
    (ws / ".netrc").write_text("machine example.invalid login u password SYNTH_NETRC_MARKER\n", encoding="utf-8")
    (ws / "credentials.json").write_text('{"k": "SYNTH_CRED_MARKER"}\n', encoding="utf-8")
    (ws / ".ssh").mkdir()
    (ws / ".ssh" / "config").write_text("IdentityFile SYNTH_SSH_MARKER\n", encoding="utf-8")
    (ws / "tls.pem").write_text("SYNTH_PEM_MARKER\n", encoding="utf-8")
    if os.name != "nt":
        (ws / "secret.pem.").write_text("SYNTH_DOTPEM_MARKER\n", encoding="utf-8")

    sw = SafeWorkspace(ws, tmp_path / "ws.db")

    listed_names = {e["name"] for e in sw.list_dir(path=".")["entries"]}
    assert "app.py" in listed_names
    for secret_name in ("id_rsa", ".npmrc", ".netrc", "credentials.json", ".ssh", "tls.pem", "secret.pem."):
        assert secret_name not in listed_names, f"list_dir leaked protected entry: {secret_name!r}"

    for marker in (
        "SYNTH_PRIVATE_KEY_MARKER",
        "SYNTH_NPM_MARKER",
        "SYNTH_NETRC_MARKER",
        "SYNTH_CRED_MARKER",
        "SYNTH_SSH_MARKER",
        "SYNTH_PEM_MARKER",
    ):
        res = sw.search_text(path=".", query=marker)
        assert res["count"] == 0, f"search_text leaked protected file content for {marker}: {res['matches']}"

    ok_res = sw.search_text(path=".", query="SAFE_MARKER")
    assert ok_res["count"] == 1


@pytest.mark.parametrize(
    "tool_name,file_path,expected_action",
    [
        ("Read", ".git./config", "deny"),
        ("Read", ".git /config", "deny"),
        ("Read", "GIT~1/config", "deny"),
        ("Read", ".npmrc", "deny"),
        ("Read", "id_rsa", "deny"),
        ("Read", "certs/server.pem", "deny"),
        ("Read", "certs/server.pem.", "deny"),
        ("Read", "certs/priv.key ", "deny"),
        ("Read", ".pypirc", "deny"),
        ("Read", "app.py:stream", "deny"),
        ("Write", ".claude./settings.json", "ask"),
        ("Write", ".claude /settings.json", "ask"),
        ("Write", ".github./workflows/ci.yml", "ask"),
        ("Write", "CLAUDE~1/settings.json", "ask"),
    ],
)
def test_m5_hook_file_policy_blocks_obfuscated_secret_and_config_paths(
    tool_name: str, file_path: str, expected_action: str
) -> None:
    """M5 variant: Hook file policy enforces the same suffix/dot/space/8.3/ADS protections."""
    req = HookRequest("PreToolUse", "m5", tool_name, {"file_path": file_path})
    dec = evaluate_policy(req)
    assert dec.action == expected_action, (
        f"Expected {expected_action!r} for {tool_name}({file_path!r}), got {dec.action!r} ({dec.rule_ids})"
    )
