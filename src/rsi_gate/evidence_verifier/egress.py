"""Egress policy, sensitive-host and mirror-denylist enforcement (spec v4.3 §3.3)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from constants import CONFIG_DIR, EGRESS_PROFILES
from strict_json import StrictJsonError, loads_strict
from win_paths import PathSecurityError, open_verified_read_bytes


class EgressPolicyError(RuntimeError):
    """Raised when egress policy blocks a request pre-DNS."""


class ConfigLoadError(RuntimeError):
    """Raised when required config files are missing, damaged, or reparse points."""


@dataclass(frozen=True)
class PolicyConfig:
    mirror_exact: frozenset[str]
    mirror_suffixes: tuple[str, ...]
    mirror_prefixes: tuple[str, ...]
    sensitive_tlds: frozenset[str]
    sensitive_exact: frozenset[str]
    sensitive_suffixes: tuple[str, ...]
    vpn_probe_host: str | None


def _normalize_ascii_host(host: str) -> str | None:
    if not isinstance(host, str):
        return None
    h = host.strip().lower().rstrip(".")
    if not h or any(ord(ch) < 0x20 or ch in " /\\@#" for ch in h):
        return None
    try:
        h = h.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not h.isascii() or ".." in h or h.startswith(".") or h.endswith("."):
        return None
    return h


def load_strict_config(path: Path, *, allowed_roots: tuple[Path, ...] = (CONFIG_DIR,)) -> Any:
    try:
        raw = open_verified_read_bytes(path, allowed_roots=allowed_roots, max_bytes=2 * 1024 * 1024)
        return loads_strict(raw, max_bytes=2 * 1024 * 1024)
    except (PathSecurityError, StrictJsonError, OSError) as exc:
        raise ConfigLoadError(f"config_load_failed:{path.name}:{exc}") from exc


def load_policy_config(config_dir: Path = CONFIG_DIR) -> PolicyConfig:
    mirror = load_strict_config(config_dir / "mirror_denylist.json", allowed_roots=(config_dir,))
    sensitive = load_strict_config(config_dir / "sensitive_hosts.json", allowed_roots=(config_dir,))
    if not isinstance(mirror, dict) or not isinstance(sensitive, dict):
        raise ConfigLoadError("policy_config_not_object")
    for req_key in ("blocked_exact_hosts", "blocked_suffixes", "blocked_prefixes"):
        if not isinstance(mirror.get(req_key), list) or not all(isinstance(x, str) for x in mirror[req_key]):
            raise ConfigLoadError(f"mirror_invalid:{req_key}")
    for req_key in ("blocked_tlds", "blocked_exact_hosts", "blocked_suffixes"):
        if not isinstance(sensitive.get(req_key), list) or not all(isinstance(x, str) for x in sensitive[req_key]):
            raise ConfigLoadError(f"sensitive_invalid:{req_key}")
    probe = sensitive.get("vpn_probe_host")
    if probe is not None and not isinstance(probe, str):
        raise ConfigLoadError("invalid_vpn_probe_host")
    m_exact = frozenset(_normalize_ascii_host(x) for x in mirror["blocked_exact_hosts"])
    m_sfx = tuple(_normalize_ascii_host(x.lstrip(".")) for x in mirror["blocked_suffixes"])
    s_exact = frozenset(_normalize_ascii_host(x) for x in sensitive["blocked_exact_hosts"])
    s_sfx = tuple(_normalize_ascii_host(x.lstrip(".")) for x in sensitive["blocked_suffixes"])
    if None in m_exact or None in m_sfx or None in s_exact or None in s_sfx:
        raise ConfigLoadError("invalid_hostname_in_policy_config")
    norm_probe = _normalize_ascii_host(probe) if probe else None
    if probe and norm_probe is None:
        raise ConfigLoadError("invalid_vpn_probe_host")
    m_pfx_list: list[str] = []
    for raw_p in mirror["blocked_prefixes"]:
        p_norm = raw_p.strip().lower()
        if not p_norm or any(ch.isspace() for ch in p_norm):
            raise ConfigLoadError("invalid_mirror_prefix")
        m_pfx_list.append(p_norm)
    s_tld_list: list[str] = []
    for raw_t in sensitive["blocked_tlds"]:
        t_norm = raw_t.strip().lower().lstrip(".")
        if not t_norm or any(ch.isspace() for ch in t_norm):
            raise ConfigLoadError("invalid_sensitive_tld")
        s_tld_list.append(t_norm)
    return PolicyConfig(
        mirror_exact=frozenset(x for x in m_exact if x),
        mirror_suffixes=tuple(f".{x}" for x in m_sfx if x),
        mirror_prefixes=tuple(m_pfx_list),
        sensitive_tlds=frozenset(s_tld_list),
        sensitive_exact=frozenset(x for x in s_exact if x),
        sensitive_suffixes=tuple(f".{x}" for x in s_sfx if x),
        vpn_probe_host=norm_probe,
    )


def is_mirror_host(host: str, policy: PolicyConfig) -> bool:
    h = _normalize_ascii_host(host)
    if h is None:
        return True  # fail closed on unnormalizable hostnames
    if h in policy.mirror_exact:
        return True
    if any(h == sfx[1:] or h.endswith(sfx) for sfx in policy.mirror_suffixes):
        return True
    if any(h.startswith(pfx) or f".{pfx}" in h for pfx in policy.mirror_prefixes):
        return True
    return False


def is_sensitive_host(host: str, policy: PolicyConfig) -> bool:
    h = _normalize_ascii_host(host)
    if h is None:
        return True  # fail closed on unnormalizable hostnames
    if h in policy.sensitive_exact:
        return True
    if any(h == sfx[1:] or h.endswith(sfx) for sfx in policy.sensitive_suffixes):
        return True
    parts = h.rsplit(".", 1)
    if len(parts) == 2 and parts[1] in policy.sensitive_tlds:
        return True
    return False


def check_egress_allowed(
    *,
    egress_profile: str,
    host: str,
    policy: PolicyConfig,
    is_topic_query: bool = False,
    is_sensitive_region_pack: bool = False,
    public_direct_go_valid: bool = False,
    vpn_verified_ok: bool = False,
) -> tuple[bool, str | None]:
    """Fail-closed pre-DNS egress gate. Returns (allowed, reason)."""
    if egress_profile not in EGRESS_PROFILES:
        return False, "invalid_egress_profile"
    if _normalize_ascii_host(host) is None:
        return False, "invalid_hostname"
    if is_mirror_host(host, policy):
        return False, "mirror_denylist_blocked"

    sensitive = is_sensitive_host(host, policy) or (is_topic_query and is_sensitive_region_pack)
    if not sensitive:
        return True, None

    if egress_profile == "disabled_for_sensitive_regions":
        return False, "egress_disabled_pre_dns"
    if egress_profile == "vpn_verified":
        if not vpn_verified_ok:
            return False, "vpn_not_verified"
        return True, None
    if egress_profile == "public_direct":
        if not public_direct_go_valid:
            return False, "public_direct_missing_go"
        return True, None
    return False, "egress_disabled_pre_dns"
