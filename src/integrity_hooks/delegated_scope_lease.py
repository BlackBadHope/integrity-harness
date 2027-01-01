#!/usr/bin/env python3
"""HMAC-signed narrow delegated continuation lease (delegated_scope_lease.v1).

Pure Python 3.12 stdlib, zero new daemons/ports/DBs.
Enforces narrowing-only delegation across 0k-rotations while keeping P0 hard walls,
subagent anti-laundering, taint_zone == "T", TTL, hop caps, and instant kill-switch.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import math
import os
import re
import shlex
import secrets
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable

LEASE_SCHEMA = "workstation.delegated_scope_lease.v1"
LEASE_DOMAIN = b"workstation.delegated_scope_lease.v1|"
DEFAULT_REPO_ROOT = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd()))
DEFAULT_BRAIN_ROOT = Path.home() / ".gemini" / "ide_host" / "brain"
DEFAULT_LEASE_DIR = Path.home() / ".gemini" / "integrity-memory" / "rotation-leases"
DEFAULT_INTEGRITY_ROOT = Path.home() / ".gemini" / "integrity-memory"
DEFAULT_KEY_FILENAME = "reconcile-hmac.key"
DEFAULT_KILL_SWITCH_FILE = Path(__file__).resolve().parent / "KILL_SWITCH"
DEFAULT_MAX_HOPS = 5
DEFAULT_TTL_S = 4 * 3600
MAX_LEASE_BYTES = 32 * 1024
MAX_LIST_ITEMS = 64

# Process-local unforgeable sentinel proving verified_lease_context came from disk HMAC check.
_VERIFIED_SENTINEL = object()

ALLOWED_LOCAL_TASKS_DEFAULT: frozenset[str] = frozenset(
    {
        "Integrity-LocalMCP",
        "Integrity-SupremeArbiter",
    }
)

# Notice: invoke_subagent, swarm, send_message, define_subagent are NEVER allowed here.
ALLOWED_RO_TOOLS: frozenset[str] = frozenset(
    {
        "read_file",
        "view_file",
        "list_dir",
        "find_by_name",
        "grep_search",
        "update_focus",
        "update_steps",
        "list_resources",
        "read_resource",
        "list_plugin_accounts",
        "search_web",
    }
)
ALLOWED_TOOLS_DEFAULT: frozenset[str] = ALLOWED_RO_TOOLS | frozenset(
    {
        "edit_file",
        "write_file",
        "run_command",
        "call_mcp_tool",
        "ask_question",
    }
)
SUBAGENT_LAUNDERING_TOOLS: frozenset[str] = frozenset(
    {
        "invoke_subagent",
        "swarm",
        "define_subagent",
        "manage_subagents",
        "send_message",
    }
)
ALLOWED_MCP_SERVERS_DEFAULT: frozenset[str] = frozenset(
    {
        "integrity-workstation-memory",
    }
)
ALLOWED_INTEGRITY_RO_TOOLS: frozenset[str] = frozenset(
    {
        "integrity_admission_current_turn",
        "integrity_turn_memory_open",
        "integrity_turn_memory_close",
        "integrity_turn_memory_coverage",
        "integrity_memory_capabilities",
        "integrity_seed_snapshot",
        "integrity_seed_recall",
        "integrity_seed_tasks",
        "integrity_seed_event_uid",
        "integrity_seed_connections",
        "integrity_read_events",
        "integrity_memory_entity_brief",
        "integrity_memory_link_audit",
        "integrity_seed_replay",
        "integrity_archive_read",
    }
)

PROTECTED_PATH_TOKENS: tuple[str, ...] = (
    "/ide_host_hook.py",
    "/arbiter_prompt_hook.py",
    "/token_guard_hook.py",
    "/touch_ledger.py",
    "/decision_gate.py",
    "/delegated_scope_lease.py",
    "/context_rotate.py",
    "operator-tools/resilience",
    ".integrity/memory",
    "reconcile-hmac",
    "rotation-leases",
    "rotation-handoffs",
    "/kill_switch",
    "/revoke_all",
    "/.env",
    "/.ssh/",
    "/.aws/",
    "/.kube/",
    "/.gnupg/",
    "/.git/",
    "id_rsa",
    "id_ed25519",
    "authorized_keys",
    "integrity.db",
    "integrity.sqlite",
    "utility_ledger.db",
    "meta_rsi_holdout_v1",
    "holdout_v1",
    "meta_rsi_holdout_v2",
    "holdout_v2",
    "frozen_holdout",
)
_PROTECTED_HOLDOUT_RE = re.compile(
    r"(?i)(?:meta[-_.]rsi[-_.])?holdout[-_.]v\d+|frozen[-_.]holdout"
)
_PROTECTED_WORD_RE = re.compile(
    r"(?:^|[/_.-])(?:secret|secrets|credential|credentials|passwd|password|vault|billing|kill_switch|revoke_all)(?:$|[/_.-])"
)
PROTECTED_EXTS: frozenset[str] = frozenset(
    {".key", ".pem", ".pfx", ".p12", ".kdbx", ".ppk", ".p8", ".jks", ".keystore", ".token", ".env", ".db", ".sqlite", ".sqlite3"}
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_UUIDV4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
_BRAIN_CANON_RE = re.compile(
    r"^@brain/([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})/scratch(?:/(.+))?\Z"
)
_LEASE_ID_RE = re.compile(r"^dsl-[0-9a-f]{16}\Z")
_EV_UID_RE = re.compile(r"^(?:client|owner|arbiter):(?=[A-Za-z0-9._-]*[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])[A-Za-z0-9._-]{3,120}\Z")
_AI_DRAFT_EV_RE = re.compile(r"(?i)(?:ai[_-]?draft|unverified|auto[_-]?gen|placeholder|synthetic)")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_WILDCARD_RE = re.compile(r"[\*\?\[\]]")
_SAFE_TASK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,96}\Z")
_SAFE_SHELL_META_RE = re.compile(r"[;&|`$<>]|[\r\n]")
_SCHED_TASK_CMD_RE = re.compile(
    r"^\s*(?:(?:pwsh|powershell)(?:\.exe)?\s+(?:-\w+\s+)*-Command\s+)?"
    r"(?:'(?P<cmd_sq>(?:Restart-ScheduledTask|Start-ScheduledTask|Get-ScheduledTask)(?:\s+-TaskName)?\s+[A-Za-z0-9][A-Za-z0-9._-]{2,96})'|"
    r"\"(?P<cmd_dq>(?:Restart-ScheduledTask|Start-ScheduledTask|Get-ScheduledTask)(?:\s+-TaskName)?\s+[A-Za-z0-9][A-Za-z0-9._-]{2,96})\"|"
    r"(?:Restart-ScheduledTask|Start-ScheduledTask|Get-ScheduledTask)(?:\s+-TaskName)?\s+(?:'([A-Za-z0-9][A-Za-z0-9._-]{2,96})'|\"([A-Za-z0-9][A-Za-z0-9._-]{2,96})\"|([A-Za-z0-9][A-Za-z0-9._-]{2,96})))\s*$",
    re.IGNORECASE,
)
_PYTEST_SAFE_FLAGS: frozenset[str] = frozenset(
    {"-q", "-v", "-vv", "-x", "--tb=short", "--tb=line", "--tb=no", "--no-header"}
)
_PYTEST_K_EXPR_RE = re.compile(r"^[A-Za-z0-9_ ()-]+$")
_PYTEST_DISALLOWED_DIRS_RE = re.compile(
    r"(?i)(?:operator-tools[\\/]+resilience|integrity\.(?:db|sqlite)|"
    r"utility_ledger\.db|(?:meta[-_.]rsi[-_.])?holdout[-_.]v\d+|frozen[-_.]holdout|"
    r"ide_host_hook\.py|arbiter_prompt_hook\.py|\.\.[\\/]|[\\/]\.\.|(?:^|[\s'\"])\.\.(?:[\s'\"]|$))"
)
_PYTEST_CMD_RE = re.compile(r"^\s*(?:python3?(?:\.exe)?\s+-m\s+pytest|pytest(?:\.exe)?)(?:\s+.+)?$", re.IGNORECASE)


def _paired_script_re(script_rel: str) -> str:
    p = rf"(?:[A-Za-z]:[\\/]+workspace[\\/]+)?{script_rel}"
    return rf"(?:{p}|'{p}'|\"{p}\")"


_DQG_SCRIPT_RE = _paired_script_re(r"operator-tools[\\/]+workstation-hygiene[\\/]+dev_quality_gate\.py")
_RSI_SCRIPT_RE = _paired_script_re(r"operator-tools[\\/]+rsi-convergence-gate[\\/]+rsi_gate\.py")
_NS_SCRIPT_RE = _paired_script_re(r"operator-tools[\\/]+kahn-bridge[\\/]+ns_dispatch\.py")

_DQG_CMD_RE = re.compile(
    rf"^\s*python3?(?:\.exe)?\s+{_DQG_SCRIPT_RE}(?:\s+[A-Za-z0-9_./:\\=-]+)*\s*$",
    re.IGNORECASE,
)
_RSI_CMD_RE = re.compile(
    rf"^\s*python3?(?:\.exe)?\s+{_RSI_SCRIPT_RE}(?:\s+[A-Za-z0-9_./:\\=-]+)*\s*$",
    re.IGNORECASE,
)
_NS_ARBITER_CMD_RE = re.compile(
    rf"^\s*python3?(?:\.exe)?\s+{_NS_SCRIPT_RE}(?:\s+[A-Za-z0-9_./:\\=-]+)+\s*$",
    re.IGNORECASE,
)

# Strict P0 command firewall (fail-closed, evaluated before any local allowlist).
_P0_COMMAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "p0_infra_prod",
        re.compile(
            r"(?i)(?:\b(?:prod-db|prod-host|billing-db|mikrotik|cisco|juniper|huawei|"
            r"bgp|dhcp|pppoe|vlan|iptables|nftables|firewall|systemctl|cutover)\b|"
            r"\bssh\s+\S*ops\b)"
        ),
    ),
    (
        "p0_billing_money",
        re.compile(r"(?i)\b(?:billing|payment|payments|invoice|tariff|refund|stripe|paypal|adyen)\b"),
    ),
    (
        "p0_secrets_auth",
        re.compile(
            r"(?i)(?:\.env\b|id_rsa|id_ed25519|authorized_keys|reconcile-hmac|integrity-memory|"
            r"\b(?:secret|secrets|credential|credentials|password|passwd|cookie|oauth|sudo|rbac|iam)\b|"
            r"\.key\b|\.pem\b|\.pfx\b)"
        ),
    ),
    (
        "p0_destructive",
        re.compile(
            r"(?i)(?:rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|"
            r"\brm\b(?=[^\r\n]*(?:\s-[a-z]*r[a-z]*\b|\s--recursive\b))(?=[^\r\n]*(?:\s-[a-z]*f[a-z]*\b|\s--force\b))|"
            r"\bremove-item\b(?=[^\r\n]*-recurse)(?=[^\r\n]*-force)|"
            r"\b(?:del|erase)\b(?=[^\r\n]*/[sq]\b)|"
            r"\b(?:rd|rmdir)\b(?=[^\r\n]*/s)(?=[^\r\n]*/q)|"
            r"drop\s+table|drop\s+database|truncate\s+table|"
            r"git\s+push\s+(?:--force|-f|--force-with-lease)|git\s+reset\s+--hard|"
            r"\b(?:wipe|purge|shred|format)\b)"
        ),
    ),
    (
        "p0_public_comms",
        re.compile(
            r"(?i)(?:\bgit\s+push\b|\bgh\s+pr\s+merge\b|\bnpm\s+publish\b|\btwine\s+upload\b|"
            r"\b(?:send[-_ ]?email|tweet|linkedin)\b)"
        ),
    ),
    (
        "p0_protected_files",
        re.compile(
            r"(?i)(?:ide_host_hook\.py|arbiter_prompt_hook\.py|token_guard_hook\.py|touch_ledger\.py|"
            r"decision_gate\.py|delegated_scope_lease\.py|operator-tools[\\/]+resilience|"
            r"integrity\.(?:db|sqlite)|utility_ledger\.db|"
            r"(?:meta[-_.]rsi[-_.])?holdout[-_.]v\d+|frozen[-_.]holdout|\b(?:kill_switch|revoke_all)\b)"
        ),
    ),
)


def _utc_iso(ts: float | None = None) -> str:
    val = time.time() if ts is None else float(ts)
    return datetime.datetime.fromtimestamp(val, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_utc(raw: Any) -> float:
    if not isinstance(raw, str) or not raw.strip():
        return 0.0
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        ts = dt.timestamp()
        return ts if (math.isfinite(ts) and ts > 0.0) else 0.0
    except (ValueError, OSError, OverflowError):
        return 0.0


def _is_reparse_or_symlink(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
    except OSError:
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(p):
                return True
        except OSError:
            return True
    try:
        st = os.lstat(p)
        if getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return False


def _has_reparse_component(p: Path, base: Path | None = None) -> bool:
    cur = p
    if base is not None:
        try:
            rel = p.relative_to(base)
        except ValueError:
            return True
        if _is_reparse_or_symlink(base):
            return True
        cur = base
        for part in rel.parts:
            cur = cur / part
            if _is_reparse_or_symlink(cur):
                return True
        return False
    seen: set[str] = set()
    while True:
        k = os.path.normcase(str(cur))
        if k in seen:
            break
        seen.add(k)
        if _is_reparse_or_symlink(cur):
            return True
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def _is_valid_uuid(raw: Any) -> bool:
    return isinstance(raw, str) and bool(_UUID_RE.fullmatch(raw.strip()))


def is_valid_owner_go_ev_uid(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    s = raw.strip()
    if not _EV_UID_RE.fullmatch(s):
        return False
    if _AI_DRAFT_EV_RE.search(s):
        return False
    return True


def _effective_brain_root(brain_root: Path | None) -> Path:
    return DEFAULT_BRAIN_ROOT if brain_root is None else Path(brain_root)


def _normalize_brain_scratch_path(raw_s: str, norm_in: str, *, brain_root: Path) -> str | None:
    """Canonicalize strictly scoped <brain_root>/<uuidv4>/scratch[/<subpath>] to @brain/<uuidv4>/scratch[/<subpath>]."""
    try:
        broot_res = brain_root.resolve(strict=False)
    except OSError:
        return None
    low_in = norm_in.lower()
    if low_in.startswith("@brain/"):
        raw_trim = low_in.strip("/")
        m = _BRAIN_CANON_RE.fullmatch(raw_trim)
        if not m:
            return None
        uuid_s = m.group(1)
        sub = (m.group(2) or "").strip("/")
        sub_parts = [seg for seg in sub.split("/") if seg]
        if any(seg in (".", "..") or seg.rstrip(". ") != seg for seg in sub_parts):
            return None
        scratch_base = broot_res / uuid_s / "scratch"
        cand = scratch_base.joinpath(*sub_parts) if sub_parts else scratch_base
        if _has_reparse_component(cand):
            return None
        try:
            sb_res = scratch_base.resolve(strict=False)
            cand_res = cand.resolve(strict=False)
            cand_res.relative_to(sb_res)
            cand_res.relative_to(broot_res)
        except (ValueError, OSError):
            return None
        canon = f"@brain/{uuid_s}/scratch/{'/'.join(sub_parts)}" if sub_parts else f"@brain/{uuid_s}/scratch"
        if is_protected_rel_path(canon):
            return None
        return canon
    if not Path(raw_s).is_absolute():
        return None
    cand = Path(raw_s)
    if _has_reparse_component(cand):
        return None
    try:
        cand_res = cand.resolve(strict=False)
        rel_b = cand_res.relative_to(broot_res)
    except (ValueError, OSError):
        return None
    if len(rel_b.parts) < 2:
        return None
    uuid_s = rel_b.parts[0].lower()
    if not _UUIDV4_RE.fullmatch(uuid_s):
        return None
    if rel_b.parts[1].lower() != "scratch":
        return None
    sub_parts = [p.lower() for p in rel_b.parts[2:] if p]
    if any(seg in (".", "..") or seg.rstrip(". ") != seg for seg in sub_parts):
        return None
    try:
        sb_res = (broot_res / uuid_s / "scratch").resolve(strict=False)
        cand_res.relative_to(sb_res)
    except (ValueError, OSError):
        return None
    canon = f"@brain/{uuid_s}/scratch/{'/'.join(sub_parts)}" if sub_parts else f"@brain/{uuid_s}/scratch"
    if is_protected_rel_path(canon):
        return None
    return canon


def is_protected_rel_path(rel_posix: str) -> bool:
    raw_low = rel_posix.strip().replace("\\", "/").lower()
    if raw_low.startswith("@brain/"):
        m_br = _BRAIN_CANON_RE.fullmatch(raw_low.strip("/"))
        if not m_br:
            return True
        sub = (m_br.group(2) or "").strip("/")
        if not sub:
            return False
        s = "/" + sub
    else:
        s = "/" + raw_low.strip("/")
    if not s or s == "/":
        return True
    parts = [seg for seg in (p.rstrip(". ") for p in s.split("/")) if seg]
    if not parts:
        return True
    if raw_low.startswith("@brain/") and ".system_generated" in parts:
        return True
    for seg in parts:
        if seg == ".env" or seg.startswith(".env.") or seg.endswith(".env"):
            return True
        for ext in PROTECTED_EXTS:
            if seg.endswith(ext):
                return True
    padded = s + "/"
    for tok in PROTECTED_PATH_TOKENS:
        if tok in padded or tok in s:
            return True
    if _PROTECTED_WORD_RE.search(s):
        return True
    if _PROTECTED_HOLDOUT_RE.search(s):
        return True
    return False


def normalize_allowed_path(
    raw_path: str,
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
) -> str | None:
    """Canonicalize an allowed path relative to repo_root (or @brain/<uuidv4>/scratch[/<rel>]); reject '..', wildcards, protected paths, and links."""
    if not isinstance(raw_path, str):
        return None
    s = raw_path.strip()
    if not s or "\x00" in s or _WILDCARD_RE.search(s):
        return None
    if s.startswith("\\\\") or s.startswith("//"):
        return None
    if len(s) >= 2 and s[1] == ":" and s[0].isalpha() and (len(s) < 3 or s[2] not in "\\/"):
        return None
    raw_tail = s[2:] if (len(s) >= 2 and s[1] == ":" and s[0].isalpha()) else s
    if ":" in raw_tail:
        return None
    norm_in = s.replace("\\", "/")
    segs = [seg for seg in norm_in.split("/") if seg]
    if not segs or any(seg in (".", "..") or seg.rstrip(". ") != seg for seg in segs[1 if (len(s) >= 2 and s[1] == ":") else 0:]):
        return None
    eff_brain = _effective_brain_root(brain_root)
    if norm_in.lower().startswith("@brain/"):
        return _normalize_brain_scratch_path(s, norm_in, brain_root=eff_brain)
    try:
        root_res = repo_root.resolve(strict=False)
        cand = Path(s) if Path(s).is_absolute() else (root_res / norm_in)
        if _has_reparse_component(cand, root_res if cand.is_relative_to(root_res) else None):
            return None
        cand_res = cand.resolve(strict=False)
        rel = cand_res.relative_to(root_res)
    except (ValueError, OSError):
        if Path(s).is_absolute():
            return _normalize_brain_scratch_path(s, norm_in, brain_root=eff_brain)
        return None
    rel_posix = rel.as_posix().lower().strip("/")
    if not rel_posix or rel_posix == ".":
        return None
    if is_protected_rel_path(rel_posix):
        return None
    return rel_posix


def _path_covered_by_allowed(rel_posix: str, allowed_paths: Iterable[str]) -> bool:
    if not isinstance(rel_posix, str) or "\x00" in rel_posix:
        return False
    raw_norm = rel_posix.strip().replace("\\", "/").lower()
    if ":" in raw_norm or any(seg in (".", "..") for seg in raw_norm.split("/")):
        return False
    target = raw_norm.strip("/")
    if not target or is_protected_rel_path(target):
        return False
    if target.startswith("@brain/") and not _BRAIN_CANON_RE.fullmatch(target):
        return False
    for raw_ap in allowed_paths:
        if not isinstance(raw_ap, str) or "\x00" in raw_ap:
            continue
        ap_raw = raw_ap.strip().replace("\\", "/").lower()
        if ":" in ap_raw or any(seg in (".", "..") for seg in ap_raw.split("/")):
            continue
        ap = ap_raw.strip("/")
        if not ap or is_protected_rel_path(ap):
            continue
        if ap.startswith("@brain/") and not _BRAIN_CANON_RE.fullmatch(ap):
            continue
        if target == ap or target.startswith(ap + "/"):
            return True
    return False


def _canonical_bytes(lease_without_sig: dict[str, Any]) -> bytes:
    return json.dumps(lease_without_sig, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sign_payload(body: dict[str, Any], hmac_key: bytes) -> str:
    return hmac.new(hmac_key, LEASE_DOMAIN + _canonical_bytes(body), hashlib.sha256).hexdigest()


def load_hmac_key(
    *,
    integrity_root: Path = DEFAULT_INTEGRITY_ROOT,
    hmac_key: bytes | None = None,
) -> bytes | None:
    """Load HMAC key strictly in-memory without exposing key bytes; None fails closed."""
    if hmac_key is not None:
        if not isinstance(hmac_key, (bytes, bytearray)):
            return None
        raw = bytes(hmac_key).strip()
        return raw if len(raw) >= 16 else None
    for kp in (
        integrity_root / DEFAULT_KEY_FILENAME,
        integrity_root / "admission-state" / DEFAULT_KEY_FILENAME,
    ):
        fd = -1
        try:
            if _has_reparse_component(kp, integrity_root):
                continue
            if not kp.resolve(strict=True).is_relative_to(integrity_root.resolve(strict=True)):
                continue
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(str(kp), flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 16 or st.st_size > 4096:
                continue
            chunks: list[bytes] = []
            total = 0
            while total <= 4096:
                buf = os.read(fd, 4097 - total)
                if not buf:
                    break
                chunks.append(buf)
                total += len(buf)
            if total > 4096:
                continue
            raw = b"".join(chunks).strip()
            if len(raw) >= 16:
                return raw
        except OSError:
            continue
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return None


def _is_kill_switch_active(
    *,
    kill_switch_file: Path = DEFAULT_KILL_SWITCH_FILE,
    lease_dir: Path = DEFAULT_LEASE_DIR,
) -> tuple[bool, str]:
    for p, reason in ((kill_switch_file, "kill_switch_active"), (lease_dir / "REVOKE_ALL", "revoke_all_active")):
        try:
            if _has_reparse_component(p) or p.exists():
                return True, reason
        except OSError:
            return True, "kill_switch_stat_error"
    return False, ""


def mint_lease(
    *,
    root_cid: str,
    parent_cid: str,
    child_cid: str,
    hop: int,
    owner_go_ev_uid: str,
    allowed_paths: Iterable[str],
    allowed_local_tasks: Iterable[str] = ALLOWED_LOCAL_TASKS_DEFAULT,
    allowed_tools: Iterable[str] = ALLOWED_TOOLS_DEFAULT,
    hmac_key: bytes,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
    lease_id: str | None = None,
    task_id: str = "",
    taint_zone: str = "T",
    ttl_s: float = DEFAULT_TTL_S,
    max_hop: int = DEFAULT_MAX_HOPS,
    approval_ts: float | None = None,
    now: float | None = None,
    shadow_only: bool = True,
) -> dict[str, Any]:
    """Build and HMAC-sign a strict narrow delegated_scope_lease.v1 dict."""
    if not isinstance(hmac_key, (bytes, bytearray)):
        raise ValueError("hmac_key_invalid")
    key_bytes = bytes(hmac_key).strip()
    if len(key_bytes) < 16:
        raise ValueError("hmac_key_invalid")
    if not (_is_valid_uuid(root_cid) and _is_valid_uuid(parent_cid) and _is_valid_uuid(child_cid)):
        raise ValueError("invalid_cid_uuid")
    root_cid = root_cid.strip()
    parent_cid = parent_cid.strip()
    child_cid = child_cid.strip()
    if parent_cid == child_cid:
        raise ValueError("self_delegation_forbidden")
    if child_cid == root_cid:
        raise ValueError("root_cycle_forbidden")
    if not is_valid_owner_go_ev_uid(owner_go_ev_uid):
        raise ValueError("invalid_owner_go_ev_uid")
    if str(taint_zone).strip().upper() != "T":
        raise ValueError("untrusted_taint_zone")
    if isinstance(hop, bool) or not isinstance(hop, int) or hop < 1:
        raise ValueError("invalid_hop")
    if isinstance(max_hop, bool) or not isinstance(max_hop, int) or not (1 <= max_hop <= DEFAULT_MAX_HOPS):
        raise ValueError("invalid_max_hop")
    if hop > max_hop:
        raise ValueError("max_hop_exceeded")
    eff_now = time.time() if now is None else float(now)
    eff_approval = eff_now if approval_ts is None else float(approval_ts)
    if not math.isfinite(eff_now) or not math.isfinite(eff_approval) or eff_approval <= 0.0:
        raise ValueError("invalid_approval_ts")
    if eff_approval > eff_now + 60.0:
        raise ValueError("approval_from_future")
    eff_ttl = float(ttl_s)
    if not math.isfinite(eff_ttl) or eff_ttl <= 0 or eff_ttl > DEFAULT_TTL_S:
        raise ValueError("invalid_ttl_s")
    expires_ts = eff_approval + eff_ttl
    if expires_ts <= eff_now:
        raise ValueError("lease_already_expired")

    if isinstance(allowed_paths, (str, bytes)):
        raise ValueError("invalid_allowed_paths")
    norm_paths: list[str] = []
    for rp in allowed_paths:
        if not isinstance(rp, str):
            raise ValueError(f"forbidden_or_invalid_path:{type(rp).__name__}")
        np = normalize_allowed_path(rp, repo_root=repo_root, brain_root=brain_root)
        if np is None:
            raise ValueError(f"forbidden_or_invalid_path:{rp[:64]}")
        if np not in norm_paths:
            norm_paths.append(np)
    if not norm_paths or len(norm_paths) > MAX_LIST_ITEMS:
        raise ValueError("invalid_allowed_paths")

    if isinstance(allowed_local_tasks, (str, bytes)):
        raise ValueError("invalid_allowed_local_tasks")
    raw_task_items = list(allowed_local_tasks)
    norm_task_set: set[str] = set()
    for t in raw_task_items:
        if not isinstance(t, str):
            raise ValueError("invalid_allowed_local_tasks")
        ts = t.strip()
        if ts not in ALLOWED_LOCAL_TASKS_DEFAULT or not _SAFE_TASK_NAME_RE.fullmatch(ts):
            raise ValueError("invalid_allowed_local_tasks")
        norm_task_set.add(ts)
    norm_tasks = sorted(norm_task_set)
    if isinstance(allowed_tools, (str, bytes)):
        raise ValueError("invalid_allowed_tools")
    raw_tool_items = list(allowed_tools)
    norm_tool_set: set[str] = set()
    for t in raw_tool_items:
        if not isinstance(t, str):
            raise ValueError("invalid_allowed_tools")
        ts = t.strip()
        if ts not in ALLOWED_TOOLS_DEFAULT or ts in SUBAGENT_LAUNDERING_TOOLS:
            raise ValueError("invalid_allowed_tools")
        norm_tool_set.add(ts)
    norm_tools = sorted(norm_tool_set)
    if not norm_tools:
        raise ValueError("empty_allowed_tools")

    if lease_id is not None:
        if not isinstance(lease_id, str) or not _LEASE_ID_RE.fullmatch(lease_id.strip()):
            raise ValueError("invalid_lease_id")
        eff_lease_id = lease_id.strip()
    else:
        eff_lease_id = f"dsl-{secrets.token_hex(8)}"
    body: dict[str, Any] = {
        "schema": LEASE_SCHEMA,
        "lease_id": eff_lease_id,
        "root_cid": root_cid.strip(),
        "parent_cid": parent_cid.strip(),
        "child_cid": child_cid.strip(),
        "hop": hop,
        "max_hop": max_hop,
        "owner_go_ev_uid": owner_go_ev_uid.strip(),
        "task_id": str(task_id or "").strip()[:120],
        "allowed_paths": sorted(norm_paths),
        "allowed_local_tasks": norm_tasks,
        "allowed_tools": norm_tools,
        "allowed_mcp_servers": sorted(ALLOWED_MCP_SERVERS_DEFAULT),
        "taint_zone": "T",
        "issued_utc": _utc_iso(eff_now),
        "approval_utc": _utc_iso(eff_approval),
        "expires_utc": _utc_iso(expires_ts),
        "revoked": False,
        "shadow_only": bool(shadow_only),
    }
    sig = _sign_payload(body, key_bytes)
    signed = dict(body)
    signed["hmac_sha256"] = sig
    return signed


def narrow_lease(
    parent_lease: dict[str, Any],
    *,
    child_cid: str,
    parent_cid: str,
    hmac_key: bytes,
    allowed_paths: Iterable[str] | None = None,
    allowed_local_tasks: Iterable[str] | None = None,
    allowed_tools: Iterable[str] | None = None,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
    lease_id: str | None = None,
    now: float | None = None,
    shadow_only: bool = True,
) -> dict[str, Any]:
    """Narrowing-only child lease derivation (child capabilities ⊆ parent capabilities)."""
    eff_now = time.time() if now is None else float(now)
    ok, reason = verify_lease_dict(
        parent_lease,
        expected_child_cid=parent_cid,
        hmac_key=hmac_key,
        repo_root=repo_root,
        brain_root=brain_root,
        now=eff_now,
    )
    if not ok:
        raise ValueError(f"parent_lease_invalid:{reason}")
    p_paths = list(parent_lease["allowed_paths"])
    if allowed_paths is None:
        c_paths = p_paths
    else:
        if isinstance(allowed_paths, (str, bytes)):
            raise ValueError("path_widening_forbidden:str")
        c_paths = []
        for rp in allowed_paths:
            if not isinstance(rp, str):
                raise ValueError(f"path_widening_forbidden:{type(rp).__name__}")
            np = normalize_allowed_path(rp, repo_root=repo_root, brain_root=brain_root)
            if np is None or not _path_covered_by_allowed(np, p_paths):
                raise ValueError(f"path_widening_forbidden:{rp[:64]}")
            c_paths.append(np)
    p_tasks = set(parent_lease.get("allowed_local_tasks") or [])
    if allowed_local_tasks is None:
        c_tasks = sorted(p_tasks)
    else:
        if isinstance(allowed_local_tasks, (str, bytes)):
            raise ValueError("invalid_allowed_local_tasks")
        raw_t_list = list(allowed_local_tasks)
        if any(not isinstance(t, str) for t in raw_t_list):
            raise ValueError("invalid_allowed_local_tasks")
        req_tasks = {t.strip() for t in raw_t_list}
        if not (req_tasks <= p_tasks):
            raise ValueError("task_widening_forbidden")
        c_tasks = sorted(req_tasks)
    p_tools = set(parent_lease.get("allowed_tools") or [])
    if allowed_tools is None:
        c_tools = sorted(p_tools)
    else:
        if isinstance(allowed_tools, (str, bytes)):
            raise ValueError("invalid_allowed_tools")
        raw_tool_list = list(allowed_tools)
        if any(not isinstance(t, str) for t in raw_tool_list):
            raise ValueError("invalid_allowed_tools")
        req_tools = {t.strip() for t in raw_tool_list}
        if not (req_tools <= p_tools):
            raise ValueError("tool_widening_forbidden")
        c_tools = sorted(req_tools)
    if bool(parent_lease.get("shadow_only", True)) and not bool(shadow_only):
        raise ValueError("shadow_only_widening_forbidden")
    parent_exp = _parse_utc(parent_lease.get("expires_utc"))
    parent_app = _parse_utc(parent_lease.get("approval_utc"))
    ttl_rem = parent_exp - parent_app
    if ttl_rem <= 0 or parent_exp <= eff_now:
        raise ValueError("parent_lease_expired")
    return mint_lease(
        root_cid=parent_lease["root_cid"],
        parent_cid=parent_cid,
        child_cid=child_cid,
        hop=int(parent_lease["hop"]) + 1,
        owner_go_ev_uid=parent_lease["owner_go_ev_uid"],
        allowed_paths=c_paths,
        allowed_local_tasks=c_tasks,
        allowed_tools=c_tools,
        hmac_key=hmac_key,
        repo_root=repo_root,
        brain_root=brain_root,
        lease_id=lease_id,
        task_id=str(parent_lease.get("task_id") or ""),
        taint_zone="T",
        ttl_s=min(DEFAULT_TTL_S, ttl_rem),
        max_hop=int(parent_lease["max_hop"]),
        approval_ts=parent_app,
        now=eff_now,
        shadow_only=shadow_only,
    )


def verify_lease_dict(
    lease: Any,
    *,
    expected_child_cid: str | None = None,
    hmac_key: bytes | None,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
    now: float | None = None,
    taint_zone: str = "T",
) -> tuple[bool, str]:
    """Fail-closed cryptographic & invariant verification of a lease dict."""
    if not isinstance(lease, dict):
        return False, "lease_not_dict"
    if not isinstance(hmac_key, (bytes, bytearray)):
        return False, "hmac_key_unavailable"
    key_bytes = bytes(hmac_key).strip()
    if len(key_bytes) < 16:
        return False, "hmac_key_unavailable"
    if lease.get("schema") != LEASE_SCHEMA:
        return False, "schema_mismatch"
    if lease.get("revoked") is not False:
        return False, "lease_revoked"
    sig = lease.get("hmac_sha256")
    if not isinstance(sig, str) or not _HEX64_RE.fullmatch(sig):
        return False, "signature_missing_or_malformed"
    body = {k: v for k, v in lease.items() if k != "hmac_sha256"}
    expected_sig = _sign_payload(body, key_bytes)
    if not hmac.compare_digest(expected_sig, sig):
        return False, "invalid_signature"
    if str(lease.get("taint_zone") or "").strip().upper() != "T" or str(taint_zone or "").strip().upper() != "T":
        return False, "taint_zone_untrusted"
    if not (_is_valid_uuid(lease.get("root_cid")) and _is_valid_uuid(lease.get("parent_cid")) and _is_valid_uuid(lease.get("child_cid"))):
        return False, "invalid_cid_uuid"
    parent_s = lease.get("parent_cid").strip()
    child_s = lease.get("child_cid").strip()
    if parent_s == child_s:
        return False, "self_delegation_forbidden"
    if expected_child_cid is not None and child_s != str(expected_child_cid).strip():
        return False, "child_cid_mismatch"
    if not is_valid_owner_go_ev_uid(lease.get("owner_go_ev_uid")):
        return False, "invalid_owner_go_ev_uid"
    hop = lease.get("hop")
    max_hop = lease.get("max_hop")
    if isinstance(hop, bool) or not isinstance(hop, int) or isinstance(max_hop, bool) or not isinstance(max_hop, int):
        return False, "invalid_hop_type"
    if max_hop < 1 or max_hop > DEFAULT_MAX_HOPS or hop < 1 or hop > max_hop:
        return False, "max_hop_exceeded"
    if child_s == lease.get("root_cid").strip():
        return False, "root_cycle_forbidden"
    eff_now = time.time() if now is None else float(now)
    if not math.isfinite(eff_now):
        return False, "invalid_now"
    issued_ts = _parse_utc(lease.get("issued_utc"))
    approval_ts = _parse_utc(lease.get("approval_utc"))
    expires_ts = _parse_utc(lease.get("expires_utc"))
    if issued_ts <= 0 or approval_ts <= 0 or expires_ts <= 0:
        return False, "invalid_timestamps"
    if issued_ts > eff_now + 60.0 or approval_ts > eff_now + 60.0:
        return False, "lease_from_future"
    if expires_ts <= approval_ts:
        return False, "invalid_timestamps"
    if eff_now >= expires_ts or (expires_ts - approval_ts) > DEFAULT_TTL_S + 1.0:
        return False, "lease_expired"
    raw_paths = lease.get("allowed_paths")
    if not isinstance(raw_paths, list) or not raw_paths or len(raw_paths) > MAX_LIST_ITEMS:
        return False, "invalid_allowed_paths"
    for rp in raw_paths:
        if not isinstance(rp, str):
            return False, "protected_or_invalid_path"
        np = normalize_allowed_path(rp, repo_root=repo_root, brain_root=brain_root)
        if np is None:
            return False, "protected_or_invalid_path"
    raw_tasks = lease.get("allowed_local_tasks")
    if not isinstance(raw_tasks, list) or any(not isinstance(t, str) or t not in ALLOWED_LOCAL_TASKS_DEFAULT for t in raw_tasks):
        return False, "invalid_allowed_local_tasks"
    raw_tools = lease.get("allowed_tools")
    if (
        not isinstance(raw_tools, list)
        or not raw_tools
        or any(not isinstance(t, str) or t not in ALLOWED_TOOLS_DEFAULT or t in SUBAGENT_LAUNDERING_TOOLS for t in raw_tools)
    ):
        return False, "invalid_allowed_tools"
    raw_mcp = lease.get("allowed_mcp_servers")
    if (
        not isinstance(raw_mcp, list)
        or not raw_mcp
        or any(not isinstance(s, str) or s not in ALLOWED_MCP_SERVERS_DEFAULT for s in raw_mcp)
    ):
        return False, "invalid_allowed_mcp_servers"
    return True, "ok"


def _restrict_file_acl(path_str: str) -> None:
    os.chmod(path_str, 0o600)
    if os.name == "nt":
        user = (os.environ.get("USERNAME") or "").strip()
        domain = (os.environ.get("USERDOMAIN") or "").strip()
        principal = f"{domain}\\{user}" if (domain and user) else user
        if not principal or any(ch in principal for ch in '\r\n\x00"*?<>|/:') or principal.startswith("-"):
            raise OSError("acl_principal_invalid")
        res = subprocess.run(
            ["icacls", path_str, "/inheritance:r", "/grant:r", f"{principal}:F"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode != 0:
            raise OSError(f"icacls_failed:rc={res.returncode}")


def write_lease_file(lease: dict[str, Any], *, lease_dir: Path = DEFAULT_LEASE_DIR) -> Path:
    child_cid = str(lease.get("child_cid") or "").strip()
    if not _is_valid_uuid(child_cid):
        raise ValueError("invalid_child_cid")
    if _has_reparse_component(lease_dir):
        raise ValueError("lease_dir_reparse_forbidden")
    lease_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = lease_dir / f"{child_cid}.json"
    if _is_reparse_or_symlink(target):
        raise ValueError("lease_target_symlink_forbidden")
    if target.exists():
        try:
            existing_obj = _read_regular_bounded_json(target)
            if isinstance(existing_obj, dict) and existing_obj.get("revoked") is True:
                raise ValueError("lease_already_revoked")
        except ValueError as exc:
            if str(exc) == "lease_already_revoked":
                raise
    raw = (json.dumps(lease, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(raw) > MAX_LEASE_BYTES:
        raise ValueError("lease_too_large")
    fd, tmp_name = tempfile.mkstemp(prefix=f"{child_cid}.", suffix=".tmp", dir=str(lease_dir))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        _restrict_file_acl(tmp_name)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def _read_regular_bounded_json(path: Path, *, max_bytes: int = MAX_LEASE_BYTES) -> Any:
    """Open via fd (O_NOFOLLOW on POSIX; on Windows O_NOFOLLOW is 0 so pre-open reparse check is paired with post-open fstat regular-file/size checks and HMAC verification)."""
    if _has_reparse_component(path):
        raise ValueError("lease_reparse_forbidden")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > max_bytes:
            raise ValueError("lease_invalid_file")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, min(8192, max_bytes + 1 - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
            if total > max_bytes:
                raise ValueError("lease_too_large")
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    return json.loads(raw.decode("utf-8"))


def load_and_verify_lease(
    child_cid: str,
    *,
    lease_dir: Path = DEFAULT_LEASE_DIR,
    integrity_root: Path = DEFAULT_INTEGRITY_ROOT,
    hmac_key: bytes | None = None,
    kill_switch_file: Path = DEFAULT_KILL_SWITCH_FILE,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
    now: float | None = None,
    taint_zone: str = "T",
) -> tuple[dict[str, Any] | None, str]:
    """Load and cryptographically verify `<lease_dir>/<child_cid>.json` fail-closed."""
    ks_on, ks_reason = _is_kill_switch_active(kill_switch_file=kill_switch_file, lease_dir=lease_dir)
    if ks_on:
        return None, ks_reason
    if not _is_valid_uuid(child_cid):
        return None, "invalid_child_cid"
    child_cid = child_cid.strip()
    path = lease_dir / f"{child_cid}.json"
    try:
        data = _read_regular_bounded_json(path, max_bytes=MAX_LEASE_BYTES)
    except FileNotFoundError:
        return None, "lease_missing"
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return None, f"lease_read_error:{type(exc).__name__}"
    key = load_hmac_key(integrity_root=integrity_root, hmac_key=hmac_key)
    ok, reason = verify_lease_dict(
        data,
        expected_child_cid=child_cid,
        hmac_key=key,
        repo_root=repo_root,
        brain_root=brain_root,
        now=now,
        taint_zone=taint_zone,
    )
    if not ok:
        return None, reason
    return data, "ok"


def _load_lease_arbiter_client() -> Any | None:
    try:
        import sys as _sys

        arb_dir = str(DEFAULT_REPO_ROOT / "operator-tools" / "supreme-arbiter")
        if arb_dir not in _sys.path:
            _sys.path.insert(0, arb_dir)
        import lease_arbiter_client as _lac  # type: ignore[import-not-found]

        return _lac
    except Exception:
        return None


def _is_default_lease_dir(lease_dir: Path) -> bool:
    try:
        return Path(lease_dir).resolve(strict=False) == DEFAULT_LEASE_DIR.resolve(strict=False)
    except OSError:
        return False


# quality-gate: allow-unwired(check_arbiter_lease_status)
# Called from IDE host hook (_rotated_authority_deny).
def check_arbiter_lease_status(
    lease_id: str,
    *,
    arbiter_url: str | None = None,
    timeout_s: float = 0.25,
) -> dict[str, Any]:
    """Fast fail-safe remote status lookup on :18929 (timeout clamped to <= 0.25s)."""
    lac = _load_lease_arbiter_client()
    if lac is None:
        return {
            "ok": False,
            "reachable": False,
            "kill_switch": False,
            "found": False,
            "revoked": False,
            "expired": False,
            "is_active": False,
            "error": "arbiter_client_unavailable",
        }
    try:
        eff_timeout = min(0.25, max(0.05, float(timeout_s)))
    except (TypeError, ValueError):
        eff_timeout = 0.25
    eff_url = arbiter_url if arbiter_url is not None else getattr(lac, "DEFAULT_ARBITER_URL", "http://127.0.0.1:18929")
    try:
        return lac.check_lease_status(lease_id, base_url=eff_url, timeout_s=eff_timeout)
    except Exception as exc:
        return {
            "ok": False,
            "reachable": False,
            "kill_switch": False,
            "found": False,
            "revoked": False,
            "expired": False,
            "is_active": False,
            "error": f"{type(exc).__name__}",
        }


def _sync_revoke_to_arbiter(
    *,
    child_cid: str,
    lease_id: str,
    reason: str,
    arbiter_url: str | None = None,
    arbiter_token_file: Path | str | None = None,
    arbiter_token: str | None = None,
    arbiter_timeout_s: float = 1.0,
) -> None:
    """Best-effort remote revocation sync to :18929 (never raises or affects local tombstone)."""
    lac = _load_lease_arbiter_client()
    if lac is None:
        return
    try:
        eff_url = arbiter_url if arbiter_url is not None else getattr(lac, "DEFAULT_ARBITER_URL", "http://127.0.0.1:18929")
        eff_timeout = min(1.5, max(0.05, float(arbiter_timeout_s)))
        target_ids: list[str] = [lease_id] if lease_id else []
        if not target_ids and child_cid:
            listed = lac.list_leases(child_cid=child_cid, active_only=True, limit=20, base_url=eff_url, timeout_s=eff_timeout)
            if isinstance(listed, dict) and listed.get("ok") and isinstance(listed.get("leases"), list):
                for item in listed["leases"]:
                    if isinstance(item, dict) and isinstance(item.get("lease_id"), str) and item["lease_id"].strip():
                        target_ids.append(item["lease_id"].strip())
        for lid in target_ids:
            lac.revoke_lease(
                lid,
                reason=reason,
                sync=True,
                base_url=eff_url,
                token_file=arbiter_token_file,
                token=arbiter_token,
                timeout_s=eff_timeout,
            )
    except Exception:
        return


# quality-gate: allow-unwired(revoke_lease.sync_arbiter, revoke_lease.arbiter_url, revoke_lease.arbiter_token_file, revoke_lease.arbiter_token, revoke_lease.arbiter_timeout_s)
# DI/override parameters used by Stage 3 loopback tests; default_lease_dir auto-syncs to :18929 without extra args.
def revoke_lease(
    child_cid: str,
    *,
    lease_dir: Path = DEFAULT_LEASE_DIR,
    reason: str = "revoked",
    sync_arbiter: bool | None = None,
    arbiter_url: str | None = None,
    arbiter_token_file: Path | str | None = None,
    arbiter_token: str | None = None,
    arbiter_timeout_s: float = 1.0,
) -> bool:
    """Best-effort atomic revocation flag on an existing lease file + optional :18929 sync (local always wins)."""
    if not _is_valid_uuid(child_cid):
        return False
    child_cid = child_cid.strip()
    path = lease_dir / f"{child_cid}.json"
    if _has_reparse_component(path) or not path.is_file():
        return False
    now_iso = _utc_iso()
    rev_reason = str(reason or "revoked")[:120]
    try:
        data = _read_regular_bounded_json(path, max_bytes=MAX_LEASE_BYTES)
    except (ValueError, json.JSONDecodeError):
        data = None
    lease_id = str(data.get("lease_id") or "").strip() if isinstance(data, dict) else ""
    if not isinstance(data, dict) or str(data.get("child_cid") or "").strip() != child_cid:
        tombstone = {
            "schema": LEASE_SCHEMA,
            "child_cid": child_cid,
            "revoked": True,
            "revoked_utc": now_iso,
            "revoke_reason": rev_reason,
        }
        write_lease_file(tombstone, lease_dir=lease_dir)
    else:
        data["child_cid"] = child_cid
        data["revoked"] = True
        data["revoked_utc"] = now_iso
        data["revoke_reason"] = rev_reason
        try:
            write_lease_file(data, lease_dir=lease_dir)
        except ValueError:
            tombstone = {
                "schema": LEASE_SCHEMA,
                "child_cid": child_cid,
                "revoked": True,
                "revoked_utc": data["revoked_utc"],
                "revoke_reason": data["revoke_reason"],
            }
            write_lease_file(tombstone, lease_dir=lease_dir)
    eff_sync = (
        bool(sync_arbiter)
        if sync_arbiter is not None
        else (arbiter_url != "" and (arbiter_url is not None or _is_default_lease_dir(lease_dir)))
    )
    if eff_sync:
        _sync_revoke_to_arbiter(
            child_cid=child_cid,
            lease_id=lease_id,
            reason=rev_reason,
            arbiter_url=arbiter_url,
            arbiter_token_file=arbiter_token_file,
            arbiter_token=arbiter_token,
            arbiter_timeout_s=arbiter_timeout_s,
        )
    return True


_PYTEST_EXEC_EXTS: tuple[str, ...] = (
    ".py", ".pyw", ".pyi", ".pth", ".pyd", ".pyc", ".so", ".dll", ".ini", ".toml", ".cfg"
)
_PYTEST_EXEC_NAMES: frozenset[str] = frozenset(
    {"conftest.py", "sitecustomize.py", "usercustomize.py", "pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"}
)


def _ancestor_conftest_paths(norm_fp: str) -> list[str]:
    parts = [p for p in norm_fp.replace("\\", "/").strip("/").split("/") if p]
    out = ["conftest.py"]
    for k in range(1, len(parts)):
        out.append("/".join(parts[:k]) + "/conftest.py")
    return out


def _writable_paths_expose_code(writable_paths: list[str], *, repo_root: Path) -> bool:
    """Return True if any lease-writable path could supply executable Python code or pytest config."""
    root_res = repo_root.resolve(strict=False)
    for raw_ap in writable_paths:
        ap = str(raw_ap or "").lower().replace("\\", "/").strip("/")
        if not ap:
            continue
        name = ap.rsplit("/", 1)[-1]
        if name in _PYTEST_EXEC_NAMES or name.endswith(_PYTEST_EXEC_EXTS):
            return True
        full = root_res / ap
        try:
            if not full.exists():
                # Fail closed: a non-existent allowed path lets a lease create executable .py/.ini files there.
                return True
            if _has_reparse_component(full, root_res):
                return True
            if full.is_file():
                continue
            if full.is_dir():
                # Fail closed on any writable directory: prevents TOCTOU creation of conftest.py / .py files.
                return True
        except OSError:
            return True
    return False


def _parse_and_validate_pytest(
    cmd: str,
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
    writable_allowed_paths: Iterable[str] | None = None,
) -> tuple[bool, str]:
    """Strict positive-allowlist validator for pytest commands (closes nodeid, flag-bundle, and bare-discovery bypasses)."""
    try:
        toks = shlex.split(cmd.strip(), posix=False)
    except ValueError:
        return False, "pytest_parse_error"
    if not toks:
        return False, "command_outside_lease_allowlist"
    t0 = Path(toks[0].strip("'\"")).name.lower()
    if t0 in ("pytest", "pytest.exe"):
        args = toks[1:]
    elif t0 in ("python", "python.exe", "python3", "python3.exe") and len(toks) >= 3 and toks[1] == "-m" and toks[2].lower() == "pytest":
        args = toks[3:]
    else:
        return False, "command_outside_lease_allowlist"
    if _PYTEST_DISALLOWED_DIRS_RE.search(cmd):
        return False, "p0_protected_files"
    if writable_allowed_paths is None:
        return False, "pytest_writable_code_in_lease"
    writable_list = list(writable_allowed_paths)
    targets: list[str] = []
    i = 0
    while i < len(args):
        raw = args[i].strip("'\"")
        low = raw.lower()
        if raw in _PYTEST_SAFE_FLAGS:
            i += 1
            continue
        if raw == "-k" and i + 1 < len(args):
            expr = args[i + 1].strip("'\"")
            if not _PYTEST_K_EXPR_RE.fullmatch(expr):
                return False, "pytest_flag_denied"
            i += 2
            continue
        if raw.startswith("-"):
            return False, "pytest_flag_denied"
        if low in (".", "..") or ".." in raw.replace("\\", "/").split("/"):
            return False, "p0_protected_files"
        file_part = raw.split("::", 1)[0].strip()
        if not file_part or not file_part.lower().endswith(".py"):
            return False, "pytest_target_not_py_file"
        if _PYTEST_DISALLOWED_DIRS_RE.search(file_part):
            return False, "p0_protected_files"
        norm_fp = normalize_allowed_path(file_part, repo_root=repo_root, brain_root=brain_root)
        if norm_fp is None:
            return False, "p0_protected_files"
        if _path_covered_by_allowed(norm_fp, writable_list):
            return False, "pytest_target_writable_by_lease"
        for cf_rel in _ancestor_conftest_paths(norm_fp):
            if _path_covered_by_allowed(cf_rel, writable_list):
                return False, "pytest_conftest_writable_by_lease"
        targets.append(norm_fp)
        i += 1
    if not targets:
        return False, "pytest_explicit_target_required"
    if _writable_paths_expose_code(writable_list, repo_root=repo_root):
        return False, "pytest_writable_code_in_lease"
    return True, "allowed_pytest"


def _extract_sched_task_name(m_task: re.Match[str]) -> str:
    quoted = m_task.group("cmd_sq") or m_task.group("cmd_dq")
    if quoted:
        return quoted.strip().split()[-1].strip("'\"")
    for g in (m_task.group(3), m_task.group(4), m_task.group(5)):
        if g:
            return g.strip()
    return ""


def classify_command_p0(
    cmd: str,
    allowed_local_tasks: Iterable[str] = ALLOWED_LOCAL_TASKS_DEFAULT,
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
    writable_allowed_paths: Iterable[str] | None = None,
) -> tuple[bool, str, str]:
    """Classify a shell command: returns (is_p0_blocked, code, matched_task_name)."""
    if not isinstance(cmd, str) or not cmd.strip():
        return True, "empty_command", ""
    s = cmd.strip()
    if _SAFE_SHELL_META_RE.search(s):
        return True, "shell_chaining_or_injection", ""
    is_pure_pytest = bool(_PYTEST_CMD_RE.match(s))
    if is_pure_pytest:
        ok_py, py_code = _parse_and_validate_pytest(
            s, repo_root=repo_root, brain_root=brain_root, writable_allowed_paths=writable_allowed_paths
        )
        if not ok_py:
            return True, py_code, ""
    for code, rx in _P0_COMMAND_PATTERNS:
        if code == "p0_protected_files" and is_pure_pytest:
            # Explicit .py targets already validated by _parse_and_validate_pytest above.
            continue
        if rx.search(s):
            return True, code, ""
    if is_pure_pytest:
        return False, "allowed_pytest", ""
    m_task = _SCHED_TASK_CMD_RE.match(s)
    if m_task:
        tname = _extract_sched_task_name(m_task)
        allowed_set = {str(t).strip() for t in allowed_local_tasks if str(t).strip() in ALLOWED_LOCAL_TASKS_DEFAULT}
        if tname and tname in allowed_set:
            return False, "local_dev_service_restart", tname
        return True, "task_not_in_allowlist", tname
    if _DQG_CMD_RE.match(s):
        try:
            toks = shlex.split(s, posix=False)
        except ValueError:
            return True, "dqg_parse_error", ""
        ok_dqg, dqg_code = _validate_dqg_cmd(toks, repo_root=repo_root, brain_root=brain_root, writable_allowed_paths=writable_allowed_paths)
        return (False, dqg_code, "") if ok_dqg else (True, dqg_code, "")
    if _RSI_CMD_RE.match(s):
        try:
            toks = shlex.split(s, posix=False)
        except ValueError:
            return True, "rsi_gate_parse_error", ""
        ok_rsi, rsi_code = _validate_rsi_cmd(toks, repo_root=repo_root, brain_root=brain_root, writable_allowed_paths=writable_allowed_paths)
        return (False, rsi_code, "") if ok_rsi else (True, rsi_code, "")
    if _NS_ARBITER_CMD_RE.match(s):
        try:
            toks = shlex.split(s, posix=False)
        except ValueError:
            return True, "ns_dispatch_parse_error", ""
        writable_list = list(writable_allowed_paths) if writable_allowed_paths is not None else None
        _ns_allowed_flags = frozenset(
            {
                "--tasks-json", "--engine", "--professions-auto", "--professions-top-k",
                "--syzygy-mode", "--orphan-guard", "--transport", "--backend",
                "--max-prompt-bytes", "--allow-extra-waves", "--out", "--concurrency",
                "--model", "--reasoning", "--role", "--dry-run",
                "--profile", "--priority", "--lane", "--timeout", "--stall-timeout",
                "--output-mode", "--preset", "--allow-ai-draft",
            }
        )
        _ns_value_flags = frozenset(
            {
                "--tasks-json", "--engine", "--professions-top-k", "--syzygy-mode",
                "--transport", "--backend", "--max-prompt-bytes", "--out",
                "--concurrency", "--model", "--reasoning", "--role",
                "--profile", "--priority", "--lane", "--timeout", "--stall-timeout",
                "--output-mode", "--preset",
            }
        )
        _ns_profiles = frozenset({"infra-ops", "infra_ops", "planetary"})
        _ns_lanes = frozenset({"default", "interactive", "arbiter", "meta_rsi", "cognitive_control"})
        _ns_output_modes = frozenset({"audit", "codegen", "freeform"})
        _ns_presets = frozenset({"quick", "council", "audit"})

        def _ns_validate_scalar(fn: str, val: str) -> bool:
            if not val or val.startswith("-"):
                return False
            low_v = val.lower()
            if fn == "--profile":
                return low_v in _ns_profiles
            if fn == "--priority":
                return bool(re.fullmatch(r"(?:[Pp]?[0-3])", val))
            if fn == "--lane":
                return low_v in _ns_lanes
            if fn == "--timeout":
                return bool(re.fullmatch(r"[1-9][0-9]{0,3}", val)) and 10 <= int(val) <= 3600
            if fn == "--stall-timeout":
                return bool(re.fullmatch(r"(?:0|[1-9][0-9]{0,3})", val)) and 0 <= int(val) <= 1800
            if fn == "--output-mode":
                return low_v in _ns_output_modes
            if fn == "--preset":
                return low_v in _ns_presets
            return True

        trans_vals: list[str] = []
        back_vals: list[str] = []
        seen_val_flags: set[str] = set()
        flag_denied = False
        path_denied = False
        i = 2
        while i < len(toks):
            raw_tk = toks[i]
            raw_low = raw_tk.lower()
            if not raw_low.startswith("-"):
                flag_denied = True
                i += 1
                continue
            if "=" in raw_tk:
                flag_name = raw_low.split("=", 1)[0]
                flag_val = raw_tk.split("=", 1)[1].strip("'\"")
                has_eq = True
            else:
                flag_name, flag_val = raw_low, ""
                has_eq = False
            is_trans = len(flag_name) >= 3 and "--transport".startswith(flag_name)
            is_back = len(flag_name) >= 3 and "--backend".startswith(flag_name)
            if is_trans or is_back:
                bucket = trans_vals if is_trans else back_vals
                if has_eq:
                    bucket.append(flag_val.lower())
                    i += 1
                    continue
                if i + 1 < len(toks):
                    bucket.append(toks[i + 1].strip("'\"").lower())
                    i += 2
                    continue
                bucket.append("")
                i += 1
                continue
            if flag_name not in _ns_allowed_flags:
                flag_denied = True
                i += 1
                continue
            if has_eq:
                if flag_name not in _ns_value_flags or flag_name in seen_val_flags:
                    flag_denied = True
                else:
                    seen_val_flags.add(flag_name)
                    if flag_name in ("--tasks-json", "--out"):
                        if not _validate_cmd_path_arg(
                            flag_val,
                            repo_root=repo_root,
                            brain_root=brain_root,
                            writable_list=writable_list,
                            require_writable=(flag_name == "--out"),
                        ):
                            path_denied = True
                    elif not _ns_validate_scalar(flag_name, flag_val):
                        flag_denied = True
                i += 1
                continue
            if flag_name in _ns_value_flags:
                if i + 1 >= len(toks):
                    flag_denied = True
                    break
                if flag_name in seen_val_flags:
                    flag_denied = True
                    i += 2
                    continue
                seen_val_flags.add(flag_name)
                val = toks[i + 1].strip("'\"")
                if flag_name in ("--tasks-json", "--out"):
                    if not _validate_cmd_path_arg(
                        val,
                        repo_root=repo_root,
                        brain_root=brain_root,
                        writable_list=writable_list,
                        require_writable=(flag_name == "--out"),
                    ):
                        path_denied = True
                elif not _ns_validate_scalar(flag_name, val):
                    flag_denied = True
                i += 2
                continue
            i += 1
        if trans_vals != ["arbiter"] or back_vals != ["worker_pool"]:
            return True, "ns_dispatch_non_worker_pool", ""
        if flag_denied:
            return True, "ns_dispatch_flag_denied", ""
        if path_denied:
            return True, "ns_dispatch_path_denied", ""
        return False, "allowed_worker_pool_dispatch", ""
    return True, "command_outside_lease_allowlist", ""


def _validate_cmd_path_arg(
    raw_val: str,
    *,
    repo_root: Path,
    writable_list: list[str] | None,
    require_writable: bool,
    brain_root: Path | None = None,
) -> bool:
    cleaned = str(raw_val or "").strip().strip("'\"")
    if not cleaned:
        return False
    if ".." in cleaned.replace("\\", "/").split("/"):
        return False
    np = normalize_allowed_path(cleaned, repo_root=repo_root, brain_root=brain_root)
    if np is None:
        return False
    if require_writable or np.startswith("@brain/"):
        return bool(writable_list is not None and _path_covered_by_allowed(np, writable_list))
    return True


def _validate_code_exec_path_arg(
    raw_val: str,
    *,
    repo_root: Path,
    writable_list: list[str] | None,
    brain_root: Path | None = None,
) -> bool:
    if not _validate_cmd_path_arg(raw_val, repo_root=repo_root, writable_list=writable_list, require_writable=False, brain_root=brain_root):
        return False
    if writable_list is None:
        return False
    np = normalize_allowed_path(str(raw_val or "").strip().strip("'\""), repo_root=repo_root, brain_root=brain_root)
    if np is None:
        return False
    if _path_covered_by_allowed(np, writable_list):
        return False
    for cf_rel in _ancestor_conftest_paths(np):
        if _path_covered_by_allowed(cf_rel, writable_list):
            return False
    if _writable_paths_expose_code(writable_list, repo_root=repo_root):
        return False
    return True


def _validate_repo_root_arg(raw_val: str, *, repo_root: Path) -> bool:
    cleaned = str(raw_val or "").strip().strip("'\"")
    if not cleaned or _has_reparse_component(Path(cleaned)):
        return False
    try:
        return Path(cleaned).resolve(strict=False) == repo_root.resolve(strict=False)
    except OSError:
        return False


def _validate_dqg_cmd(
    toks: list[str],
    *,
    repo_root: Path,
    writable_allowed_paths: Iterable[str] | None,
    brain_root: Path | None = None,
) -> tuple[bool, str]:
    writable_list = list(writable_allowed_paths) if writable_allowed_paths is not None else None
    val_flags = frozenset({"--repo-root", "--backup-dir", "--git-ref", "--test-dir", "--probe-script", "--junit-xml"})
    bool_flags = frozenset({"--strict-probe", "--require-changes", "--require-files", "--reality-audit", "--json"})
    i = 2
    while i < len(toks):
        tk = toks[i]
        low = tk.lower()
        if not low.startswith("-"):
            return False, "dqg_flag_denied"
        if "=" in tk:
            fn, fv = low.split("=", 1)[0], tk.split("=", 1)[1].strip("'\"")
            has_eq = True
        else:
            fn, fv = low, ""
            has_eq = False
        if fn == "--files":
            if has_eq:
                for item in fv.split(","):
                    if not _validate_cmd_path_arg(item, repo_root=repo_root, writable_list=writable_list, require_writable=False, brain_root=brain_root):
                        return False, "dqg_path_denied"
                i += 1
                continue
            i += 1
            count = 0
            while i < len(toks) and not toks[i].startswith("-"):
                if not _validate_cmd_path_arg(toks[i], repo_root=repo_root, writable_list=writable_list, require_writable=False, brain_root=brain_root):
                    return False, "dqg_path_denied"
                count += 1
                i += 1
            if count == 0:
                return False, "dqg_path_denied"
            continue
        if fn in bool_flags:
            if has_eq:
                return False, "dqg_flag_denied"
            i += 1
            continue
        if fn not in val_flags:
            return False, "dqg_flag_denied"
        if has_eq:
            val = fv
            i += 1
        else:
            if i + 1 >= len(toks):
                return False, "dqg_flag_denied"
            val = toks[i + 1].strip("'\"")
            i += 2
        if fn == "--repo-root":
            if not _validate_repo_root_arg(val, repo_root=repo_root):
                return False, "dqg_path_denied"
        elif fn in ("--test-dir", "--probe-script"):
            if not _validate_code_exec_path_arg(val, repo_root=repo_root, writable_list=writable_list, brain_root=brain_root):
                return False, "dqg_writable_code_denied"
        elif fn == "--git-ref":
            if not val or ".." in val or not re.fullmatch(r"[A-Za-z0-9._^~][A-Za-z0-9._/^~-]*", val):
                return False, "dqg_flag_denied"
        elif not _validate_cmd_path_arg(
            val,
            repo_root=repo_root,
            writable_list=writable_list,
            require_writable=(fn == "--junit-xml"),
            brain_root=brain_root,
        ):
            return False, "dqg_path_denied"
    return True, "allowed_dqg"


def _validate_rsi_cmd(
    toks: list[str],
    *,
    repo_root: Path,
    writable_allowed_paths: Iterable[str] | None,
    brain_root: Path | None = None,
) -> tuple[bool, str]:
    writable_list = list(writable_allowed_paths) if writable_allowed_paths is not None else None
    if len(toks) < 3:
        return False, "rsi_gate_subcommand_denied"
    subcmd = toks[2].strip("'\"").lower()
    if subcmd not in ("collect", "build-rt-pack", "evaluate", "status", "verify-cert", "verify-ledger", "verify-report"):
        return False, "rsi_gate_subcommand_denied"
    path_ro_flags = frozenset(
        {
            "--diff-base", "--quality-gate-json", "--probe-log", "--telemetry-json",
            "--test-dir", "--probe-script", "--import-path", "--dod-spec",
            "--owner-anchor", "--evidence", "--prior-cert", "--prior-evidence",
            "--manifest", "--summary-md", "--rt-pack", "--carryover",
            "--dod-results", "--verified-probes", "--certificate", "--report",
        }
    )
    path_rw_flags = frozenset({"--out", "--ledger", "--strategy-state"})
    scalar_flags = frozenset(
        {
            "--run-id", "--conversation-id", "--wave", "--workers",
            "--max-prompt-chars", "--max-shards", "--min-quorum", "--min-clean-waves",
            "--max-waves", "--soft-checkpoint-every", "--mode", "--dod-timeout-s",
            "--tokens-used", "--duration-s", "--ttl-s", "--max-age-s",
        }
    )
    bool_flags = frozenset(
        {"--allow-partial-dirty", "--allow-truncated-pack", "--plan-audit", "--mutated", "--json", "--check-disk", "--check-ledger", "--ignore-expiry"}
    )
    i = 3
    while i < len(toks):
        tk = toks[i]
        low = tk.lower()
        if not low.startswith("-"):
            return False, "rsi_gate_flag_denied"
        if "=" in tk:
            fn, fv = low.split("=", 1)[0], tk.split("=", 1)[1].strip("'\"")
            has_eq = True
        else:
            fn, fv = low, ""
            has_eq = False
        if fn in bool_flags:
            if has_eq:
                return False, "rsi_gate_flag_denied"
            i += 1
            continue
        if fn not in path_ro_flags and fn not in path_rw_flags and fn not in scalar_flags and fn not in ("--target-root", "--files"):
            return False, "rsi_gate_flag_denied"
        if has_eq:
            val = fv
            i += 1
        else:
            if i + 1 >= len(toks):
                return False, "rsi_gate_flag_denied"
            val = toks[i + 1].strip("'\"")
            i += 2
        if fn == "--target-root":
            if not _validate_repo_root_arg(val, repo_root=repo_root):
                return False, "rsi_gate_path_denied"
        elif fn == "--files":
            items = val.split(",")
            if not items or any(not _validate_cmd_path_arg(x, repo_root=repo_root, writable_list=writable_list, require_writable=False, brain_root=brain_root) for x in items):
                return False, "rsi_gate_path_denied"
        elif fn in ("--test-dir", "--probe-script", "--import-path"):
            if not _validate_code_exec_path_arg(val, repo_root=repo_root, writable_list=writable_list, brain_root=brain_root):
                return False, "rsi_gate_writable_code_denied"
        elif fn in path_ro_flags:
            if not _validate_cmd_path_arg(val, repo_root=repo_root, writable_list=writable_list, require_writable=False, brain_root=brain_root):
                return False, "rsi_gate_path_denied"
        elif fn in path_rw_flags:
            if not _validate_cmd_path_arg(val, repo_root=repo_root, writable_list=writable_list, require_writable=True, brain_root=brain_root):
                return False, "rsi_gate_path_denied"
        elif fn in scalar_flags:
            if not val:
                return False, "rsi_gate_flag_denied"
            if fn in ("--dod-timeout-s", "--duration-s"):
                if not re.fullmatch(r"\d+(?:\.\d+)?", val):
                    return False, "rsi_gate_flag_denied"
            elif fn == "--mode":
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", val):
                    return False, "rsi_gate_flag_denied"
            elif fn in ("--run-id", "--conversation-id"):
                if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", val):
                    return False, "rsi_gate_flag_denied"
            elif not re.fullmatch(r"\d+", val):
                return False, "rsi_gate_flag_denied"
    return True, "allowed_rsi_gate"


_RO_PATH_BEARING_TOOLS: frozenset[str] = frozenset(
    {"read_file", "view_file", "list_dir", "find_by_name", "grep_search"}
)
_RO_PATH_ARG_KEYS: tuple[str, ...] = (
    "Path", "path", "AbsolutePath", "absolute_path", "SearchPath", "search_path",
    "SearchDirectory", "search_directory", "DirectoryPath", "directory_path",
    "TargetFile", "target_file", "File", "file", "FilePath", "file_path",
)


def _extract_path_args(args: dict[str, Any]) -> tuple[list[str], bool]:
    out: list[str] = []
    has_invalid = False
    for k in _RO_PATH_ARG_KEYS:
        if k not in args:
            continue
        v = args.get(k)
        if v is None:
            continue
        if not isinstance(v, str):
            has_invalid = True
            continue
        sv = v.strip()
        if sv:
            out.append(sv)
    return out, has_invalid


def evaluate_tool_under_lease(
    lease: dict[str, Any] | None,
    tool: dict[str, Any],
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
    taint_zone: str = "T",
    kill_switch_file: Path = DEFAULT_KILL_SWITCH_FILE,
    lease_dir: Path = DEFAULT_LEASE_DIR,
) -> dict[str, Any]:
    """Evaluate a PreToolUse call against an already-verified lease dict."""
    if not isinstance(lease, dict):
        return {"decision": "DENY", "lease_id": "", "reason_code": "no_valid_lease", "matched_class": "", "target_paths": [], "target_task": ""}
    lid = str(lease.get("lease_id") or "")
    ks_on, ks_reason = _is_kill_switch_active(kill_switch_file=kill_switch_file, lease_dir=lease_dir)
    if ks_on:
        return {"decision": "DENY", "lease_id": lid, "reason_code": ks_reason, "matched_class": "", "target_paths": [], "target_task": ""}
    if str(taint_zone or "").strip().upper() != "T" or str(lease.get("taint_zone") or "").strip().upper() != "T":
        return {"decision": "DENY", "lease_id": lid, "reason_code": "taint_zone_untrusted", "matched_class": "", "target_paths": [], "target_task": ""}

    tname = str(tool.get("name") or "").strip() if isinstance(tool, dict) else ""
    targs = tool.get("args") if isinstance(tool, dict) and isinstance(tool.get("args"), dict) else {}
    if tname in SUBAGENT_LAUNDERING_TOOLS:
        return {"decision": "DENY", "lease_id": lid, "reason_code": "subagent_laundering_blocked", "matched_class": "", "target_paths": [], "target_task": ""}
    if tname not in set(lease.get("allowed_tools") or []):
        return {"decision": "DENY", "lease_id": lid, "reason_code": f"tool_not_in_lease:{tname}", "matched_class": "", "target_paths": [], "target_task": ""}
    if tname in ALLOWED_RO_TOOLS or tname == "ask_question":
        if tname in _RO_PATH_BEARING_TOOLS:
            ro_paths, ro_invalid = _extract_path_args(targs)
            if ro_invalid or not ro_paths:
                return {"decision": "DENY", "lease_id": lid, "reason_code": "missing_or_invalid_ro_path", "matched_class": "p0_protected_files", "target_paths": [], "target_task": ""}
            norm_ro: list[str] = []
            for rp in ro_paths:
                np_ro = normalize_allowed_path(rp, repo_root=repo_root, brain_root=brain_root)
                if np_ro is None:
                    return {"decision": "DENY", "lease_id": lid, "reason_code": "protected_or_invalid_ro_path", "matched_class": "p0_protected_files", "target_paths": [], "target_task": ""}
                if not _path_covered_by_allowed(np_ro, lease.get("allowed_paths") or []):
                    rc_ro = "ro_search_outside_lease" if tname in ("list_dir", "find_by_name", "grep_search") else "ro_path_outside_lease"
                    return {"decision": "DENY", "lease_id": lid, "reason_code": rc_ro, "matched_class": "p0_protected_files", "target_paths": [np_ro], "target_task": ""}
                norm_ro.append(np_ro)
            return {"decision": "ALLOW", "lease_id": lid, "reason_code": "ro_or_ui_tool", "matched_class": "read_only", "target_paths": norm_ro, "target_task": ""}
        return {"decision": "ALLOW", "lease_id": lid, "reason_code": "ro_or_ui_tool", "matched_class": "read_only", "target_paths": [], "target_task": ""}

    if tname in ("edit_file", "write_file"):
        raw_paths, edit_invalid = _extract_path_args(targs)
        if edit_invalid or len(raw_paths) != 1:
            return {"decision": "DENY", "lease_id": lid, "reason_code": "missing_or_ambiguous_edit_path", "matched_class": "", "target_paths": [], "target_task": ""}
        np = normalize_allowed_path(raw_paths[0], repo_root=repo_root, brain_root=brain_root)
        if np is None:
            return {"decision": "DENY", "lease_id": lid, "reason_code": "protected_or_invalid_path", "matched_class": "p0_protected_files", "target_paths": [], "target_task": ""}
        if not _path_covered_by_allowed(np, lease.get("allowed_paths") or []):
            return {"decision": "DENY", "lease_id": lid, "reason_code": "path_outside_lease", "matched_class": "", "target_paths": [np], "target_task": ""}
        return {"decision": "ALLOW", "lease_id": lid, "reason_code": "path_in_lease", "matched_class": "local_reversible", "target_paths": [np], "target_task": ""}

    if tname == "run_command":
        for ck in ("Cwd", "cwd", "WorkingDirectory", "working_directory"):
            cv = targs.get(ck)
            if cv is not None and str(cv).strip():
                if not isinstance(cv, str) or not _validate_repo_root_arg(cv, repo_root=repo_root):
                    return {"decision": "DENY", "lease_id": lid, "reason_code": "command_cwd_outside_repo_root", "matched_class": "p0_command_wall", "target_paths": [], "target_task": ""}
        cmd_vals: list[str] = []
        for cmd_key in ("CommandLine", "command", "cmd"):
            if cmd_key not in targs:
                continue
            cv_raw = targs.get(cmd_key)
            if cv_raw is None:
                continue
            if not isinstance(cv_raw, str):
                return {"decision": "DENY", "lease_id": lid, "reason_code": "missing_or_ambiguous_command", "matched_class": "p0_command_wall", "target_paths": [], "target_task": ""}
            scv = cv_raw.strip()
            if scv:
                cmd_vals.append(scv)
        if len(cmd_vals) > 1:
            return {"decision": "DENY", "lease_id": lid, "reason_code": "missing_or_ambiguous_command", "matched_class": "p0_command_wall", "target_paths": [], "target_task": ""}
        cmd = cmd_vals[0] if cmd_vals else ""
        is_p0, code, task_name = classify_command_p0(
            cmd,
            lease.get("allowed_local_tasks") or [],
            repo_root=repo_root,
            brain_root=brain_root,
            writable_allowed_paths=lease.get("allowed_paths") or [],
        )
        if is_p0:
            return {"decision": "DENY", "lease_id": lid, "reason_code": code, "matched_class": "p0_command_wall", "target_paths": [], "target_task": task_name}
        cls = "local_dev_service_restart" if code == "local_dev_service_restart" else "local_reversible"
        return {"decision": "ALLOW", "lease_id": lid, "reason_code": code, "matched_class": cls, "target_paths": [], "target_task": task_name}

    if tname == "call_mcp_tool":
        srv = str(targs.get("ServerName") or "").strip()
        mtool = str(targs.get("ToolName") or "").strip()
        if srv not in set(lease.get("allowed_mcp_servers") or []):
            return {"decision": "DENY", "lease_id": lid, "reason_code": "mcp_server_not_in_lease", "matched_class": "", "target_paths": [], "target_task": ""}
        if srv == "integrity-workstation-memory":
            if mtool in ALLOWED_INTEGRITY_RO_TOOLS:
                return {"decision": "ALLOW", "lease_id": lid, "reason_code": "integrity_ro_or_turn", "matched_class": "read_only", "target_paths": [], "target_task": ""}
            if mtool == "integrity_append_event":
                lease_tid = str(lease.get("task_id") or "").strip()
                m_args = targs.get("Arguments") if isinstance(targs.get("Arguments"), dict) else {}
                det = m_args.get("details") if isinstance(m_args.get("details"), dict) else {}
                ev_tid = str(det.get("task_id") or "").strip()
                if not lease_tid:
                    return {"decision": "DENY", "lease_id": lid, "reason_code": "integrity_task_id_required", "matched_class": "", "target_paths": [], "target_task": ""}
                if ev_tid != lease_tid:
                    return {"decision": "DENY", "lease_id": lid, "reason_code": "integrity_task_id_mismatch", "matched_class": "", "target_paths": [], "target_task": ""}
                return {"decision": "ALLOW", "lease_id": lid, "reason_code": "integrity_append_scoped", "matched_class": "local_reversible", "target_paths": [], "target_task": ""}
        return {"decision": "DENY", "lease_id": lid, "reason_code": f"mcp_tool_not_in_lease:{mtool}", "matched_class": "", "target_paths": [], "target_task": ""}

    return {"decision": "DENY", "lease_id": lid, "reason_code": f"unhandled_tool:{tname}", "matched_class": "", "target_paths": [], "target_task": ""}


def build_verified_lease_context(
    lease: dict[str, Any] | None,
    *,
    child_cid: str,
    hmac_key: bytes | None = None,
    integrity_root: Path = DEFAULT_INTEGRITY_ROOT,
    repo_root: Path = DEFAULT_REPO_ROOT,
    brain_root: Path | None = None,
    taint_zone: str = "T",
    target_paths: Iterable[str] | None = None,
    target_task: str = "",
    now: float | None = None,
    kill_switch_file: Path = DEFAULT_KILL_SWITCH_FILE,
    lease_dir: Path = DEFAULT_LEASE_DIR,
) -> dict[str, Any] | None:
    """Build an unforgeable in-memory context binding for decision_gate.py ONLY from a verified lease."""
    ks_on, _ks_reason = _is_kill_switch_active(kill_switch_file=kill_switch_file, lease_dir=lease_dir)
    if ks_on or not isinstance(lease, dict) or not _is_valid_uuid(child_cid):
        return None
    tomb_path = lease_dir / f"{child_cid.strip()}.json"
    try:
        disk_data = _read_regular_bounded_json(tomb_path, max_bytes=MAX_LEASE_BYTES)
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    key = load_hmac_key(integrity_root=integrity_root, hmac_key=hmac_key)
    ok, _ = verify_lease_dict(
        lease,
        expected_child_cid=child_cid,
        hmac_key=key,
        repo_root=repo_root,
        brain_root=brain_root,
        now=now,
        taint_zone=taint_zone,
    )
    if not ok:
        return None
    if not isinstance(disk_data, dict) or disk_data.get("revoked") is not False:
        return None
    disk_ok, _ = verify_lease_dict(
        disk_data,
        expected_child_cid=child_cid,
        hmac_key=key,
        repo_root=repo_root,
        brain_root=brain_root,
        now=now,
        taint_zone=taint_zone,
    )
    if not disk_ok:
        return None
    if not hmac.compare_digest(str(disk_data.get("lease_id") or ""), str(lease.get("lease_id") or "")):
        return None
    if not hmac.compare_digest(str(disk_data.get("hmac_sha256") or ""), str(lease.get("hmac_sha256") or "")):
        return None
    norm_targets: list[str] = []
    if target_paths is not None:
        if not isinstance(target_paths, (list, tuple, set, frozenset)):
            return None
        for tp in target_paths:
            if not isinstance(tp, str):
                return None
            np = normalize_allowed_path(tp, repo_root=repo_root, brain_root=brain_root)
            if np is None or not _path_covered_by_allowed(np, lease["allowed_paths"]):
                return None
            norm_targets.append(np)
    t_task = str(target_task or "").strip()
    if t_task and t_task not in set(lease.get("allowed_local_tasks") or []):
        return None
    return {
        "_verified_token": _VERIFIED_SENTINEL,
        "lease_id": str(lease["lease_id"]),
        "root_cid": str(lease["root_cid"]),
        "child_cid": str(lease["child_cid"]),
        "hop": int(lease["hop"]),
        "owner_go_ev_uid": str(lease["owner_go_ev_uid"]),
        "taint_zone": "T",
        "allowed_paths": list(lease["allowed_paths"]),
        "allowed_local_tasks": list(lease["allowed_local_tasks"]),
        "allowed_tools": list(lease["allowed_tools"]),
        "target_paths": norm_targets,
        "target_task": t_task,
        "shadow_only": bool(lease.get("shadow_only", True)),
    }


def is_verified_lease_context(ctx: Any) -> bool:
    """Return True strictly iff ctx was constructed in-process by build_verified_lease_context()."""
    return (
        isinstance(ctx, dict)
        and ctx.get("_verified_token") is _VERIFIED_SENTINEL
        and str(ctx.get("taint_zone") or "") == "T"
        and is_valid_owner_go_ev_uid(ctx.get("owner_go_ev_uid"))
    )
