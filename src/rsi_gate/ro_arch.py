"""RSI_RO_ARCH Protocol Engine (v19, stdlib-only, fail-closed).

Implements [INV-01..INV-12] and [C-01..C-07] from ARCH_BLUEPRINT_FINAL.md:
  ro-init         Initialize jailed READ_ONLY_ARCH run state (rsi.ro_state.v1.1)
  ro-pack         Validate budgets/EN+RU appendix/cycle/GT-refresh, emit arbiter.task-pack.v2, commit PACKED WAL
  ro-phase        Transition in_flight_wave phase (DISPATCHED|RETRYING|RETRY_DONE) with RETRY_ARMED WAL
  ro-record       Reconcile, verify lineage/schema/non-laundering, update streak/STRATEGY_SHIFT, post feedback
  ro-status       Locked reconcile + read-only status summary
  ro-spine        Secret-scan and render spine.md from ro_state.json + wave_log.jsonl tail
  ro-certify      Issue atomic HMAC-SHA256-signed ro_certificate.json (allow_10_of_10_claim=false)
  verify-ro-cert  Verify ro_certificate.json HMAC-SHA256 signature, schema, and verdict tier invariants

Exit codes:
  0 = OK / *_GREEN_GATE / CARD_PRUNED_TEXT_ONLY
  1 = Fail-closed validation / schema / budget / tamper error
  2 = VALID_HALT / NEEDS_HALT (consecutive_holds_exhausted, fatal auth/CAPTCHA, exhausted ladder)
  3 = WinFileLock timeout (does NOT bump consecutive_holds)
"""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timedelta, timezone
import difflib
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import sys
import time
import urllib.error
import urllib.request
from typing import Any

_ROOT_DIR = Path(__file__).resolve().parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from lib.crypto_bind import (
    CERT_ATTESTATION_DOMAIN,
    DEFAULT_CERT_TTL_S,
    canonical_json_bytes,
    cert_canonical_body,
    compute_cert_hmac,
    load_verification_keyring,
    parse_utc_iso,
    sha256_bytes,
    sha256_canonical,
    sign_certificate_dict,
    utc_now_iso,
)
from lib.redact import SecretLeakResidualError, redact_text
from strategy_shift import make_tabu_key
from win_file_lock import WinFileLock, WinFileLockTimeout

# ---------------------------------------------------------------------------
# Constants & Schema Definitions
# ---------------------------------------------------------------------------

STATE_SCHEMA_VERSION = "rsi.ro_state.v1.1"
PROTOCOL_SCHEMA_VERSION = "rsi.protocol.v6.1"
RO_CERT_SCHEMA = "rsi.ro_certificate.v1"
RO_TELEMETRY_LOG_SCHEMA = "rsi.ro_wave_summary.v1"
RO_CERT_VERDICTS = frozenset({
    "TEXT_GREEN_GATE",
    "CARD_PRUNED_TEXT_ONLY",
    "FEASIBILITY_GREEN_GATE",
    "VALID_HALT",
    "INCOMPLETE",
})

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_HALT = 2
EXIT_LOCK_TIMEOUT = 3

RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,63}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SPEC_CORE_MAX_BYTES = 24576
APPENDIX_MAX_BYTES = 49152
BASE_PROMPT_MAX_BYTES = 14500
ARBITER_PROMPT_WARN_BYTES = 18000
MIN_WORKERS_PER_WAVE = 3
MAX_CONSECUTIVE_HOLDS = 3
MAX_TOTAL_STRATEGY_SHIFTS = 12
MAX_WAVE_ATTEMPTS = 4
OVH_RATIO_WARN = 1.5

# Live-verified single-domain English routing queries for PANTHEON v9 (model2vec_active, ood=false).
_ORTHOGONAL_LENS_CATALOG: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("compaction", "information compaction HCI UX audit", re.compile(r"\b(compaction|hci|ux|summary|dnd|quiet|budget|grammar|card_mode|phone|pc)\b", re.I)),
    ("storage", "SQLite WAL immutability audit and schema validation", re.compile(r"\b(sqlite|wal|mvcc|schema|allowlist|ttl|db|database|ledger|immutab\w*|trigger|postgres)\b", re.I)),
    ("security", "Windows client hooks security boundary audit", re.compile(r"\b(security|boundary|hook|isolation|taint|biba|auth|secret|ed25519|hmac|voice|permission|approval|kill-switch|policy)\b", re.I)),
    ("swarm", "LLM agent swarm ops chaos failure injection", re.compile(r"\b(swarm|agent|worker|queue|storm|dedup\w*|retry|timeout|dead-?man|stale|outage|whisper|vram|arbit\w*)\b", re.I)),
    ("network", "BGP routing outage packet loss", re.compile(r"\b(bgp|pppoe|dhcp|nat|dns|packet\s+loss|firewall|routing|vlan)\b", re.I)),
)


def _select_orthogonal_lenses(spec_text: str, profile: str, count: int = MIN_WORKERS_PER_WAVE) -> list[tuple[str, str]]:
    """Select `count` distinct single-domain English lens descriptors tailored to spec/profile."""
    scored: list[tuple[int, str, str]] = []
    for key, query, pat in _ORTHOGONAL_LENS_CATALOG:
        hits = len(pat.findall(spec_text or ""))
        scored.append((hits, key, query))
    # Profile preference breaks ties deterministically.
    pref = ("network", "security", "storage", "swarm", "compaction") if profile == "infra-ops" else ("security", "storage", "swarm", "compaction", "network")
    scored.sort(key=lambda row: (-row[0], pref.index(row[1])))
    chosen = [(k, q) for _h, k, q in scored[:max(1, int(count))]]
    return chosen


def _extract_wave_quality(
    manifest_obj: dict[str, Any],
    expanded_entries: list[dict[str, Any]],
    *,
    wave: int,
    lens_class: str,
    card_pruned: bool,
) -> dict[str, Any]:
    """Extract fail-closed PANTHEON/worker/error telemetry from an ns_dispatch manifest."""
    raw_workers = manifest_obj.get("workers")
    workers = raw_workers if isinstance(raw_workers, list) else []
    workers_total = len(workers) if workers else len(expanded_entries)
    carded_workers = sum(1 for e in expanded_entries if isinstance(e, dict) and str(e.get("card_id") or "").strip())

    moe_plan = manifest_obj.get("moe_plan")
    entries = moe_plan.get("entries") if isinstance(moe_plan, dict) and isinstance(moe_plan.get("entries"), list) else []
    if entries:
        selected_cards_count = 0
        ood_fallback_count = 0
        for ent in entries:
            if not isinstance(ent, dict):
                continue
            if ent.get("ood_fallback") is True or ent.get("ood_pruned") is True:
                ood_fallback_count += 1
            adm = ent.get("admission")
            if isinstance(adm, dict) and isinstance(adm.get("selected_cards"), list):
                selected_cards_count += len([c for c in adm["selected_cards"] if str(c or "").strip()])
    else:
        selected_cards_count = carded_workers
        ood_fallback_count = 0

    pr = manifest_obj.get("professions_reduction")
    raw_err_ids = pr.get("error_ids") if isinstance(pr, dict) and isinstance(pr.get("error_ids"), list) else []
    error_ids = [str(x).strip() for x in raw_err_ids if str(x or "").strip()]
    return {
        "wave": int(wave),
        "lens_class": str(lens_class),
        "workers_total": int(workers_total),
        "carded_workers": int(carded_workers),
        "selected_cards_count": int(selected_cards_count),
        "ood_fallback_count": int(ood_fallback_count),
        "error_ids": error_ids,
        "error_ids_count": len(error_ids),
        "card_pruned": bool(card_pruned),
    }

LENS_CLASSES = ("PANTHEON", "A", "B", "C")
CYCLE_CLASSES = ("A", "B", "C")
IN_FLIGHT_PHASES = ("PACKED", "DISPATCHED", "RETRYING", "RETRY_DONE")
ACTIVE_IN_FLIGHT_PHASES = ("PACKED", "DISPATCHED", "RETRYING")
TECHNICAL_PROFILES = ("infra-ops", "planetary")

EXPECT_JSON_KEYS_8 = (
    "verdict",
    "confidence",
    "hypothesis",
    "evidence_refs",
    "open_p0",
    "open_p1",
    "open_p2",
    "findings",
)
FINDING_REQUIRED_KEYS = (
    "id",
    "severity",
    "section",
    "inv_or_gt_ref",
    "title",
    "counterexample",
    "fix",
)
FINDING_SEVERITIES = frozenset({"P0", "P1", "P2", "P3"})

RO_STRATEGY_LADDER: tuple[str, ...] = (
    "SPLIT_SPEC_SECTION",
    "ROTATE_PANTHEON_CARDS",
    "FREEZE_TO_APPENDIX",
    "WIDEN_TO_LIVE_PROBE",
    "SPAWN_ZERO_CTX_CRITIC",
    "VALID_HALT_NEEDS_CODE_SPIKE",
)

# Code-pinned Ed25519 owner pubkey map SHA-256 (None until operator pins a live key map).
OP2_PUBKEY_MAP_SHA256: str | None = None
DOMAIN_GT_REFRESH = b"rsi-ro-gt-refresh-v1\x00"
DOMAIN_CARD_PRUNE_OVERRIDE = b"rsi-ro-card-prune-override-v1\x00"
DOMAIN_FEASIBILITY_RECEIPT = "rsi.ro_feasibility_receipt.v1"

DEFAULT_RUNS_ROOT = _ROOT_DIR / "state" / "runs"
DEFAULT_FEEDBACK_URL = "http://127.0.0.1:18923/api/pantheon/feedback"

# EN+RU normative modal guard for appendix.md ([INV-08]).
_APPENDIX_DEF_RE = re.compile(r"\[(?:INV|C)-[A-Za-z0-9_.-]+\]")
_APPENDIX_NORMATIVE_RE = re.compile(
    r"\b(must|mustn'?t|shall|forbidden|prohibited|mandatory|require[sd]?|not\s+permitted|not\s+allowed|may\s+not|cannot|can\s+not|has\s+to|have\s+to|needs?\s+to|never)\b"
    r"|(?<![term-term])(?:term(?:term|term|term|term)|term(?:term|term|term)?|term[term-term]*|term|term[term-term]*|term"
    r"|term[term-term]*|term\s+term|term\s+term[term]term|term\s+term[term]term|term(?:term(?:term)?|term(?:term)?)|term"
    r"|term\s+[term-term]+)",
    re.IGNORECASE,
)
_FENCED_BLOCK_RE = re.compile(r"(```[\s\S]*?```|~~~[\s\S]*?~~~)")
_GT_ANCHOR_RE = re.compile(r"^\s*(?:#\s*)?(?:ground_truth\.md|GT_ANCHOR)\s*[:#]?\s*$", re.IGNORECASE)
_GT_SECTION_HDR_RE = re.compile(r"(?im)^(?:#+\s*)?(?:OUT_OF_SCOPE|OPEN_OWNER_DECISIONS)\b.*$")
_SHELL_META_RE = re.compile(r"(?:[;&|<>`^%\r\n]|\$\()")
_DANGEROUS_LONG_FLAGS = frozenset({
    "--pre", "--ext-diff", "--exec", "--exec-path", "--git-dir", "--work-tree",
    "--rootdir", "--confcutdir", "--output", "--junitxml", "--basetemp",
    "--override-ini", "--config-env", "--no-index", "--file", "--log-file",
    "--textconv",
})
_DANGEROUS_CMD_FLAG_RE = re.compile(
    r"(?:^|\s)[\"']?(?:(?:--pre|--ext-diff|--exec|--exec-path|--git-dir|--work-tree|--rootdir|--confcutdir|--output|--junitxml|--basetemp|--override-ini|--config-env|--no-index|--file|--log-file|--textconv)(?:\s|=|$)|(?-i:-[poCcf]))",
    re.IGNORECASE,
)


_DANGEROUS_LONG_FLAG_RE = re.compile(
    r"(?:^|\s)(?:--pre|--ext-diff|--exec|--exec-path|--git-dir|--work-tree|--rootdir|--confcutdir|--output|--junitxml|--basetemp|--override-ini|--config-env|--no-index|--file|--log-file|--textconv)(?:\s|=|$)",
    re.IGNORECASE,
)


def _has_dangerous_cmd_flag(cmd: str) -> bool:
    if _DANGEROUS_CMD_FLAG_RE.search(cmd):
        return True
    before_dd = re.split(r"\s--\s", cmd, maxsplit=1)[0]
    if _DANGEROUS_LONG_FLAG_RE.search(re.sub(r"[\"']", "", before_dd)):
        return True
    try:
        tokens = shlex.split(cmd, posix=False)
    except ValueError:
        return True
    for raw_tok in tokens:
        if raw_tok == "--":
            break
        tok = re.sub(r"[\"']", "", raw_tok)
        if tok.startswith("--"):
            if tok.split("=", 1)[0].lower() in _DANGEROUS_LONG_FLAGS:
                return True
        elif len(tok) >= 2 and tok.startswith("-"):
            if any(ch in "poCcf" for ch in tok[1:]):
                return True
    return False


_FATAL_ERROR_RE = re.compile(
    r"(?:\b401\b|\b403\b|captcha|auth_error|unauthorized|invalid_api_key|login_required|session_expired)",
    re.IGNORECASE,
)
_TRANSIENT_ERROR_RE = re.compile(
    r"(?:\btimeout\b|timed[_\s-]?out|\b5\d\d\b|\b429\b|rate[_\s-]?limit|temporar|connection[_\s-]?reset|eof)",
    re.IGNORECASE,
)
_RO_FILE_LINE_REF_RE = re.compile(
    r"^(?![A-Za-z][A-Za-z0-9+.-]*://)(?!.*(?:^|[\\/:])\.\.(?:[\\/]|$|:))(?:[A-Za-z]:[\\/])?[^\s:][^:]*:[1-9]\d*$"
)
_RO_ALLOWLIST_CMD_RE = re.compile(
    r"^(?:python(?:\.exe)?\s+-m\s+pytest\b|rg\b|git\s+(?:status|diff|log|show)\b|dir\b|ls\b)",
    re.IGNORECASE,
)
_WIN_REPARSE_ATTR = 0x0400

REQUIRED_STATE_KEYS = frozenset({
    "schema_version",
    "protocol_schema_version",
    "run_id",
    "profile",
    "non_promotable",
    "halt_reason",
    "streak_card_pruned",
    "streak_pruned_waves",
    "next_wave",
    "attempt_by_wave",
    "retry_used_by_wave",
    "wave",
    "attempt",
    "state_epoch",
    "in_flight_wave",
    "consecutive_holds",
    "last_log_seq",
    "last_log_entry_sha256",
    "gt_path",
    "gt_sha256",
    "spec_path",
    "spec_sha256",
    "appendix_path",
    "appendix_sha256",
    "prev_spec_path",
    "prev_appendix_path",
    "last_delta_path",
    "last_spec_diff_sha256",
    "gt_diff_history",
    "clean_streak",
    "streak_triple_digest",
    "classes_covered",
    "last_clean_lens_class",
    "next_lens_class",
    "best_non_clean_tuple",
    "non_improving_waves",
    "last_counts",
    "streak_resets_window",
    "finding_fp_versions",
    "open_accepted_finding_ids",
    "tabu_keys",
    "strategy_rung",
    "total_strategy_shifts",
    "status",
})


class RoArchError(RuntimeError):
    """Fail-closed RSI_RO_ARCH error with canonical code and exit code."""

    def __init__(self, code: str, detail: str = "", *, exit_code: int = EXIT_ERROR) -> None:
        self.code = code
        safe_detail = _safe_text(detail)
        self.detail = safe_detail
        self.exit_code = int(exit_code)
        msg = f"{code}: {safe_detail}" if safe_detail else code
        super().__init__(msg)


def _safe_text(text: str) -> str:
    """Fail-safe secret redaction for error strings and stderr output."""
    try:
        redacted, _hits = redact_text("" if text is None else str(text))
        return redacted
    except SecretLeakResidualError:
        return "[REDACTED_RESIDUAL_SECRET]"


def _assert_no_secrets(text: str, *, label: str) -> None:
    """Fail-closed secret airlock ([INV-01]): reject any text containing high-confidence secrets."""
    if not text:
        return
    try:
        _redacted, hits = redact_text(text)
    except SecretLeakResidualError as exc:
        raise RoArchError("SECRET_LEAK_DETECTED", f"{label}:residual_secret") from exc
    if hits > 0:
        raise RoArchError("SECRET_LEAK_DETECTED", f"{label}:hits={hits}")


def _emit_json(payload: dict[str, Any], *, stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    raw = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
    try:
        safe_raw, _hits = redact_text(raw)
    except SecretLeakResidualError:
        safe_raw = json.dumps({"ok": False, "error": "REDACTED_RESIDUAL_SECRET"})
    target.write(safe_raw + "\n")
    target.flush()


def _emit_err(code: str, detail: str = "") -> None:
    msg = f"ERROR [{code}] {detail}" if detail else f"ERROR [{code}]"
    sys.stderr.write(_safe_text(msg) + "\n")
    sys.stderr.flush()


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(HEX64_RE.fullmatch(val.lower()))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _triple_digest(gt_sha: str, spec_sha: str, app_sha: str = "") -> str:
    return hashlib.sha256(f"{gt_sha}|{spec_sha}|{app_sha}".encode("utf-8")).hexdigest()


def _normalize_profile(raw: Any) -> str:
    val = str(raw or "").strip().lower()
    if val == "infra_ops":
        return "infra-ops"
    if val in TECHNICAL_PROFILES:
        return val
    raise RoArchError("RO_ARCH_PROFILE_INVALID", f"expected infra-ops|infra_ops|planetary, got {raw!r}")


# ---------------------------------------------------------------------------
# [INV-01] Filesystem Jail & Reparse/Symlink Guards
# ---------------------------------------------------------------------------

_WIN_K32 = ctypes.WinDLL("kernel32", use_last_error=True) if os.name == "nt" else None
if _WIN_K32 is not None:
    _WIN_K32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
    _WIN_K32.GetFileAttributesW.restype = ctypes.c_uint32


def _is_reparse_point(path: Path) -> bool:
    try:
        st = os.lstat(path)
        import stat as _stat
        if _stat.S_ISLNK(st.st_mode):
            return True
        if os.name == "nt" and hasattr(st, "st_file_attributes"):
            return bool(int(st.st_file_attributes) & _WIN_REPARSE_ATTR)
    except FileNotFoundError:
        return False
    except OSError as exc:
        winerr = getattr(exc, "winerror", None)
        if winerr in (2, 3):  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
            return False
        raise RoArchError("REPARSE_CHECK_FAILED", f"lstat:{path.name}:{type(exc).__name__}") from exc
    if _WIN_K32 is None:
        return False
    try:
        attrs = int(_WIN_K32.GetFileAttributesW(str(path)))
        if attrs == 0xFFFFFFFF:
            err = ctypes.get_last_error()
            if err in (2, 3):  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
                return False
            raise RoArchError("REPARSE_CHECK_FAILED", f"GetFileAttributesW:{path.name}:winerr={err}")
        return bool(attrs & _WIN_REPARSE_ATTR)
    except RoArchError:
        raise
    except Exception as exc:
        raise RoArchError("REPARSE_CHECK_FAILED", f"win32:{path.name}:{type(exc).__name__}") from exc


def _walk_raw_no_reparse(path: Path) -> None:
    """Check every raw path prefix from drive/root to leaf without collapsing '..'."""
    p = Path(path)
    if not p.is_absolute():
        p = Path.cwd() / p
    parts = p.parts
    if not parts:
        return
    probe = Path(parts[0])
    if _is_reparse_point(probe):
        raise RoArchError("REPARSE_POINT_REJECTED", f"segment:{parts[0]}")
    for part in parts[1:]:
        probe = probe / part
        if _is_reparse_point(probe):
            raise RoArchError("REPARSE_POINT_REJECTED", f"segment:{part}")


def _assert_no_reparse_chain(target: Path, anchor_root: Path) -> None:
    """Reject symlinks/junctions/reparse points on anchor_root ancestors and raw target chain."""
    _walk_raw_no_reparse(anchor_root)
    raw_target = Path(target)
    if not raw_target.is_absolute():
        raw_target = Path(anchor_root) / raw_target
    _walk_raw_no_reparse(raw_target)
    cur_norm = os.path.normcase(os.path.abspath(str(raw_target)))
    anc_norm = os.path.normcase(os.path.abspath(str(anchor_root)))
    try:
        rel = Path(cur_norm).relative_to(Path(anc_norm))
    except ValueError:
        return
    probe = Path(anchor_root)
    for part in rel.parts:
        probe = probe / part
        if _is_reparse_point(probe):
            raise RoArchError("REPARSE_POINT_REJECTED", f"segment:{part}")


_WIN_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)


def _validate_run_id(run_id: str) -> str:
    val = str(run_id or "")
    if not RUN_ID_RE.fullmatch(val):
        raise RoArchError("INVALID_RUN_ID", f"must match {RUN_ID_RE.pattern}: {val!r}")
    if val.lower() in _WIN_RESERVED_NAMES:
        raise RoArchError("INVALID_RUN_ID", f"windows_reserved_device:{val!r}")
    return val


def _resolve_run_dir(run_id: str, *, runs_root: Path | None = None, must_exist: bool = True) -> tuple[Path, Path]:
    rid = _validate_run_id(run_id)
    rroot = Path(runs_root) if runs_root is not None else DEFAULT_RUNS_ROOT
    rroot_str = str(rroot)
    if rroot_str.startswith(("\\\\", "//", "\\/", "/\\")):
        raise RoArchError("JAIL_ESCAPE", "runs_root:unc_forbidden")
    rr_has_drive = len(rroot_str) >= 2 and rroot_str[0].isalpha() and rroot_str[1] == ":"
    if rr_has_drive and (len(rroot_str) < 3 or rroot_str[2] not in ("\\", "/")):
        raise RoArchError("JAIL_ESCAPE", "runs_root:drive_relative_forbidden")
    if ":" in (rroot_str[2:] if rr_has_drive else rroot_str):
        raise RoArchError("JAIL_ESCAPE", "runs_root:ads_colon_forbidden")
    _walk_raw_no_reparse(rroot)
    rroot.mkdir(parents=True, exist_ok=True)
    if _is_reparse_point(rroot):
        raise RoArchError("REPARSE_POINT_REJECTED", f"runs_root:{rroot}")
    real_root = os.path.realpath(str(rroot))
    candidate = Path(real_root) / rid
    _assert_no_reparse_chain(candidate, Path(real_root))
    real_run = os.path.realpath(str(candidate))
    try:
        if os.path.commonpath([real_root, real_run]) != real_root or real_run == real_root:
            raise RoArchError("JAIL_ESCAPE", f"run_dir:{rid}")
    except ValueError as exc:
        raise RoArchError("JAIL_ESCAPE", f"run_dir:{rid}") from exc
    if Path(real_run).name != rid:
        raise RoArchError("JAIL_ESCAPE", f"run_dir_name_mismatch:{rid}")
    if must_exist and not os.path.isdir(real_run):
        raise RoArchError("RUN_NOT_FOUND", rid)
    return Path(real_root), Path(real_run)


def _jail_path_in_run_dir(raw_path: str | Path, run_dir: Path, *, label: str, must_exist: bool = True) -> Path:
    """Confine reads/writes strictly within realpath(run_dir) with reparse checks."""
    if not raw_path or not str(raw_path).strip():
        raise RoArchError("EMPTY_PATH", label)
    raw_str = str(raw_path)
    # Reject UNC paths before any filesystem/reparse probe to prevent SMB I/O or out-of-jail probing.
    if raw_str.startswith(("\\\\", "//", "\\/", "/\\")):
        raise RoArchError("JAIL_ESCAPE", f"{label}:unc_forbidden")
    # Reject Windows drive-relative paths (e.g. 'C:foo.txt') and NTFS ADS colons outside drive prefix 'D:\'.
    has_drive = len(raw_str) >= 2 and raw_str[0].isalpha() and raw_str[1] == ":"
    if has_drive and (len(raw_str) < 3 or raw_str[2] not in ("\\", "/")):
        raise RoArchError("JAIL_ESCAPE", f"{label}:drive_relative_forbidden")
    tail_no_drive = raw_str[2:] if has_drive else raw_str
    if ":" in tail_no_drive:
        raise RoArchError("JAIL_ESCAPE", f"{label}:ads_colon_forbidden")
    p = Path(raw_str)
    if not p.is_absolute():
        p = run_dir / p
    # Pre-check lexical containment before calling _assert_no_reparse_chain (os.lstat / GetFileAttributesW).
    abs_run = os.path.normcase(os.path.abspath(str(run_dir)))
    abs_target = os.path.normcase(os.path.abspath(str(p)))
    try:
        if os.path.commonpath([abs_run, abs_target]) != abs_run or abs_target == abs_run:
            raise RoArchError("JAIL_ESCAPE", f"{label}:outside_run_dir")
    except ValueError as exc:
        raise RoArchError("JAIL_ESCAPE", f"{label}:outside_run_dir") from exc
    _assert_no_reparse_chain(p, run_dir)
    real_run = os.path.realpath(str(run_dir))
    real_target = os.path.realpath(str(p))
    try:
        if os.path.commonpath([real_run, real_target]) != real_run or real_target == real_run:
            raise RoArchError("JAIL_ESCAPE", f"{label}:outside_run_dir")
    except ValueError as exc:
        raise RoArchError("JAIL_ESCAPE", f"{label}:outside_run_dir") from exc
    tp = Path(real_target)
    if must_exist and not tp.is_file():
        raise RoArchError("FILE_NOT_FOUND", f"{label}:{tp.name}")
    return tp


# ---------------------------------------------------------------------------
# [INV-12] Windows Atomic Replace, Fsync & WAL Reconciliation
# ---------------------------------------------------------------------------

def _replace_with_retry(src: Path, dst: Path, *, retries: int = 8, base_sleep_s: float = 0.02) -> None:
    """Bounded WinError 5/32 retry around os.replace for AV/indexer contention."""
    if isinstance(retries, bool) or not isinstance(retries, int) or retries < 1:
        raise ValueError("retries must be an int >= 1")
    if isinstance(base_sleep_s, bool) or not math.isfinite(float(base_sleep_s)) or float(base_sleep_s) < 0.0:
        raise ValueError("base_sleep_s must be finite and >= 0")
    last_exc: OSError | None = None
    for attempt in range(retries):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if winerr in (5, 32) or exc.errno in (13, 16):
                last_exc = exc
                if attempt < retries - 1:
                    time.sleep(float(base_sleep_s) * (1.5 ** attempt))
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _atomic_write_bytes(dst: Path, data: bytes) -> None:
    """Write .tmp -> flush -> fsync -> bounded os.replace."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _replace_with_retry(tmp, dst)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _atomic_write_json(
    dst: Path,
    obj: dict[str, Any],
    *,
    secret_label: str = "",
    allow_unscanned: bool = False,
) -> bytes:
    text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
    if not allow_unscanned:
        _assert_no_secrets(text, label=(secret_label or dst.name))
    raw = text.encode("utf-8")
    _atomic_write_bytes(dst, raw)
    return raw


def _fsync_write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _acquire_run_lock(run_dir: Path, *, timeout_s: float = 10.0) -> WinFileLock:
    """Acquire non-inheritable LockFileEx on <run_dir>/ro_state.lock (never unlinked)."""
    lock_path = run_dir / "ro_state.lock"
    if os.name != "nt":
        # Fallback POSIX path is out of scope on Workstation, fail loudly if mis-invoked.
        raise RoArchError("LOCK_UNSUPPORTED_OS", os.name)
    lock = WinFileLock(lock_path, timeout_s=timeout_s, exclusive=True, create_parents=True)
    try:
        lock.acquire(blocking=True)
    except WinFileLockTimeout as exc:
        raise RoArchError("LOCK_TIMEOUT", f"{lock_path.name}:{timeout_s}s", exit_code=EXIT_LOCK_TIMEOUT) from exc
    return lock


def _validate_state_schema(state: Any, *, allow_empty_last_sha: bool = False) -> dict[str, Any]:
    if not isinstance(state, dict):
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", "ro_state_not_dict")
    ver = state.get("schema_version")
    if ver != STATE_SCHEMA_VERSION:
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", f"expected {STATE_SCHEMA_VERSION}, got {ver!r}")
    missing = sorted(REQUIRED_STATE_KEYS - set(state.keys()))
    if missing:
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", f"missing_keys:{','.join(missing[:8])}")
    for int_k in (
        "last_log_seq", "state_epoch", "wave", "attempt", "next_wave",
        "clean_streak", "consecutive_holds", "non_improving_waves",
        "strategy_rung", "total_strategy_shifts",
    ):
        val = state.get(int_k)
        if not _is_strict_int(val):
            raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", f"non_int_key:{int_k}")
        min_v = -1 if int_k == "strategy_rung" else 0
        if val < min_v:
            raise RoArchError("STATE_INVARIANT_BROKEN", f"negative_int_key:{int_k}={val}")
    pruned_waves = state.get("streak_pruned_waves")
    if not isinstance(pruned_waves, list) or not all(_is_strict_int(x) for x in pruned_waves):
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", "invalid_streak_pruned_waves")
    if any(x < 0 for x in pruned_waves):
        raise RoArchError("STATE_INVARIANT_BROKEN", "negative_streak_pruned_wave")
    if len(set(pruned_waves)) != len(pruned_waves):
        raise RoArchError("STATE_INVARIANT_BROKEN", "duplicate_streak_pruned_wave")
    if state["next_wave"] < state["wave"]:
        raise RoArchError("STATE_INVARIANT_BROKEN", "next_wave_lt_wave")
    last_sha = state.get("last_log_entry_sha256")
    if state["last_log_seq"] == 0:
        if last_sha != "":
            raise RoArchError("STATE_INVARIANT_BROKEN", "nonzero_last_log_entry_sha256_at_seq_0")
    elif not (allow_empty_last_sha and last_sha == "") and not _is_hex64(last_sha):
        raise RoArchError("STATE_INVARIANT_BROKEN", "invalid_last_log_entry_sha256")
    if state.get("streak_card_pruned") is not bool(pruned_waves):
        raise RoArchError("STATE_INVARIANT_BROKEN", "streak_card_pruned_vs_waves_mismatch")
    if not isinstance(state.get("non_promotable"), bool):
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", "invalid_bool_key:non_promotable")
    for str_k in (
        "protocol_schema_version", "run_id", "profile", "halt_reason", "gt_path",
        "gt_sha256", "spec_path", "spec_sha256", "appendix_path", "appendix_sha256",
        "prev_spec_path", "prev_appendix_path", "last_delta_path", "last_spec_diff_sha256",
        "streak_triple_digest", "last_clean_lens_class", "next_lens_class", "status",
    ):
        if not isinstance(state.get(str_k), str):
            raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", f"non_str_key:{str_k}")
    for list_k in ("gt_diff_history", "classes_covered", "streak_resets_window", "open_accepted_finding_ids", "tabu_keys"):
        if not isinstance(state.get(list_k), list):
            raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", f"non_list_key:{list_k}")
    for dict_k in ("attempt_by_wave", "retry_used_by_wave", "finding_fp_versions"):
        if not isinstance(state.get(dict_k), dict):
            raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", f"non_dict_key:{dict_k}")
    if state.get("in_flight_wave") is not None and not isinstance(state.get("in_flight_wave"), dict):
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", "invalid_in_flight_wave")
    if state.get("last_counts") is not None and not isinstance(state.get("last_counts"), list):
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", "invalid_last_counts")
    if state.get("best_non_clean_tuple") is not None and not isinstance(state.get("best_non_clean_tuple"), list):
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", "invalid_best_non_clean_tuple")
    return state


_ATOMIC_TMP_RE = re.compile(r"^\..+\.tmp\.\d+\.[0-9a-f]{8}$", re.IGNORECASE)


def _cleanup_stale_temps(run_dir: Path) -> list[str]:
    removed: list[str] = []
    for entry in list(run_dir.iterdir()):
        if not entry.is_file():
            continue
        name = entry.name
        if name == "ro_state.lock":
            continue
        if name.endswith(".retry.tmp") or _ATOMIC_TMP_RE.fullmatch(name):
            try:
                entry.unlink()
                removed.append(name)
            except OSError:
                pass
    return removed


def _compute_wal_entry(
    *,
    log_seq: int,
    event: str,
    run_id: str,
    wave: int,
    attempt: int,
    manifest_sha256: str,
    status: str,
    post_state: dict[str, Any],
    prev_entry_sha256: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record_id = sha256_canonical([
        run_id,
        log_seq,
        event,
        wave,
        attempt,
        manifest_sha256,
        status,
        prev_entry_sha256,
    ])
    ps_copy = dict(post_state)
    # Break circularity: post_state stored in WAL sets last_log_seq=log_seq and last_log_entry_sha256="".
    ps_copy["last_log_seq"] = log_seq
    ps_copy["last_log_entry_sha256"] = ""
    ps_sha = sha256_canonical(ps_copy)
    row: dict[str, Any] = {
        "log_seq": log_seq,
        "ts_utc": utc_now_iso(),
        "event": event,
        "record_id": record_id,
        "run_id": run_id,
        "wave": wave,
        "attempt": attempt,
        "manifest_sha256": manifest_sha256,
        "status": status,
        "prev_entry_sha256": prev_entry_sha256,
        "post_state": ps_copy,
        "post_state_sha256": ps_sha,
    }
    if extra:
        row["extra"] = extra
    row_text = json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False)
    _assert_no_secrets(row_text, label="wave_log.jsonl")
    row["entry_sha256"] = sha256_canonical(row)
    return row


def _commit_wal_and_state(
    run_dir: Path,
    state: dict[str, Any],
    *,
    event: str,
    wave: int | None = None,
    attempt: int | None = None,
    manifest_sha256: str = "",
    status: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Commit order ([INV-12]): flush+fsync(wave_log.jsonl) -> flush+fsync(ro_state.tmp) -> os.replace(ro_state.json)."""
    _validate_state_schema(state)
    if wave is not None and not _is_strict_int(wave):
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", f"non_int_arg:wave={wave!r}")
    if attempt is not None and not _is_strict_int(attempt):
        raise RoArchError("STATE_SCHEMA_MIGRATION_REQUIRED", f"non_int_arg:attempt={attempt!r}")
    if wave is not None and wave < 0:
        raise RoArchError("STATE_INVARIANT_BROKEN", f"negative_arg:wave={wave}")
    if attempt is not None and attempt < 0:
        raise RoArchError("STATE_INVARIANT_BROKEN", f"negative_arg:attempt={attempt}")
    log_seq = state["last_log_seq"] + 1
    next_state = dict(state)
    next_state["state_epoch"] = next_state["state_epoch"] + 1
    next_state["last_log_seq"] = log_seq
    eff_wave = next_state["wave"] if wave is None else wave
    eff_attempt = next_state["attempt"] if attempt is None else attempt
    eff_status = status or str(next_state["status"])

    wal_row = _compute_wal_entry(
        log_seq=log_seq,
        event=event,
        run_id=str(next_state["run_id"]),
        wave=eff_wave,
        attempt=eff_attempt,
        manifest_sha256=manifest_sha256,
        status=eff_status,
        post_state=next_state,
        prev_entry_sha256=str(state.get("last_log_entry_sha256") or ""),
        extra=extra,
    )
    next_state["last_log_entry_sha256"] = wal_row["entry_sha256"]
    _validate_state_schema(next_state)

    wal_path = _jail_path_in_run_dir("wave_log.jsonl", run_dir, label="wave_log.jsonl", must_exist=False)
    if wal_path.is_file() and wal_path.stat().st_size > 0:
        with wal_path.open("rb") as rf:
            rf.seek(-1, os.SEEK_END)
            if rf.read(1) != b"\n":
                raise RoArchError("CORRUPT_WAL", "unterminated_tail_before_append")
    line_bytes = (json.dumps(wal_row, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    with wal_path.open("ab") as fh:
        fh.write(line_bytes)
        fh.flush()
        os.fsync(fh.fileno())

    state_path = _jail_path_in_run_dir("ro_state.json", run_dir, label="ro_state.json", must_exist=False)
    _atomic_write_json(state_path, next_state, secret_label="ro_state.json")
    return next_state


def _append_ro_arch_telemetry(
    runs_root: Path,
    *,
    run_id: str,
    wave: int,
    attempt: int,
    lens_class: str,
    rec_status: str,
    state_status: str,
    manifest_sha256: str,
    ovh_ratio: float,
    telemetry_summary: dict[str, Any] | None,
    warnings: list[str],
    abort_reason: str = "",
) -> dict[str, Any]:
    """Append hash-chained rsi.ro_wave_summary.v1 row to separate state/ro_arch_telemetry.jsonl.

    Leaves state/convergence_ledger.jsonl untouched so verify-ledger remains intact.
    """
    telem_path = runs_root.parent / "ro_arch_telemetry.jsonl"
    lock_path = runs_root.parent / ".ro_arch_telemetry.lock"
    telem_path.parent.mkdir(parents=True, exist_ok=True)
    ts = telemetry_summary if isinstance(telemetry_summary, dict) else {}
    def _num(key: str) -> float:
        val = ts.get(key)
        if val is None or isinstance(val, bool) or val == "":
            return 0.0
        try:
            fv = float(val)
        except (TypeError, ValueError):
            return 0.0
        return round(fv, 4) if math.isfinite(fv) and fv >= 0.0 else 0.0
    try:
        with WinFileLock(lock_path, timeout_s=10.0):
            prev_sha = ""
            if telem_path.is_file() and telem_path.stat().st_size > 0:
                raw_bytes = telem_path.read_bytes()
                if not raw_bytes.endswith(b"\n"):
                    return {"ok": False, "path": str(telem_path), "error": "unterminated_tail"}
                lines = [ln for ln in raw_bytes.splitlines() if ln.strip()]
                if lines:
                    try:
                        last_obj = json.loads(lines[-1].decode("utf-8"))
                        if isinstance(last_obj, dict):
                            cand_sha = str(last_obj.get("entry_sha256") or "")
                            if HEX64_RE.fullmatch(cand_sha):
                                prev_sha = cand_sha
                    except Exception:
                        return {"ok": False, "path": str(telem_path), "error": "corrupt_tail_json"}
            row: dict[str, Any] = {
                "schema": RO_TELEMETRY_LOG_SCHEMA,
                "ts_utc": utc_now_iso(),
                "run_id": run_id,
                "wave": int(wave),
                "attempt": int(attempt),
                "lens_class": str(lens_class),
                "record_status": str(rec_status),
                "state_status": str(state_status),
                "manifest_sha256": str(manifest_sha256),
                "ovh_ratio": round(float(ovh_ratio), 4),
                "sum_wall_ttc_s": _num("sum_wall_ttc_s"),
                "sum_pacer_wait_s": _num("sum_pacer_wait_s"),
                "sum_queue_wait_s": _num("sum_queue_wait_s"),
                "max_queue_wait_s": _num("max_queue_wait_s"),
                "sum_admission_wait_s": _num("sum_admission_wait_s"),
                "sum_singleflight_wait_s": _num("sum_singleflight_wait_s"),
                "sum_gen_s": _num("sum_gen_s"),
                "sum_overhead_s": _num("sum_overhead_s"),
                "pacer_pct": _num("pacer_pct"),
                "queue_pct": _num("queue_pct"),
                "admission_pct": _num("admission_pct"),
                "singleflight_pct": _num("singleflight_pct"),
                "gen_pct": _num("gen_pct"),
                "overhead_pct": _num("overhead_pct"),
                "warnings": list(warnings[:16]),
                "abort_reason": str(abort_reason or "")[:160],
                "prev_entry_sha256": prev_sha,
            }
            row_text = json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False)
            _assert_no_secrets(row_text, label="ro_arch_telemetry.jsonl")
            row["entry_sha256"] = sha256_canonical(row)
            line_bytes = (json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
            with telem_path.open("ab") as fh:
                fh.write(line_bytes)
                fh.flush()
                os.fsync(fh.fileno())
        return {"ok": True, "path": str(telem_path), "entry_sha256": row["entry_sha256"], "prev_entry_sha256": prev_sha}
    except Exception as exc:
        return {"ok": False, "path": str(telem_path), "error": f"{type(exc).__name__}: {exc}"}


def _strict_json_loads(raw_text: str) -> Any:
    """Parse JSON strictly: reject duplicate object keys and NaN/Infinity constants."""
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate_json_key:{k}")
            out[k] = v
        return out

    def _no_const(tok: str) -> Any:
        raise ValueError(f"non_finite_json_const:{tok}")

    return json.loads(raw_text, object_pairs_hook=_no_dups, parse_constant=_no_const)


def _reconcile_run_state(run_dir: Path, *, allow_missing_wal: bool = False) -> dict[str, Any]:
    """Reconcile wave_log.jsonl -> ro_state.json under WinFileLock ([INV-12]).

    - Unlinks stale .tmp / .retry.tmp files.
    - Backs up & truncates torn WAL tail with fsync.
    - Verifies entry_sha256, post_state_sha256, schema_version, monotonic log_seq (CORRUPT_WAL).
    - Replays latest post_state into ro_state.json if missing or diverged.
    """
    _cleanup_stale_temps(run_dir)
    wal_path = _jail_path_in_run_dir("wave_log.jsonl", run_dir, label="wave_log.jsonl", must_exist=False)
    state_path = _jail_path_in_run_dir("ro_state.json", run_dir, label="ro_state.json", must_exist=False)

    if not wal_path.is_file():
        if not state_path.is_file():
            raise RoArchError("STATE_MISSING", f"{run_dir.name}")
        try:
            raw_st = _strict_json_loads(state_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise RoArchError("STATE_INVALID_JSON", f"ro_state.json:{type(exc).__name__}") from exc
        st = _validate_state_schema(raw_st)
        if not allow_missing_wal and int(st["last_log_seq"]) > 0:
            raise RoArchError("CORRUPT_WAL", "wave_log_missing_with_nonzero_seq")
        return st

    raw_bytes = wal_path.read_bytes()
    if not raw_bytes:
        if state_path.is_file():
            try:
                raw_st2 = _strict_json_loads(state_path.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                raise RoArchError("STATE_INVALID_JSON", f"ro_state.json:{type(exc).__name__}") from exc
            st = _validate_state_schema(raw_st2)
            if not allow_missing_wal and int(st["last_log_seq"]) > 0:
                raise RoArchError("CORRUPT_WAL", "empty_wave_log_with_nonzero_seq")
            return st
        raise RoArchError("CORRUPT_WAL", "empty_wave_log_without_state")

    lines = [
        chunk + (b"\n" if i < len(parts) - 1 else b"")
        for i, chunk in enumerate(raw_bytes.split(b"\n"))
    ] if (parts := raw_bytes.split(b"\n")) else []
    # Drop trailing empty sentinel after final '\n'.
    if lines and lines[-1] == b"":
        lines.pop()
    valid_rows: list[dict[str, Any]] = []
    good_len = 0
    corrupt_tail_bytes = b""

    needs_tail_newline = False
    for idx, line_b in enumerate(lines):
        is_last = idx == len(lines) - 1
        stripped = line_b.strip()
        if not stripped:
            good_len += len(line_b)
            continue
        try:
            row = _strict_json_loads(stripped.decode("utf-8"))
        except Exception as exc:
            if is_last:
                corrupt_tail_bytes = line_b
                break
            raise RoArchError("CORRUPT_WAL", f"invalid_json_line_{idx + 1}") from exc
        if not isinstance(row, dict):
            if is_last:
                corrupt_tail_bytes = line_b
                break
            raise RoArchError("CORRUPT_WAL", f"non_object_line_{idx + 1}")
        if is_last and not line_b.endswith(b"\n"):
            # Treat unterminated JSON line as valid only if it verifies hash; repair newline AFTER chain check.
            if not _wal_row_intact(row):
                corrupt_tail_bytes = line_b
                break
            needs_tail_newline = True
            line_b = line_b + b"\n"
        valid_rows.append(row)
        good_len += len(line_b)

    expected_seq = 1
    prev_entry_sha = ""
    chain_enforced = False
    for row in valid_rows:
        if not _wal_row_intact(row):
            raise RoArchError("CORRUPT_WAL", f"hash_mismatch_seq_{row.get('log_seq')}")
        seq = row.get("log_seq")
        if not _is_strict_int(seq) or seq != expected_seq:
            raise RoArchError("CORRUPT_WAL", f"non_monotonic_seq:expected={expected_seq},got={seq!r}")
        if expected_seq == 1:
            if "prev_entry_sha256" in row:
                raw_prev = row.get("prev_entry_sha256")
                if not isinstance(raw_prev, str) or raw_prev != "":
                    raise RoArchError("CORRUPT_WAL", "nonzero_prev_entry_sha256_at_seq_1")
                chain_enforced = True
        elif chain_enforced or "prev_entry_sha256" in row:
            if "prev_entry_sha256" not in row:
                raise RoArchError("CORRUPT_WAL", f"missing_prev_entry_sha256_seq_{seq}")
            raw_prev = row.get("prev_entry_sha256")
            if not isinstance(raw_prev, str):
                raise RoArchError("CORRUPT_WAL", f"broken_hash_chain_seq_{seq}")
            rec_prev = raw_prev.lower()
            if not _is_hex64(rec_prev) or not hmac.compare_digest(rec_prev, prev_entry_sha.lower()):
                raise RoArchError("CORRUPT_WAL", f"broken_hash_chain_seq_{seq}")
            chain_enforced = True
        prev_entry_sha = str(row["entry_sha256"]).lower()
        ps = row.get("post_state")
        _validate_state_schema(ps, allow_empty_last_sha=True)
        expected_seq += 1

    if not valid_rows:
        raise RoArchError("CORRUPT_WAL", "no_valid_rows_in_wal")
    # Perform disk mutation (truncate corrupt tail or repair missing newline) ONLY after all valid rows pass verification.
    if corrupt_tail_bytes and valid_rows:
        ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bak_path = run_dir / f"wave_log.corrupt_tail.{ts_tag}.{secrets.token_hex(3)}.bak"
        _fsync_write_file(bak_path, corrupt_tail_bytes)
        with wal_path.open("r+b") as fh:
            fh.truncate(good_len)
            fh.flush()
            os.fsync(fh.fileno())
    elif needs_tail_newline:
        with wal_path.open("ab") as fh_nl:
            fh_nl.write(b"\n")
            fh_nl.flush()
            os.fsync(fh_nl.fileno())

    tail = valid_rows[-1]
    replayed = dict(tail["post_state"])
    replayed["last_log_seq"] = int(tail["log_seq"])
    replayed["last_log_entry_sha256"] = str(tail["entry_sha256"])
    _validate_state_schema(replayed)

    disk_state: dict[str, Any] | None = None
    if state_path.is_file():
        try:
            disk_state = _validate_state_schema(_strict_json_loads(state_path.read_text(encoding="utf-8-sig")))
        except RoArchError as exc:
            # Propagate explicit schema migration errors for v1 files on disk!
            if exc.code == "STATE_SCHEMA_MIGRATION_REQUIRED":
                raise
            disk_state = None
        except Exception:
            disk_state = None

    if disk_state is not None and int(disk_state["last_log_seq"]) > int(replayed["last_log_seq"]):
        raise RoArchError(
            "CORRUPT_WAL",
            f"wal_truncated_behind_state:wal_seq={replayed['last_log_seq']},state_seq={disk_state['last_log_seq']}",
        )
    if (
        disk_state is not None
        and int(disk_state["last_log_seq"]) == int(replayed["last_log_seq"])
        and not hmac.compare_digest(
            str(disk_state["last_log_entry_sha256"]).lower(),
            str(replayed["last_log_entry_sha256"]).lower(),
        )
    ):
        raise RoArchError(
            "CORRUPT_WAL",
            f"wal_entry_sha_mismatch_at_same_seq:seq={replayed['last_log_seq']}",
        )

    if (
        disk_state is None
        or sha256_canonical(disk_state) != sha256_canonical(replayed)
    ):
        _atomic_write_json(state_path, replayed, secret_label="ro_state.json")
        return replayed

    return disk_state


def _wal_row_intact(row: dict[str, Any]) -> bool:
    stored_entry_sha = row.get("entry_sha256")
    stored_ps_sha = row.get("post_state_sha256")
    ps = row.get("post_state")
    if not _is_hex64(stored_entry_sha) or not _is_hex64(stored_ps_sha) or not isinstance(ps, dict):
        return False
    body = {k: v for k, v in row.items() if k != "entry_sha256"}
    try:
        calc_ps_sha = sha256_canonical(ps)
        calc_entry_sha = sha256_canonical(body)
    except Exception:
        return False
    return hmac.compare_digest(calc_ps_sha, str(stored_ps_sha).lower()) and hmac.compare_digest(
        calc_entry_sha, str(stored_entry_sha).lower()
    )


def _read_wal_tail(run_dir: Path, limit: int = 10) -> list[dict[str, Any]]:
    try:
        wal_path = _jail_path_in_run_dir("wave_log.jsonl", run_dir, label="wave_log.jsonl", must_exist=False)
    except RoArchError:
        return [{"corrupt": True, "error": "wal_jail_violation"}]
    if not wal_path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in wal_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = _strict_json_loads(line)
        except Exception:
            rows.append({"corrupt": True, "error": "invalid_json"})
            continue
        if isinstance(obj, dict):
            rows.append({
                "log_seq": obj.get("log_seq"),
                "ts_utc": obj.get("ts_utc"),
                "event": obj.get("event"),
                "wave": obj.get("wave"),
                "attempt": obj.get("attempt"),
                "status": obj.get("status"),
                "entry_sha256": str(obj.get("entry_sha256") or "")[:12],
            })
        else:
            rows.append({"corrupt": True, "error": "non_dict_row"})
    return [] if limit <= 0 else rows[-limit:]


# ---------------------------------------------------------------------------
# [INV-08] Budgets & EN+RU Normative-in-Core Appendix Guard
# ---------------------------------------------------------------------------

def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def validate_appendix_text(appendix_text: str, gt_text: str = "") -> None:
    """Reject appendix.md containing [INV-*]/[C-*] defs or EN+RU normative modals outside GT-anchored quotes."""
    norm_gt = _normalize_ws(gt_text)
    segments = _FENCED_BLOCK_RE.split(appendix_text)
    for seg in segments:
        if not seg:
            continue
        is_fenced = seg.startswith("```") or seg.startswith("~~~")
        if is_fenced:
            seg_lines = seg.splitlines()
            fence_edges = (seg_lines[0] if seg_lines else "") + "\n" + (seg_lines[-1] if len(seg_lines) > 1 else "")
            if _APPENDIX_DEF_RE.search(fence_edges):
                m_fe = _APPENDIX_DEF_RE.search(fence_edges)
                raise RoArchError("APPENDIX_NORMATIVE_DEF_FORBIDDEN", f"found {m_fe.group(0) if m_fe else 'def'}")
            if _APPENDIX_NORMATIVE_RE.search(fence_edges):
                m_fn = _APPENDIX_NORMATIVE_RE.search(fence_edges)
                raise RoArchError("APPENDIX_NORMATIVE_MODAL_FORBIDDEN", f"found {m_fn.group(0)!r}")
            inner_lines = seg_lines[1:-1]
            has_anchor = bool(inner_lines) and bool(_GT_ANCHOR_RE.match(inner_lines[0]))
            if has_anchor and norm_gt:
                quote_lines = inner_lines[1:]
                quote_norm = _normalize_ws(" ".join(quote_lines))
                if len(quote_norm) >= 16 and quote_norm in norm_gt:
                    continue
            target = seg
        else:
            target = seg
        if _APPENDIX_DEF_RE.search(target):
            m = _APPENDIX_DEF_RE.search(target)
            raise RoArchError("APPENDIX_NORMATIVE_DEF_FORBIDDEN", f"found {m.group(0) if m else 'def'}")
        m_norm = _APPENDIX_NORMATIVE_RE.search(target)
        if m_norm:
            raise RoArchError("APPENDIX_NORMATIVE_MODAL_FORBIDDEN", f"found {m_norm.group(0)!r}")


def _check_spec_budgets(spec_path: Path, appendix_path: Path | None, gt_text: str) -> tuple[bytes, bytes]:
    spec_bytes = spec_path.read_bytes()
    if not spec_bytes.strip():
        raise RoArchError("EMPTY_SPEC", "spec file must not be empty")
    if len(spec_bytes) > SPEC_CORE_MAX_BYTES:
        raise RoArchError("NEEDS_APPENDIX_SPLIT", f"core_bytes={len(spec_bytes)}>{SPEC_CORE_MAX_BYTES}")
    try:
        spec_text = spec_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RoArchError("INVALID_UTF8", "spec:not_utf8") from exc
    if not spec_text.lstrip("\ufeff").strip():
        raise RoArchError("EMPTY_SPEC", "spec file must not be empty")
    _assert_no_secrets(spec_text, label="spec")
    app_bytes = b""
    if appendix_path is not None:
        app_bytes = appendix_path.read_bytes()
        if len(app_bytes) > APPENDIX_MAX_BYTES:
            raise RoArchError("APPENDIX_TOO_LARGE", f"appendix_bytes={len(app_bytes)}>{APPENDIX_MAX_BYTES}")
        try:
            app_text = app_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RoArchError("INVALID_UTF8", "appendix:not_utf8") from exc
        _assert_no_secrets(app_text, label="appendix")
        validate_appendix_text(app_text, gt_text)
    return spec_bytes, app_bytes


# ---------------------------------------------------------------------------
# [INV-02] & [C-05] Ed25519 Owner GO Verification
# ---------------------------------------------------------------------------

def _verify_owner_go_artifact(
    *,
    artifact_path: Path,
    domain: bytes,
    op2_pubkey_map: Path | None,
    op2_pubkey_map_sha256: str | None,
    allow_test_trust_root: bool,
) -> tuple[dict[str, Any], str, bool]:
    """Verify Ed25519-signed owner GO artifact against OP2_PUBKEY_MAP_SHA256.

    Returns (payload_dict, sig_sha256, non_promotable_flag).
    """
    from lib.op2_pin_guard import PinGuardError, load_pubkey_map, verify_domain_signature

    if op2_pubkey_map is None or not op2_pubkey_map.is_file():
        raise RoArchError("OP2_PUBKEY_MAP_MISSING", "pass --op2-pubkey-map for Ed25519 verification")

    raw_art = artifact_path.read_bytes()
    try:
        art_text_raw = raw_art.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RoArchError("INVALID_UTF8", "owner_go_artifact:not_utf8") from exc
    _assert_no_secrets(art_text_raw, label="owner_go_artifact")
    try:
        art_obj = _strict_json_loads(raw_art.decode("utf-8-sig"))
    except Exception as exc:
        raise RoArchError("OWNER_GO_INVALID_JSON", str(exc)) from exc
    if not isinstance(art_obj, dict):
        raise RoArchError("OWNER_GO_NOT_DICT")

    non_promotable = False
    pinned = OP2_PUBKEY_MAP_SHA256
    cli_pin = (op2_pubkey_map_sha256 or "").strip().lower() or None

    if pinned is None:
        if not allow_test_trust_root:
            raise RoArchError("OP2_TRUST_ROOT_UNPINNED", "OP2_PUBKEY_MAP_SHA256 is unset; use --allow-test-trust-root for test only")
        if not cli_pin or not _is_hex64(cli_pin):
            raise RoArchError("OP2_PUBKEY_MAP_PIN_REQUIRED", "pass --op2-pubkey-map-sha256 <hex64> even with --allow-test-trust-root")
        non_promotable = True
        eff_pin = cli_pin
    else:
        if cli_pin is not None and not hmac.compare_digest(cli_pin, pinned.lower()):
            if not allow_test_trust_root:
                raise RoArchError("OP2_PUBKEY_MAP_PIN_MISMATCH", "CLI sha256 disagrees with code-pinned OP2_PUBKEY_MAP_SHA256")
            if not _is_hex64(cli_pin):
                raise RoArchError("OP2_PUBKEY_MAP_PIN_REQUIRED", "CLI sha256 override must be hex64")
            non_promotable = True
            eff_pin = cli_pin
        else:
            eff_pin = pinned.lower()

    try:
        pk_map = load_pubkey_map(op2_pubkey_map, expected_sha256=eff_pin)
        verify_domain_signature(art_obj, pk_map, domain)
    except PinGuardError as exc:
        raise RoArchError("OWNER_GO_SIGNATURE_INVALID", f"{exc.code}:{exc.detail}") from exc

    sig_sha = sha256_bytes(str(art_obj.get("signature_hex") or "").strip().lower().encode("utf-8"))
    return art_obj, sig_sha, non_promotable


# ---------------------------------------------------------------------------
# [INV-03] & [INV-07] Adjudication & Non-Laundering Validation
# ---------------------------------------------------------------------------

def _validate_finding(f: Any, idx: int) -> dict[str, Any]:
    if not isinstance(f, dict):
        raise RoArchError("SCHEMA_INVALID", f"finding[{idx}]_not_dict")
    for k in FINDING_REQUIRED_KEYS:
        v = f.get(k)
        if not isinstance(v, str) or not v.strip():
            raise RoArchError("SCHEMA_INVALID", f"finding[{idx}]_missing_or_empty_{k}")
    sev = str(f["severity"]).strip().upper()
    if sev not in FINDING_SEVERITIES:
        raise RoArchError("SCHEMA_INVALID", f"finding[{idx}]_bad_severity:{sev}")
    out = dict(f)
    out["severity"] = sev
    return out


def _validate_adjudication(adj: Any) -> dict[str, Any]:
    if not isinstance(adj, dict):
        raise RoArchError("SCHEMA_INVALID", "adjudication_not_dict")
    try:
        adj_text = json.dumps(adj, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise RoArchError("SCHEMA_INVALID", f"adjudication_not_json_serializable:{type(exc).__name__}") from exc
    _assert_no_secrets(adj_text, label="adjudication")
    verdict = str(adj.get("verdict") or "").strip().upper()
    if verdict not in ("PASS", "FAIL"):
        raise RoArchError("SCHEMA_INVALID", f"invalid_verdict:{verdict!r}")
    conf = adj.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)):
        raise RoArchError("SCHEMA_INVALID", f"invalid_confidence:{conf!r}")
    try:
        conf_f = float(conf)
    except OverflowError as exc:
        raise RoArchError("SCHEMA_INVALID", f"invalid_confidence:{conf!r}") from exc
    if not math.isfinite(conf_f) or not (0.0 <= conf_f <= 1.0):
        raise RoArchError("SCHEMA_INVALID", f"invalid_confidence:{conf!r}")
    hyp = adj.get("hypothesis")
    if not isinstance(hyp, str) or not hyp.strip():
        raise RoArchError("SCHEMA_INVALID", "empty_hypothesis")
    ev_refs = adj.get("evidence_refs")
    if not isinstance(ev_refs, list) or not ev_refs or not all(isinstance(x, str) and x.strip() for x in ev_refs):
        raise RoArchError("SCHEMA_INVALID", "evidence_refs_invalid")
    for cnt_key in ("open_p0", "open_p1", "open_p2"):
        val = adj.get(cnt_key)
        if not _is_strict_int(val) or val < 0:
            raise RoArchError("SCHEMA_INVALID", f"invalid_{cnt_key}:{val!r}")
    raw_findings = adj.get("findings", [])
    if not isinstance(raw_findings, list):
        raise RoArchError("SCHEMA_INVALID", "findings_not_list")
    findings = [_validate_finding(f, i) for i, f in enumerate(raw_findings)]
    counts = {"P0": 0, "P1": 0, "P2": 0}
    for f in findings:
        if f["severity"] in counts:
            counts[f["severity"]] += 1
    if adj["open_p0"] != counts["P0"] or adj["open_p1"] != counts["P1"] or adj["open_p2"] != counts["P2"]:
        raise RoArchError(
            "SCHEMA_INVALID",
            f"counts_mismatch:declared=({adj['open_p0']},{adj['open_p1']},{adj['open_p2']})!=findings=({counts['P0']},{counts['P1']},{counts['P2']})",
        )
    has_p0_p2 = (counts["P0"] + counts["P1"] + counts["P2"]) > 0
    if verdict == "PASS" and has_p0_p2:
        raise RoArchError("SCHEMA_INVALID", "pass_with_open_p0_p2")
    if verdict == "FAIL" and not has_p0_p2:
        raise RoArchError("SCHEMA_INVALID", "fail_without_open_p0_p2")
    return {
        **adj,
        "verdict": verdict,
        "confidence": float(conf),
        "findings": findings,
    }


def _extract_gt_exempt_sections(gt_text: str) -> str:
    """Return text strictly belonging to OUT_OF_SCOPE / OPEN_OWNER_DECISIONS sections."""
    lines = gt_text.splitlines()
    captured: list[str] = []
    in_exempt = False
    exempt_level = 0
    fence_char = ""
    fence_len = 0
    fence_buf: list[str] = []
    for ln in lines:
        s = ln.strip()
        m_fence = re.match(r"^(`{3,}|~{3,})", s)
        if m_fence:
            marker = m_fence.group(1)
            if not fence_char:
                rest = s[len(marker):]
                if re.search(re.escape(marker[0]) + r"{" + str(len(marker)) + r",}\s*$", rest):
                    continue
                fence_char, fence_len = marker[0], len(marker)
                if in_exempt:
                    fence_buf = []
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and re.fullmatch(re.escape(fence_char) + r"{3,}\s*", s):
                if in_exempt:
                    if any(re.match(r"^\[(?:INV|REQ|C)-", fl.strip()) for fl in fence_buf):
                        in_exempt = False
                    else:
                        captured.extend(fence_buf)
                    fence_buf = []
                fence_char, fence_len = "", 0
                continue
        if fence_char:
            if in_exempt:
                fence_buf.append(ln)
            continue
        if _GT_SECTION_HDR_RE.match(s):
            in_exempt = True
            m_lvl = re.match(r"^(#+)\s+", s)
            exempt_level = len(m_lvl.group(1)) if m_lvl else 0
            continue
        if in_exempt:
            m_hdr = re.match(r"^(#+)\s+", s)
            if m_hdr and (exempt_level == 0 or len(m_hdr.group(1)) <= exempt_level):
                in_exempt = False
                continue
            if re.match(r"^\[(?:INV|REQ|C)-", s):
                in_exempt = False
                continue
            captured.append(ln)
    # Fail closed on unclosed fence inside an exempt section: discard unclosed buffer.
    return "\n".join(captured)


def _check_non_laundering(
    adj: dict[str, Any],
    state: dict[str, Any],
    run_dir: Path,
    gt_text: str,
    *,
    adjudication_path: Path | None = None,
    excluded_paths: tuple[Path, ...] = (),
) -> None:
    """Enforce [INV-07]: downgraded_p3_oos/rejected_fp need pre-existing GT anchor or local RO proof."""
    exempt_text = _extract_gt_exempt_sections(gt_text)
    excluded_proof_names = {
        "ro_state.json", "wave_log.jsonl", "ro_certificate.json", "ro_state.lock",
        "spine.md", "tasks.json", "expanded_tasks.json", "manifest.json",
        "adjudication.json", "gt.md", "ground_truth.md",
    }
    excluded_proof_dir_parts = frozenset({"replies", "adjudications", "scratch"})
    excluded_proof_name_re = re.compile(
        r"(?:adjudicat|reply|rt_out|wave_log|ro_state|spec_delta_|owner_go|override|\.diff$|\.lock$)",
        re.IGNORECASE,
    )
    excluded_proof_paths: set[str] = set()
    excluded_proof_shas: set[str] = set()
    if adjudication_path is not None:
        excluded_proof_paths.add(os.path.normcase(str(adjudication_path.resolve())))
        try:
            if adjudication_path.is_file():
                excluded_proof_shas.add(sha256_bytes(adjudication_path.read_bytes()).lower())
        except OSError:
            pass
    for fp in excluded_paths:
        excluded_proof_paths.add(os.path.normcase(str(fp.resolve())))
        try:
            if fp.is_file():
                excluded_proof_shas.add(sha256_bytes(fp.read_bytes()).lower())
        except OSError:
            pass
    for sha_key in ("spec_sha256", "appendix_sha256", "last_spec_diff_sha256", "last_log_entry_sha256"):
        sv = str(state.get(sha_key) or "").strip().lower()
        if _is_hex64(sv):
            excluded_proof_shas.add(sv)
    for sk in ("spec_path", "appendix_path", "prev_spec_path", "prev_appendix_path", "last_delta_path"):
        raw_sp = str(state.get(sk) or "").strip()
        if raw_sp:
            try:
                sp_p = _jail_path_in_run_dir(raw_sp, run_dir, label=sk, must_exist=False)
                excluded_proof_paths.add(os.path.normcase(str(sp_p.resolve())))
            except RoArchError:
                pass
    inf_state = state.get("in_flight_wave")
    if isinstance(inf_state, dict):
        ts_val = str(inf_state.get("tasks_sha256") or "").strip().lower()
        if _is_hex64(ts_val):
            excluded_proof_shas.add(ts_val)
        raw_tp = str(inf_state.get("tasks_path") or "").strip()
        if raw_tp:
            try:
                tp_p = _jail_path_in_run_dir(raw_tp, run_dir, label="tasks_path", must_exist=False)
                excluded_proof_paths.add(os.path.normcase(str(tp_p.resolve())))
            except RoArchError:
                pass
    run_real = Path(os.path.realpath(str(run_dir)))
    for bucket_name in ("downgraded_p3_oos", "rejected_fp"):
        items = adj.get(bucket_name) or []
        if not isinstance(items, list):
            raise RoArchError("SCHEMA_INVALID", f"{bucket_name}_not_list")
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                raise RoArchError("LAUNDERING_REJECTED", f"{bucket_name}[{idx}]_not_dict")
            anchor = str(item.get("gt_anchor") or "").strip()
            ro_proof = item.get("ro_proof")
            go_sig = str(item.get("owner_go_sig_sha256") or "").strip().lower()
            anchor_norm = _normalize_ws(anchor)
            exempt_lines = [
                _normalize_ws(re.sub(r"^\s*(?:[-*+]|\d+[.)])\s+", "", ln))
                for ln in exempt_text.splitlines()
                if ln.strip()
            ]
            has_gt_anchor = len(anchor_norm) >= 16 and any(
                anchor_norm == el or anchor_norm in el
                for el in exempt_lines
            )
            has_go_proof = bool(go_sig) and _is_hex64(go_sig) and any(
                str(h.get("owner_go_sig_sha256") or "").lower() == go_sig
                and item.get("finding_id") in (h.get("allowed_finding_ids") or [])
                for h in (state.get("gt_diff_history") or [])
            )
            has_ro_proof = False
            if (
                isinstance(ro_proof, dict)
                and bool(_RO_FILE_LINE_REF_RE.match(str(ro_proof.get("file_line") or "")))
                and _is_hex64(ro_proof.get("sha256"))
            ):
                raw_ref, raw_line = str(ro_proof["file_line"]).rsplit(":", 1)
                raw_ref = raw_ref.strip()
                try:
                    line_no = int(raw_line)
                    proof_p = _jail_path_in_run_dir(raw_ref, run_dir, label="ro_proof", must_exist=True)
                    proof_norm = os.path.normcase(str(proof_p.resolve()))
                    try:
                        rel_parts = {pt.lower() for pt in proof_p.relative_to(run_real).parts[:-1]}
                    except ValueError:
                        rel_parts = set(excluded_proof_dir_parts)
                    if (
                        proof_p.name.lower() in excluded_proof_names
                        or proof_p.resolve().name.lower() in excluded_proof_names
                        or proof_norm in excluded_proof_paths
                        or bool(rel_parts & excluded_proof_dir_parts)
                        or bool(excluded_proof_name_re.search(proof_p.name))
                        or proof_p.stat().st_size > 16 * 1024 * 1024
                    ):
                        has_ro_proof = False
                    else:
                        proof_bytes = proof_p.read_bytes()
                        actual_sha = sha256_bytes(proof_bytes).lower()
                        if actual_sha in excluded_proof_shas:
                            has_ro_proof = False
                        else:
                            lines = proof_bytes.splitlines()
                            line_count = len(lines)
                            quote_ok = True
                            if "quote" in ro_proof:
                                raw_q = ro_proof.get("quote")
                                if not isinstance(raw_q, str) or len(_normalize_ws(raw_q)) < 4:
                                    quote_ok = False
                                elif 1 <= line_no <= line_count:
                                    try:
                                        line_txt = _normalize_ws(lines[line_no - 1].decode("utf-8"))
                                    except UnicodeDecodeError:
                                        line_txt = ""
                                    quote_ok = _normalize_ws(raw_q) in line_txt
                            has_ro_proof = (
                                1 <= line_no <= line_count
                                and quote_ok
                                and hmac.compare_digest(actual_sha, str(ro_proof["sha256"]).lower())
                            )
                except (RoArchError, ValueError):
                    has_ro_proof = False
            if not (has_gt_anchor or has_go_proof or has_ro_proof):
                raise RoArchError("LAUNDERING_REJECTED", f"{bucket_name}[{idx}]:missing_anchor_or_proof")


def _apply_finding_resolutions(
    open_ids: set[str],
    adj: dict[str, Any],
    state: dict[str, Any],
    run_dir: Path,
) -> tuple[set[str], list[str]]:
    """Enforce [INV-07] clearing of open_accepted_finding_ids."""
    remaining = set(open_ids)
    delta_text = ""
    delta_path_raw = str(state.get("last_delta_path") or "").strip()
    if delta_path_raw:
        dp = _jail_path_in_run_dir(delta_path_raw, run_dir, label="last_delta_path", must_exist=True)
        delta_bytes = dp.read_bytes()
        exp_diff_sha = str(state.get("last_spec_diff_sha256") or "").strip().lower()
        if not _is_hex64(exp_diff_sha) or not hmac.compare_digest(sha256_bytes(delta_bytes).lower(), exp_diff_sha):
            raise RoArchError("DELTA_DIGEST_DRIFT", "last_delta_path sha256 mismatch")
        try:
            delta_text = delta_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RoArchError("INVALID_UTF8", "last_delta_path:not_utf8") from exc

    cleared: list[str] = []
    seen_anchors: set[str] = set()
    claimed_line_indices: set[int] = set()
    changed_lines = [
        _normalize_ws(ln[1:]) for ln in delta_text.splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    ]
    raw_resolved = adj.get("resolved_finding_ids")
    if raw_resolved is None:
        raw_resolved = []
    if not isinstance(raw_resolved, list):
        raise RoArchError("SCHEMA_INVALID", "resolved_finding_ids_not_list")
    for item in raw_resolved:
        if not isinstance(item, dict):
            raise RoArchError("INVALID_RESOLUTION", "resolved_entry_not_dict")
        fid = str(item.get("finding_id") or "").strip()
        fixed_sha = str(item.get("fixed_in_spec_sha256") or "").strip().lower()
        diff_anchor = _normalize_ws(str(item.get("diff_anchor") or ""))
        if not fid or fixed_sha != str(state["spec_sha256"]).lower() or len(diff_anchor) < 8:
            raise RoArchError("INVALID_RESOLUTION", f"bad_resolution_for:{fid}")
        if diff_anchor in seen_anchors:
            raise RoArchError("INVALID_RESOLUTION", f"reused_diff_anchor:{fid}")
        seen_anchors.add(diff_anchor)
        matched_idx = next(
            (i for i, ln in enumerate(changed_lines) if i not in claimed_line_indices and diff_anchor in ln),
            None,
        )
        if matched_idx is None:
            raise RoArchError("INVALID_RESOLUTION", f"diff_anchor_not_in_delta:{fid}")
        claimed_line_indices.add(matched_idx)
        if fid in remaining:
            remaining.discard(fid)
            cleared.append(fid)

    gt_hist = state.get("gt_diff_history") or []
    raw_dismissed = adj.get("owner_go_dismissed_ids")
    if raw_dismissed is None:
        raw_dismissed = []
    if not isinstance(raw_dismissed, list):
        raise RoArchError("SCHEMA_INVALID", "owner_go_dismissed_ids_not_list")
    for item in raw_dismissed:
        if not isinstance(item, dict):
            raise RoArchError("INVALID_RESOLUTION", "dismissed_entry_not_dict")
        fid = str(item.get("finding_id") or "").strip()
        sig_sha = str(item.get("owner_go_sig_sha256") or "").strip().lower()
        matched = (
            bool(sig_sha)
            and _is_hex64(sig_sha)
            and any(
                str(h.get("owner_go_sig_sha256") or "").lower() == sig_sha
                and fid in (h.get("allowed_finding_ids") or [])
                for h in gt_hist
            )
        )
        if not matched:
            raise RoArchError("INVALID_RESOLUTION", f"unverified_owner_go_dismiss:{fid}")
        if fid in remaining:
            remaining.discard(fid)
            cleared.append(fid)

    return remaining, cleared


# ---------------------------------------------------------------------------
# [INV-10] Lineage & Feedback Rollup
# ---------------------------------------------------------------------------

def _verify_lineage(
    *,
    run_dir: Path,
    in_flight: dict[str, Any],
    manifest_obj: dict[str, Any],
    expanded_path: Path,
) -> list[dict[str, Any]]:
    raw_tasks_path = str(in_flight.get("tasks_path") or "").strip()
    if not raw_tasks_path:
        raise RoArchError("TASKS_SHA_MISMATCH", f"wave={in_flight.get('wave')}")
    tasks_path = _jail_path_in_run_dir(raw_tasks_path, run_dir, label="tasks_path", must_exist=True)
    expected_sha = str(in_flight["tasks_sha256"]).lower()
    if not tasks_path.is_file():
        raise RoArchError("TASKS_SHA_MISMATCH", f"wave={in_flight.get('wave')}")
    try:
        raw_tasks_bytes = tasks_path.read_bytes()
    except OSError as exc:
        raise RoArchError("TASKS_SHA_MISMATCH", f"wave={in_flight.get('wave')}") from exc
    if sha256_bytes(raw_tasks_bytes).lower() != expected_sha:
        raise RoArchError("TASKS_SHA_MISMATCH", f"wave={in_flight.get('wave')}")
    try:
        tasks_doc = _strict_json_loads(raw_tasks_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise RoArchError("LINEAGE_INVALID", f"tasks_json_invalid:{type(exc).__name__}") from exc
    if not isinstance(tasks_doc, dict) or not isinstance(tasks_doc.get("tasks"), list):
        raise RoArchError("LINEAGE_INVALID", "tasks_doc_invalid_shape")
    parent_pairs: set[tuple[str, str]] = set()
    for t in tasks_doc["tasks"]:
        if not isinstance(t, dict):
            raise RoArchError("LINEAGE_INVALID", "parent_task_not_dict")
        tid_p = str(t.get("id") or "").strip()
        dn_p = str(t.get("dispatch_nonce") or "").strip()
        if not tid_p or not dn_p:
            raise RoArchError("LINEAGE_INVALID", "empty_parent_task_id_or_nonce")
        parent_pairs.add((tid_p, dn_p))
    try:
        exp_raw = _strict_json_loads(expanded_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise RoArchError("LINEAGE_INVALID", f"expanded_tasks_invalid_json:{type(exc).__name__}") from exc
    if isinstance(exp_raw, list):
        exp_list = exp_raw
    elif isinstance(exp_raw, dict):
        exp_list = exp_raw.get("tasks") or exp_raw.get("entries") or []
    else:
        raise RoArchError("LINEAGE_INVALID", "expanded_tasks_not_list_or_dict")
    if not isinstance(exp_list, list) or not exp_list:
        raise RoArchError("LINEAGE_INVALID", "expanded_tasks_empty")
    exp_ids: list[str] = []
    seen_parent_pairs: set[tuple[str, str]] = set()
    for row in exp_list:
        if not isinstance(row, dict):
            raise RoArchError("LINEAGE_INVALID", "expanded_entry_not_dict")
        tid = str(row.get("task_id") or "").strip()
        pid = str(row.get("parent_task_id") or "").strip()
        pn = str(row.get("dispatch_nonce") or row.get("parent_dispatch_nonce") or "").strip()
        if not tid or not pid or not pn:
            raise RoArchError("LINEAGE_INVALID", "missing_task_id_or_parent_nonce")
        exp_ids.append(tid)
        seen_parent_pairs.add((pid, pn))
    if len(set(exp_ids)) != len(exp_ids):
        raise RoArchError("LINEAGE_INVALID", "duplicate_expanded_task_id")
    missing_parents = parent_pairs - seen_parent_pairs
    if missing_parents:
        raise RoArchError("LINEAGE_INVALID", f"missing_parent_nonce:{sorted(missing_parents)[0]}")
    extra_parents = seen_parent_pairs - parent_pairs
    if extra_parents:
        raise RoArchError("LINEAGE_INVALID", f"unexpected_parent_nonce:{sorted(extra_parents)[0]}")

    workers = manifest_obj.get("workers") or []
    if not isinstance(workers, list) or not all(isinstance(w, dict) for w in workers):
        raise RoArchError("LINEAGE_INVALID", "manifest_workers_invalid_entry")
    man_ids = [str(w.get("task_id") or w.get("id") or "").strip() for w in workers]
    if not man_ids or any(not mid for mid in man_ids):
        raise RoArchError("LINEAGE_INVALID", "manifest_workers_empty_or_missing_task_id")
    if len(set(man_ids)) != len(man_ids):
        raise RoArchError("LINEAGE_INVALID", "duplicate_manifest_task_id")
    if set(man_ids) != set(exp_ids):
        raise RoArchError("LINEAGE_INVALID", "manifest_expanded_task_id_parity_mismatch")
    return exp_list


def _post_pantheon_feedback_fail_open(
    *,
    state: dict[str, Any],
    wave: int,
    attempt: int,
    expanded_entries: list[dict[str, Any]],
    manifest_obj: dict[str, Any],
    adj: dict[str, Any],
    feedback_url: str = DEFAULT_FEEDBACK_URL,
) -> dict[str, Any]:
    """Fail-open POST to :18923/api/pantheon/feedback ([C-07]). Token never logged."""
    tok = (os.environ.get("ARBITER_TOKEN") or os.environ.get("ARBITER_API_TOKEN") or "").strip()
    if not tok:
        return {"sent": 0, "skipped": "no_arbiter_token"}
    accepted_count = sum(1 for f in (adj.get("findings") or []) if isinstance(f, dict) and f.get("severity") in ("P0", "P1", "P2"))
    raw_conf = adj.get("confidence", 0.5)
    try:
        conf = float(raw_conf) if not isinstance(raw_conf, bool) else 0.5
    except (TypeError, ValueError):
        conf = 0.5
    if not math.isfinite(conf):
        conf = 0.5
    conf = min(1.0, max(0.0, conf))
    workers_by_id = {
        str(w.get("task_id") or w.get("id") or ""): w
        for w in (manifest_obj.get("workers") or [])
        if isinstance(w, dict)
    }
    sent = 0
    errors = 0
    seen_dispatch: set[str] = set()
    for ent in expanded_entries:
        card_id = str(ent.get("card_id") or "").strip()
        if not card_id or "::" not in card_id or card_id.upper().startswith("OMNI::"):
            continue
        tid = str(ent.get("task_id") or "")
        dispatch_id = hashlib.sha256(
            f"{state['run_id']}|{wave}|{attempt}|{tid}|{card_id}".encode("utf-8")
        ).hexdigest()[:40]
        if dispatch_id in seen_dispatch:
            continue
        seen_dispatch.add(dispatch_id)
        w = workers_by_id.get(tid) or {}
        raw_v = str(w.get("pantheon_verdict") or "").strip().upper()
        if raw_v in ("FINDING", "NO_FINDING", "NOT_MY_LAYER", "CRANE_CALL", "ERROR"):
            verdict = raw_v
        elif len(expanded_entries) == 1:
            verdict = "FINDING" if accepted_count >= 1 else "NO_FINDING"
        else:
            # Never fabricate NO_FINDING on multi-worker waves when per-worker verdict is absent.
            continue
        payload = {
            "run_tag": f"ro-arch:{state['run_id']}:w{wave}a{attempt}",
            "card_id": card_id,
            "verdict": verdict,
            "confidence": conf,
            "dispatch_id": dispatch_id,
            "evidence_tier": "verified_verdict",
        }
        req = urllib.request.Request(
            feedback_url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Arbiter-Token": tok},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if 200 <= resp.status < 300:
                    sent += 1
                else:
                    errors += 1
        except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, ValueError):
            errors += 1
    return {"sent": sent, "errors": errors}


# ---------------------------------------------------------------------------
# [INV-11] Epoch-Scoped STRATEGY_SHIFT
# ---------------------------------------------------------------------------

def _reset_st(state: dict[str, Any], *, next_lens: str = "A") -> None:
    state["clean_streak"] = 0
    state["streak_triple_digest"] = ""
    state["classes_covered"] = []
    state["next_lens_class"] = next_lens
    state["streak_card_pruned"] = False
    state["streak_pruned_waves"] = []
    state["streak_wave_quality"] = []


def _reset_et(state: dict[str, Any]) -> None:
    state["best_non_clean_tuple"] = None
    state["non_improving_waves"] = 0
    state["streak_resets_window"] = []
    state["finding_fp_versions"] = {}


def _maybe_advance_strategy(state: dict[str, Any], *, wave: int, finding_fps: list[str], diff_sha: str, improved: bool = False) -> str | None:
    """Evaluate [INV-11] plateau/oscillation triggers and advance RO STRATEGY_SHIFT ladder."""
    resets = sorted({int(w) for w in (state.get("streak_resets_window") or []) if int(w) >= wave - 3})
    state["streak_resets_window"] = resets

    fp_vers: dict[str, list[str]] = dict(state.get("finding_fp_versions") or {})
    cur_spec = str(state["spec_sha256"])
    repeat_fp = False
    for fp in finding_fps:
        vers = list(fp_vers.get(fp) or [])
        if cur_spec not in vers:
            vers.append(cur_spec)
        fp_vers[fp] = vers
        if len(vers) >= 2:
            repeat_fp = True
    state["finding_fp_versions"] = fp_vers

    triggered = (
        int(state["non_improving_waves"]) >= 2
        or (not improved and len(resets) >= 2)
        or repeat_fp
    )
    if not triggered:
        return None

    cur_shifts = int(state["total_strategy_shifts"])
    if cur_shifts >= MAX_TOTAL_STRATEGY_SHIFTS:
        _reset_et(state)
        state["status"] = "NEEDS_HALT"
        state["halt_reason"] = "strategy_shifts_exhausted"
        return str(state["halt_reason"])

    tabu_list = list(state.get("tabu_keys") or [])
    for fp in finding_fps or ["plateau"]:
        tk = make_tabu_key(fp, diff_sha, str(state["gt_sha256"]))
        if tk not in tabu_list:
            tabu_list.append(tk)
    state["tabu_keys"] = tabu_list

    total_shifts = cur_shifts + 1
    next_rung = int(state["strategy_rung"]) + 1
    state["total_strategy_shifts"] = total_shifts
    state["strategy_rung"] = next_rung
    _reset_et(state)

    if next_rung >= len(RO_STRATEGY_LADDER) - 1:
        state["status"] = "NEEDS_HALT"
        state["halt_reason"] = RO_STRATEGY_LADDER[-1]
        return str(state["halt_reason"])
    return RO_STRATEGY_LADDER[next_rung]


# ---------------------------------------------------------------------------
# [C-01..C-06] Commands
# ---------------------------------------------------------------------------

def cmd_ro_init(args: argparse.Namespace) -> int:
    profile = _normalize_profile(args.profile)
    runs_root, run_dir = _resolve_run_dir(args.run_id, runs_root=getattr(args, "runs_root", None), must_exist=False)
    created_dir = not run_dir.exists()
    run_dir.mkdir(parents=True, exist_ok=True)
    try:
        with _acquire_run_lock(run_dir):
            if (run_dir / "ro_state.json").exists() or (run_dir / "wave_log.jsonl").exists():
                raise RoArchError("RUN_ALREADY_INITIALIZED", args.run_id)
            gt_path = _jail_path_in_run_dir(args.gt, run_dir, label="gt", must_exist=True)
            spec_path = _jail_path_in_run_dir(args.spec, run_dir, label="spec", must_exist=True)
            app_path = _jail_path_in_run_dir(args.appendix, run_dir, label="appendix", must_exist=True) if args.appendix else None

            gt_bytes = gt_path.read_bytes()
            try:
                gt_text = gt_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RoArchError("INVALID_UTF8", "gt:not_utf8") from exc
            _assert_no_secrets(gt_text, label="gt")
            spec_bytes, app_bytes = _check_spec_budgets(spec_path, app_path, gt_text)

            gt_sha = sha256_bytes(gt_bytes)
            spec_sha = sha256_bytes(spec_bytes)
            app_sha = sha256_bytes(app_bytes) if app_path is not None else ""
            init_state: dict[str, Any] = {
                "schema_version": STATE_SCHEMA_VERSION,
                "protocol_schema_version": PROTOCOL_SCHEMA_VERSION,
                "run_id": args.run_id,
                "profile": profile,
                "non_promotable": False,
                "halt_reason": "",
                "streak_card_pruned": False,
                "streak_pruned_waves": [],
                "next_wave": 1,
                "attempt_by_wave": {},
                "retry_used_by_wave": {},
                "wave": 0,
                "attempt": 0,
                "state_epoch": 0,
                "in_flight_wave": None,
                "consecutive_holds": 0,
                "last_log_seq": 0,
                "last_log_entry_sha256": "",
                "gt_path": str(gt_path),
                "gt_sha256": gt_sha,
                "spec_path": str(spec_path),
                "spec_sha256": spec_sha,
                "appendix_path": str(app_path) if app_path is not None else "",
                "appendix_sha256": app_sha,
                "prev_spec_path": "",
                "prev_appendix_path": "",
                "last_delta_path": "",
                "last_spec_diff_sha256": "",
                "gt_diff_history": [],
                "clean_streak": 0,
                "streak_triple_digest": "",
                "classes_covered": [],
                "last_clean_lens_class": "",
                "next_lens_class": "PANTHEON",
                "best_non_clean_tuple": None,
                "non_improving_waves": 0,
                "last_counts": None,
                "streak_resets_window": [],
                "finding_fp_versions": {},
                "open_accepted_finding_ids": [],
                "tabu_keys": [],
                "strategy_rung": -1,
                "total_strategy_shifts": 0,
                "status": "INIT",
            }
            committed = _commit_wal_and_state(run_dir, init_state, event="INIT", wave=0, attempt=0, status="INIT")
    except Exception:
        if created_dir and not (run_dir / "ro_state.json").exists() and not (run_dir / "wave_log.jsonl").exists():
            try:
                run_dir.rmdir()
            except OSError:
                pass
        raise
    _emit_json({"ok": True, "command": "ro-init", "run_dir": str(run_dir), "state": committed})
    return EXIT_OK


def _abort_in_flight(run_dir: Path, state: dict[str, Any], target_wave: int, *, reason: str = "aborted_in_flight") -> dict[str, Any]:
    _assert_no_secrets(reason, label="abort_reason")
    inf = state.get("in_flight_wave")
    if (
        not _is_strict_int(target_wave)
        or not isinstance(inf, dict)
        or not _is_strict_int(inf.get("wave"))
        or not _is_strict_int(inf.get("attempt"))
        or inf["wave"] != target_wave
    ):
        raise RoArchError("IN_FLIGHT_MISMATCH", f"requested={target_wave},actual={inf}")
    state = dict(state)
    state["in_flight_wave"] = None
    state["consecutive_holds"] = int(state["consecutive_holds"]) + 1
    if state["consecutive_holds"] >= MAX_CONSECUTIVE_HOLDS:
        state["status"] = "NEEDS_HALT"
        state["halt_reason"] = "consecutive_holds_exhausted"
    else:
        state["status"] = "INCOMPLETE_HOLD"
    return _commit_wal_and_state(
        run_dir,
        state,
        event="ABORTED",
        wave=int(inf["wave"]),
        attempt=int(inf["attempt"]),
        status=str(state["status"]),
        extra={"abort_reason": reason},
    )


def _compute_unified_delta(old_path: str, new_path: Path, run_dir: Path, label: str) -> tuple[str, str]:
    old_text = ""
    if old_path:
        old_p = _jail_path_in_run_dir(old_path, run_dir, label=label, must_exist=True)
        try:
            old_text = old_p.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RoArchError("INVALID_UTF8", f"{label}:old_file_not_utf8") from exc
    try:
        new_text = new_path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RoArchError("INVALID_UTF8", f"{label}:new_file_not_utf8") from exc
    diff_lines = list(difflib.unified_diff(
        old_text.splitlines(),
        new_text.splitlines(),
        fromfile=Path(old_path).name if old_path else "none",
        tofile=new_path.name,
        lineterm="",
    ))
    delta_text = "\n".join(diff_lines) + ("\n" if diff_lines else "")
    _assert_no_secrets(delta_text, label=label)
    delta_sha = sha256_bytes(delta_text.encode("utf-8"))
    delta_file = run_dir / f"{label}_{delta_sha[:12]}.diff"
    _atomic_write_bytes(delta_file, delta_text.encode("utf-8"))
    return str(delta_file), delta_sha


def cmd_ro_pack(args: argparse.Namespace) -> int:
    _runs_root, run_dir = _resolve_run_dir(args.run_id, runs_root=getattr(args, "runs_root", None))
    if args.abort_in_flight is not None:
        if isinstance(args.abort_in_flight, bool):
            raise RoArchError("INVALID_WAVE", f"abort_in_flight={args.abort_in_flight!r}")
        try:
            abort_wave = int(args.abort_in_flight)
        except (TypeError, ValueError) as exc:
            raise RoArchError("INVALID_WAVE", f"abort_in_flight={args.abort_in_flight!r}") from exc
        with _acquire_run_lock(run_dir):
            state = _reconcile_run_state(run_dir)
            updated = _abort_in_flight(run_dir, state, abort_wave)
        _emit_json({"ok": True, "command": "ro-pack", "action": "ABORTED", "state": updated})
        return EXIT_HALT if updated["status"] == "NEEDS_HALT" else EXIT_OK

    if args.lens_class is None or args.wave is None or isinstance(args.wave, bool):
        raise RoArchError("MISSING_REQUIRED_ARGS", "--wave and --lens-class are required unless --abort-in-flight")
    lens_class = str(args.lens_class).strip().upper()
    if lens_class not in LENS_CLASSES:
        raise RoArchError("INVALID_LENS_CLASS", f"expected {LENS_CLASSES}, got {lens_class!r}")
    try:
        wave = int(args.wave)
    except (TypeError, ValueError) as exc:
        raise RoArchError("INVALID_WAVE", f"wave={args.wave!r}") from exc

    with _acquire_run_lock(run_dir):
        state = _reconcile_run_state(run_dir)

        if state["in_flight_wave"] is not None:
            raise RoArchError("IN_FLIGHT_ACTIVE", f"wave={state['in_flight_wave'].get('wave')} blocks ro-pack")
        if state["status"] == "NEEDS_HALT":
            raise RoArchError("RUN_NEEDS_HALT", str(state["halt_reason"]), exit_code=EXIT_HALT)
        if wave != int(state["next_wave"]):
            raise RoArchError("WAVE_OUT_OF_ORDER", f"expected next_wave={state['next_wave']}, got {wave}")

        # Handle idle --refresh-gt (Ed25519 Owner GO required).
        gt_bytes: bytes | None = None
        gt_text: str | None = None
        if getattr(args, "refresh_gt", False):
            if not args.owner_go_artifact:
                raise RoArchError("OWNER_GO_REQUIRED", "--refresh-gt requires --owner-go-artifact")
            go_path = _jail_path_in_run_dir(args.owner_go_artifact, run_dir, label="owner_go_artifact")
            op2_map = Path(args.op2_pubkey_map) if getattr(args, "op2_pubkey_map", None) else None
            art_obj, sig_sha, non_prom = _verify_owner_go_artifact(
                artifact_path=go_path,
                domain=DOMAIN_GT_REFRESH,
                op2_pubkey_map=op2_map,
                op2_pubkey_map_sha256=getattr(args, "op2_pubkey_map_sha256", None),
                allow_test_trust_root=bool(getattr(args, "allow_test_trust_root", False)),
            )
            gt_path = _jail_path_in_run_dir(state["gt_path"], run_dir, label="gt")
            new_gt_bytes = gt_path.read_bytes()
            new_gt_sha = sha256_bytes(new_gt_bytes)
            old_gt_sha_low = str(state["gt_sha256"]).lower()
            if new_gt_sha.lower() == old_gt_sha_low:
                raise RoArchError("NO_OP_GT_REFRESH", "ground_truth bytes unchanged")
            gt_diff_sha = sha256_bytes(f"{old_gt_sha_low}|{new_gt_sha}".encode("utf-8"))
            if str(art_obj.get("run_id") or "") != state["run_id"]:
                raise RoArchError("OWNER_GO_BINDING_MISMATCH", "run_id")
            if str(art_obj.get("gt_diff_sha256") or "").lower() != gt_diff_sha.lower():
                raise RoArchError("OWNER_GO_BINDING_MISMATCH", "gt_diff_sha256")
            allowed_fids = art_obj.get("allowed_finding_ids")
            if not isinstance(allowed_fids, list) or not allowed_fids or not all(isinstance(x, str) and x.strip() for x in allowed_fids):
                raise RoArchError("OWNER_GO_BINDING_MISMATCH", "allowed_finding_ids")
            try:
                new_gt_text = new_gt_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RoArchError("INVALID_UTF8", "gt:not_utf8") from exc
            _assert_no_secrets(new_gt_text, label="gt")
            hist = list(state.get("gt_diff_history") or [])
            hist.append({
                "gt_diff_sha256": gt_diff_sha,
                "owner_go_sig_sha256": sig_sha,
                "allowed_finding_ids": list(allowed_fids),
                "timestamp_utc": utc_now_iso(),
            })
            state["gt_diff_history"] = hist
            state["gt_sha256"] = new_gt_sha
            if non_prom:
                state["non_promotable"] = True
            _reset_st(state, next_lens="A")
            _reset_et(state)
            gt_bytes = new_gt_bytes
            gt_text = new_gt_text

        # Verify live GT digest matches pinned.
        if gt_bytes is None or gt_text is None:
            gt_path = _jail_path_in_run_dir(state["gt_path"], run_dir, label="gt")
            gt_bytes = gt_path.read_bytes()
            try:
                gt_text = gt_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RoArchError("INVALID_UTF8", "gt:not_utf8") from exc
        if sha256_bytes(gt_bytes) != str(state["gt_sha256"]).lower():
            raise RoArchError("GT_DIGEST_DRIFT", "use --refresh-gt with Ed25519 Owner GO")

        # Handle idle --new-spec-version / --new-appendix-version.
        spec_changed = False
        app_changed = False
        spec_path = _jail_path_in_run_dir(state["spec_path"], run_dir, label="spec")
        app_path = _jail_path_in_run_dir(state["appendix_path"], run_dir, label="appendix") if state["appendix_path"] else None

        pending_delta: tuple[str, Path] | None = None
        if getattr(args, "new_spec_version", None):
            new_spec_p = _jail_path_in_run_dir(args.new_spec_version, run_dir, label="new_spec_version")
            pending_delta = (state["spec_path"], new_spec_p)
            spec_path = new_spec_p
            spec_changed = True

        pending_app: tuple[str, Path] | None = None
        if getattr(args, "new_appendix_version", None):
            new_app_p = _jail_path_in_run_dir(args.new_appendix_version, run_dir, label="new_appendix_version")
            pending_app = (state["appendix_path"], new_app_p)
            app_path = new_app_p
            app_changed = True

        spec_bytes, app_bytes = _check_spec_budgets(spec_path, app_path, gt_text)
        live_spec_sha = sha256_bytes(spec_bytes)
        live_app_sha = sha256_bytes(app_bytes) if app_path is not None else ""

        if not spec_changed and live_spec_sha != str(state["spec_sha256"]).lower():
            raise RoArchError("SPEC_DIGEST_DRIFT", "use --new-spec-version")
        if not app_changed and live_app_sha != str(state["appendix_sha256"]).lower():
            raise RoArchError("APPENDIX_DIGEST_DRIFT", "use --new-appendix-version")
        spec_actually_changed = spec_changed and live_spec_sha != str(state["spec_sha256"]).lower()
        app_actually_changed = (
            app_changed
            and live_app_sha != str(state["appendix_sha256"]).lower()
            and not (not state["appendix_sha256"] and not app_bytes.strip())
        )
        if (spec_changed or app_changed) and not (spec_actually_changed or app_actually_changed):
            raise RoArchError("NO_OP_PATCH_REJECTED", "spec and appendix bytes unchanged")

        if spec_actually_changed or app_actually_changed:
            if spec_actually_changed:
                state["spec_sha256"] = live_spec_sha
            if app_actually_changed:
                state["appendix_sha256"] = live_app_sha
            _reset_st(state, next_lens="A")
            if state["status"] == "NEEDS_PATCH":
                state["status"] = "ACTIVE"

        # Strict [INV-06] cycle enforcement (before writing any delta file!).
        if lens_class != state["next_lens_class"]:
            raise RoArchError(
                "LENS_CYCLE_VIOLATION",
                f"expected lens_class={state['next_lens_class']}, got {lens_class}",
            )
        if int(state["clean_streak"]) > 0 and lens_class in (state.get("classes_covered") or []):
            raise RoArchError("LENS_ALREADY_COVERED", f"{lens_class} already in {state['classes_covered']}")

        attempt_map = dict(state.get("attempt_by_wave") or {})
        attempt = int(attempt_map.get(str(wave), 0)) + 1
        if attempt > MAX_WAVE_ATTEMPTS:
            raise RoArchError("MAX_WAVE_ATTEMPTS_EXCEEDED", f"wave={wave},attempt={attempt}")
        attempt_map[str(wave)] = attempt
        state["attempt_by_wave"] = attempt_map

        # Build prompt & enforce base budget ([INV-08]) before writing any delta file.
        try:
            spec_text = spec_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RoArchError("INVALID_UTF8", "spec:not_utf8") from exc
        prompt_text = (
            f"READ_ONLY_ARCH blind audit wave={wave} attempt={attempt} lens={lens_class} profile={state['profile']}.\n"
            f"GT_SHA256={state['gt_sha256']} SPEC_SHA256={state['spec_sha256']} APPENDIX_SHA256={state['appendix_sha256']}\n"
            f"Return STRICT JSON with keys: {', '.join(EXPECT_JSON_KEYS_8)}.\n"
            f"--- SPEC ({spec_path.name}) ---\n"
            + spec_text
        )
        _assert_no_secrets(prompt_text, label="task_prompt")
        prompt_bytes = len(prompt_text.encode("utf-8"))
        card_pruned = False
        if prompt_bytes > BASE_PROMPT_MAX_BYTES:
            if getattr(args, "shard_sections", False):
                # Shard cleanly across two parts so each prompt fits <= BASE_PROMPT_MAX_BYTES.
                pass
            elif getattr(args, "allow_card_prune", False):
                if prompt_bytes > SPEC_CORE_MAX_BYTES + 2048:
                    raise RoArchError(
                        "CARD_PRUNE_OVER_HARD_CAP",
                        f"base_prompt_bytes={prompt_bytes}>{SPEC_CORE_MAX_BYTES + 2048}",
                    )
                card_pruned = True
            else:
                raise RoArchError(
                    "NEEDS_SHARD_OR_OVERRIDE",
                    f"base_prompt_bytes={prompt_bytes}>{BASE_PROMPT_MAX_BYTES}",
                )

        if prompt_bytes > BASE_PROMPT_MAX_BYTES and getattr(args, "shard_sections", False):
            spec_str = spec_text
            sample_hdr = (
                f"READ_ONLY_ARCH audit w={wave} a={attempt} lens={lens_class} profile={state['profile']} shard=9999/9999.\n"
                f"GT={state['gt_sha256'][:12]} SPEC={state['spec_sha256'][:12]} APP={state['appendix_sha256'][:12]}\n"
                f"Strict JSON keys: {', '.join(EXPECT_JSON_KEYS_8)}.\n"
                "--- SPEC ---\n"
            )
            header_reserve = len(sample_hdr.encode("utf-8")) + 16
            if BASE_PROMPT_MAX_BYTES - header_reserve < 512:
                raise RoArchError(
                    "HEADER_OVER_PROMPT_BUDGET",
                    f"header_reserve={header_reserve},budget={BASE_PROMPT_MAX_BYTES}",
                )
            max_chunk_bytes = BASE_PROMPT_MAX_BYTES - header_reserve
            chunks: list[str] = []
            buf: list[str] = []
            buf_b = 0
            for ln in spec_str.splitlines(keepends=True):
                lb = len(ln.encode("utf-8"))
                if lb > max_chunk_bytes:
                    if buf:
                        chunks.append("".join(buf))
                        buf, buf_b = [], 0
                    c_buf: list[str] = []
                    c_b = 0
                    for ch in ln:
                        cb = len(ch.encode("utf-8"))
                        if c_buf and c_b + cb > max_chunk_bytes:
                            chunks.append("".join(c_buf))
                            c_buf, c_b = [ch], cb
                        else:
                            c_buf.append(ch)
                            c_b += cb
                    if c_buf:
                        chunks.append("".join(c_buf))
                elif buf and buf_b + lb > max_chunk_bytes:
                    chunks.append("".join(buf))
                    buf, buf_b = [ln], lb
                else:
                    buf.append(ln)
                    buf_b += lb
            if buf:
                chunks.append("".join(buf))
        else:
            chunks = [spec_text]

        tasks: list[dict[str, Any]] = []
        lens_slots = _select_orthogonal_lenses(spec_text, str(state["profile"]), count=MIN_WORKERS_PER_WAVE)
        expanded_chunks: list[tuple[str, tuple[str, str]]] = []
        if not card_pruned and len(chunks) < MIN_WORKERS_PER_WAVE:
            for slot_idx in range(MIN_WORKERS_PER_WAVE):
                ch = chunks[slot_idx % len(chunks)]
                expanded_chunks.append((ch, lens_slots[slot_idx % len(lens_slots)]))
        else:
            for slot_idx, ch in enumerate(chunks):
                expanded_chunks.append((ch, lens_slots[slot_idx % len(lens_slots)]))

        total_tasks = len(expanded_chunks)
        for idx, (chunk, (slot_key, slot_query)) in enumerate(expanded_chunks, 1):
            suffix = f"_S{idx}"
            prefix = f"RO_W{wave}_A{attempt}_{lens_class}"
            max_prefix = max(4, 28 - len(suffix))
            base_id = f"{prefix[:max_prefix]}{suffix}"
            t_prompt = (
                f"READ_ONLY_ARCH audit w={wave} a={attempt} lens={lens_class} focus={slot_key} profile={state['profile']} shard={idx}/{total_tasks}.\n"
                f"GT={state['gt_sha256'][:12]} SPEC={state['spec_sha256'][:12]} APP={state['appendix_sha256'][:12]}\n"
                f"Strict JSON keys: {', '.join(EXPECT_JSON_KEYS_8)}.\n"
                f"--- SPEC ---\n{chunk}"
            )
            t_prompt_bytes = len(t_prompt.encode("utf-8"))
            if not card_pruned and t_prompt_bytes > BASE_PROMPT_MAX_BYTES:
                raise RoArchError(
                    "NEEDS_SHARD_OR_OVERRIDE",
                    f"shard_{idx}_bytes={t_prompt_bytes}>{BASE_PROMPT_MAX_BYTES}",
                )
            if card_pruned and t_prompt_bytes > SPEC_CORE_MAX_BYTES + 2048:
                raise RoArchError(
                    "CARD_PRUNE_OVER_HARD_CAP",
                    f"shard_{idx}_bytes={t_prompt_bytes}>{SPEC_CORE_MAX_BYTES + 2048}",
                )
            tasks.append({
                "id": base_id,
                "role": "arbiter",
                "output_mode": "audit",
                "allow_mutations": False,
                "dispatch_nonce": secrets.token_hex(8),
                "expect_json_keys": list(EXPECT_JSON_KEYS_8),
                "route_query": slot_query,
                "prompt": t_prompt,
            })

        created_delta_path: Path | None = None
        if pending_delta is not None and spec_actually_changed:
            before_diffs = {p.name for p in run_dir.glob("spec_delta_*.diff")}
            delta_path, diff_sha = _compute_unified_delta(pending_delta[0], pending_delta[1], run_dir, "spec_delta")
            if Path(delta_path).name not in before_diffs:
                created_delta_path = Path(delta_path)
            state["prev_spec_path"] = pending_delta[0]
            state["spec_path"] = str(pending_delta[1])
            state["last_delta_path"] = delta_path
            state["last_spec_diff_sha256"] = diff_sha
        if pending_app is not None and app_actually_changed:
            state["prev_appendix_path"] = pending_app[0]
            state["appendix_path"] = str(pending_app[1])

        pack_obj = {
            "schema": "arbiter.task-pack.v2",
            "provenance": {
                "author_kind": "ai_draft",
                "source_chat_id": f"ro-arch:{state['run_id']}",
                "created_utc": utc_now_iso(),
                "owner_reviewed": False,
                "live_ui_inspected": False,
                "live_ui_urls": [],
                "verified_against_live_utc": None,
                "run_id": state["run_id"],
                "run_mode": "READ_ONLY_ARCH",
                "wave": wave,
                "attempt": attempt,
                "lens_class": lens_class,
                "gt_sha256": state["gt_sha256"],
                "spec_sha256": state["spec_sha256"],
                "appendix_sha256": state["appendix_sha256"],
            },
            "tasks": tasks,
        }
        tasks_path = run_dir / f"w{wave}_a{attempt}_tasks.json"
        tasks_existed = tasks_path.exists()
        prior_tasks_bytes = tasks_path.read_bytes() if tasks_existed else None
        raw_pack = _atomic_write_json(tasks_path, pack_obj, secret_label="tasks.json")
        tasks_sha = sha256_bytes(raw_pack)
        out_path = run_dir / f"w{wave}_a{attempt}_out.md"

        state["wave"] = wave
        state["attempt"] = attempt
        state["status"] = "PACKED"
        state["in_flight_wave"] = {
            "wave": wave,
            "attempt": attempt,
            "lens_class": lens_class,
            "tasks_path": str(tasks_path),
            "tasks_sha256": tasks_sha,
            "manifest_path": str(out_path.with_name(f"{out_path.stem}.manifest.json")),
            "card_pruned": card_pruned,
            "retry_phase": "NONE",
            "phase": "PACKED",
        }
        try:
            committed = _commit_wal_and_state(
                run_dir,
                state,
                event="PACKED",
                wave=wave,
                attempt=attempt,
                status="PACKED",
                extra={"lens_class": lens_class, "tasks_sha256": tasks_sha, "card_pruned": card_pruned},
            )
        except Exception:
            if not tasks_existed:
                try:
                    tasks_path.unlink()
                except OSError:
                    pass
            elif prior_tasks_bytes is not None:
                try:
                    _atomic_write_bytes(tasks_path, prior_tasks_bytes)
                except OSError:
                    pass
            if created_delta_path is not None:
                try:
                    created_delta_path.unlink()
                except OSError:
                    pass
            raise
    max_shard_prompt_bytes = max((len(str(t["prompt"]).encode("utf-8")) for t in tasks), default=prompt_bytes)
    _emit_json({
        "ok": True,
        "command": "ro-pack",
        "tasks_path": str(tasks_path),
        "tasks_sha256": tasks_sha,
        "out_path": str(out_path),
        "prompt_bytes": max_shard_prompt_bytes,
        "card_pruned": card_pruned,
        "warn": (["arbiter_prompt_warn_bytes_exceeded"] if max_shard_prompt_bytes > ARBITER_PROMPT_WARN_BYTES else []),
        "state": committed,
    })
    return EXIT_OK


def cmd_ro_phase(args: argparse.Namespace) -> int:
    _runs_root, run_dir = _resolve_run_dir(args.run_id, runs_root=getattr(args, "runs_root", None))
    if not _is_strict_int(args.wave) or not _is_strict_int(args.attempt):
        raise RoArchError("INVALID_WAVE_OR_ATTEMPT", f"wave={args.wave!r},attempt={args.attempt!r}")
    wave = args.wave
    attempt = args.attempt
    phase = str(args.phase).strip().upper()
    if phase not in ("DISPATCHED", "RETRYING", "RETRY_DONE"):
        raise RoArchError("INVALID_PHASE", phase)

    with _acquire_run_lock(run_dir):
        state = _reconcile_run_state(run_dir)
        inf = state.get("in_flight_wave")
        if (
            wave < 1
            or attempt < 1
            or not isinstance(inf, dict)
            or not _is_strict_int(inf.get("wave"))
            or not _is_strict_int(inf.get("attempt"))
            or inf["wave"] != wave
            or inf["attempt"] != attempt
        ):
            raise RoArchError("IN_FLIGHT_MISMATCH", f"requested=({wave},{attempt}),actual={inf}")
        inf = dict(inf)
        event = f"PHASE_{phase}"
        extra: dict[str, Any] = {"phase": phase}

        raw_cur_phase = inf.get("phase")
        if not isinstance(raw_cur_phase, str) or raw_cur_phase.strip().upper() not in IN_FLIGHT_PHASES:
            raise RoArchError("STATE_INVARIANT_BROKEN", f"invalid_in_flight_phase:{raw_cur_phase!r}")
        cur_phase = raw_cur_phase.strip().upper()
        if phase == "RETRYING":
            if cur_phase != "DISPATCHED":
                raise RoArchError("INVALID_PHASE_TRANSITION", f"{cur_phase}->{phase}")
            raw_rp = inf.get("retry_phase")
            if raw_rp is not None and not isinstance(raw_rp, str):
                raise RoArchError("STATE_INVARIANT_BROKEN", f"invalid_retry_phase_type:{type(raw_rp).__name__}")
            cur_retry_phase = (raw_rp or "").strip().upper() or "NONE"
            if cur_retry_phase == "RETRY_DONE":
                raise RoArchError("RETRY_BUDGET_EXHAUSTED", "retry_already_completed_for_attempt")
            if cur_retry_phase != "NONE":
                raise RoArchError("STATE_INVARIANT_BROKEN", f"invalid_retry_phase_for_retrying:{cur_retry_phase!r}")
            raw_shards = str(getattr(args, "retry_shards", "") or "").strip()
            shards = [s.strip().upper() for s in raw_shards.split(",") if s.strip()]
            if not shards:
                raise RoArchError("RETRY_SHARDS_REQUIRED", "--phase RETRYING requires --retry-shards")
            if len(set(shards)) != len(shards):
                raise RoArchError("RETRY_BUDGET_EXHAUSTED", "duplicate_shards_in_request")
            tasks_p_raw = str(inf.get("tasks_path") or "").strip()
            if not tasks_p_raw:
                raise RoArchError("RETRY_SHARD_UNKNOWN", "missing_tasks_path")
            tasks_p = _jail_path_in_run_dir(tasks_p_raw, run_dir, label="tasks_path", must_exist=True)
            expected_tasks_sha = str(inf.get("tasks_sha256") or "").strip().lower()
            raw_tasks_bytes = tasks_p.read_bytes()
            if not _is_hex64(expected_tasks_sha) or not hmac.compare_digest(sha256_bytes(raw_tasks_bytes).lower(), expected_tasks_sha):
                raise RoArchError("TASKS_SHA_MISMATCH", f"wave={wave}")
            try:
                tasks_doc = json.loads(raw_tasks_bytes.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RoArchError("TASKS_INVALID_JSON", f"wave={wave}:{type(exc).__name__}") from exc
            if not isinstance(tasks_doc, dict) or not isinstance(tasks_doc.get("tasks"), list):
                raise RoArchError("TASKS_INVALID_JSON", f"wave={wave}:tasks_not_list")
            known_ids = sorted({
                str(t.get("id") or "").strip().upper()
                for t in (tasks_doc.get("tasks") or [])
                if isinstance(t, dict) and str(t.get("id") or "").strip()
            })
            known_set = set(known_ids)
            canon_shards: list[str] = []
            unknown: list[str] = []
            for s in shards:
                if s in known_set:
                    canon_shards.append(s)
                elif re.fullmatch(r"S\d+", s):
                    matches = [kid for kid in known_ids if kid.endswith(f"_{s}")]
                    if len(matches) == 1:
                        canon_shards.append(matches[0])
                    else:
                        unknown.append(s)
                else:
                    unknown.append(s)
            if unknown:
                raise RoArchError("RETRY_SHARD_UNKNOWN", f"unknown_shards:{','.join(unknown)}")
            if len(set(canon_shards)) != len(canon_shards):
                raise RoArchError("RETRY_BUDGET_EXHAUSTED", "duplicate_shards_in_request")
            raw_used_map = state.get("retry_used_by_wave")
            if raw_used_map is None:
                used_map: dict[str, Any] = {}
            elif isinstance(raw_used_map, dict):
                used_map = dict(raw_used_map)
            else:
                raise RoArchError("STATE_INVARIANT_BROKEN", "retry_used_by_wave_not_dict")
            raw_used_list = used_map.get(str(wave))
            if raw_used_list is None:
                used = []
            elif isinstance(raw_used_list, list) and all(isinstance(u, str) for u in raw_used_list):
                used = [u.strip().upper() for u in raw_used_list if u.strip()]
            else:
                raise RoArchError("STATE_INVARIANT_BROKEN", "retry_used_by_wave_entry_not_str_list")
            dup = [s for s in canon_shards if s in used]
            if dup:
                raise RoArchError("RETRY_BUDGET_EXHAUSTED", f"already_retried:{','.join(dup)}")
            used.extend(canon_shards)
            used_map[str(wave)] = sorted(set(used))
            state["retry_used_by_wave"] = used_map
            inf["phase"] = "RETRYING"
            inf["retry_phase"] = "RETRY_STARTED"
            event = "RETRY_ARMED"
            extra["retry_shards"] = canon_shards
        elif phase == "RETRY_DONE":
            if cur_phase != "RETRYING":
                raise RoArchError("INVALID_PHASE_TRANSITION", f"{cur_phase}->{phase}")
            if str(inf.get("retry_phase") or "").strip().upper() != "RETRY_STARTED":
                raise RoArchError("STATE_INVARIANT_BROKEN", "retry_done_without_retry_started")
            inf["phase"] = "DISPATCHED"
            inf["retry_phase"] = "RETRY_DONE"
        else:
            if cur_phase != "PACKED":
                raise RoArchError("INVALID_PHASE_TRANSITION", f"{cur_phase}->{phase}")
            raw_rp_d = inf.get("retry_phase")
            if raw_rp_d is not None and not isinstance(raw_rp_d, str):
                raise RoArchError("STATE_INVARIANT_BROKEN", f"invalid_retry_phase_type:{type(raw_rp_d).__name__}")
            cur_rp_d = (raw_rp_d or "").strip().upper() or "NONE"
            if cur_rp_d != "NONE":
                raise RoArchError("STATE_INVARIANT_BROKEN", f"invalid_retry_phase_for_dispatched:{cur_rp_d!r}")
            inf["phase"] = "DISPATCHED"

        state["in_flight_wave"] = inf
        state["status"] = str(inf["phase"])
        committed = _commit_wal_and_state(
            run_dir,
            state,
            event=event,
            wave=wave,
            attempt=attempt,
            status=str(state["status"]),
            extra=extra,
        )
    _emit_json({"ok": True, "command": "ro-phase", "event": event, "state": committed})
    return EXIT_OK


def cmd_ro_record(args: argparse.Namespace) -> int:
    _runs_root, run_dir = _resolve_run_dir(args.run_id, runs_root=getattr(args, "runs_root", None))
    if isinstance(args.wave, bool) or isinstance(args.attempt, bool):
        raise RoArchError("INVALID_WAVE_OR_ATTEMPT", f"wave={args.wave!r},attempt={args.attempt!r}")
    try:
        wave = int(args.wave)
        attempt = int(args.attempt)
    except (TypeError, ValueError) as exc:
        raise RoArchError("INVALID_WAVE_OR_ATTEMPT", f"wave={args.wave!r},attempt={args.attempt!r}") from exc
    rec_status = str(args.status or "COMPLETE").strip().upper()
    if rec_status not in ("COMPLETE", "INCOMPLETE_HOLD"):
        raise RoArchError("INVALID_RECORD_STATUS", rec_status)

    abort_reason = str(getattr(args, "abort_reason", "") or "").strip()
    halt_reason = str(getattr(args, "halt_reason", "") or "").strip()
    _assert_no_secrets(abort_reason, label="abort_reason")
    _assert_no_secrets(halt_reason, label="halt_reason")

    with _acquire_run_lock(run_dir):
        state = _reconcile_run_state(run_dir)
        inf = state.get("in_flight_wave")
        if (
            wave < 1
            or attempt < 1
            or not isinstance(inf, dict)
            or not _is_strict_int(inf.get("wave"))
            or not _is_strict_int(inf.get("attempt"))
            or inf["wave"] != wave
            or inf["attempt"] != attempt
        ):
            raise RoArchError("IN_FLIGHT_MISMATCH", f"requested=({wave},{attempt}),actual={inf}")

        # Verify live GT/spec/appendix digests still match pinned.
        gt_p = _jail_path_in_run_dir(state["gt_path"], run_dir, label="gt")
        spec_p = _jail_path_in_run_dir(state["spec_path"], run_dir, label="spec")
        app_p = _jail_path_in_run_dir(state["appendix_path"], run_dir, label="appendix") if state["appendix_path"] else None
        gt_bytes = gt_p.read_bytes()
        if sha256_bytes(gt_bytes) != str(state["gt_sha256"]).lower():
            raise RoArchError("GT_DIGEST_DRIFT", "gt changed during in-flight wave")
        gt_text = gt_bytes.decode("utf-8", errors="replace")
        if _sha256_file(spec_p) != str(state["spec_sha256"]).lower():
            raise RoArchError("SPEC_DIGEST_DRIFT", "spec changed during in-flight wave")
        live_app = _sha256_file(app_p) if app_p is not None else ""
        if live_app != str(state["appendix_sha256"]).lower():
            raise RoArchError("APPENDIX_DIGEST_DRIFT", "appendix changed during in-flight wave")

        manifest_sha = ""
        manifest_obj: dict[str, Any] = {}
        expanded_entries: list[dict[str, Any]] = []
        man_p_opt: Path | None = None
        exp_p_opt: Path | None = None
        ovh_ratio = 0.0
        warnings: list[str] = []

        if args.manifest or args.expanded_tasks:
            if not (args.manifest and args.expanded_tasks):
                raise RoArchError("LINEAGE_ARGS_INCOMPLETE", "pass both --manifest and --expanded-tasks")
            man_p = _jail_path_in_run_dir(args.manifest, run_dir, label="manifest")
            exp_p = _jail_path_in_run_dir(args.expanded_tasks, run_dir, label="expanded_tasks")
            man_p_opt = man_p
            exp_p_opt = exp_p
            raw_man = man_p.read_bytes()
            _assert_no_secrets(raw_man.decode("utf-8", errors="replace"), label="manifest")
            manifest_sha = sha256_bytes(raw_man)
            try:
                manifest_obj = _strict_json_loads(raw_man.decode("utf-8-sig"))
            except Exception as exc:
                raise RoArchError("MANIFEST_INVALID_JSON", str(exc)) from exc
            if not isinstance(manifest_obj, dict):
                raise RoArchError("MANIFEST_INVALID_JSON", "manifest_not_dict")
            _assert_no_secrets(json.dumps(manifest_obj, ensure_ascii=False, allow_nan=False), label="manifest")
            expanded_entries = _verify_lineage(run_dir=run_dir, in_flight=inf, manifest_obj=manifest_obj, expanded_path=exp_p)
            raw_telem = manifest_obj.get("telemetry_summary")
            if raw_telem is None:
                telem: dict[str, Any] = {}
            elif isinstance(raw_telem, dict):
                telem = raw_telem
            else:
                raise RoArchError("MANIFEST_INVALID_TELEMETRY", f"telemetry_summary_not_dict:{type(raw_telem).__name__}")
            def _finite_nonneg(val: Any) -> float:
                if isinstance(val, bool):
                    raise RoArchError("MANIFEST_INVALID_TELEMETRY", f"bool_telemetry:{val!r}")
                try:
                    fval = float(val) if val is not None and val != "" else 0.0
                except (TypeError, ValueError, OverflowError):
                    raise RoArchError("MANIFEST_INVALID_TELEMETRY", f"non_numeric_telemetry:{val!r}")
                if not math.isfinite(fval) or fval < 0.0:
                    raise RoArchError("MANIFEST_INVALID_TELEMETRY", f"non_finite_telemetry:{val!r}")
                return fval

            ovh_raw = telem.get("sum_overhead_s")
            if ovh_raw is None or ovh_raw == "":
                ovh_raw = telem.get("overhead_s")
            if ovh_raw is None or ovh_raw == "":
                ovh_raw = telem.get("ovh_sum")
            gen_raw = telem.get("sum_gen_s")
            if gen_raw is None or gen_raw == "":
                gen_raw = telem.get("generation_s")
            if gen_raw is None or gen_raw == "":
                gen_raw = telem.get("gen_sum")
            ovh_sum = _finite_nonneg(ovh_raw)
            gen_sum = _finite_nonneg(gen_raw)
            ovh_ratio = ovh_sum / max(gen_sum, 1.0)
            if ovh_ratio > OVH_RATIO_WARN:
                warnings.append(f"ovh_ratio_high:{ovh_ratio:.2f}>{OVH_RATIO_WARN}")
        elif not (rec_status == "INCOMPLETE_HOLD" and abort_reason):
            raise RoArchError("MANIFEST_REQUIRED", "--manifest and --expanded-tasks required unless INCOMPLETE_HOLD --abort-reason")

        adj: dict[str, Any] | None = None
        if args.adjudication:
            adj_p = _jail_path_in_run_dir(args.adjudication, run_dir, label="adjudication")
            raw_adj = adj_p.read_bytes()
            _assert_no_secrets(raw_adj.decode("utf-8", errors="replace"), label="adjudication")
            try:
                adj_raw = _strict_json_loads(raw_adj.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                raise RoArchError("ADJUDICATION_INVALID_JSON", f"{adj_p.name}:{type(exc).__name__}") from exc
            adj = _validate_adjudication(adj_raw)
            extra_forbidden = tuple(p for p in (man_p_opt, exp_p_opt) if p is not None)
            _check_non_laundering(adj, state, run_dir, gt_text, adjudication_path=adj_p, excluded_paths=extra_forbidden)
        elif rec_status == "COMPLETE":
            raise RoArchError("ADJUDICATION_REQUIRED", "COMPLETE requires --adjudication")

        lens_class = str(inf["lens_class"])
        card_pruned = bool(inf.get("card_pruned", False))
        open_ids = set(state.get("open_accepted_finding_ids") or [])
        accepted_findings = [f for f in ((adj or {}).get("findings") or []) if f["severity"] in ("P0", "P1", "P2")]
        accepted_fids = [str(f["id"]) for f in accepted_findings]
        if adj is not None:
            if rec_status == "COMPLETE":
                open_ids, _cleared = _apply_finding_resolutions(open_ids, adj, state, run_dir)
            open_ids.update(accepted_fids)
        state["open_accepted_finding_ids"] = sorted(open_ids)

        shift_action: str | None = None
        if rec_status == "INCOMPLETE_HOLD":
            state["consecutive_holds"] = int(state["consecutive_holds"]) + 1
            # Confirmed P0-P2 still reset streak (while keeping PANTHEON if PANTHEON).
            if accepted_findings:
                _reset_st(state, next_lens="PANTHEON" if lens_class == "PANTHEON" else "A")
                resets = list(state.get("streak_resets_window") or [])
                resets.append(wave)
                state["streak_resets_window"] = resets
            if halt_reason:
                state["status"] = "NEEDS_HALT"
                state["halt_reason"] = halt_reason
            elif int(state["consecutive_holds"]) >= MAX_CONSECUTIVE_HOLDS:
                state["status"] = "NEEDS_HALT"
                state["halt_reason"] = "consecutive_holds_exhausted"
            else:
                state["status"] = "INCOMPLETE_HOLD"
        else:
            assert adj is not None
            state["consecutive_holds"] = 0
            state["next_wave"] = wave + 1
            counts_tuple = [int(adj["open_p0"]), int(adj["open_p1"]), int(adj["open_p2"])]
            state["last_counts"] = counts_tuple
            cur_triple = _triple_digest(state["gt_sha256"], state["spec_sha256"], state["appendix_sha256"])

            if accepted_findings or any(counts_tuple):
                # Non-clean wave: update best_non_clean_tuple & non_improving_waves ([INV-11]).
                best = state.get("best_non_clean_tuple")
                wave_improved = False
                if best is None:
                    state["best_non_clean_tuple"] = counts_tuple
                    state["non_improving_waves"] = 0
                elif tuple(counts_tuple) < tuple(best):
                    state["best_non_clean_tuple"] = counts_tuple
                    state["non_improving_waves"] = 0
                    state["strategy_rung"] = -1
                    wave_improved = True
                else:
                    state["non_improving_waves"] = int(state["non_improving_waves"]) + 1

                _reset_st(state, next_lens="A")
                resets = list(state.get("streak_resets_window") or [])
                resets.append(wave)
                state["streak_resets_window"] = resets
                state["status"] = "NEEDS_PATCH"
                shift_action = _maybe_advance_strategy(
                    state,
                    wave=wave,
                    finding_fps=accepted_fids,
                    diff_sha=str(state.get("last_spec_diff_sha256") or ""),
                    improved=wave_improved,
                )
            else:
                # Clean COMPLETE wave: (0,0,0) does NOT latch best_non_clean_tuple!
                if state["open_accepted_finding_ids"]:
                    state["status"] = "NEEDS_PATCH"
                elif lens_class == "PANTHEON":
                    state["non_improving_waves"] = 0
                    state["next_lens_class"] = "A"
                    state["status"] = "ACTIVE"
                else:
                    state["non_improving_waves"] = 0
                    if int(state["clean_streak"]) == 0:
                        state["streak_triple_digest"] = cur_triple
                    elif str(state["streak_triple_digest"]) != cur_triple:
                        raise RoArchError("TRIPLE_DIGEST_DRIFT", "clean streak triple_digest mismatch")
                    state["clean_streak"] = int(state["clean_streak"]) + 1
                    covered = list(state.get("classes_covered") or [])
                    if lens_class not in covered:
                        covered.append(lens_class)
                    state["classes_covered"] = covered
                    state["last_clean_lens_class"] = lens_class
                    if card_pruned:
                        pruned_w = sorted(set(int(x) for x in (state.get("streak_pruned_waves") or [])) | {wave})
                        state["streak_pruned_waves"] = pruned_w
                        state["streak_card_pruned"] = True
                    swq = list(state.get("streak_wave_quality") or [])
                    swq.append(
                        _extract_wave_quality(
                            manifest_obj,
                            expanded_entries,
                            wave=wave,
                            lens_class=lens_class,
                            card_pruned=card_pruned,
                        )
                    )
                    state["streak_wave_quality"] = swq
                    if int(state["clean_streak"]) >= 3 and {"A", "B", "C"}.issubset(set(covered)):
                        if not state["open_accepted_finding_ids"]:
                            state["status"] = "READY_TO_CERTIFY"
                        else:
                            _reset_st(state, next_lens="A")
                            resets = list(state.get("streak_resets_window") or [])
                            resets.append(wave)
                            state["streak_resets_window"] = resets
                            state["status"] = "NEEDS_PATCH"
                            shift_action = _maybe_advance_strategy(
                                state,
                                wave=wave,
                                finding_fps=sorted(state["open_accepted_finding_ids"]),
                                diff_sha=str(state.get("last_spec_diff_sha256") or ""),
                            )
                    else:
                        idx = CYCLE_CLASSES.index(lens_class)
                        state["next_lens_class"] = CYCLE_CLASSES[(idx + 1) % len(CYCLE_CLASSES)]
                        state["status"] = "ACTIVE"

            if halt_reason:
                state["status"] = "NEEDS_HALT"
                state["halt_reason"] = halt_reason

        state["in_flight_wave"] = None
        extra_wal: dict[str, Any] = {
            "lens_class": lens_class,
            "ovh_ratio": round(ovh_ratio, 4),
            "warnings": warnings,
        }
        if abort_reason:
            extra_wal["abort_reason"] = abort_reason
        if shift_action:
            extra_wal["strategy_shift"] = shift_action
        committed = _commit_wal_and_state(
            run_dir,
            state,
            event="RECORDED",
            wave=wave,
            attempt=attempt,
            manifest_sha256=manifest_sha,
            status=str(state["status"]),
            extra=extra_wal,
        )

    telem_log_res = _append_ro_arch_telemetry(
        _runs_root,
        run_id=str(committed["run_id"]),
        wave=wave,
        attempt=attempt,
        lens_class=lens_class,
        rec_status=rec_status,
        state_status=str(committed["status"]),
        manifest_sha256=manifest_sha,
        ovh_ratio=ovh_ratio,
        telemetry_summary=(manifest_obj.get("telemetry_summary") if isinstance(manifest_obj, dict) else None),
        warnings=warnings,
        abort_reason=abort_reason,
    )

    fb_res = {"sent": 0, "skipped": "not_complete"}
    if rec_status == "COMPLETE" and adj is not None and expanded_entries:
        fb_res = _post_pantheon_feedback_fail_open(
            state=committed,
            wave=wave,
            attempt=attempt,
            expanded_entries=expanded_entries,
            manifest_obj=manifest_obj,
            adj=adj,
        )

    _emit_json({
        "ok": True,
        "command": "ro-record",
        "ovh_ratio": round(ovh_ratio, 4),
        "warnings": warnings,
        "strategy_shift": shift_action,
        "ro_telemetry": telem_log_res,
        "feedback": fb_res,
        "state": committed,
    })
    return EXIT_HALT if committed["status"] == "NEEDS_HALT" else EXIT_OK


def cmd_ro_status(args: argparse.Namespace) -> int:
    _runs_root, run_dir = _resolve_run_dir(args.run_id, runs_root=getattr(args, "runs_root", None))
    with _acquire_run_lock(run_dir):
        state = _reconcile_run_state(run_dir)
        wal_tail = _read_wal_tail(run_dir, 5)
    _emit_json({"ok": True, "command": "ro-status", "state": state, "wal_tail": wal_tail})
    return EXIT_OK


def cmd_ro_spine(args: argparse.Namespace) -> int:
    _runs_root, run_dir = _resolve_run_dir(args.run_id, runs_root=getattr(args, "runs_root", None))
    with _acquire_run_lock(run_dir):
        state = _reconcile_run_state(run_dir)
        tail = _read_wal_tail(run_dir, 8)
        inf = state.get("in_flight_wave") or {}
        lines = [
            f"# Spine — `RSI_RO_ARCH` `{state['run_id']}`",
            "",
            f"- **status:** `{state['status']}` | **profile:** `{state['profile']}` | **non_promotable:** `{state['non_promotable']}`",
            f"- **halt_reason:** `{state['halt_reason']}` | **next_wave:** `{state['next_wave']}` | **next_lens_class:** `{state['next_lens_class']}`",
            f"- **clean_streak:** `{state['clean_streak']}` | **classes_covered:** `{state['classes_covered']}` | **streak_card_pruned:** `{state['streak_card_pruned']}` (`{state['streak_pruned_waves']}`)",
            f"- **last_log_seq:** `{state['last_log_seq']}` | **state_epoch:** `{state['state_epoch']}` | **consecutive_holds:** `{state['consecutive_holds']}`",
            f"- **attempt_by_wave:** `{json.dumps(state['attempt_by_wave'], sort_keys=True)}` | **retry_used_by_wave:** `{json.dumps(state['retry_used_by_wave'], sort_keys=True)}`",
            f"- **in_flight:** `phase={inf.get('phase', 'NONE')}`, `retry_phase={inf.get('retry_phase', 'NONE')}`",
            f"- **gt_sha256:** `{state['gt_sha256']}` | **spec_sha256:** `{state['spec_sha256']}` | **appendix_sha256:** `{state['appendix_sha256']}`",
            f"- **last_delta_path:** `{state['last_delta_path']}`",
            f"- **open_accepted_finding_ids:** `{state['open_accepted_finding_ids']}`",
            f"- **best_non_clean_tuple:** `{state['best_non_clean_tuple']}` | **non_improving_waves:** `{state['non_improving_waves']}`",
            f"- **strategy_rung:** `{state['strategy_rung']}` | **total_strategy_shifts:** `{state['total_strategy_shifts']}` | **tabu_keys:** `{len(state['tabu_keys'])}`",
            "",
            "## WAL Tail",
        ]
        for row in tail:
            if row.get("corrupt"):
                lines.append(f"- CORRUPT error={row.get('error', 'unknown')}")
            else:
                lines.append(
                    f"- seq={row.get('log_seq')} ev={row.get('event')} w={row.get('wave')}a{row.get('attempt')} status={row.get('status')} sha={row.get('entry_sha256')}"
                )
        text = "\n".join(lines) + "\n"
        _assert_no_secrets(text, label="spine.md")
        spine_path = run_dir / "spine.md"
        _atomic_write_bytes(spine_path, text.encode("utf-8"))
    _emit_json({"ok": True, "command": "ro-spine", "spine_path": str(spine_path)})
    return EXIT_OK


def _verify_feasibility_receipts(
    receipts_path: Path,
    *,
    run_id: str,
    triple_digest: str,
    spec_mtime_utc: datetime,
    signing_key_path: Path | None,
) -> tuple[bool, int, int, str]:
    try:
        raw = _strict_json_loads(receipts_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError):
        return False, 0, 0, "receipts_invalid_json"
    if not isinstance(raw, dict):
        return False, 0, 0, "receipts_not_dict"
    f_checks = raw.get("feasibility_checks") or []
    c_sweep = raw.get("consumer_sweep") or []
    if not isinstance(f_checks, list) or not isinstance(c_sweep, list) or not f_checks or not c_sweep:
        return False, 0, 0, "missing_feasibility_or_sweep"
    keyring, revoked = load_verification_keyring(signing_key_path)
    if not keyring:
        return False, 0, 0, "no_verification_keyring"

    seen_receipts: set[tuple[str, str]] = set()
    seen_sigs: set[str] = set()
    for group_name, items in (("feasibility_checks", f_checks), ("consumer_sweep", c_sweep)):
        for idx, rec in enumerate(items):
            if not isinstance(rec, dict):
                return False, 0, 0, f"{group_name}[{idx}]_not_dict"
            if str(rec.get("run_id") or "") != run_id:
                return False, 0, 0, f"{group_name}[{idx}]_run_id_mismatch"
            if str(rec.get("triple_digest") or "").lower() != triple_digest.lower():
                return False, 0, 0, f"{group_name}[{idx}]_triple_digest_mismatch"
            raw_cmd = rec.get("command")
            if not isinstance(raw_cmd, str) or not raw_cmd or raw_cmd != raw_cmd.strip():
                return False, 0, 0, f"{group_name}[{idx}]_cmd_not_ro_allowlisted"
            cmd = raw_cmd
            if not _RO_ALLOWLIST_CMD_RE.match(cmd) or _SHELL_META_RE.search(cmd) or _has_dangerous_cmd_flag(cmd):
                return False, 0, 0, f"{group_name}[{idx}]_cmd_not_ro_allowlisted"
            if not _is_strict_int(rec.get("exit_code")) or rec["exit_code"] != 0:
                return False, 0, 0, f"{group_name}[{idx}]_nonzero_exit"
            if not _is_hex64(rec.get("output_sha256")):
                return False, 0, 0, f"{group_name}[{idx}]_bad_output_sha256"
            ts = parse_utc_iso(rec.get("timestamp_utc"))
            if ts is None or ts < spec_mtime_utc.replace(microsecond=0):
                return False, 0, 0, f"{group_name}[{idx}]_stale_timestamp"
            if ts > datetime.now(timezone.utc) + timedelta(seconds=60):
                return False, 0, 0, f"{group_name}[{idx}]_future_timestamp"
            sig_hex = str(rec.get("signature_hex") or "").strip().lower()
            key_id = str(rec.get("key_id") or "").strip()
            if not _is_hex64(sig_hex) or key_id in revoked or key_id not in keyring:
                return False, 0, 0, f"{group_name}[{idx}]_untrusted_key"
            norm_cmd = re.sub(r"\s+", " ", cmd)
            dedup_pair = (norm_cmd, str(rec["output_sha256"]).lower())
            if dedup_pair in seen_receipts or sig_hex in seen_sigs:
                return False, 0, 0, f"{group_name}[{idx}]_replayed_receipt"
            seen_receipts.add(dedup_pair)
            seen_sigs.add(sig_hex)
            body = {
                "domain": DOMAIN_FEASIBILITY_RECEIPT,
                "group": group_name,
                "run_id": rec["run_id"],
                "command": raw_cmd,
                "exit_code": rec["exit_code"],
                "output_sha256": str(rec["output_sha256"]).lower(),
                "timestamp_utc": rec["timestamp_utc"],
                "triple_digest": str(rec["triple_digest"]).lower(),
            }
            expected = compute_cert_hmac(keyring[key_id], key_id, body, sha256_canonical(body))
            if not hmac.compare_digest(expected, sig_hex):
                return False, 0, 0, f"{group_name}[{idx}]_bad_signature"
    return True, len(f_checks), len(c_sweep), "ok"


def cmd_ro_certify(args: argparse.Namespace) -> int:
    _runs_root, run_dir = _resolve_run_dir(args.run_id, runs_root=getattr(args, "runs_root", None))
    signing_key_path = Path(args.signing_key_path) if getattr(args, "signing_key_path", None) else None
    halt_reason_arg = str(getattr(args, "halt_reason", "") or "").strip()
    _assert_no_secrets(halt_reason_arg, label="halt_reason")

    with _acquire_run_lock(run_dir):
        state = _reconcile_run_state(run_dir)
        cur_triple = _triple_digest(state["gt_sha256"], state["spec_sha256"], state["appendix_sha256"])
        override_sig_sha = ""
        cert_non_promotable = bool(state["non_promotable"])
        if getattr(args, "card_prune_override_artifact", None):
            ov_p = _jail_path_in_run_dir(args.card_prune_override_artifact, run_dir, label="card_prune_override_artifact")
            op2_map = Path(args.op2_pubkey_map) if getattr(args, "op2_pubkey_map", None) else None
            ov_obj, ov_sig_sha, ov_non_prom = _verify_owner_go_artifact(
                artifact_path=ov_p,
                domain=DOMAIN_CARD_PRUNE_OVERRIDE,
                op2_pubkey_map=op2_map,
                op2_pubkey_map_sha256=getattr(args, "op2_pubkey_map_sha256", None),
                allow_test_trust_root=bool(getattr(args, "allow_test_trust_root", False)),
            )
            ov_waves = ov_obj.get("streak_pruned_waves")
            if not isinstance(ov_waves, list) or not all(_is_strict_int(x) for x in ov_waves):
                raise RoArchError("CARD_PRUNE_OVERRIDE_MISMATCH", "invalid streak_pruned_waves")
            if (
                str(ov_obj.get("run_id") or "") != state["run_id"]
                or str(ov_obj.get("streak_triple_digest") or "").lower() != str(state["streak_triple_digest"]).lower()
                or sorted(ov_waves) != sorted(state["streak_pruned_waves"])
            ):
                raise RoArchError("CARD_PRUNE_OVERRIDE_MISMATCH", "binding mismatch")
            if ov_non_prom:
                cert_non_promotable = True
            else:
                override_sig_sha = ov_sig_sha

        # Simulate post-abort eligibility in memory BEFORE committing _abort_in_flight!
        abort_in_flight = getattr(args, "abort_in_flight", None)
        proj_holds = int(state["consecutive_holds"]) + (1 if abort_in_flight is not None else 0)
        proj_in_flight = None if abort_in_flight is not None else state["in_flight_wave"]
        is_halt = bool(halt_reason_arg) or state["status"] == "NEEDS_HALT" or proj_holds >= MAX_CONSECUTIVE_HOLDS
        eligible = (
            not is_halt
            and not cert_non_promotable
            and proj_in_flight is None
            and int(state["clean_streak"]) >= 3
            and {"A", "B", "C"}.issubset(set(state.get("classes_covered") or []))
            and not (state.get("open_accepted_finding_ids") or [])
            and str(state["streak_triple_digest"]).lower() == cur_triple.lower()
        )

        raw_swq = state.get("streak_wave_quality")
        swq_list: list[dict[str, Any]] = [x for x in raw_swq if isinstance(x, dict)] if isinstance(raw_swq, list) else []
        if not swq_list and int(state.get("clean_streak") or 0) >= 3:
            # Legacy run fallback: inspect latest manifests for the trailing clean_streak waves.
            man_files = sorted(run_dir.glob("w*_a*_out.manifest.json"))
            by_wave: dict[int, Path] = {}
            for mp in man_files:
                m_w = re.fullmatch(r"w(\d+)_a(\d+)_out\.manifest\.json", mp.name)
                if not m_w:
                    continue
                wn = int(m_w.group(1))
                att = int(m_w.group(2))
                prev_p = by_wave.get(wn)
                if prev_p is None:
                    by_wave[wn] = mp
                else:
                    m_prev = re.fullmatch(r"w(\d+)_a(\d+)_out\.manifest\.json", prev_p.name)
                    if m_prev and att >= int(m_prev.group(2)):
                        by_wave[wn] = mp
            for wn in sorted(by_wave)[-int(state["clean_streak"]):]:
                mp = by_wave[wn]
                try:
                    m_obj = _strict_json_loads(mp.read_text(encoding="utf-8-sig"))
                except Exception:
                    continue
                if not isinstance(m_obj, dict):
                    continue
                exp_p = mp.with_name(mp.name.replace("_out.manifest.json", "_out_expanded_tasks.json"))
                exp_list: list[dict[str, Any]] = []
                if exp_p.is_file():
                    try:
                        exp_raw = _strict_json_loads(exp_p.read_text(encoding="utf-8-sig"))
                        if isinstance(exp_raw, list):
                            exp_list = [x for x in exp_raw if isinstance(x, dict)]
                    except Exception:
                        pass
                swq_list.append(_extract_wave_quality(m_obj, exp_list, wave=wn, lens_class="", card_pruned=bool(state.get("streak_card_pruned"))))

        total_workers = sum(int(q.get("workers_total") or 0) for q in swq_list)
        total_carded = sum(int(q.get("carded_workers") or 0) for q in swq_list)
        card_coverage_ratio = round(total_carded / total_workers, 4) if total_workers > 0 else 0.0
        min_workers_per_wave = min((int(q.get("workers_total") or 0) for q in swq_list), default=0)
        ood_fallback_count = sum(int(q.get("ood_fallback_count") or 0) for q in swq_list)
        error_ids_count = sum(int(q.get("error_ids_count") or 0) for q in swq_list)
        quality_failures: list[str] = []
        pruned_wave_set = {int(x) for x in (state.get("streak_pruned_waves") or [])}
        need_streak_n = int(state.get("clean_streak") or 0)
        if not is_halt and eligible:
            if not swq_list:
                quality_failures.append("missing_streak_wave_quality")
            elif len(swq_list) < need_streak_n:
                quality_failures.append(f"incomplete_streak_wave_quality:{len(swq_list)}<{need_streak_n}")
            for q in swq_list:
                qw = int(q.get("wave") or 0)
                q_pruned = bool(q.get("card_pruned")) and qw in pruned_wave_set
                q_wt = int(q.get("workers_total") or 0)
                q_sel = int(q.get("selected_cards_count") or 0)
                q_err = int(q.get("error_ids_count") or 0)
                if not q_pruned and q_wt < MIN_WORKERS_PER_WAVE:
                    quality_failures.append(f"wave_{qw}_workers_lt_{MIN_WORKERS_PER_WAVE}:{q_wt}")
                if not q_pruned and q_sel == 0:
                    quality_failures.append(f"wave_{qw}_no_selected_cards")
                if q_err > 0:
                    quality_failures.append(f"wave_{qw}_error_ids_non_empty:{q_err}")

        card_pruned_no_ov = bool(state["streak_card_pruned"]) and not override_sig_sha
        non_waivable_quality_failures = [
            qf for qf in quality_failures
            if not card_pruned_no_ov or ("_workers_lt_" not in qf and not qf.endswith("_no_selected_cards"))
        ]
        feas_info: dict[str, Any] = {"valid": False, "feasibility_count": 0, "consumer_sweep_count": 0, "detail": "not_provided"}
        if is_halt:
            verdict = "VALID_HALT"
            exit_code = EXIT_HALT
        elif not eligible:
            verdict = "INCOMPLETE"
            exit_code = EXIT_ERROR
        elif non_waivable_quality_failures:
            verdict = "INCOMPLETE"
            exit_code = EXIT_ERROR
        else:
            # Always re-verify live disk SHA-256 of gt/spec/appendix before certifying (incl. CARD_PRUNED_TEXT_ONLY)!
            gt_p = _jail_path_in_run_dir(state["gt_path"], run_dir, label="gt")
            spec_p = _jail_path_in_run_dir(state["spec_path"], run_dir, label="spec")
            if _sha256_file(gt_p) != str(state["gt_sha256"]).lower():
                raise RoArchError("GT_DIGEST_DRIFT", "gt modified before certify")
            if _sha256_file(spec_p) != str(state["spec_sha256"]).lower():
                raise RoArchError("SPEC_DIGEST_DRIFT", "spec modified before certify")
            if state["appendix_path"]:
                app_p = _jail_path_in_run_dir(state["appendix_path"], run_dir, label="appendix")
                if _sha256_file(app_p) != str(state["appendix_sha256"]).lower():
                    raise RoArchError("APPENDIX_DIGEST_DRIFT", "appendix modified before certify")
            if bool(state["streak_card_pruned"]) and not override_sig_sha:
                if getattr(args, "feasibility_receipts", None):
                    raise RoArchError("CARD_PRUNED_NO_FEASIBILITY", "cannot verify --feasibility-receipts without card-prune override")
                verdict = "CARD_PRUNED_TEXT_ONLY"
                exit_code = EXIT_OK
            else:
                verdict = "TEXT_GREEN_GATE"
                exit_code = EXIT_OK
                if getattr(args, "feasibility_receipts", None):
                    rec_p = _jail_path_in_run_dir(args.feasibility_receipts, run_dir, label="feasibility_receipts")
                    spec_mtime = datetime.fromtimestamp(spec_p.stat().st_mtime, tz=timezone.utc)
                    ok_f, fc, sc, det = _verify_feasibility_receipts(
                        rec_p,
                        run_id=state["run_id"],
                        triple_digest=cur_triple,
                        spec_mtime_utc=spec_mtime,
                        signing_key_path=signing_key_path,
                    )
                    feas_info = {"valid": ok_f, "feasibility_count": fc, "consumer_sweep_count": sc, "detail": det}
                    if ok_f:
                        verdict = "FEASIBILITY_GREEN_GATE"
                    else:
                        verdict = "INCOMPLETE"
                        exit_code = EXIT_ERROR

        is_green = verdict.endswith("GREEN_GATE") or verdict == "CARD_PRUNED_TEXT_ONLY"
        # All validations passed — commit optional abort_in_flight only when halting or certifying green.
        if abort_in_flight is not None and (is_green or verdict == "VALID_HALT"):
            state = _abort_in_flight(run_dir, state, int(abort_in_flight))

        eff_halt_reason = (
            ""
            if is_green
            else (
                halt_reason_arg
                or str(state["halt_reason"]).strip()
                or ("max_consecutive_holds_reached" if verdict == "VALID_HALT" else "")
            )
        )
        cert_body: dict[str, Any] = {
            "ro_schema": RO_CERT_SCHEMA,
            "run_id": state["run_id"],
            "profile": state["profile"],
            "verdict": verdict,
            "exit_code": exit_code,
            "allow_10_of_10_claim": False,
            "non_promotable": cert_non_promotable,
            "halt_reason": eff_halt_reason,
            "clean_streak": int(state["clean_streak"]),
            "classes_covered": list(state["classes_covered"]),
            "triple_digest": cur_triple,
            "streak_triple_digest": str(state["streak_triple_digest"]),
            "streak_card_pruned": bool(state["streak_card_pruned"]),
            "streak_pruned_waves": list(state["streak_pruned_waves"]),
            "override_sig_sha256": override_sig_sha,
            "open_accepted_finding_ids": list(state["open_accepted_finding_ids"]),
            "card_coverage_ratio": card_coverage_ratio,
            "min_workers_per_wave": min_workers_per_wave,
            "ood_fallback_count": ood_fallback_count,
            "error_ids_count": error_ids_count,
            "quality_failures": quality_failures,
            "feasibility": feas_info,
        }
        signed = sign_certificate_dict(cert_body, key_path=signing_key_path, ttl_s=DEFAULT_CERT_TTL_S)
        # Preserve ro_schema while keeping rsi.certificate.v1 envelope from sign_certificate_dict.
        cert_text = json.dumps(signed, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
        _assert_no_secrets(cert_text, label="ro_certificate.json")
        raw_cert = cert_text.encode("utf-8")
        cert_sha = sha256_bytes(raw_cert)
        cert_path = run_dir / "ro_certificate.json"

        wal_event = "CERTIFIED" if is_green else ("HALTED" if verdict == "VALID_HALT" else "CERTIFY_INCOMPLETE")
        state["status"] = "CERTIFIED" if is_green else (
            "NEEDS_HALT" if verdict == "VALID_HALT" else (
                "INCOMPLETE" if state["status"] == "CERTIFIED" else str(state["status"])
            )
        )
        if is_green:
            state["halt_reason"] = ""
        elif verdict == "VALID_HALT" or halt_reason_arg:
            state["halt_reason"] = eff_halt_reason
        _commit_wal_and_state(
            run_dir,
            state,
            event=wal_event,
            wave=int(state["wave"]),
            attempt=int(state["attempt"]),
            manifest_sha256=cert_sha,
            status=verdict,
            extra={
                "verdict": verdict,
                "cert_sha256": signed["certificate_sha256"],
                "cert_file_sha256": cert_sha,
            },
        )
        _atomic_write_bytes(cert_path, raw_cert)

    _emit_json({"ok": exit_code == EXIT_OK, "command": "ro-certify", "cert_path": str(cert_path), "verdict": verdict, "certificate": signed})
    return exit_code


def verify_ro_cert_dict(cert: Any, *, signing_key_path: Path | None = None) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not isinstance(cert, dict):
        return False, ["cert_not_dict"]
    if cert.get("ro_schema") != RO_CERT_SCHEMA:
        errors.append(f"bad_ro_schema:{cert.get('ro_schema')!r}")
    if cert.get("allow_10_of_10_claim") is not False:
        errors.append("allow_10_of_10_claim_must_be_false")
    verdict = str(cert.get("verdict") or "")
    if verdict not in RO_CERT_VERDICTS:
        errors.append(f"invalid_verdict:{verdict!r}")
    else:
        expected_exit = EXIT_HALT if verdict == "VALID_HALT" else (EXIT_ERROR if verdict == "INCOMPLETE" else EXIT_OK)
        raw_exit = cert.get("exit_code")
        if not _is_strict_int(raw_exit) or raw_exit != expected_exit:
            errors.append(f"exit_code_mismatch:{raw_exit!r}!={expected_exit}")
    raw_hr = cert.get("halt_reason")
    if verdict == "VALID_HALT" and (not isinstance(raw_hr, str) or not raw_hr.strip()):
        errors.append("valid_halt_empty_halt_reason")
    if verdict in ("TEXT_GREEN_GATE", "CARD_PRUNED_TEXT_ONLY", "FEASIBILITY_GREEN_GATE"):
        if cert.get("non_promotable") is not False:
            errors.append("green_gate_with_non_promotable")
        clean_streak = cert.get("clean_streak")
        if not _is_strict_int(clean_streak) or clean_streak < 3:
            errors.append("green_gate_clean_streak_lt_3")
        classes_cov = cert.get("classes_covered")
        if not isinstance(classes_cov, list) or not all(isinstance(x, str) for x in classes_cov) or not {"A", "B", "C"}.issubset(set(classes_cov)):
            errors.append("green_gate_missing_abc")
        open_fids = cert.get("open_accepted_finding_ids")
        if not isinstance(open_fids, list):
            errors.append("green_gate_invalid_open_findings")
        elif open_fids:
            errors.append("green_gate_open_findings")
        td = cert.get("triple_digest")
        std = cert.get("streak_triple_digest")
        if not _is_hex64(td) or not _is_hex64(std) or str(td).lower() != str(std).lower():
            errors.append("green_gate_triple_digest_mismatch")
    if verdict in ("TEXT_GREEN_GATE", "FEASIBILITY_GREEN_GATE"):
        raw_pruned = cert.get("streak_card_pruned")
        if not isinstance(raw_pruned, bool):
            errors.append("invalid_streak_card_pruned_type")
        elif raw_pruned is True and not _is_hex64(cert.get("override_sig_sha256")):
            errors.append("pruned_streak_requires_override")
    if verdict == "FEASIBILITY_GREEN_GATE":
        f_info = cert.get("feasibility")
        if (
            not isinstance(f_info, dict)
            or f_info.get("valid") is not True
            or not _is_strict_int(f_info.get("feasibility_count"))
            or f_info["feasibility_count"] < 1
            or not _is_strict_int(f_info.get("consumer_sweep_count"))
            or f_info["consumer_sweep_count"] < 1
        ):
            errors.append("feasibility_not_valid")

    body = cert_canonical_body(cert)
    calc_sha = sha256_canonical(body)
    cert_sha_obj = cert.get("certificate_sha256")
    cert_sha_raw = cert_sha_obj.strip().lower() if isinstance(cert_sha_obj, str) else ""
    if not _is_hex64(cert_sha_raw) or not hmac.compare_digest(cert_sha_raw, calc_sha.lower()):
        errors.append("certificate_sha256_mismatch")

    now_utc = datetime.now(timezone.utc)
    issued_ts = parse_utc_iso(cert.get("issued_utc"))
    if issued_ts is None:
        errors.append("missing_or_invalid_issued_utc")
    elif issued_ts > now_utc + timedelta(seconds=60):
        errors.append("certificate_issued_in_future")

    exp_ts = parse_utc_iso(cert.get("expires_utc"))
    if exp_ts is None:
        errors.append("missing_or_invalid_expires_utc")
    elif exp_ts < now_utc:
        errors.append("certificate_expired")
    if issued_ts is not None and exp_ts is not None and exp_ts <= issued_ts:
        errors.append("inverted_validity_window")

    att = cert.get("attestation")
    if not isinstance(att, dict):
        errors.append("missing_attestation")
    else:
        raw_kid = att.get("key_id")
        raw_sig = att.get("signature_hex")
        raw_dom = att.get("domain")
        if not isinstance(raw_kid, str) or not isinstance(raw_sig, str) or not isinstance(raw_dom, str):
            errors.append("invalid_attestation_field_types")
        else:
            key_id = raw_kid
            sig_hex = raw_sig.strip().lower()
            domain = raw_dom
            if domain != CERT_ATTESTATION_DOMAIN:
                errors.append(f"invalid_attestation_domain:{domain}")
            keyring, revoked = load_verification_keyring(signing_key_path)
            if key_id in revoked:
                errors.append(f"revoked_key_id:{key_id}")
            elif key_id not in keyring:
                errors.append(f"unknown_key_id:{key_id}")
            elif not _is_hex64(sig_hex):
                errors.append("invalid_hmac_signature")
            else:
                expected_sig = compute_cert_hmac(keyring[key_id], key_id, body, calc_sha, domain=domain)
                if not hmac.compare_digest(expected_sig, sig_hex):
                    errors.append("invalid_hmac_signature")
    return len(errors) == 0, errors


def cmd_verify_ro_cert(args: argparse.Namespace) -> int:
    cert_p = Path(args.cert)
    if not cert_p.is_file():
        raise RoArchError("CERT_NOT_FOUND", str(cert_p.name))
    try:
        cert_obj = _strict_json_loads(cert_p.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise RoArchError("CERT_INVALID_JSON", f"{cert_p.name}:{type(exc).__name__}") from exc
    key_p = Path(args.signing_key_path) if getattr(args, "signing_key_path", None) else None
    ok, errors = verify_ro_cert_dict(cert_obj, signing_key_path=key_p)
    _emit_json({"ok": ok, "command": "verify-ro-cert", "errors": errors, "verdict": cert_obj.get("verdict") if isinstance(cert_obj, dict) else None})
    return EXIT_OK if ok else EXIT_ERROR


def register_subcommands(sub: argparse._SubParsersAction[Any]) -> None:
    """Register thin RO-arch subcommands onto rsi_gate.py ArgumentParser."""
    def _wrap(fn: Any) -> Any:
        def _runner(args: argparse.Namespace) -> int:
            try:
                return int(fn(args))
            except RoArchError as exc:
                _emit_err(exc.code, exc.detail)
                return exc.exit_code
            except (TypeError, ValueError) as exc:
                _emit_err("INTERNAL_VALIDATION_ERROR", f"{type(exc).__name__}:{exc}")
                return EXIT_ERROR
        return _runner

    p_init = sub.add_parser("ro-init", help="Initialize READ_ONLY_ARCH run state (rsi.ro_state.v1.1)")
    p_init.add_argument("--run-id", required=True)
    p_init.add_argument("--gt", required=True)
    p_init.add_argument("--spec", required=True)
    p_init.add_argument("--appendix", default=None)
    p_init.add_argument("--profile", required=True)
    p_init.add_argument("--runs-root", default=None)
    p_init.set_defaults(func=_wrap(cmd_ro_init))

    p_pack = sub.add_parser("ro-pack", help="Pack a READ_ONLY_ARCH wave and commit PACKED WAL")
    p_pack.add_argument("--run-id", required=True)
    p_pack.add_argument("--wave", type=int, default=None)
    p_pack.add_argument("--lens-class", default=None)
    p_pack.add_argument("--new-spec-version", default=None)
    p_pack.add_argument("--new-appendix-version", default=None)
    p_pack.add_argument("--shard-sections", action="store_true")
    p_pack.add_argument("--allow-card-prune", action="store_true")
    p_pack.add_argument("--refresh-gt", action="store_true")
    p_pack.add_argument("--owner-go-artifact", default=None)
    p_pack.add_argument("--op2-pubkey-map", default=None)
    p_pack.add_argument("--op2-pubkey-map-sha256", default=None)
    p_pack.add_argument("--allow-test-trust-root", action="store_true")
    p_pack.add_argument("--abort-in-flight", type=int, default=None)
    p_pack.add_argument("--runs-root", default=None)
    p_pack.set_defaults(func=_wrap(cmd_ro_pack))

    p_ph = sub.add_parser("ro-phase", help="Transition in_flight_wave phase with WAL commit")
    p_ph.add_argument("--run-id", required=True)
    p_ph.add_argument("--wave", type=int, required=True)
    p_ph.add_argument("--attempt", type=int, required=True)
    p_ph.add_argument("--phase", required=True, choices=["DISPATCHED", "RETRYING", "RETRY_DONE"])
    p_ph.add_argument("--retry-shards", default="")
    p_ph.add_argument("--runs-root", default=None)
    p_ph.set_defaults(func=_wrap(cmd_ro_phase))

    p_rec = sub.add_parser("ro-record", help="Record completed or held READ_ONLY_ARCH wave")
    p_rec.add_argument("--run-id", required=True)
    p_rec.add_argument("--wave", type=int, required=True)
    p_rec.add_argument("--attempt", type=int, required=True)
    p_rec.add_argument("--manifest", default=None)
    p_rec.add_argument("--expanded-tasks", default=None)
    p_rec.add_argument("--adjudication", default=None)
    p_rec.add_argument("--status", default="COMPLETE", choices=["COMPLETE", "INCOMPLETE_HOLD"])
    p_rec.add_argument("--abort-reason", default="")
    p_rec.add_argument("--halt-reason", default="")
    p_rec.add_argument("--runs-root", default=None)
    p_rec.set_defaults(func=_wrap(cmd_ro_record))

    p_st = sub.add_parser("ro-status", help="Reconcile and show READ_ONLY_ARCH run status")
    p_st.add_argument("--run-id", required=True)
    p_st.add_argument("--runs-root", default=None)
    p_st.set_defaults(func=_wrap(cmd_ro_status))

    p_sp = sub.add_parser("ro-spine", help="Render spine.md from ro_state.json + WAL tail")
    p_sp.add_argument("--run-id", required=True)
    p_sp.add_argument("--runs-root", default=None)
    p_sp.set_defaults(func=_wrap(cmd_ro_spine))

    p_cert = sub.add_parser("ro-certify", help="Issue signed READ_ONLY_ARCH certificate")
    p_cert.add_argument("--run-id", required=True)
    p_cert.add_argument("--feasibility-receipts", default=None)
    p_cert.add_argument("--card-prune-override-artifact", default=None)
    p_cert.add_argument("--op2-pubkey-map", default=None)
    p_cert.add_argument("--op2-pubkey-map-sha256", default=None)
    p_cert.add_argument("--allow-test-trust-root", action="store_true")
    p_cert.add_argument("--halt-reason", default="")
    p_cert.add_argument("--abort-in-flight", type=int, default=None)
    p_cert.add_argument("--signing-key-path", default=None)
    p_cert.add_argument("--runs-root", default=None)
    p_cert.set_defaults(func=_wrap(cmd_ro_certify))

    p_vc = sub.add_parser("verify-ro-cert", help="Verify HMAC-SHA256 READ_ONLY_ARCH certificate")
    p_vc.add_argument("--cert", required=True)
    p_vc.add_argument("--signing-key-path", default=None)
    p_vc.set_defaults(func=_wrap(cmd_verify_ro_cert))
