"""RSI v7 DoD contract evaluator, mechanical check executor, VerifierAttestation SHA-256 pinner, P2 waiver guard & ROI/probe-effort helpers.

Stdlib-only module enforcing:
- `rsi.dod_spec.v1` schema validation (`core_requirements` + executable checks) and immutable SHA-256 pinning.
- Mechanical subprocess execution of declared DoD checks with safe command allowlist and pre/post tree TOCTOU verification.
- Strict rejection of pure self-reported `dod_results` for executable checks and unverified `core_requirements`.
- Strict rejection of agent-authored P2 waivers (only `owner` with reason + future expires_utc).
- Dimensionless mutation ROI returning `None` (never `0.0`) on non-mutating clean waves.
- Anti-gaming bounded deduplicated probe effort for Rule-of-Three `lambda_95_upper`.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import math
import os
import posixpath
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterable

_DOD_EVAL_DIR = Path(__file__).resolve().parent
if str(_DOD_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(_DOD_EVAL_DIR))

from lib.redact import SecretLeakResidualError, redact_text

DOD_SPEC_SCHEMA = "rsi.dod_spec.v1"
DOD_EXECUTION_PROOF_SCHEMA = "rsi.dod_execution_proof.v1"
ALLOWED_WAIVER_ACTORS = frozenset({"owner"})
VALID_REQUIREMENT_STATUSES = frozenset({"IMPLEMENTED_VERIFIED", "PARTIAL", "STUBBED", "OMITTED"})
DEFAULT_T_REF_TOKENS = 50000.0
DEFAULT_W_REF_MINUTES = 10.0
DEFAULT_MAX_PROBES_PER_WORKER = 12
DEFAULT_DOD_CHECK_TIMEOUT_S = 60.0
_MIN_WAIVER_REASON_LEN = 8
_MIN_REQ_DESC_LEN = 8
_MIN_PROBE_TOKEN_LEN = 6
_WS_RE = re.compile(r"\s+")
_ALNUM_RE = re.compile(r"[a-z0-9]+")
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_ALLOWED_TOOLS_ROOT = Path(__file__).resolve().parent.parent

_SHELL_BIN_REJECT = frozenset({
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "bash", "bash.exe", "sh", "sh.exe", "zsh", "fish", "wsl", "wsl.exe",
    "true", "echo", "exit", "noop", "node", "node.exe",
})
_SHELL_FLAG_REJECT = frozenset({"-c", "-e", "--eval", "-command", "-encodedcommand", "-enc"})
_PYTHON_BIN_NAMES = frozenset({"python", "python.exe", "python3", "python3.exe", "py", "py.exe"})
_PYTEST_BIN_NAMES = frozenset({"pytest", "pytest.exe"})
_MAX_WAIVER_TTL_DAYS = 90
_REDACT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("uri_auth", re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)([^/\s@]+)@")),
    ("auth_header", re.compile(r"(?i)(\b(?:proxy-)?authorization['\"]?\s*[:=]\s*)([^\r\n]+)")),
    ("auth_scheme", re.compile(r"(?i)(\b(?:bearer|basic|digest|aws4-hmac-sha256)\s+)([^\r\n'\",;\{\}\[\]]{4,})")),
    ("x_auth_header", re.compile(r"(?i)(\bX-[A-Za-z0-9\-]*(?:Token|Key|Auth|Secret)['\"]?\s*[:=]\s*)([^\r\n]+)")),
    ("cookie", re.compile(r"(?i)(\b(?:set-)?cookie['\"]?\s*[:=]\s*)([^\r\n]+)")),
    (
        "secret_assign_quoted",
        re.compile(
            r"""(?i)(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|signing[_-]?key|private[_-]?key|secret[_-]?key|session[_-]?id|token|secret|password|passwd|pwd|pin)['"]?\s*[:=]\s*)(["'])(?:\\.|(?!\2)[^\r\n])*\2"""
        ),
    ),
    (
        "secret_assign_unquoted",
        re.compile(
            r"""(?i)(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|signing[_-]?key|private[_-]?key|secret[_-]?key|session[_-]?id|token|secret|password|passwd|pwd|pin)['"]?\s*[:=]\s*)([^'",;\{\}\[\]\r\n]+)"""
        ),
    ),
    ("provider_key", re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}|AIza[0-9A-Za-z\-_]{20,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9\-]{12,}|AKIA[0-9A-Z]{16}|glpat-[A-Za-z0-9_\-]{18,}|gsk_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|cfat_[A-Za-z0-9_\-]{20,})\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]+PRIVATE KEY-----|$)")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
)


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _redact_excerpt(text: str, max_chars: int = 400) -> str:
    cleaned = str(text or "")
    for kind, pat in _REDACT_PATTERNS:
        if kind == "uri_auth":
            cleaned = pat.sub(r"\1[REDACTED]@", cleaned)
        elif kind == "secret_assign_quoted":
            cleaned = pat.sub(r"\1\2[REDACTED]\2", cleaned)
        elif pat.groups >= 1:
            cleaned = pat.sub(r"\1[REDACTED]", cleaned)
        else:
            cleaned = pat.sub("[REDACTED]", cleaned)
    try:
        cleaned, _ = redact_text(cleaned)
    except SecretLeakResidualError:
        return "[REDACTED_EXCERPT]"
    if max_chars <= 0:
        return ""
    cleaned = cleaned.strip()
    if len(cleaned) > max_chars:
        return cleaned[-max_chars:]
    return cleaned


def _parse_iso_utc(raw: Any) -> dt.datetime | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _check_id(item: Any, fallback_prefix: str, idx: int) -> str:
    if isinstance(item, dict):
        raw = str(item.get("id") or item.get("name") or item.get("cmd") or "").strip()
        if raw:
            return raw
    elif isinstance(item, str) and item.strip():
        return item.strip()
    return f"{fallback_prefix}_{idx}"


def _is_symlink_or_reparse(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(path):
                return True
        except OSError:
            return True
    try:
        lst = os.lstat(path)
        if getattr(lst, "st_file_attributes", 0) & 0x400:
            return True
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def _path_within_dir(child: Path, parent: Path) -> bool:
    try:
        c = Path(os.path.normcase(str(child.resolve())))
        p = Path(os.path.normcase(str(parent.resolve())))
        c.relative_to(p)
        return True
    except (ValueError, OSError, RuntimeError):
        return False


def validate_p2_waiver(
    waiver: dict[str, Any],
    *,
    now_utc: dt.datetime | None = None,
) -> tuple[bool, str]:
    """Validate a single P2 waiver. Strictly rejects agent/worker/LLM-authored waivers."""
    if not isinstance(waiver, dict):
        return False, "waiver_not_object"
    present_actors = [
        str(waiver[k]).strip().lower()
        for k in ("actor_role", "waived_by_role", "actor", "waived_by")
        if k in waiver and waiver[k] is not None and str(waiver[k]).strip() != ""
    ]
    if not present_actors:
        return False, "waiver_actor_forbidden:missing"
    for a in present_actors:
        if a not in ALLOWED_WAIVER_ACTORS:
            return False, f"waiver_actor_forbidden:{a}"
    raw_fp = next((waiver.get(k) for k in ("fingerprint", "defect_id", "id") if waiver.get(k) is not None), None)
    if not isinstance(raw_fp, str) or not raw_fp.strip():
        return False, "waiver_missing_fingerprint"
    raw_reason = waiver.get("reason")
    if not isinstance(raw_reason, str) or len(raw_reason.strip()) < _MIN_WAIVER_REASON_LEN:
        return False, "waiver_reason_too_short"
    exp = _parse_iso_utc(waiver.get("expires_utc"))
    if exp is None:
        return False, "waiver_invalid_expires_utc"
    ref_now = now_utc or dt.datetime.now(dt.timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=dt.timezone.utc)
    if exp <= ref_now:
        return False, "waiver_expired"
    if exp > ref_now + dt.timedelta(days=_MAX_WAIVER_TTL_DAYS):
        return False, f"waiver_ttl_exceeds_max_{_MAX_WAIVER_TTL_DAYS}d"
    return True, "valid"


def validate_dod_spec_dict(
    raw: Any,
    *,
    now_utc: dt.datetime | None = None,
    require_core_requirements: bool = False,
    require_executable_cmd: bool = False,
) -> dict[str, Any]:
    """Fail-closed validate a parsed `rsi.dod_spec.v1` object in memory (TOCTOU-safe)."""
    if not isinstance(raw, dict):
        raise ValueError("dod_spec_not_object")
    schema = raw.get("schema")
    if not isinstance(schema, str) or schema.strip() != DOD_SPEC_SCHEMA:
        raise ValueError(f"dod_spec_invalid_schema:{schema!r}!={DOD_SPEC_SCHEMA!r}")
    raw_intent = raw.get("owner_intent")
    if not isinstance(raw_intent, str) or len(raw_intent.strip()) < 8:
        raise ValueError("dod_spec_missing_owner_intent")
    for list_key in ("non_goals", "quantitative_checks", "user_journey_probes", "adversarial_checks"):
        val = raw.get(list_key)
        if not isinstance(val, list):
            raise ValueError(f"dod_spec_invalid_list:{list_key}")
    for ng_idx, ng_item in enumerate(raw["non_goals"]):
        if isinstance(ng_item, str):
            if not ng_item.strip():
                raise ValueError(f"dod_spec_invalid_non_goal[{ng_idx}]")
        elif isinstance(ng_item, dict):
            if ng_item.get("allow_whole_file") is True:
                raise ValueError(f"dod_spec_non_goal_whole_file_forbidden[{ng_idx}]")
            raw_f = ng_item.get("file") if ng_item.get("file") is not None else ng_item.get("path")
            raw_s = ng_item.get("symbol") if ng_item.get("symbol") is not None else ng_item.get("function")
            if not isinstance(raw_f, str) or ":" in raw_f or not _norm_rel_exemption_path(raw_f) or not _norm_rel_exemption_path(raw_f).endswith(".py"):
                raise ValueError(f"dod_spec_invalid_non_goal_file[{ng_idx}]")
            if not isinstance(raw_s, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", raw_s.strip()):
                raise ValueError(f"dod_spec_invalid_non_goal_symbol[{ng_idx}]")
        else:
            raise ValueError(f"dod_spec_invalid_non_goal[{ng_idx}]")
    exec_cmd_count = 0
    seen_check_ids: set[str] = set()
    for check_key in ("quantitative_checks", "user_journey_probes", "adversarial_checks"):
        for idx, item in enumerate(raw[check_key]):
            if not isinstance(item, dict) or not item:
                raise ValueError(f"dod_spec_invalid_check_item:{check_key}[{idx}]")
            cid_v = item.get("id")
            cname_v = item.get("name")
            has_id = isinstance(cid_v, str) and bool(cid_v.strip())
            has_name = isinstance(cname_v, str) and bool(cname_v.strip())
            if not (has_id or has_name):
                raise ValueError(f"dod_spec_check_missing_id:{check_key}[{idx}]")
            if "id" in item and not has_id:
                raise ValueError(f"dod_spec_check_invalid_id:{check_key}[{idx}]")
            if "name" in item and item["name"] is not None and not has_name:
                raise ValueError(f"dod_spec_check_invalid_name:{check_key}[{idx}]")
            norm_cid = cid_v.strip() if has_id else cname_v.strip()
            norm_cid_key = norm_cid.lower()
            if norm_cid_key in seen_check_ids:
                raise ValueError(f"dod_spec_duplicate_check_id:{norm_cid}")
            seen_check_ids.add(norm_cid_key)
            if "cmd" in item and item["cmd"] is not None:
                cval = item["cmd"]
                if isinstance(cval, list):
                    if not cval or not all(isinstance(t, str) and bool(t.strip()) for t in cval):
                        raise ValueError(f"dod_spec_check_invalid_cmd:{check_key}[{idx}]")
                elif not (isinstance(cval, str) and bool(cval.strip())):
                    raise ValueError(f"dod_spec_check_invalid_cmd:{check_key}[{idx}]")
                exec_cmd_count += 1
    if not (raw["quantitative_checks"] or raw["user_journey_probes"] or raw["adversarial_checks"]):
        raise ValueError("dod_spec_no_declared_checks")
    if require_executable_cmd and exec_cmd_count == 0:
        raise ValueError("dod_spec_no_executable_cmd")
    core_reqs = raw.get("core_requirements")
    if require_core_requirements:
        if not isinstance(core_reqs, list) or not core_reqs:
            raise ValueError("dod_spec_missing_core_requirements")
    if core_reqs is not None:
        if not isinstance(core_reqs, list):
            raise ValueError("dod_spec_invalid_list:core_requirements")
        seen_req_ids: set[str] = set()
        for idx, req in enumerate(core_reqs):
            if not isinstance(req, dict):
                raise ValueError(f"dod_spec_core_requirement_not_object[{idx}]")
            raw_rid = req.get("id")
            if not isinstance(raw_rid, str):
                raise ValueError(f"dod_spec_core_requirement_invalid_id[{idx}]:{raw_rid!r}")
            rid = raw_rid.strip()
            if not rid or not _REQ_ID_RE.match(rid):
                raise ValueError(f"dod_spec_core_requirement_invalid_id[{idx}]:{rid!r}")
            rid_key = rid.lower()
            if rid_key in seen_req_ids:
                raise ValueError(f"dod_spec_core_requirement_duplicate_id:{rid}")
            seen_req_ids.add(rid_key)
            raw_d = req.get("description")
            raw_t = req.get("title")
            if raw_d is not None and not isinstance(raw_d, str):
                raise ValueError(f"dod_spec_core_requirement_invalid_desc[{idx}]:{rid}")
            if raw_t is not None and not isinstance(raw_t, str):
                raise ValueError(f"dod_spec_core_requirement_invalid_title[{idx}]:{rid}")
            desc = ((raw_d.strip() if isinstance(raw_d, str) else "") or (raw_t.strip() if isinstance(raw_t, str) else ""))
            if len(desc) < _MIN_REQ_DESC_LEN:
                raise ValueError(f"dod_spec_core_requirement_desc_too_short:{rid}")
            if "acceptance" in req and req["acceptance"] is not None and not isinstance(req["acceptance"], str):
                raise ValueError(f"dod_spec_core_requirement_invalid_acceptance:{rid}")
            if "expected_files" in req and req["expected_files"] is not None:
                ef = req["expected_files"]
                if not isinstance(ef, list) or not all(isinstance(x, str) and x.strip() for x in ef):
                    raise ValueError(f"dod_spec_core_requirement_invalid_expected_files:{rid}")

    waivers = raw.get("p2_waivers", [])
    if not isinstance(waivers, list):
        raise ValueError("dod_spec_invalid_list:p2_waivers")
    for idx, w in enumerate(waivers):
        ok, why = validate_p2_waiver(w, now_utc=now_utc)
        if not ok:
            raise ValueError(f"dod_spec_invalid_p2_waiver[{idx}]:{why}")
    if "feasibility_checks" in raw or "consumer_sweep" in raw:
        validate_feasibility_matrix(raw.get("feasibility_checks"), raw.get("consumer_sweep"))
    return raw


def extract_core_requirement_ids(spec: dict[str, Any] | None) -> list[str]:
    """Return ordered list of declared `core_requirements[*].id` from a validated `dod_spec`."""
    if not isinstance(spec, dict):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in (spec.get("core_requirements") or []):
        if isinstance(item, dict):
            rid = str(item.get("id") or "").strip()
            rid_key = rid.lower()
            if rid and rid_key not in seen:
                seen.add(rid_key)
                out.append(rid)
    return out


def _norm_rel_exemption_path(raw_path: str) -> str | None:
    s = str(raw_path or "").strip().replace("\\", "/")
    if not s or s.startswith("/") or (len(s) >= 2 and s[1] == ":"):
        return None
    norm = posixpath.normpath(s)
    if norm in ("", ".") or norm == ".." or norm.startswith("../"):
        return None
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lower()


def extract_non_goal_exemptions(spec: dict[str, Any] | None) -> set[str]:
    """Extract strictly normalized `rel/path.py:symbol` exemptions explicitly declared in `dod_spec.non_goals`."""
    if not isinstance(spec, dict):
        return set()
    exemptions: set[str] = set()
    for item in (spec.get("non_goals") or []):
        if isinstance(item, dict):
            raw_f = item.get("file") if item.get("file") is not None else item.get("path")
            raw_s = item.get("symbol") if item.get("symbol") is not None else item.get("function")
            if not isinstance(raw_f, str) or not raw_f.strip() or ":" in raw_f:
                continue
            f_tok = _norm_rel_exemption_path(raw_f)
            if not f_tok or not f_tok.endswith(".py"):
                continue
            s_tok = raw_s.strip() if isinstance(raw_s, str) else ""
            if s_tok and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s_tok):
                exemptions.add(f"{f_tok}:{s_tok}")
        elif isinstance(item, str):
            raw = item.strip()
            # Only standalone exact `rel/path.py:symbol` token (never prose sentences mentioning a file:symbol)
            m = re.fullmatch(r"([A-Za-z0-9_./\\-]+\.py):([A-Za-z_][A-Za-z0-9_]*)", raw)
            if m:
                fp = _norm_rel_exemption_path(m.group(1))
                sym = m.group(2)
                if fp and sym:
                    exemptions.add(f"{fp}:{sym}")
    return exemptions


def _validate_dod_command(
    raw_cmd: Any,
    *,
    target_root: Path,
    allowed_extra_roots: Iterable[Path] | None = None,
) -> tuple[bool, list[str], str]:
    """Validate and normalize an executable DoD check argv against a strict anti-gaming allowlist."""
    if not isinstance(raw_cmd, list) or not raw_cmd or not all(isinstance(x, str) and x and x == x.strip() for x in raw_cmd):
        return False, [], "dod_cmd_must_be_nonempty_clean_argv_list"
    argv = list(raw_cmd)
    head_name = Path(argv[0]).name.lower()
    if head_name in _SHELL_BIN_REJECT:
        return False, [], f"dod_cmd_forbidden_executable:{head_name}"
    seen_target = False
    for idx_t, tok in enumerate(argv[1:], 1):
        low = tok.lower()
        if low in _SHELL_FLAG_REJECT or low.startswith(("-c=", "-e=", "--eval=")):
            return False, [], f"dod_cmd_forbidden_inline_flag:{tok}"
        if (not seen_target) and head_name in _PYTHON_BIN_NAMES:
            if low in ("-m",) or not tok.startswith("-"):
                seen_target = True
            elif low.startswith(("-c", "-e")):
                return False, [], f"dod_cmd_forbidden_inline_flag:{tok}"

    roots = [target_root.resolve(), _ALLOWED_TOOLS_ROOT]
    if allowed_extra_roots:
        roots.extend(Path(r).resolve() for r in allowed_extra_roots)

    def _validate_pytest_args(rest_args: list[str]) -> tuple[bool, str]:
        _allowed_standalone = frozenset({
            "-q", "-qq", "-v", "-vv", "-vvv", "-s", "-x", "--quiet", "--verbose",
            "--no-header", "--no-summary", "--disable-warnings", "--strict-markers",
        })
        # Disallow -k/-m/--maxfail subsetting so DoD pytest runs cannot Goodhart away failing tests
        _allowed_val_opts = frozenset({"-w", "--tb", "--color"})
        has_valid_target = False
        expect_val_for: str | None = None
        for a in rest_args:
            if expect_val_for is not None:
                if not a or a.startswith("-"):
                    return False, f"dod_cmd_pytest_missing_opt_value:{expect_val_for}"
                expect_val_for = None
                continue
            al = a.lower()
            if a.startswith("-"):
                if al in _allowed_standalone:
                    continue
                if al in _allowed_val_opts:
                    expect_val_for = a
                    continue
                if "=" in al:
                    k_part, v_part = al.split("=", 1)
                    if k_part in _allowed_val_opts and v_part:
                        continue
                return False, f"dod_cmd_pytest_disallowed_opt:{a}"
            path_part = a.split("::", 1)[0]
            cand = Path(path_part) if Path(path_part).is_absolute() else (target_root / path_part)
            if _is_symlink_or_reparse(cand):
                return False, f"dod_cmd_pytest_symlink_target:{path_part}"
            try:
                res_t = cand.resolve(strict=True)
            except OSError:
                return False, f"dod_cmd_pytest_target_missing:{path_part}"
            if _is_symlink_or_reparse(res_t):
                return False, f"dod_cmd_pytest_symlink_target:{path_part}"
            if not any(_path_within_dir(res_t, r) for r in roots):
                return False, f"dod_cmd_pytest_target_outside_roots:{res_t}"
            has_valid_target = True
        if expect_val_for is not None:
            return False, f"dod_cmd_pytest_missing_opt_value:{expect_val_for}"
        if not has_valid_target:
            return False, "dod_cmd_pytest_missing_target"
        return True, "ok_pytest"

    # 1. Pytest form: ["pytest", ...] or ["python", "-m", "pytest", ...]
    if head_name in _PYTEST_BIN_NAMES:
        ok_p, why_p = _validate_pytest_args(argv[1:])
        if not ok_p:
            return False, [], why_p
        return True, [sys.executable, "-m", "pytest", *argv[1:]], "ok_pytest"

    is_py_bin = head_name in _PYTHON_BIN_NAMES or (
        Path(argv[0]).is_absolute() and Path(argv[0]).name.lower() in _PYTHON_BIN_NAMES
    )
    if not is_py_bin:
        return False, [], f"dod_cmd_unapproved_binary:{head_name}"

    if len(argv) < 2:
        return False, [], "dod_cmd_python_missing_args"

    # 2. Python -m pytest / -m unittest
    if argv[1] == "-m":
        if len(argv) < 3:
            return False, [], "dod_cmd_python_m_missing_module"
        mod = argv[2].lower()
        rest = argv[3:]
        if mod == "pytest":
            ok_p, why_p = _validate_pytest_args(rest)
            if not ok_p:
                return False, [], why_p
            return True, [sys.executable, "-m", "pytest", *rest], "ok_pytest"
        if mod == "unittest":
            _allowed_ut = frozenset({"-v", "-q", "-f", "--verbose", "--quiet", "--failfast"})
            has_ut_target = False
            for a in rest:
                if a.startswith("-"):
                    if a.lower() not in _allowed_ut:
                        return False, [], f"dod_cmd_unittest_disallowed_opt:{a}"
                    continue
                if not a.endswith(".py"):
                    return False, [], f"dod_cmd_unittest_must_target_local_py_file:{a}"
                cand = Path(a) if Path(a).is_absolute() else (target_root / a)
                if _is_symlink_or_reparse(cand):
                    return False, [], f"dod_cmd_unittest_symlink_target:{a}"
                try:
                    res_u = cand.resolve(strict=True)
                except OSError:
                    return False, [], f"dod_cmd_unittest_target_missing:{a}"
                if not res_u.is_file() or _is_symlink_or_reparse(res_u):
                    return False, [], f"dod_cmd_unittest_invalid_target:{a}"
                if not any(_path_within_dir(res_u, r) for r in roots):
                    return False, [], f"dod_cmd_unittest_target_outside_roots:{res_u}"
                has_ut_target = True
            if not has_ut_target:
                return False, [], "dod_cmd_unittest_missing_target"
            return True, [sys.executable, "-m", "unittest", *rest], "ok_unittest"
        return False, [], f"dod_cmd_unapproved_python_module:{mod}"

    # 3. Repo-local Python verification script inside target_root or operator-tools
    if argv[1].startswith("-"):
        return False, [], f"dod_cmd_python_flag_disallowed:{argv[1]}"
    raw_script = Path(argv[1])
    cand_script = raw_script if raw_script.is_absolute() else (target_root / raw_script)
    if _is_symlink_or_reparse(cand_script):
        return False, [], f"dod_cmd_script_symlink_rejected:{cand_script}"
    try:
        resolved = cand_script.resolve(strict=True)
    except OSError:
        return False, [], f"dod_cmd_script_missing:{cand_script}"
    if not resolved.is_file() or resolved.suffix.lower() != ".py":
        return False, [], f"dod_cmd_script_not_py_file:{resolved.name}"
    if _is_symlink_or_reparse(resolved):
        return False, [], f"dod_cmd_script_symlink_rejected:{resolved}"

    if not any(_path_within_dir(resolved, r) for r in roots):
        return False, [], f"dod_cmd_script_outside_allowed_roots:{resolved}"

    return True, [sys.executable, str(resolved), *argv[2:]], "ok_local_py_script"


def execute_dod_checks(
    spec: dict[str, Any],
    *,
    target_root: Path,
    dod_spec_sha256: str,
    pre_tree_sha: str,
    hash_tree_fn: Callable[[], str] | None = None,
    timeout_s: float = DEFAULT_DOD_CHECK_TIMEOUT_S,
    allowed_extra_roots: Iterable[Path] | None = None,
) -> dict[str, Any]:
    """Mechanically execute all DoD checks declaring `cmd` and bind results to `target_tree_sha256`."""
    troot = Path(target_root).resolve()
    try:
        raw_t = float(timeout_s)
        if not math.isfinite(raw_t) or raw_t <= 0.0:
            raw_t = DEFAULT_DOD_CHECK_TIMEOUT_S
    except (TypeError, ValueError):
        raw_t = DEFAULT_DOD_CHECK_TIMEOUT_S
    eff_timeout = max(0.5, min(300.0, raw_t))

    def _default_hash_tree() -> str:
        h = hashlib.sha256()
        if not troot.is_dir():
            return ""
        _skip_dirs = frozenset({"__pycache__", ".pytest_cache", ".git", "node_modules"})
        try:
            for dp, dns, fns in os.walk(troot, followlinks=False):
                dp_p = Path(dp)
                keep_dns: list[str] = []
                for dname in sorted(dns):
                    if dname in _skip_dirs:
                        continue
                    sub_p = dp_p / dname
                    if _is_symlink_or_reparse(sub_p):
                        rel_d_raw = sub_p.relative_to(troot).as_posix()
                        rel_d = rel_d_raw.lower() if sys.platform == "win32" else rel_d_raw
                        try:
                            lt = os.readlink(sub_p)
                        except OSError:
                            lt = "<reparse>"
                        lt_b = lt.encode("utf-8", errors="surrogateescape")
                        h.update(f"L\0{rel_d}\0{len(lt_b)}\0".encode("utf-8"))
                        h.update(lt_b)
                    else:
                        keep_dns.append(dname)
                dns[:] = keep_dns
                for fname in sorted(fns):
                    fp = dp_p / fname
                    rel_raw = fp.relative_to(troot).as_posix()
                    rel = rel_raw.lower() if sys.platform == "win32" else rel_raw
                    if _is_symlink_or_reparse(fp):
                        try:
                            lt = os.readlink(fp)
                        except OSError:
                            lt = "<reparse>"
                        lt_b = lt.encode("utf-8", errors="surrogateescape")
                        h.update(f"L\0{rel}\0{len(lt_b)}\0".encode("utf-8"))
                        h.update(lt_b)
                        continue
                    if not fp.is_file():
                        continue
                    fbytes = fp.read_bytes()
                    h.update(f"F\0{rel}\0{len(fbytes)}\0".encode("utf-8"))
                    h.update(fbytes)
        except OSError:
            # Fail closed on unreadable files so mutations cannot be masked by constant error strings
            return ""
        return h.hexdigest()

    eff_hash_fn = hash_tree_fn if hash_tree_fn is not None else _default_hash_tree
    norm_pre_sha = str(pre_tree_sha or "").strip().lower()
    initial_tree_sha = str(eff_hash_fn() or "").strip().lower()
    expected_anchor_sha = norm_pre_sha or initial_tree_sha
    checks_out: list[dict[str, Any]] = []
    tree_mutated = (not initial_tree_sha) or bool(norm_pre_sha and norm_pre_sha != initial_tree_sha)
    passed_count = 0
    failed_count = 0
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    for section, prefix in (
        ("quantitative_checks", "quant"),
        ("user_journey_probes", "journey"),
        ("adversarial_checks", "adv"),
    ):
        for idx, item in enumerate(spec.get(section) or [], 1):
            if not isinstance(item, dict) or "cmd" not in item or item.get("cmd") is None:
                continue
            cid = _check_id(item, prefix, idx)
            raw_cmd = item.get("cmd")
            cmd_sha = _canonical_sha256(raw_cmd) if isinstance(raw_cmd, list) else hashlib.sha256(str(raw_cmd).encode("utf-8")).hexdigest()
            ok_cmd, norm_argv, why = _validate_dod_command(raw_cmd, target_root=troot, allowed_extra_roots=allowed_extra_roots)
            if not ok_cmd:
                failed_count += 1
                checks_out.append({
                    "id": cid,
                    "section": section,
                    "cmd_sha256": cmd_sha,
                    "rc": -2,
                    "passed": False,
                    "tree_mutated": False,
                    "verified_by": "rejected_unsafe_cmd",
                    "duration_s": 0.0,
                    "excerpt": why,
                })
                continue

            raw_item_t = item.get("timeout_s")
            try:
                parsed_it = float(raw_item_t) if raw_item_t is not None else eff_timeout
                if isinstance(raw_item_t, bool) or not math.isfinite(parsed_it) or parsed_it <= 0.0:
                    raise ValueError("invalid_timeout_s")
            except (TypeError, ValueError):
                failed_count += 1
                checks_out.append({
                    "id": cid,
                    "section": section,
                    "cmd_sha256": cmd_sha,
                    "rc": -2,
                    "passed": False,
                    "tree_mutated": False,
                    "verified_by": "rejected_invalid_timeout",
                    "duration_s": 0.0,
                    "excerpt": f"invalid_item_timeout_s:{raw_item_t!r}",
                })
                continue
            item_timeout = min(eff_timeout, max(0.5, parsed_it))
            t0 = time.monotonic()
            before_sha = eff_hash_fn()
            try:
                proc = subprocess.run(
                    norm_argv,
                    cwd=str(troot),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=item_timeout,
                    shell=False,
                    env=env,
                    creationflags=_NO_WINDOW,
                )
                rc = int(proc.returncode)
                combined = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
            except subprocess.TimeoutExpired:
                rc = -1
                combined = f"timeout_after_{item_timeout:.1f}s"
            except OSError as exc:
                rc = -1
                combined = f"exec_error:{type(exc).__name__}:{exc}"
            dur = round(time.monotonic() - t0, 3)

            after_sha = eff_hash_fn()
            norm_before = str(before_sha or "").strip().lower()
            norm_after = str(after_sha or "").strip().lower()
            anchor_drift = bool(expected_anchor_sha and (norm_before != expected_anchor_sha or norm_after != expected_anchor_sha))
            mutated_here = (not norm_before) or (not norm_after) or (norm_after != norm_before) or anchor_drift
            if mutated_here:
                tree_mutated = True

            passed = (rc == 0) and (not mutated_here)
            if passed:
                passed_count += 1
            else:
                failed_count += 1
            checks_out.append({
                "id": cid,
                "section": section,
                "cmd_sha256": cmd_sha,
                "rc": rc,
                "passed": passed,
                "tree_mutated": mutated_here,
                "verified_by": "executed",
                "duration_s": dur,
                "excerpt": _redact_excerpt(combined, 400),
            })

    proof_body: dict[str, Any] = {
        "schema": DOD_EXECUTION_PROOF_SCHEMA,
        "dod_spec_sha256": str(dod_spec_sha256 or ""),
        "target_tree_sha256": initial_tree_sha,
        "executed_utc": _utc_now_iso(),
        "tree_mutated": tree_mutated,
        "executed_count": len(checks_out),
        "passed_count": passed_count,
        "failed_count": failed_count,
        "checks": checks_out,
    }
    proof_body["proof_sha256"] = _canonical_sha256(proof_body)
    return proof_body


def _read_clean_dod_spec_bytes(path: str | Path) -> tuple[Path, bytes]:
    import stat as _stat_mod
    raw_p = Path(path)
    if _is_symlink_or_reparse(raw_p):
        raise ValueError(f"dod_spec_unsafe_symlink:{raw_p}")
    for anc in raw_p.parents:
        if anc != anc.parent and _is_symlink_or_reparse(anc):
            raise ValueError(f"dod_spec_unsafe_ancestor_symlink:{anc}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(raw_p), flags)
    except FileNotFoundError as exc:
        raise ValueError(f"dod_spec_missing:{raw_p}") from exc
    except OSError as exc:
        raise ValueError(f"dod_spec_unreadable:{type(exc).__name__}:{exc}") from exc
    try:
        st = os.fstat(fd)
        if not _stat_mod.S_ISREG(st.st_mode):
            raise ValueError(f"dod_spec_not_regular_file:{raw_p}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read()
    finally:
        if fd >= 0:
            os.close(fd)
    return raw_p.resolve(strict=True), raw_bytes


def load_and_validate_dod_spec(
    path: str | Path,
    *,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Load and fail-closed validate an `rsi.dod_spec.v1` JSON contract."""
    _, raw_bytes = _read_clean_dod_spec_bytes(path)
    try:
        raw = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"dod_spec_unreadable:{type(exc).__name__}:{exc}") from exc
    return validate_dod_spec_dict(raw, now_utc=now_utc)


def compute_dod_spec_pin(
    path: str | Path,
    *,
    now_utc: dt.datetime | None = None,
) -> dict[str, str]:
    """Validate and compute immutable SHA-256 pin for `dod_spec.json` (VerifierAttestation binding)."""
    p, raw_bytes = _read_clean_dod_spec_bytes(path)
    try:
        raw = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"dod_spec_unreadable:{type(exc).__name__}:{exc}") from exc
    validate_dod_spec_dict(raw, now_utc=now_utc)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return {
        "dod_spec_path": str(p),
        "dod_spec_sha256": digest,
        "schema": DOD_SPEC_SCHEMA,
    }


_FEASIBILITY_STATUSES = frozenset({"FEASIBLE", "GAP_FIXED", "UNVERIFIED_NEEDS_TEST"})


def validate_feasibility_matrix(
    feasibility_checks: Any = None,
    consumer_sweep: Any = None,
) -> dict[str, Any]:
    """Validate optional pre-RSI feasibility_checks & consumer_sweep matrix (fail-closed on malformed items)."""
    missing_reasons: list[str] = []
    norm_checks: list[dict[str, str]] = []
    unverified_ids: list[str] = []
    feasible_count = 0
    gap_fixed_count = 0

    if feasibility_checks is None:
        missing_reasons.append("FEASIBILITY_CHECKS_MISSING")
    elif not isinstance(feasibility_checks, list):
        raise ValueError("feasibility_checks_not_list")
    elif not feasibility_checks:
        missing_reasons.append("FEASIBILITY_CHECKS_EMPTY")
    else:
        seen_ids: set[str] = set()
        for idx, item in enumerate(feasibility_checks, 1):
            if not isinstance(item, dict):
                raise ValueError(f"feasibility_checks_item_not_dict[{idx}]")
            raw_cid, raw_tgt, raw_cmd, raw_ev, raw_st = (
                item.get("id"),
                item.get("target"),
                item.get("check_cmd"),
                item.get("evidence_sha256_or_excerpt"),
                item.get("status"),
            )
            if not all(isinstance(v, str) and v.strip() for v in (raw_cid, raw_tgt, raw_cmd, raw_ev, raw_st)):
                raise ValueError(f"feasibility_checks_missing_or_nonstring_field[{idx}]")
            cid, target, check_cmd, evidence, status = (
                raw_cid.strip(),
                raw_tgt.strip(),
                raw_cmd.strip(),
                raw_ev.strip(),
                raw_st.strip().upper(),
            )
            if status not in _FEASIBILITY_STATUSES:
                raise ValueError(f"feasibility_checks_invalid_status[{idx}]:{status!r}")
            if cid in seen_ids:
                raise ValueError(f"feasibility_checks_duplicate_id:{cid}")
            seen_ids.add(cid)
            if status == "FEASIBLE":
                feasible_count += 1
            elif status == "GAP_FIXED":
                gap_fixed_count += 1
            elif status == "UNVERIFIED_NEEDS_TEST":
                unverified_ids.append(cid)
            norm_checks.append({
                "id": cid,
                "target": target,
                "check_cmd": check_cmd,
                "evidence_sha256_or_excerpt": evidence,
                "status": status,
            })

    norm_sweep: list[str] = []
    seen_eps: set[str] = set()
    if consumer_sweep is None:
        missing_reasons.append("CONSUMER_SWEEP_MISSING")
    elif not isinstance(consumer_sweep, list):
        raise ValueError("consumer_sweep_not_list")
    elif not consumer_sweep:
        missing_reasons.append("CONSUMER_SWEEP_EMPTY")
    else:
        for idx, item in enumerate(consumer_sweep, 1):
            if isinstance(item, str):
                s = item.strip()
                if not s:
                    raise ValueError(f"consumer_sweep_empty_item[{idx}]")
                if s not in seen_eps:
                    seen_eps.add(s)
                    norm_sweep.append(s)
            elif isinstance(item, dict):
                raw_ep = item.get("entrypoint") if "entrypoint" in item else (item.get("path") if "path" in item else (item.get("target") if "target" in item else item.get("id")))
                if not isinstance(raw_ep, str) or not raw_ep.strip():
                    raise ValueError(f"consumer_sweep_missing_entrypoint[{idx}]")
                ep = raw_ep.strip()
                if ep not in seen_eps:
                    seen_eps.add(ep)
                    norm_sweep.append(ep)
            else:
                raise ValueError(f"consumer_sweep_invalid_item[{idx}]")

    verified_count = feasible_count + gap_fixed_count
    if norm_checks and verified_count == 0:
        missing_reasons.append("FEASIBILITY_ALL_UNVERIFIED")
    valid = len(missing_reasons) == 0 and verified_count > 0 and len(norm_sweep) > 0
    return {
        "present": feasibility_checks is not None or consumer_sweep is not None,
        "valid": valid,
        "total_checks": len(norm_checks),
        "feasible_count": feasible_count,
        "gap_fixed_count": gap_fixed_count,
        "verified_count": verified_count,
        "unverified_ids": unverified_ids,
        "fully_verified": valid and len(unverified_ids) == 0,
        "consumer_sweep_count": len(norm_sweep),
        "consumer_sweep": norm_sweep,
        "missing_reasons": missing_reasons,
        "gate_tier": "FEASIBILITY_GREEN_GATE" if valid else "TEXT_GREEN_GATE",
    }


def evaluate_dod_status(
    spec: dict[str, Any],
    *,
    check_results: dict[str, bool] | None = None,
    open_p2_fps: list[str] | None = None,
    now_utc: dt.datetime | None = None,
    execution_proof: dict[str, Any] | None = None,
    requirements_audit: dict[str, dict[str, Any]] | None = None,
    require_core_requirements: bool = False,
    require_execution_proof: bool = True,
    expected_dod_spec_sha256: str | None = None,
    expected_tree_sha256: str | None = None,
    feasibility_checks: list[dict[str, Any]] | None = None,
    consumer_sweep: list[Any] | None = None,
    require_feasibility: bool = False,
) -> dict[str, Any]:
    """Evaluate unsatisfied DoD check count (`u_dod`), mechanical execution proofs, core requirement coverage & validated P2 waivers."""
    results = check_results or {}
    declared_ids: list[str] = []
    cmd_declared_ids: dict[str, str] = {}
    seen_ids: set[str] = set()
    duplicate_ids: list[str] = []
    for section, prefix in (
        ("quantitative_checks", "quant"),
        ("user_journey_probes", "journey"),
        ("adversarial_checks", "adv"),
    ):
        for idx, item in enumerate(spec.get(section) or [], 1):
            cid = _check_id(item, prefix, idx)
            if cid in seen_ids:
                duplicate_ids.append(cid)
            else:
                seen_ids.add(cid)
                declared_ids.append(cid)
            if isinstance(item, dict) and item.get("cmd") is not None:
                raw_c = item.get("cmd")
                cmd_declared_ids[cid] = _canonical_sha256(raw_c) if isinstance(raw_c, list) else hashlib.sha256(str(raw_c).encode("utf-8")).hexdigest()

    if not declared_ids:
        return {
            "schema": DOD_SPEC_SCHEMA,
            "u_dod": 1,
            "total_checks": 0,
            "passed_checks": 0,
            "failed_checks": ["__empty_declared_checks__"],
            "execution_mismatches": [],
            "execution_proof_sha256": None,
            "core_requirements_summary": None,
            "active_p2": sorted({str(x).strip() for x in (open_p2_fps or []) if str(x).strip()}),
            "waived_p2": [],
            "total_p2": len({str(x).strip() for x in (open_p2_fps or []) if str(x).strip()}),
            "rejected_waivers": [],
            "dod_green": False,
        }
    if duplicate_ids:
        raise ValueError(f"dod_spec_duplicate_check_ids:{sorted(set(duplicate_ids))}")

    exec_by_id: dict[str, dict[str, Any]] = {}
    exec_tree_mutated = False
    exec_proof_sha: str | None = None
    exec_proof_valid = False
    def _is_hex64(v: Any) -> bool:
        s = str(v or "").strip().lower()
        return len(s) == 64 and all(ch in "0123456789abcdef" for ch in s)

    if isinstance(execution_proof, dict):
        exec_tree_mutated = bool(execution_proof.get("tree_mutated"))
        raw_psha = str(execution_proof.get("proof_sha256") or "").strip().lower()
        body_no_sha = {k: v for k, v in execution_proof.items() if k != "proof_sha256"}
        schema_ok = execution_proof.get("schema") == DOD_EXECUTION_PROOF_SCHEMA
        sha_ok = False
        if _is_hex64(raw_psha):
            try:
                sha_ok = hmac.compare_digest(raw_psha, _canonical_sha256(body_no_sha))
            except (TypeError, ValueError):
                sha_ok = False
        proof_spec_sha = str(execution_proof.get("dod_spec_sha256") or "").strip().lower()
        proof_tree_sha = str(execution_proof.get("target_tree_sha256") or "").strip().lower()
        exp_spec_norm = str(expected_dod_spec_sha256).strip().lower() if expected_dod_spec_sha256 is not None else None
        exp_tree_norm = str(expected_tree_sha256).strip().lower() if expected_tree_sha256 is not None else None
        spec_bind_ok = _is_hex64(proof_spec_sha) and (
            exp_spec_norm is None or (_is_hex64(exp_spec_norm) and hmac.compare_digest(proof_spec_sha, exp_spec_norm))
        )
        tree_bind_ok = _is_hex64(proof_tree_sha) and (
            exp_tree_norm is None or (_is_hex64(exp_tree_norm) and hmac.compare_digest(proof_tree_sha, exp_tree_norm))
        )
        if schema_ok and sha_ok and spec_bind_ok and tree_bind_ok:
            raw_checks = execution_proof.get("checks")
            if isinstance(raw_checks, list):
                dup_or_bad = False
                for entry in raw_checks:
                    if not isinstance(entry, dict):
                        dup_or_bad = True
                        continue
                    if entry.get("tree_mutated") is True:
                        exec_tree_mutated = True
                    eid = str(entry.get("id") or "").strip()
                    if not eid or eid in exec_by_id:
                        dup_or_bad = True
                        continue
                    exec_by_id[eid] = entry
                if not dup_or_bad:
                    exec_proof_valid = True
                    exec_proof_sha = raw_psha

    passed_ids: list[str] = []
    failed_ids: list[str] = []
    execution_mismatches: list[str] = []

    enforce_exec_proof = bool(require_execution_proof or (execution_proof is not None))
    for cid in declared_ids:
        if cid in cmd_declared_ids and enforce_exec_proof:
            # Executable cmd check: MUST pass via mechanical execution_proof (reject pure self-reported dod_results!)
            ex = exec_by_id.get(cid)
            ex_passed = bool(
                exec_proof_valid
                and ex is not None
                and ex.get("verified_by") == "executed"
                and ex.get("passed") is True
                and ex.get("cmd_sha256") == cmd_declared_ids.get(cid)
                and not exec_tree_mutated
                and not bool(ex.get("tree_mutated"))
            )
            if results.get(cid) is True and not ex_passed:
                execution_mismatches.append(f"{cid}:self_reported_true_but_execution_failed_or_missing")
            if ex_passed and results.get(cid) is not False:
                passed_ids.append(cid)
            else:
                failed_ids.append(cid)
        else:
            if results.get(cid) is True:
                passed_ids.append(cid)
            else:
                failed_ids.append(cid)

    if exec_tree_mutated:
        failed_ids.append("__dod_exec_mutated_tree__")

    eff_feas = feasibility_checks if feasibility_checks is not None else spec.get("feasibility_checks")
    eff_sweep = consumer_sweep if consumer_sweep is not None else spec.get("consumer_sweep")
    feasibility_status = validate_feasibility_matrix(eff_feas, eff_sweep)
    if require_feasibility and not feasibility_status["valid"]:
        for m_reason in feasibility_status["missing_reasons"]:
            failed_ids.append(f"__feasibility:{m_reason.lower()}__")

    # Core requirements coverage audit (from Blind Red-Team completeness worker)
    core_req_ids = extract_core_requirement_ids(spec)
    core_req_summary: dict[str, Any] | None = None
    if core_req_ids or require_core_requirements:
        if not core_req_ids:
            failed_ids.append("__missing_core_requirements__")
            core_req_summary = {
                "total": 0,
                "verified": 0,
                "incomplete": ["__missing_core_requirements__"],
                "statuses": {},
                "all_verified": False,
            }
        else:
            audit_map = requirements_audit if isinstance(requirements_audit, dict) else {}
            req_statuses: dict[str, str] = {}
            incomplete_reqs: list[str] = []
            verified_reqs = 0
            for rid in core_req_ids:
                entry = audit_map.get(rid)
                st = str(entry.get("status") or "MISSING").strip().upper() if isinstance(entry, dict) else "MISSING"
                ev = str(entry.get("evidence") or "").strip() if isinstance(entry, dict) else ""
                req_statuses[rid] = st
                if st == "IMPLEMENTED_VERIFIED" and bool(re.search(r"[A-Za-z0-9_./\\-]+\.(?:py|json|md|ps1|sh|ts|tsx|js|jsx|yaml|yml|toml|cfg|ini|sql|go|rs|java|kt|c|cpp|h|css|html|tmpl|cs|scss|razor|vmat|scene):L?[1-9]\d*(?:-L?[1-9]\d*)?\b", ev)):
                    verified_reqs += 1
                else:
                    incomplete_reqs.append(f"req:{rid}:{st}")
                    failed_ids.append(f"req:{rid}:{st}")
            core_req_summary = {
                "total": len(core_req_ids),
                "verified": verified_reqs,
                "incomplete": incomplete_reqs,
                "statuses": req_statuses,
                "all_verified": len(incomplete_reqs) == 0,
            }

    valid_waived_fps: set[str] = set()
    rejected_waivers: list[dict[str, str]] = []
    for idx, w in enumerate(spec.get("p2_waivers") or []):
        ok, why = validate_p2_waiver(w, now_utc=now_utc)
        if ok:
            fp = str(w.get("fingerprint") or w.get("defect_id") or w.get("id") or "").strip()
            valid_waived_fps.add(fp)
        else:
            rejected_waivers.append({"index": str(idx), "reason": why})

    all_p2 = sorted({str(x).strip() for x in (open_p2_fps or []) if str(x).strip()})
    waived_p2 = [fp for fp in all_p2 if fp in valid_waived_fps]
    active_p2 = [fp for fp in all_p2 if fp not in valid_waived_fps]
    u_dod = len(failed_ids)
    return {
        "schema": DOD_SPEC_SCHEMA,
        "dod_spec_sha256": str(expected_dod_spec_sha256).strip().lower() if expected_dod_spec_sha256 else None,
        "u_dod": u_dod,
        "total_checks": len(declared_ids),
        "passed_checks": len(passed_ids),
        "failed_checks": failed_ids,
        "execution_mismatches": execution_mismatches,
        "execution_proof_sha256": exec_proof_sha,
        "core_requirements_summary": core_req_summary,
        "active_p2": active_p2,
        "waived_p2": waived_p2,
        "total_p2": len(all_p2),
        "rejected_waivers": rejected_waivers,
        "feasibility_status": feasibility_status,
        "gate_tier": feasibility_status["gate_tier"] if (require_feasibility or feasibility_status["present"]) else "GREEN_GATE",
        "dod_green": (
            u_dod == 0
            and len(execution_mismatches) == 0
            and (not exec_tree_mutated)
            and len(active_p2) == 0
            and (not (require_feasibility or feasibility_status["present"]) or bool(feasibility_status["valid"]))
        ),
    }


def compute_mutation_roi(
    delta_potential: float,
    *,
    mutated: bool,
    tokens_used: float = 0.0,
    wall_minutes: float = 0.0,
    t_ref: float = DEFAULT_T_REF_TOKENS,
    w_ref: float = DEFAULT_W_REF_MINUTES,
) -> float | None:
    """Compute dimensionless ROI = delta_potential / (tokens/T_ref + wall_min/W_ref).

    Returns `None` (NOT `0.0`) on non-mutating clean waves so clean verification waves
    never trigger false STRATEGY_SHIFT exhaustion.
    """
    if not mutated:
        return None
    dv = float(delta_potential)
    tok = float(tokens_used)
    wm = float(wall_minutes)
    tr = float(t_ref)
    wr = float(w_ref)
    if not (math.isfinite(dv) and math.isfinite(tok) and math.isfinite(wm) and math.isfinite(tr) and math.isfinite(wr)):
        return None
    if tok < 0.0 or wm < 0.0 or tr <= 0.0 or wr <= 0.0:
        return None
    cost = (tok / tr) + (wm / wr)
    if cost <= 0.0:
        return None
    return round(dv / cost, 6)


def _normalize_probe_token(raw: Any) -> str | None:
    if isinstance(raw, dict):
        res_val = str(raw.get("result") or "").strip().upper()
        if res_val not in ("CONFIRMED_SAFE", "PASS", "SAFE", "CLEAN", "VERIFIED"):
            return None
        raw = raw.get("probe") or raw.get("name") or raw.get("id")
    if not isinstance(raw, str):
        return None
    norm = _WS_RE.sub(" ", raw.strip().lower())
    if len(norm) < _MIN_PROBE_TOKEN_LEN:
        return None
    alnum = "".join(_ALNUM_RE.findall(norm))
    if len(set(alnum)) < 3:
        return None
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def compute_verified_probe_effort(
    valid_workers: list[dict[str, Any]],
    *,
    max_probes_per_worker: int = DEFAULT_MAX_PROBES_PER_WORKER,
    verifier_verified_probes: Iterable[str] | None = None,
) -> tuple[float, dict[str, Any]]:
    """Compute bounded, deduplicated probe effort for Rule-of-Three `lambda_95_upper`."""
    if isinstance(max_probes_per_worker, bool) or not isinstance(max_probes_per_worker, int) or max_probes_per_worker < 0:
        raise ValueError(f"invalid_max_probes_per_worker:{max_probes_per_worker!r}")
    cap = max_probes_per_worker
    allow_set: set[str] | None = None
    if verifier_verified_probes is not None:
        allow_set = set()
        for item in verifier_verified_probes:
            if isinstance(item, str) and re.fullmatch(r"[0-9a-f]{16}", item.strip().lower()):
                allow_set.add(item.strip().lower())
                continue
            tok = _normalize_probe_token(item)
            if tok is not None:
                allow_set.add(tok)

    unique_lenses: set[str] = set()
    global_probe_hashes: set[str] = set()
    raw_reported_count = 0
    rejected_trivial = 0
    capped_dropped = 0
    duplicate_dropped = 0
    unverified_dropped = 0

    for idx, w in enumerate(valid_workers or []):
        if not isinstance(w, dict):
            continue
        lens = str(w.get("lens_id") or w.get("archetype") or "").strip().lower()
        probes = w.get("falsification_probes_checked") or []
        if not isinstance(probes, list):
            continue
        worker_accepted = 0
        for p in probes:
            raw_reported_count += 1
            tok = _normalize_probe_token(p)
            if tok is None:
                rejected_trivial += 1
                continue
            if allow_set is None or tok not in allow_set:
                unverified_dropped += 1
                continue
            if tok in global_probe_hashes:
                duplicate_dropped += 1
                continue
            if worker_accepted >= cap:
                capped_dropped += 1
                continue
            global_probe_hashes.add(tok)
            worker_accepted += 1

        if worker_accepted > 0 and lens:
            unique_lenses.add(lens)

    effort = float(len(unique_lenses) + len(global_probe_hashes))
    meta: dict[str, Any] = {
        "unique_worker_lenses": len(unique_lenses),
        "raw_reported_probes": raw_reported_count,
        "verified_unique_probes": len(global_probe_hashes),
        "rejected_trivial_probes": rejected_trivial,
        "duplicate_probes_dropped": duplicate_dropped,
        "capped_probes_dropped": capped_dropped,
        "unverified_probes_dropped": unverified_dropped,
        "max_probes_per_worker": cap,
        "strict_verifier_intersection": allow_set is not None,
        "probe_effort_units": effort,
    }
    return effort, meta
