"""Canonical constants, dataclasses, security invariants, and taint rules for Arbiter Supreme Arbiter."""
from __future__ import annotations
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
SCHEMA_VERSION = "arbiter.supreme_arbiter.v1"
REPO_ROOT = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd()))
DEFAULT_STATE_DIR = REPO_ROOT / "artifacts" / "supreme-arbiter"
DEFAULT_DB_PATH = DEFAULT_STATE_DIR / "arbiter_state.sqlite3"
DEFAULT_KILL_SWITCH_PATH = DEFAULT_STATE_DIR / "KILL_SWITCH"
DEFAULT_TOKEN_PATH = DEFAULT_STATE_DIR / "arbiter.token"
DEFAULT_LOG_PATH = DEFAULT_STATE_DIR / "arbiter_server.log"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18929
DEFAULT_TICK_INTERVAL_S = 30.0
DEFAULT_STALE_LOCK_TTL_S = 600.0
DEFAULT_WAIT_LOCK_TTL_S = 900.0
DEFAULT_PROBE_STALE_S = 900.0
DEFAULT_MAX_WAVES_WITHOUT_SHIP = 2
DEFAULT_MAX_CONCURRENT_IDE = 3
DEFAULT_MAX_ARBITER_INFLIGHT = 4
DEFAULT_MAX_TIER2_PER_HOUR = 12
DEFAULT_MAX_UNATTENDED_HOPS = 5
DEFAULT_LEASE_TTL_S = 1800.0
DRIVER_MODES = frozenset({"plan_only", "ls_live"})
DEFAULT_FRIDAY_MAX_CONCURRENT = 3
DEFAULT_FRIDAY_MAX_SPAWNS_PER_HOUR = 15
DEFAULT_FRIDAY_MAX_HOPS_PER_HOUR = 6
DEFAULT_FRIDAY_MAX_LINEAGE_HOPS_PER_HOUR = 3
DEFAULT_FRIDAY_MAX_NUDGES = 2
FRIDAY_MAX_CONCURRENT_UPPER = 5
FRIDAY_MAX_SPAWNS_UPPER = 30
FRIDAY_MAX_HOPS_UPPER = 30
FRIDAY_CANARY_MIN_CONCURRENT = 2
FRIDAY_CANARY_MIN_SPAWNS_PER_HOUR = 6
DEFAULT_FRIDAY_ALLOWED_MODELS = frozenset({
  "gemini-helium-low",
  "gemini-helium-medium",
  "gemini-helium-high",
  "gemini-helium-xhigh",
})
DEFAULT_FRIDAY_MODEL = "gemini-helium-medium"
TRUSTED_ZONE = "T"
UNTRUSTED_ZONES = frozenset({"U", "WEB", "AMBIENT"})
ALL_TAINT_ZONES = frozenset({TRUSTED_ZONE}) | UNTRUSTED_ZONES
ALLOW_AUTO_CLASSES = frozenset({"read_only", "staging", "reversible_local", "worker_pool_ro",})
HARD_WALL_CLASSES = frozenset({"prod_isp", "billing_money", "secrets_auth", "irreversible_delete", "public_comms", "hooks_broker_db_infra",})
ALL_ACTION_CLASSES = ALLOW_AUTO_CLASSES | HARD_WALL_CLASSES
ACTION_TRAY_KINDS = frozenset({"AUTH_CAPTCHA", "PROD_GO", "BUDGET_CAP", "IRREVERSIBLE_FAILURE", "AMBIGUITY_BLOCKER", "PERMISSION_GATE",})
FSM_TRANSITIONS = frozenset({"DISPATCH_ARBITER_24X7", "ROTATE_OR_CONTINUE_IDE", "PARK_LOCK_WAIT", "AUTO_DECOMPOSE", "ESCALATE_ACTION_TRAY", "HOLD_ANTI_LOOP", "NOOP_IDLE",})
ITEM_STATUSES = frozenset({"READY", "IN_PROGRESS", "VERIFYING", "WAITING_FOR_LOCK", "WAITING_OWNER", "HOLD", "DONE", "SUPPRESSED",})
SEVERITY_LEVELS = frozenset({"P0", "P1", "P2", "P3", "CHRONIC"})
MODES = frozenset({"shadow", "selective", "off"})
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"), re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
  re.compile(r"\bAIza[0-9A-Za-z_-]{25,}\b"), re.compile(r"\bAKIA[0-9A-Z]{16}\b"), re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}\b", re.IGNORECASE), re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{6,}\b", re.IGNORECASE),
  re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
  re.compile(r"(?i)https?://[^\s/:@?#\"'<>)\]]+:[^\s/@?#\"'<>)\]]+@"),
  re.compile(r"(?i)(?:['\"])?\b(?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bot[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|csrf[_-]?token|jwt[_-]?secret|session[_-]?token|bearer[_-]?token|webhook[_-]?secret)(?:['\"])?\s*[:=]\s*['\"]?(?!\[REDACTED_SECRET\])[^\s'\",;]{5,}"),)
_FORBIDDEN_META_RE = re.compile(r"(?:term term:|turn_ref=|registration_id=|\[PANTHEON ACTIVE PROFESSION\]|\[SCOPE SYNAPSE ANCHOR|INTEGRITY READ PLANE PENDING)", re.IGNORECASE,)
_URL_USERINFO_RE = re.compile(r"(?i)(https?://)(?:[^\s/?#\"'<>)\]]+)@")
_URL_QUERY_FRAG_RE = re.compile(r"(?i)(https?://[^\s?#\"'<>)\]]+)([?#][^\s\"'<>)\]]*)")
def utc_now() -> datetime:
  return datetime.now(timezone.utc)
def utc_iso(dt: datetime | None = None) -> str:
  return (dt or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")
def parse_utc(raw: str | None) -> float:
  if not raw:
    return 0.0
  s = str(raw).strip()
  if s.endswith("Z"):
    s = s[:-1] + "+00:00"
  try:
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
      dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()
  except ValueError:
    return 0.0
def canonical_json(obj: Any) -> str:
  return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
def sha256_hex(text: str) -> str:
  return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
def contains_secret(text: str) -> bool:
  s = str(text or "")
  return any(p.search(s) for p in _SECRET_PATTERNS)
def scrub_secrets(text: str, max_len: int = 2000) -> str:
  s = _URL_QUERY_FRAG_RE.sub(r"\1", str(text or ""))
  for pat in _SECRET_PATTERNS:
    s = pat.sub("[REDACTED_SECRET]", s)
  s = _URL_USERINFO_RE.sub(r"\1", s)
  s = _URL_QUERY_FRAG_RE.sub(r"\1", s)
  s = _FORBIDDEN_META_RE.sub("", s)
  return s.strip()[:max_len]
def assert_no_secrets(text: str, context: str = "arbiter") -> None:
  if contains_secret(text):
    raise ValueError(f"secret_blocked_in_{context}")
def parse_taint_zone(raw: Any) -> str:
  """Fail-closed taint parser: 'T' stays 'T', known untrusted zones stay as-is, else 'U'."""
  if raw is None:
    return "U"
  val = str(raw).strip().upper()
  return TRUSTED_ZONE if val == TRUSTED_ZONE else (val if val in UNTRUSTED_ZONES else "U")
def parse_bool_strict(raw: Any, default: bool = False) -> bool:
  import math
  if isinstance(raw, bool):
    return raw
  if isinstance(raw, (int, float)) and not isinstance(raw, bool):
    if isinstance(raw, float) and not math.isfinite(raw):
      return default
    if raw in (0, 1):
      return bool(raw)
    return default
  if isinstance(raw, str):
    low = raw.strip().lower()
    if low in ("true", "1", "yes", "on"):
      return True
    if low in ("false", "0", "no", "off"):
      return False
  return default
def parse_int_safe(raw: Any, default: int = 0) -> int:
  import math
  if raw is None or isinstance(raw, bool):
    return default
  if isinstance(raw, float) and not math.isfinite(raw):
    return default
  try:
    return int(raw)
  except (TypeError, ValueError, OverflowError):
    return default
def parse_finite_float(raw: Any, default: float = 0.0, lo: float = 0.0, hi: float = 1.0) -> float:
  import math
  if raw is None or isinstance(raw, bool):
    return default
  try:
    val = float(raw)
  except (TypeError, ValueError):
    return default
  if not math.isfinite(val):
    return default
  return max(lo, min(hi, val))
def normalize_scope(scope: str) -> str:
  s = str(scope or "").strip().replace("\\", "/").lower()
  if not s:
    return "global"
  if s.startswith("dir:"):
    trimmed = s.rstrip("/")
    return trimmed if len(trimmed) > 4 else "global"
  if s.startswith(("file:", "service:", "queue:", "card:")):
    return s
  return f"dir:{s.rstrip('/')}" if "/" in s or ":" in s else s
def normalize_rel_path(path: str) -> str:
  p = str(path or "").strip().replace("\\", "/")
  if not p:
    return ""
  raw_segs = p.split("/")
  parts: list[str] = []
  saw_dot = False
  for seg in raw_segs:
    if not seg:
      continue
    if seg == ".":
      saw_dot = True
      continue
    if seg == "..":
      if parts and parts[-1] != "..":
        parts.pop()
      else:
        parts.append("..")
      continue
    parts.append(seg)
  if not parts:
    return "." if saw_dot else ""
  return "/".join(parts).lower()
@dataclass
class BudgetLease:
  """Constitutional autonomy lease (replaces unbounded root)."""
  allow_classes: frozenset[str] = ALLOW_AUTO_CLASSES
  max_concurrent_agy: int = DEFAULT_MAX_CONCURRENT_IDE
  max_arbiter_inflight: int = DEFAULT_MAX_ARBITER_INFLIGHT
  max_tier2_per_hour: int = DEFAULT_MAX_TIER2_PER_HOUR
  max_unattended_hops: int = DEFAULT_MAX_UNATTENDED_HOPS
  max_waves_without_ship: int = DEFAULT_MAX_WAVES_WITHOUT_SHIP
  ttl_s: float = DEFAULT_LEASE_TTL_S
  min_agy_quota_pct: float = 15.0
  issued_utc: str = field(default_factory=utc_iso)
  def allows(self, action_class: str, now_ts: float | None = None) -> bool:
    import math
    if action_class in HARD_WALL_CLASSES or action_class not in self.allow_classes:
      return False
    now = now_ts if now_ts is not None else utc_now().timestamp()
    issued = parse_utc(self.issued_utc)
    if (isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now)) or isinstance(self.ttl_s, bool) or not isinstance(self.ttl_s, (int, float)) or not math.isfinite(float(self.ttl_s)) or float(self.ttl_s) <= 0 or not math.isfinite(issued)):
      return False
    nf, tf = float(now), float(self.ttl_s)
    if issued <= 0 or issued > (nf + 60.0) or (nf - issued) > tf:
      return False
    return True
  def to_dict(self) -> dict[str, Any]:
    return {"allow_classes": sorted(self.allow_classes), "max_concurrent_agy": self.max_concurrent_agy, "max_arbiter_inflight": self.max_arbiter_inflight, "max_tier2_per_hour": self.max_tier2_per_hour, "max_unattended_hops": self.max_unattended_hops, "max_waves_without_ship": self.max_waves_without_ship, "ttl_s": self.ttl_s, "min_agy_quota_pct": self.min_agy_quota_pct, "issued_utc": self.issued_utc,}
  @classmethod
  def from_dict(cls, raw: dict[str, Any] | None) -> "BudgetLease":
    if not isinstance(raw, dict):
      return cls(allow_classes=frozenset())
    if "allow_classes" in raw:
      raw_classes = raw.get("allow_classes")
      if isinstance(raw_classes, (list, tuple, set, frozenset)):
        clamped = frozenset(c for c in raw_classes if isinstance(c, str) and c in ALLOW_AUTO_CLASSES)
      else:
        clamped = frozenset()
    else:
      clamped = frozenset()
    raw_issued = raw.get("issued_utc")
    issued_val = str(raw_issued).strip() if isinstance(raw_issued, str) and raw_issued.strip() else ""
    return cls(allow_classes=clamped, max_concurrent_agy=max(0, min(8, parse_int_safe(raw.get("max_concurrent_agy"), DEFAULT_MAX_CONCURRENT_IDE))), max_arbiter_inflight=max(0, min(10, parse_int_safe(raw.get("max_arbiter_inflight"), DEFAULT_MAX_ARBITER_INFLIGHT))), max_tier2_per_hour=max(0, min(60, parse_int_safe(raw.get("max_tier2_per_hour"), DEFAULT_MAX_TIER2_PER_HOUR))),
      max_unattended_hops=max(0, min(10, parse_int_safe(raw.get("max_unattended_hops"), DEFAULT_MAX_UNATTENDED_HOPS))), max_waves_without_ship=max(1, min(5, parse_int_safe(raw.get("max_waves_without_ship"), DEFAULT_MAX_WAVES_WITHOUT_SHIP))), ttl_s=parse_finite_float(raw.get("ttl_s"), DEFAULT_LEASE_TTL_S, 60.0, 86400.0), min_agy_quota_pct=parse_finite_float(raw.get("min_agy_quota_pct"), 15.0, 5.0, 90.0),
      issued_utc=issued_val,)
