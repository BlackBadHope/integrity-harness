"""integrity_token_guard — Context Ceiling Thermostat & Fail-Closed 24h TTL Emergency Override Gate."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

OVERRIDE_MAX_TTL_SECONDS = 24 * 3600
SOFT_WARN_CTX = 160_000
ROTATE_CTX = 260_000
HARD_CEILING_CTX = 340_000


@dataclass
class ContextThermostatVerdict:
    tokens: int
    zone: str  # GREEN | HIGH | ROTATE_0K | HARD_CEILING
    allow_new_work: bool
    advisory: str


def is_override_within_ttl(marker_path: Path, *, max_ttl_s: int = OVERRIDE_MAX_TTL_SECONDS, now_utc: datetime | None = None) -> bool:
    """Fail-closed TTL validator for JSON emergency override markers (never indefinite)."""
    try:
        if not marker_path.is_file() or marker_path.is_symlink():
            return False
        raw = marker_path.read_text(encoding="utf-8").strip()
        if not raw:
            return False
        meta = json.loads(raw)
        if not isinstance(meta, dict) or meta.get("enabled") is not True:
            return False
        now = now_utc or datetime.now(timezone.utc)
        exp_raw = str(meta.get("expires_utc") or "").strip()
        if exp_raw:
            exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            return now < exp_dt
        go_raw = str(meta.get("owner_go_utc") or "").strip()
        if not go_raw:
            return False
        go_dt = datetime.fromisoformat(go_raw.replace("Z", "+00:00"))
        if go_dt.tzinfo is None:
            go_dt = go_dt.replace(tzinfo=timezone.utc)
        return 0.0 <= (now - go_dt).total_seconds() < float(max_ttl_s)
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return False


def evaluate_context_ceiling(tokens: int, *, compaction_count: int = 0) -> ContextThermostatVerdict:
    t = max(0, int(tokens))
    if t >= HARD_CEILING_CTX:
        return ContextThermostatVerdict(t, "HARD_CEILING", False, "Hard 340k context ceiling reached; rotate cleanly to 0k chat.")
    if t >= ROTATE_CTX or (compaction_count >= 2 and t >= 200_000):
        return ContextThermostatVerdict(t, "ROTATE_0K", True, "Approaching attention-rot zone; finish current phase and rotate to 0k.")
    if t >= SOFT_WARN_CTX:
        return ContextThermostatVerdict(t, "HIGH", True, "Keep file reads bounded and batch independent checks.")
    return ContextThermostatVerdict(t, "GREEN", True, "Nominal context headroom.")
