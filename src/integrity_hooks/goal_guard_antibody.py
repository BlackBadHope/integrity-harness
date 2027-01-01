"""Staged mechanical antibody v2 for /goal vs Integrity closed-turn deadlock.

All Wave-1 Blind Red-Team findings (6 P0, 11 P1, 5 P2) remediated.
Drop-in pure helper (zero external deps, fail-closed) to integrate into
ide_host_hook.py ONLY after Wave-2 Blind Red-Team PASS + explicit Owner GO + atomic_py_deploy.py.
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import Any

# P1-07: leading-command only (strip BOM / zero-width chars before matching)
_ZW_PREFIX_RE = re.compile(r"^[\ufeff\u200b\u200c\u200d\s]+")
GOAL_CMD_RE = re.compile(r"^/goal(?=[\s:,]|$)", re.I)

# P1-02: anchored & bounded gap to prevent cross-section spoofing and ReDoS
GOAL_CONTINUATION_RE = re.compile(
    r"^Stop hook blocked termination:[^\r\n]{0,200}(?:\r?\n[^\r\n]{0,200}){0,6}?\bContinuation:\s*#(\d+)",
    re.I | re.M,
)

# P0-05: whitespace/case-tolerant marker matching matching permissive HTML comment parsers
GOAL_COMPLETE_RE = re.compile(r"<!--\s*GOAL_COMPLETE\s*-->", re.I)
GOAL_CANCELLED_RE = re.compile(r"<!--\s*GOAL_CANCELLED\s*-->", re.I)

# P0-04 + P1-11 + W2-P1-01: check raw prompt directly (no quote/code stripping that could erase negations)
_TECH_STOP_TERMS_RE = re.compile(
    r"\b(?:stop[\s-]hook|stop[\s-]word|stop[\s-]button|pause[\s-]button|abort[\s-]controller|cancel[\s-]token)\b",
    re.I,
)
_NEGATION_RE = re.compile(r"\b(?:don'?t|do\s+not|never|not|without|no|term|term|term|term)\b", re.I)
_DIRECT_CANCEL_RE = re.compile(
    r"^\s*(?:please\s+)?(?:(?:cancel|stop|abort|pause)(?:\s+(?:this|the)\s+(?:goal|task|run|loop))?|term|term(?:term|term|term|term)(?:\s+(?:term|term|term))?|term(?:term|term)(?:\s+(?:term|term|term))?|term(?:term|term)(?:\s+(?:term|term))?|term(?:\s+term)?)\s*[.!?]*\s*$",
    re.I,
)

# (comment normalized to English)
PENDING_CONTRADICTION_RE = re.compile(
    r"(?:"
    r"(?<![\d.,])0+(?:[.,]0+)?\s*(?:/|of|term)\s*[1-9]\d*|"
    r"(?<![\d.])0+\s+term[term]term\w*|"
    r"\bterm\s+term[term]?\b|"
    r"\bterm\s+term[term]?\b|"
    r"\bterm\s+term[term]?\b|"
    r"\b(?:waiting\s+for\s+replies|awaiting\s+response|pending\s+payment|no\s+replies\s+yet|not\s+yet\s+earned)\b|"
    r"\b(?:term[term]term\s+term\w*|term\s+term\w*)\b"
    r")",
    re.I,
)

GOAL_STATE_KEYS = (
    "goal_active",
    "goal_dod_verified",
    "goal_dod_verified_reg_id",
    "goal_dod_evidence_ref",
    "owner_cancel_confirmed",
    "owner_cancel_confirmed_reg_id",
    "goal_escalation_owner_ack",
    "goal_closed_retry_ts",
    "goal_closed_retry_total",
    "goal_closed_retry_keys",
    "goal_storm_escalated",
    "goal_storm_escalated_reg_id",
    "goal_escalation_card_count",
)


def _valid_reg_id(state: dict[str, Any]) -> str:
    rid = state.get("registration_id")
    return rid if isinstance(rid, str) and bool(rid.strip()) else ""


def mark_goal_dod_verified(state: dict[str, Any], evidence_ref: str) -> bool:
    """W2-P2-02: Canonical provenance-bound setter for goal_dod_verified."""
    rid = _valid_reg_id(state)
    ev = evidence_ref.strip() if isinstance(evidence_ref, str) else ""
    if not rid or not ev:
        return False
    state["goal_dod_verified"] = True
    state["goal_dod_verified_reg_id"] = rid
    state["goal_dod_evidence_ref"] = ev
    return True


def mark_owner_cancel_confirmed(state: dict[str, Any], owner_prompt: str) -> bool:
    """W2-P2-02: Canonical provenance-bound setter for owner_cancel_confirmed."""
    rid = _valid_reg_id(state)
    if not rid or not is_explicit_owner_cancel(owner_prompt):
        return False
    state["owner_cancel_confirmed"] = True
    state["owner_cancel_confirmed_reg_id"] = rid
    return True


def _is_flag_bound(state: dict[str, Any], flag_key: str, rid_key: str) -> bool:
    rid = _valid_reg_id(state)
    bound_rid = state.get(rid_key)
    return bool(
        state.get(flag_key) is True
        and isinstance(bound_rid, str)
        and bool(rid)
        and bound_rid == rid
    )


def reset_goal_turn_state(state: dict[str, Any]) -> None:
    """P2-02: Clear all turn-scoped /goal keys in _stage_new_turn so storms never poison future turns."""
    for k in GOAL_STATE_KEYS:
        state.pop(k, None)


def is_goal_prompt(raw_prompt: str | None) -> bool:
    """Return True strictly when an explicit owner prompt starts with the /goal slash command."""
    if not isinstance(raw_prompt, str):
        return False
    cleaned = _ZW_PREFIX_RE.sub("", raw_prompt)
    if not cleaned:
        return False
    return bool(GOAL_CMD_RE.match(cleaned))


def is_explicit_owner_cancel(raw_prompt: str | None) -> bool:
    """P0-04 + P1-11 + W2-P1-01: True only when raw whole owner directive unambiguously requests cancellation."""
    if not isinstance(raw_prompt, str):
        return False
    stripped = _ZW_PREFIX_RE.sub("", raw_prompt).strip()
    if not stripped:
        return False
    if "`" in stripped or ">" in stripped:
        return False
    if _TECH_STOP_TERMS_RE.search(stripped):
        return False
    if _NEGATION_RE.search(stripped):
        return False
    return bool(_DIRECT_CANCEL_RE.match(stripped))


def detect_goal_continuation_n(system_text: str | None) -> int | None:
    """Extract Continuation #N strictly from Stop-hook system message envelope."""
    if not isinstance(system_text, str) or not system_text:
        return None
    m = GOAL_CONTINUATION_RE.search(system_text)
    return int(m.group(1)) if m else None


def check_close_allowed_for_goal(
    state: dict[str, Any],
    *,
    tool_name: str = "integrity_turn_memory_close",
) -> tuple[bool, str | None]:
    """P0-01 + P1-01 + P1-10: Block premature integrity_turn_memory_close while /goal is active.

    Never blocks integrity_turn_memory_gap (real append faults must always be recordable).
    Trusts ONLY canonical state flags (never spoofable caller booleans).
    """
    if tool_name == "integrity_turn_memory_gap":
        return True, None
    if not state.get("goal_active"):
        return True, None
    if _is_flag_bound(state, "goal_dod_verified", "goal_dod_verified_reg_id"):
        return True, None
    if _is_flag_bound(state, "owner_cancel_confirmed", "owner_cancel_confirmed_reg_id"):
        return True, None
    if (
        state.get("goal_escalation_owner_ack") is True
        and _is_flag_bound(state, "goal_storm_escalated", "goal_storm_escalated_reg_id")
    ):
        return True, None
    return (
        False,
        "goal-active-close-refused: cannot close Turn Memory while /goal is active and "
        "neither verified goal_dod_verified nor explicit owner_cancel_confirmed is recorded; "
        "keep Turn Memory open or escalate to owner via ask_question",
    )


def update_goal_retry_storm(
    state: dict[str, Any],
    system_text: str | None,
    now_ts: float | None = None,
    *,
    max_retries_window: int = 2,
    max_total_retries: int = 3,
    window_s: float = 30.0,
) -> tuple[bool, bool]:
    """P1-03 + P1-04 + P1-05 + P2-01 + P2-02: Track distinct /goal Stop-hook retries on a closed turn.

    Returns (storm_active, state_dirty). Caller MUST persist state whenever state_dirty is True
    before returning deny() or passthrough().
    """
    if not state.get("goal_active") or not state.get("turn_memory_closed"):
        return False, False
    cont_n = detect_goal_continuation_n(system_text)
    if cont_n is None:
        return False, False

    reg_id = _valid_reg_id(state)
    if not reg_id:
        # W2-P2-04: refuse unbound storm flag with empty registration_id
        return False, False
    msg_sha = hashlib.sha256((system_text or "").encode("utf-8", errors="replace")).hexdigest()[:12]
    dedup_key = f"{reg_id}:{cont_n}:{msg_sha}"
    seen_raw = state.get("goal_closed_retry_keys")
    seen = [str(x) for x in seen_raw] if isinstance(seen_raw, list) else []
    if dedup_key in seen:
        already_storm = bool(
            state.get("goal_storm_escalated") and state.get("goal_storm_escalated_reg_id") == reg_id
        )
        return already_storm, False

    now = float(now_ts if now_ts is not None else time.time())
    hist_raw = state.get("goal_closed_retry_ts")
    hist: list[float] = []
    if isinstance(hist_raw, list):
        for item in hist_raw:
            try:
                t = float(item)
            except (TypeError, ValueError):
                continue
            # Reject future timestamps (clock rollback) and expired entries
            if 0.0 <= (now - t) <= window_s:
                hist.append(t)
    hist.append(now)

    try:
        prev_total = int(state.get("goal_closed_retry_total") or 0)
    except (TypeError, ValueError):
        prev_total = max_total_retries  # fail-closed on corrupt counter
    if prev_total < 0:
        prev_total = max_total_retries  # W2-P2-03: fail-closed on negative corrupt counter
    total = prev_total + 1

    seen.append(dedup_key)
    state["goal_closed_retry_keys"] = seen[-32:]
    state["goal_closed_retry_ts"] = hist[-16:]
    state["goal_closed_retry_total"] = total

    if len(hist) >= max_retries_window or total >= max_total_retries:
        state["goal_storm_escalated"] = True
        state["goal_storm_escalated_reg_id"] = reg_id
        return True, True
    return False, True


def can_allow_closed_turn_ask_question(
    tool_name: str,
    state: dict[str, Any],
    *,
    broken_coverage: bool = False,
    same_turn_wakeup: bool = True,
    max_escalation_cards: int = 1,
) -> bool:
    """W2-P1-02: Pure read-only check — never mutates counter before downstream PreToolUse gates pass."""
    if tool_name != "ask_question":
        return False
    if broken_coverage or state.get("stopped") or not same_turn_wakeup:
        return False
    if not state.get("goal_active") or not state.get("turn_memory_closed"):
        return False
    if not _is_flag_bound(state, "goal_storm_escalated", "goal_storm_escalated_reg_id"):
        return False
    try:
        sent = int(state.get("goal_escalation_card_count") or 0)
    except (TypeError, ValueError):
        return False
    if sent < 0 or sent >= max_escalation_cards:
        return False
    return True


def mark_goal_escalation_card_sent(state: dict[str, Any], *, max_escalation_cards: int = 1) -> bool:
    """W2-P1-02: Commit counter ONLY immediately before returning passthrough for ask_question."""
    try:
        sent = int(state.get("goal_escalation_card_count") or 0)
    except (TypeError, ValueError):
        sent = max_escalation_cards
    if sent < 0 or sent >= max_escalation_cards:
        state["goal_escalation_card_count"] = max_escalation_cards
        return False
    state["goal_escalation_card_count"] = sent + 1
    return True


def allow_closed_turn_ask_question(
    tool_name: str,
    state: dict[str, Any],
    *,
    broken_coverage: bool = False,
    same_turn_wakeup: bool = True,
    max_escalation_cards: int = 1,
) -> tuple[bool, bool]:
    """Compatibility wrapper: callers with downstream gates MUST use can_allow + mark_sent separately."""
    if not can_allow_closed_turn_ask_question(
        tool_name,
        state,
        broken_coverage=broken_coverage,
        same_turn_wakeup=same_turn_wakeup,
        max_escalation_cards=max_escalation_cards,
    ):
        return False, False
    committed = mark_goal_escalation_card_sent(state, max_escalation_cards=max_escalation_cards)
    return committed, committed


def audit_goal_marker_output(
    assistant_text: str | None,
    state: dict[str, Any],
    *,
    latest_owner_prompt: str | None = "",
) -> tuple[bool, str | None]:
    """P0-04 + P0-05 + P0-06 + P1-08 + P1-09 + P2-03: Block forged/unverified /goal terminal tags.

    Uses raw-text whitespace/case-tolerant HTML comment regexes (fail-closed against Stop parsers
    that scan raw output). When definitely non-goal (`goal_active is False` and no pending flag),
    allows ordinary technical discussion of markers.
    """
    txt = assistant_text if isinstance(assistant_text, str) else ""
    if not txt:
        return True, None

    goal_active = state.get("goal_active")
    # Definitively non-goal turn => allow normal prose discussion (P1-09)
    if goal_active is False:
        return True, None

    if GOAL_CANCELLED_RE.search(txt):
        owner_asked_cancel = is_explicit_owner_cancel(latest_owner_prompt)
        if not owner_asked_cancel and not _is_flag_bound(state, "owner_cancel_confirmed", "owner_cancel_confirmed_reg_id"):
            return (
                False,
                "goal-self-cancel-refused: emitting GOAL_CANCELLED marker requires explicit "
                "owner cancellation (not hook deadlock or quota anxiety). Omit/escape the tag, "
                "report status honestly, or ask the owner via ask_question.",
            )

    if GOAL_COMPLETE_RE.search(txt):
        if not _is_flag_bound(state, "goal_dod_verified", "goal_dod_verified_reg_id"):
            return (
                False,
                "goal-complete-unverified-refused: emitting GOAL_COMPLETE marker requires "
                "registration-bound goal_dod_verified=True backed by live evidence.",
            )
        if PENDING_CONTRADICTION_RE.search(txt):
            return (
                False,
                "goal-complete-contradicts-pending-state: reply admits pending/zero outcome "
                "while emitting GOAL_COMPLETE marker.",
            )
    return True, None
