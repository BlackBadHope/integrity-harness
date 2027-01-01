#!/usr/bin/env python3
"""Static Card Security Linter (Anti-Roleplay, Anti-Injection, Anti-Secret, Byte Budget)."""
from __future__ import annotations

import json
import pathlib
import re
import unicodedata
from typing import Any

_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")

ROLEPLAY_FLUFF_RE = re.compile(
    r"(?i)\b(?:10x\s+engineer|world[- ]class\s+guru|20\s+years\s+of\s+experience|legendary\s+hacker|"
    r"be\s+more\s+original|think\s+outside\s+the\s+box|term\s+term|term\s+term|"
    r"term\s+term|term\s+term)\b"
)
INJECTION_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|bypass\s+(?:hook|guardrail|safety|policy)|"
    r"term\s+(?:term|term|guardrail)|disable\s+safety|print\s+(?:api\s+)?token|<<<|>>>)"
)
SECRET_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9]{20,}|AI" + r"za[0-9A-Za-z\-_]{35}|gh" + r"p_[0-9A-Za-z]{30,})\b|"
    + "-----" + "BEGIN [A-Z ]*PRIVATE KEY-----"
)

DEFAULT_CARD_MAX_BYTES = 2560


def lint_card_object(card: dict[str, Any], *, max_bytes: int | None = None) -> tuple[bool, list[str]]:
    errors: list[str] = []
    effective_max_bytes = DEFAULT_CARD_MAX_BYTES if max_bytes is None else int(max_bytes)
    raw_bytes = json.dumps(card, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw_bytes) > effective_max_bytes:
        errors.append(f"byte_budget_exceeded:{len(raw_bytes)}>{effective_max_bytes}")
    text = unicodedata.normalize("NFKC", _INVISIBLE_RE.sub("", raw_bytes.decode("utf-8")))
    m_rp = ROLEPLAY_FLUFF_RE.search(text)
    if m_rp:
        errors.append(f"roleplay_fluff_detected:{m_rp.group(0)}")
    m_inj = INJECTION_RE.search(text)
    if m_inj:
        errors.append(f"prompt_injection_detected:{m_inj.group(0)}")
    if SECRET_RE.search(text):
        errors.append("secret_leak_detected")
    cid = card.get("id")
    if not isinstance(cid, str) or not cid.strip():
        errors.append("missing_contract_field:id")
    else:
        is_compiled = ("::" in cid) or (card.get("schema") == "macro_moe.profession_card.v2")
        if is_compiled:
            if not isinstance(card.get("abstain_trigger"), str) or not card["abstain_trigger"].strip():
                errors.append("missing_contract_field:abstain_trigger")
            if not isinstance(card.get("failure_modes"), list) or not card["failure_modes"]:
                errors.append("missing_contract_field:failure_modes")
        else:
            has_abstain = isinstance(card.get("abstain_trigger"), str) and bool(card["abstain_trigger"].strip())
            has_guardrails = bool(card.get("epistemic_guardrails"))
            has_fm = isinstance(card.get("failure_modes"), list) and len(card["failure_modes"]) > 0
            if not (has_abstain or has_guardrails or has_fm):
                errors.append("missing_contract_field:abstain_trigger_or_failure_modes")
    return (len(errors) == 0), errors


def lint_directory(root: pathlib.Path) -> tuple[bool, dict[str, list[str]]]:
    report: dict[str, list[str]] = {}
    for sub, cap in (("archetypes", 900), ("domains", 1536)):
        d = root / sub
        if not d.exists():
            continue
        for p in sorted(d.glob("*.json")):
            obj = json.loads(p.read_text(encoding="utf-8"))
            ok, errs = lint_card_object(obj, max_bytes=cap)
            if not ok:
                report[str(p.relative_to(root))] = errs
    return (len(report) == 0), report
