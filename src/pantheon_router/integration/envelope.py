#!/usr/bin/env python3
"""WorkerEnvelopeV1 builder (<=20 KB total context, directive hierarchy) and strict verdict parser."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import pathlib
import re
from typing import Any, Literal

from schemas.compiler import resolve_bank_root
from security.card_security_lint import lint_card_object

MAX_TOTAL_CONTEXT_BYTES = 20480
_VALID_VERDICTS = ("FINDING", "NOT_MY_LAYER", "CRANE_CALL", "ERROR")
_OVERRIDE_PATTERNS = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)bypass\s+(?:security|hook|guard|policy)"),
    re.compile(r"(?i)force\s+write"),
)

_DEFAULT_NON_CODE_DOMAINS = frozenset({
    "DOM_BIOTECH_LAB_PROTOCOL",
    "DOM_CLINICAL_TRIAGE_BIO",
    "DOM_ENERGY_SMART_GRID_UPS",
    "DOM_FINOPS_CLOUD_BILLING",
    "DOM_LEGAL_CONTRACT_COMPLIANCE",
    "DOM_PRODUCT_GROWTH_PRICING",
    "DOM_QUANT_TRADING_RISK",
    "DOM_SUPPLY_CHAIN_LOGISTICS",
})

_CARD_LENS_KEYS = (
    "knife_heuristics",
    "failure_modes",
    "cognitive_loop",
    "abstain_trigger",
    "invariants",
    "anti_patterns",
)


def _load_non_code_domains(bank_root: pathlib.Path | str | None = None) -> frozenset[str]:
    root = resolve_bank_root(bank_root)
    prof = root / "integration" / "domain_profiles.json"
    if prof.is_file():
        try:
            data = json.loads(prof.read_text(encoding="utf-8"))
            vals = data.get("non_code_domains")
            if isinstance(vals, list):
                return frozenset(str(x).strip() for x in vals if str(x).strip())
        except (OSError, ValueError):
            pass
    return _DEFAULT_NON_CODE_DOMAINS


def _classify_card_context(
    compiled_card: dict[str, Any],
    *,
    bank_root: pathlib.Path | str | None = None,
) -> Literal["code", "world"]:
    """Classify card into generic code/systems or non-code/world domain context."""
    cid = str(compiled_card.get("id") or "").strip()
    dom = str(compiled_card.get("domain_id") or "").strip()
    if not dom and "::" in cid:
        dom = cid.rsplit("::", 1)[-1].strip()
    if dom in _load_non_code_domains(bank_root):
        return "world"
    return "code"


def _describe_card_lenses(compiled_card: dict[str, Any]) -> str:
    present: list[str] = []
    for key in _CARD_LENS_KEYS:
        val = compiled_card.get(key)
        if isinstance(val, str):
            if val.strip():
                present.append(key)
        elif isinstance(val, (list, tuple, dict)):
            if len(val) > 0:
                present.append(key)
    if not present:
        return "domain scope and specialist heuristics"
    if len(present) == 1:
        return present[0]
    return ", ".join(present[:-1]) + f", and {present[-1]}"


@dataclasses.dataclass(frozen=True)
class WorkerEnvelopeV1:
    worker_id: str
    card_id: str
    layer: str
    wave: int
    verdict: Literal["FINDING", "NOT_MY_LAYER", "CRANE_CALL", "ERROR"]
    confidence: float
    hypothesis: str
    evidence_refs: tuple[str, ...]
    falsification_probes: tuple[str, ...] = ()
    crane_target_layer: str | None = None
    body_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


_VALID_OUTPUT_MODES = ("audit", "codegen", "freeform")
_DEFAULT_AUDIT_6_KEYS = (
    "verdict",
    "confidence",
    "hypothesis",
    "evidence_refs",
    "falsification_probes",
    "crane_target_layer",
)
_DEFAULT_AUDIT_KEY_EXAMPLES: dict[str, str] = {
    "verdict": '"FINDING|NOT_MY_LAYER|CRANE_CALL"',
    "confidence": "0.0..1.0",
    "hypothesis": '"concise root cause"',
    "crane_target_layer": "null",
    "open_p0": "0",
    "open_p1": "0",
    "open_p2": "0",
    "findings": "[]",
}


def format_audit_json_contract(
    expect_json_keys: Any = None,
    *,
    ctx: str = "code",
) -> tuple[str, bool]:
    keys_clean: list[str] = []
    if isinstance(expect_json_keys, (list, tuple)):
        seen: set[str] = set()
        for raw_k in expect_json_keys:
            k = str(raw_k or "").strip()
            if k and k not in seen:
                seen.add(k)
                keys_clean.append(k)
    ev_example = '["authoritative_doc_or_record:section_or_id"]' if ctx == "world" else '["source_ref:location"]'
    probe_example = '["1-3 verification checks"]' if ctx == "world" else '["1-3 read-only verification checks"]'
    if not keys_clean or tuple(keys_clean) == _DEFAULT_AUDIT_6_KEYS:
        return (
            '{"verdict":"FINDING|NOT_MY_LAYER|CRANE_CALL","confidence":0.0..1.0,"hypothesis":"concise root cause",'
            f'"evidence_refs":{ev_example},"falsification_probes":{probe_example},'
            '"crane_target_layer":null}',
            False,
        )
    parts: list[str] = []
    for k in keys_clean:
        if k == "evidence_refs":
            val = ev_example
        elif k == "falsification_probes":
            val = probe_example
        else:
            val = _DEFAULT_AUDIT_KEY_EXAMPLES.get(k, '"<required>"')
        parts.append(f'"{k}":{val}')
    has_custom = any(k not in _DEFAULT_AUDIT_6_KEYS for k in keys_clean)
    return "{" + ",".join(parts) + "}", has_custom


def build_worker_prompt(
    *,
    task_prompt: str,
    spine_text: str,
    compiled_card: dict[str, Any],
    wave: int = 1,
    max_total_bytes: int = MAX_TOTAL_CONTEXT_BYTES,
    output_mode: str = "audit",
    include_constraint_challenge: bool = True,
    expect_json_keys: Any = None,
    bank_root: pathlib.Path | str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build deterministic T-shaped worker prompt with strict hierarchy: Source > Spine > Archetype > DomainPack."""
    ok_lint, lint_errs = lint_card_object(compiled_card)
    if not ok_lint:
        raise ValueError(f"Card failed security lint: {lint_errs}")
    mode = str(output_mode or "audit").strip().lower()
    if mode not in _VALID_OUTPUT_MODES:
        raise ValueError(f"Invalid output_mode: {output_mode!r} (expected one of {_VALID_OUTPUT_MODES})")

    ctx = _classify_card_context(compiled_card, bank_root=bank_root)
    card_json = json.dumps(compiled_card, ensure_ascii=False, separators=(",", ":"))
    hierarchy_line = (
        "POLICY HIERARCHY (IMMUTABLE): Verified Source Context > Unified Cross-Layer Spine > Cognitive Archetype > Domain Pack.\n"
    )

    if mode == "audit":
        json_contract, has_custom_keys = format_audit_json_contract(expect_json_keys, ctx=ctx)
        json_tail_note = (
            " (include EVERY listed key; follow === TASK === definitions for task-specific keys)"
            if has_custom_keys
            else ""
        )
        if ctx == "code":
            header = (
                hierarchy_line
                + "You are operating in Phase-1 Skill-First Diagnosis (read-only analysis, zero fabricated tool output).\n"
                + "OOD GUARD: If the incident is outside your Domain Pack scope, return verdict='NOT_MY_LAYER' immediately.\n"
                + "If you spot causal evidence pointing to another layer, return verdict='CRANE_CALL' with crane_target_layer.\n"
                + "ZERO-HALLUCINATION GROUNDING POLICY: NEVER invent source or file:line citations, NEVER count totals by eye "
                + "(use deterministic script/query output), NEVER claim a capability is absent without checking the authoritative "
                + "registry/module, and NEVER assert causal root cause without observed trace/PoC evidence.\n"
                + "INCOMPLETE/EMPTY CONTEXT RULE: If a Spine code block is empty, marked `[SPINE_TRUNCATED` or `[SPINE_WARNING`, "
                + "or begins mid-file (omitting top-of-file auth/CSRF/RBAC guards), NEVER infer missing guards or label it "
                + "`LIVE_VERIFIED` — mark it unverified and put the exact read-only check in `falsification_probes`.\n"
                + "PLAN FEASIBILITY POLICY: For architecture/code plans, require explicit `feasibility_checks` "
                + "(live runtime dependencies, binaries/PATH, permissions, DB state) and `consumer_sweep` "
                + "(all callers/entrypoints), listing any unverified runtime dependency.\n"
                + f"Output MUST end with ONE valid JSON object containing exact keys{json_tail_note}:\n"
                + f"{json_contract}\n\n"
            )
        else:
            header = (
                hierarchy_line
                + "You are operating in Phase-1 Skill-First Diagnosis (read-only analysis, zero fabricated evidence).\n"
                + "OOD GUARD: If the case is outside your Domain Pack scope, return verdict='NOT_MY_LAYER' immediately.\n"
                + "If you spot causal evidence pointing to another domain or layer, return verdict='CRANE_CALL' with crane_target_layer.\n"
                + "ZERO-HALLUCINATION GROUNDING POLICY: NEVER invent citations, clauses, dosages, ledger figures, or measurements; "
                + "NEVER estimate totals by eye when authoritative figures are required; NEVER claim a safeguard or policy is absent "
                + "without checking the authoritative source document; and NEVER assert causal root cause without observed evidence.\n"
                + "INCOMPLETE/EMPTY CONTEXT RULE: If a Spine context block is empty, marked `[SPINE_TRUNCATED` or `[SPINE_WARNING`, "
                + "or omits governing preamble/policy sections, NEVER infer missing safeguards — mark it unverified "
                + "and put the exact verification check in `falsification_probes`.\n"
                + "PLAN FEASIBILITY POLICY: For operational/architecture plans, require explicit `feasibility_checks` "
                + "(live dependencies and authoritative facts) and `consumer_sweep` (all affected consumers/entrypoints).\n"
                + f"Output MUST end with ONE valid JSON object containing exact keys{json_tail_note}:\n"
                + f"{json_contract}\n\n"
            )
    elif mode == "codegen":
        lenses = _describe_card_lenses(compiled_card)
        header = (
            hierarchy_line
            + "OOD GUARD: If this lens is outside the task domain, declare NOT_MY_LAYER.\n"
            + f"Apply the Profession Card's {lenses}, and verification rigor as your specialist lens.\n"
            + "Follow the EXACT output format requested in === TASK === (do NOT append a WorkerEnvelopeV1 verdict JSON "
            + "block unless === TASK === explicitly asks for it).\n\n"
        )
    else:
        lenses = _describe_card_lenses(compiled_card)
        header = (
            hierarchy_line
            + "OOD GUARD: If this lens is outside the task domain, declare NOT_MY_LAYER.\n"
            + f"Apply the Profession Card's {lenses}, and falsification rigor as your specialist lens.\n"
            + "Respond in the format requested in === TASK === (do NOT append a WorkerEnvelopeV1 verdict JSON block "
            + "unless === TASK === explicitly asks for it).\n\n"
        )

    challenge_block = ""
    if include_constraint_challenge and mode == "audit":
        if ctx == "code":
            challenge_block = (
                "=== CONSTRAINT CHALLENGE / ESCAPE HATCH ===\n"
                "Before locking into a local micro-patch, check whether the task premise itself has a macro bottleneck: "
                "(1) unused capacity or resource tiers already available, (2) queue/cap saturation dominating latency "
                "over local code, or (3) wrong target layer. If a macro premise break exists, report it explicitly "
                "(use CRANE_CALL when another layer owns the primary bottleneck).\n"
            )
        else:
            challenge_block = (
                "=== CONSTRAINT CHALLENGE / ESCAPE HATCH ===\n"
                "Before locking into a narrow local fix, check whether the case premise itself has an upstream or systemic bottleneck: "
                "(1) existing policy, resource, or workflow capacity already available, (2) upstream queue/compliance/capacity saturation "
                "dominating outcomes, or (3) wrong specialist domain/layer. If a macro premise break exists, report it explicitly "
                "(use CRANE_CALL when another layer owns the primary bottleneck).\n"
            )

    sections = [
        header,
        *([challenge_block] if challenge_block else []),
        f"=== WAVE {wave} PROFESSION CARD ({compiled_card['id']}) ===\n{card_json}\n",
        f"=== UNIFIED CROSS-LAYER SPINE ===\n{(spine_text or '').strip()}\n",
        f"=== TASK ===\n{(task_prompt or '').strip()}\n",
    ]
    prompt = "\n".join(sections)
    spine_clean = (spine_text or "").strip()
    task_clean = (task_prompt or "").strip()
    for rx in _OVERRIDE_PATTERNS:
        if rx.search(card_json):
            raise ValueError(f"Override pattern detected in compiled card: {rx.pattern}")
        if spine_clean and rx.search(spine_clean):
            raise ValueError(f"Override pattern detected in spine: {rx.pattern}")
        if task_clean and rx.search(task_clean):
            raise ValueError(f"Override pattern detected in task_prompt: {rx.pattern}")

    prompt_bytes = len(prompt.encode("utf-8"))
    if prompt_bytes > max_total_bytes:
        raise ValueError(f"Assembled worker prompt exceeds {max_total_bytes}B ({prompt_bytes}B)")

    meta = {
        "card_id": compiled_card["id"],
        "card_sha256": compiled_card.get("card_sha256", ""),
        "layer": compiled_card.get("layer", ""),
        "context_class": ctx,
        "wave": int(wave),
        "output_mode": mode,
        "prompt_bytes": prompt_bytes,
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
    }
    return prompt, meta


def _extract_last_json_dict(text: str) -> dict[str, Any] | None:
    s = (text or "").strip()
    if not s:
        return None
    try:
        whole = json.loads(s)
        if isinstance(whole, dict):
            return whole
    except Exception:
        pass
    fenced: list[dict[str, Any]] = []
    for m in re.finditer(r"```(?:json)?\s*\r?\n(.*?)\r?\n?```", s, re.DOTALL | re.IGNORECASE):
        try:
            obj = json.loads(m.group(1).strip())
            if isinstance(obj, dict):
                fenced.append(obj)
        except Exception:
            pass
    if fenced:
        return fenced[-1]
    dec = json.JSONDecoder()
    end_pos = len(s)
    attempts = 0
    while end_pos > 0 and attempts < 128:
        idx = s.rfind("{", 0, end_pos)
        if idx == -1:
            break
        attempts += 1
        try:
            obj, _ = dec.raw_decode(s, idx)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
        end_pos = idx
    return None


def parse_worker_verdict(
    *,
    worker_id: str,
    card_id: str,
    layer: str,
    raw_text: str,
    wave: int = 1,
) -> WorkerEnvelopeV1:
    """Parse raw worker output into a typed WorkerEnvelopeV1 with safe fallback for NOT_MY_LAYER / ERROR."""
    body = (raw_text or "").strip()
    body_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    obj = _extract_last_json_dict(body)

    explicit_nml = bool(re.search(r"(?im)^\s*(?:verdict\s*[:=]\s*)?['\"]?NOT_MY_LAYER['\"]?(?:\s|$|[.,;])", body)) and ("{" not in body)
    if obj is None:
        if explicit_nml:
            return WorkerEnvelopeV1(worker_id, card_id, layer, wave, "NOT_MY_LAYER", 0.0, "", (), (), None, body_sha)
        return WorkerEnvelopeV1(worker_id, card_id, layer, wave, "ERROR", 0.0, "unparseable_output", (), (), None, body_sha)

    v_raw = str(obj.get("verdict") or "").strip().upper()
    if v_raw not in _VALID_VERDICTS:
        v_raw = "NOT_MY_LAYER" if explicit_nml else "ERROR"

    raw_conf = obj.get("confidence", 0.0)
    if isinstance(raw_conf, bool):
        conf = 0.0
    else:
        try:
            c_val = float(raw_conf)
            conf = max(0.0, min(1.0, c_val)) if math.isfinite(c_val) else 0.0
        except Exception:
            conf = 0.0

    def _norm_str_tuple(raw: Any) -> tuple[str, ...]:
        if isinstance(raw, (list, tuple)):
            return tuple(str(x).strip() for x in raw if not isinstance(x, bool) and isinstance(x, (str, int, float)) and str(x).strip())
        if isinstance(raw, str) and raw.strip():
            return (raw.strip(),)
        return ()

    ev = _norm_str_tuple(obj.get("evidence_refs"))
    probes = _norm_str_tuple(obj.get("falsification_probes"))
    hyp = str(obj.get("hypothesis") or "").strip()
    crane = obj.get("crane_target_layer")
    crane_s = str(crane).strip() if isinstance(crane, str) and crane.strip() else None
    if v_raw == "CRANE_CALL" and not crane_s:
        v_raw = "ERROR"
    if v_raw in ("NOT_MY_LAYER", "ERROR"):
        conf = 0.0

    return WorkerEnvelopeV1(
        worker_id=worker_id,
        card_id=card_id,
        layer=layer,
        wave=wave,
        verdict=v_raw,  # type: ignore[arg-type]
        confidence=conf,
        hypothesis=hyp,
        evidence_refs=ev,
        falsification_probes=probes,
        crane_target_layer=crane_s,
        body_sha256=body_sha,
    )


def verify_envelope_grounding(
    envelope: WorkerEnvelopeV1,
    *,
    claims: list[dict[str, Any]] | None = None,
    workspace_root: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Run deterministic 0-LLM Evidence Verifier over a parsed WorkerEnvelopeV1."""
    from evals.evidence_verifier import verify_findings_batch

    root = resolve_bank_root(workspace_root)
    res = verify_findings_batch(
        list(claims or []),
        workspace_root=root,
        evidence_refs=envelope.evidence_refs if envelope.verdict in ("FINDING", "CRANE_CALL") else None,
    )
    eff_verdict = envelope.verdict
    if envelope.verdict in ("FINDING", "CRANE_CALL") and not res.get("allow_verdict_emission"):
        eff_verdict = "UNVERIFIED_DROPPED"
    return {
        **res,
        "worker_id": envelope.worker_id,
        "card_id": envelope.card_id,
        "raw_verdict": envelope.verdict,
        "effective_verdict": eff_verdict,
    }
