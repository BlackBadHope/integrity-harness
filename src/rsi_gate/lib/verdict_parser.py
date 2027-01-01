"""Fail-closed NS Red-Team verdict extractor, anti-rubber-stamp validator, and report claim cross-checker."""
from __future__ import annotations

import html
from html.parser import HTMLParser
import json
import re
import unicodedata
from pathlib import Path
from typing import Any

from .cert_verify import verify_certificate_dict
from .crypto_bind import normalize_rel_path

REQUIRED_VERDICT_KEYS = frozenset({
    "schema",
    "target_tree_sha256",
    "evidence_sha256",
    "verdict",
    "open_p0",
    "open_p1",
    "open_p2",
    "reproducible_defects",
    "falsification_probes_checked",
    "unverified_claims",
    "cited_files_and_lines",
})

_VALID_VERDICTS = frozenset({"PASS", "FAIL", "INCOMPLETE"})
_VALID_PROBE_RESULTS = frozenset({"CONFIRMED_SAFE", "DEFECT_FOUND", "UNVERIFIABLE"})
_VALID_REQ_AUDIT_STATUSES = frozenset({"IMPLEMENTED_VERIFIED", "PARTIAL", "STUBBED", "OMITTED"})
_GREENGATE_TOKEN_RE = re.compile(r"\bgreen\s*gate\b", re.IGNORECASE)
_GREENGATE_CLAIM_POLARITY_RE = re.compile(
    r"(?:\b(?:pass(?:ed)?|green|ok|achieved|verified|complete(?:d)?|done|ready|saturated_pass)\b|term\w*|term\w*|term\w*|term\w*|term\w*|10\s*[/\\]\s*10)",
    re.IGNORECASE,
)
_GREENGATE_META_NEG_RE = re.compile(
    r"(?:\b(?:not|never|false|fake|uncertified|premature|reject\w*|forbid\w*|disallow\w*|block\w*)\b|\b(?:term|term\w*|term\w*|term\w*|term\w*|term\w*))",
    re.IGNORECASE,
)
_GREENGATE_IMMEDIATE_NEG_RE = re.compile(
    r"(?:\b(?:no|without)\b|\b(?:term|term)\b)\s*$",
    re.IGNORECASE,
)
_GREENGATE_DOUBLE_NEG_RE = re.compile(
    r"\b(?:not\s+not|never\s+not|not\s+never|term\s+term)\b",
    re.IGNORECASE,
)
_POLAR_NEG_TOKEN_RE = re.compile(
    r"\b(?:not|never|no|without|cannot|can't|term|term|term)\b",
    re.IGNORECASE,
)
_GREENGATE_SUBCLAUSE_BREAK_RE = re.compile(
    r"(?:[,:;—–\(\)\[\]|>]|\s-\s|\b(?:and|but|so|yet|then|still|however|now|while|whereas|actually|already|hence|therefore|thus|plus|term|term|term|term|term|term|term|term|term|term|term)\b)",
    re.IGNORECASE,
)
_CITE_LINE_RE = re.compile(r"^(.+?):L?(\d+)(?:-L?(\d+))?$")
_EMPTY_CLAIM_SENTINEL_RE = re.compile(r"^(?:none|n/?a|nil|null|term|-+)$", re.IGNORECASE)
_DISPATCH_HEADING_RE = re.compile(r"^##\s+([^\s(`]+)\s*\(`([^)]+)`\)\s*$")
_GENERIC_HEADING_RE = re.compile(r"^##\s+([^\s(`]+)(?:\s*\(`([^)]+)`\))?")
_TEN_CLAIM_RE = re.compile(r"(?<![0-9.])[*_`]*10(?:\.0+)?[*_`]*\s*(?:[/\\\u2044]|out\s+of|term)\s*[*_`]*10(?:\.0+)?[*_`]*\b|\bSATURATED_PASS\b", re.IGNORECASE)
_LOCAL_NEG_RE = re.compile(
    r"(?:\b(?:term|not|never|disallow\w*|forbid\w*|without|term|term\w*|cannot|can't|no|false|fake|blocked|reject\w*)\s+(?:term\s+|claim(?:ing)?\s+|being\s+)?)$",
    re.IGNORECASE,
)


def resolve_manifest_path(out_or_manifest: Path) -> Path:
    """Shared path contract matching swarm_dispatch.py L3611-3616 (fixes ide_host_hook.py BUG-A)."""
    s = str(out_or_manifest)
    if s.lower().endswith(".manifest.json"):
        return out_or_manifest
    if out_or_manifest.suffix.lower() == ".md":
        cand = out_or_manifest.with_suffix(".manifest.json")
        if cand.exists():
            return cand
    legacy = out_or_manifest.with_name(f"{out_or_manifest.name}.manifest.json")
    if legacy.exists():
        return legacy
    return out_or_manifest.with_suffix(".manifest.json") if out_or_manifest.suffix.lower() == ".md" else legacy


def split_summary_md_by_worker(
    summary_md: str,
    *,
    known_worker_ids: set[str] | list[str] | None = None,
) -> dict[str, str]:
    """Split ns_dispatch summary markdown into {worker_id: section_text} safely across code fences & inner ##."""
    known = {str(w).strip() for w in (known_worker_ids or []) if str(w).strip()}
    lines = summary_md.splitlines(keepends=True)
    in_fence = False
    fence_char = ""

    dispatch_headers: list[tuple[int, str]] = []
    generic_headers: list[tuple[int, str]] = []

    for idx, raw_line in enumerate(lines):
        stripped = raw_line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            ch = stripped[0]
            if not in_fence:
                in_fence = True
                fence_char = ch
            elif ch == fence_char:
                in_fence = False
                fence_char = ""
            continue
        if in_fence:
            continue
        m_disp = _DISPATCH_HEADING_RE.match(stripped)
        if m_disp:
            wid = m_disp.group(1).strip()
            if wid.lower() not in ("macro-moe", "minority_alert"):
                if not known or wid in known or any(wid.startswith(k + "_") for k in known):
                    dispatch_headers.append((idx, wid))
                generic_headers.append((idx, wid))
            continue
        m_gen = _GENERIC_HEADING_RE.match(stripped)
        if m_gen:
            wid = m_gen.group(1).strip()
            if wid.lower() in ("macro-moe", "minority_alert"):
                continue
            if known:
                if wid in known or any(wid.startswith(k + "_") for k in known):
                    dispatch_headers.append((idx, wid))
            generic_headers.append((idx, wid))

    # Prefer strict ns_dispatch headers (`## wid (`session`)` or known IDs) so inner `## Findings` never truncate
    chosen = dispatch_headers if dispatch_headers else generic_headers
    sections: dict[str, str] = {}
    for pos, (line_idx, wid) in enumerate(chosen):
        end_idx = chosen[pos + 1][0] if pos + 1 < len(chosen) else len(lines)
        body = "".join(lines[line_idx + 1 : end_idx]).strip()
        if wid in sections:
            # Preserve both instead of silently clobbering colliding IDs
            sections[wid] = sections[wid] + "\n\n" + body
        else:
            sections[wid] = body
    return sections


def extract_rt_verdict_json(text: str) -> dict[str, Any] | None:
    """Strictly extract the last valid `rsi.rt_verdict.v1` JSON object from worker text via JSONDecoder.raw_decode."""
    if not text or not isinstance(text, str):
        return None
    decoder = json.JSONDecoder()
    best: tuple[int, dict[str, Any]] | None = None
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("{", pos)
        if idx == -1:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            pos = idx + 1
            continue
        if isinstance(obj, dict) and obj.get("schema") == "rsi.rt_verdict.v1":
            if best is None or end >= best[0]:
                best = (end, obj)
            pos = end
        else:
            # Advance by 1 so nested dicts inside wrapper objects can still be scanned if needed
            pos = idx + 1
    return best[1] if best is not None else None


import hashlib
import os

_INT_STR_RE = re.compile(r"^[0-9]{1,5}$")
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")
_SINGLE_FENCE_RE = re.compile(r"^\s*```(?:json|jsonc)?\s*\r?\n(.*?)\r?\n?```\s*$", re.DOTALL | re.IGNORECASE)
_SKIP_REPAIR_ERRORS = ("error_banner:", "empty_model_output", "arbiter_claim_timeout_queue_saturated")


def resolve_schema_repair_mode(mode: str | None = None) -> str:
    raw = str(mode if mode is not None else os.environ.get("RSI_SCHEMA_REPAIR", "off")).strip().lower()
    return raw if raw in ("off", "shadow", "on") else "off"


def _canonicalize_raw_json_candidate(text: str) -> tuple[str, list[str]]:
    """Stage 1 lossless unwrap: BOM, single outer json fence, trailing commas before }/]."""
    repaired: list[str] = []
    cand = text
    if cand.startswith("\ufeff"):
        cand = cand.lstrip("\ufeff")
        repaired.append("strip_bom")
    m = _SINGLE_FENCE_RE.fullmatch(cand.strip())
    if m:
        cand = m.group(1).strip()
        repaired.append("unwrap_single_json_fence")
    cand2, n_commas = _TRAILING_COMMA_RE.subn(r"\1", cand)
    if n_commas > 0:
        cand = cand2
        repaired.append("strip_trailing_comma")
    return cand, repaired


def build_single_shard_repair_prompt(
    raw_text: str,
    *,
    error_code: str,
    diagnostics: list[str] | None = None,
    expected_schema: str = "rsi.rt_verdict.v1",
) -> dict[str, Any]:
    """Stage 3 helper: construct a max-1 repair request only for eligible schema_gate_failed outputs."""
    err = str(error_code or "").strip()
    raw = str(raw_text or "")
    raw_sha = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()
    if any(err.startswith(p) for p in _SKIP_REPAIR_ERRORS) or len(raw) < 200 or not err.startswith("schema_gate_failed:"):
        return {
            "eligible": False,
            "reason": "ineligible_for_format_repair",
            "raw_output_sha256": raw_sha,
            "prompt": "",
        }
    diag_txt = "; ".join(str(d)[:160] for d in (diagnostics or [])[:6]) or err
    prompt = (
        f"FORMAT REPAIR ONLY (do NOT alter findings, severities, or verdict semantics).\n"
        f"Return ONE valid JSON object matching schema `{expected_schema}` fixing: {diag_txt}.\n"
        f"--- RAW OUTPUT (sha256={raw_sha[:16]}) ---\n"
        f"{raw[:12000]}"
    )
    return {
        "eligible": True,
        "reason": "ok",
        "raw_output_sha256": raw_sha,
        "prompt": prompt,
    }


def _build_line_count_map(target_root: Path, evidence_files: list[dict[str, Any]]) -> dict[str, int]:
    counts, _ends_nl = _build_line_count_and_eof_map(target_root, evidence_files)
    return counts


def _build_line_count_and_eof_map(
    target_root: Path,
    evidence_files: list[dict[str, Any]],
) -> tuple[dict[str, int], dict[str, bool]]:
    counts: dict[str, int] = {}
    ends_nl: dict[str, bool] = {}
    for entry in evidence_files:
        raw_rel = str(entry.get("path") or "").replace("\\", "/")
        fp = target_root / raw_rel
        key = normalize_rel_path(fp, target_root).lower()
        if fp.exists() and fp.is_file():
            try:
                raw_bytes = fp.read_bytes()
                ends_nl[key] = raw_bytes.endswith(b"\n")
                counts[key] = max(1, len(raw_bytes.decode("utf-8-sig", errors="replace").splitlines()))
            except OSError:
                # Fail-closed on unreadable file instead of setting 10**6
                counts[key] = 0
                ends_nl[key] = False
        else:
            counts[key] = 0
            ends_nl[key] = False
    return counts, ends_nl


def validate_worker_verdict(
    wid: str,
    raw_text: str,
    *,
    expected_tree_sha: str,
    expected_evidence_sha: str,
    evidence_files: list[dict[str, Any]],
    target_root: Path,
    min_citations: int = 2,
    min_probes: int = 2,
    expected_nonce: str | None = None,
    expected_wave_n: int | None = None,
    expected_req_ids: list[str] | None = None,
    expected_req_files: dict[str, list[str]] | None = None,
    allow_delegated_reqs: bool = False,
    schema_repair_mode: str | None = None,
) -> dict[str, Any]:
    """Validate one Red-Team worker verdict fail-closed with anti-rubber-stamp checks."""
    repair_mode = resolve_schema_repair_mode(schema_repair_mode)
    repaired_fields: list[str] = []
    eof_warnings: list[dict[str, Any]] = []
    verdict_obj = extract_rt_verdict_json(raw_text)
    if verdict_obj is None and repair_mode in ("shadow", "on"):
        cand_txt, stage1_repairs = _canonicalize_raw_json_candidate(raw_text)
        cand_obj = extract_rt_verdict_json(cand_txt)
        if cand_obj is not None:
            repaired_fields.extend(stage1_repairs)
            if repair_mode == "on":
                verdict_obj = cand_obj
    if verdict_obj is None:
        return {
            "worker_id": wid,
            "valid": False,
            "status": "AUDIT_ERROR",
            "reject_reasons": ["missing_or_unparseable_rsi_rt_verdict_v1_json"],
            "open_p0": 0,
            "open_p1": 0,
            "open_p2": 0,
            "reproducible_defects": [],
            "unverified_claims": ["worker_output_unparseable"],
            "repaired_fields": repaired_fields,
            "eof_plus_one_warnings": eof_warnings,
        }

    reasons: list[str] = []
    missing_keys = sorted(REQUIRED_VERDICT_KEYS - set(verdict_obj.keys()))
    if missing_keys:
        reasons.append(f"missing_required_keys:{','.join(missing_keys)}")

    exp_tree = str(expected_tree_sha or "").strip().lower()
    exp_ev = str(expected_evidence_sha or "").strip().lower()
    if not exp_tree or str(verdict_obj.get("target_tree_sha256") or "").strip().lower() != exp_tree:
        reasons.append("target_tree_sha256_mismatch")
    if not exp_ev or str(verdict_obj.get("evidence_sha256") or "").strip().lower() != exp_ev:
        reasons.append("evidence_sha256_mismatch")
    if expected_nonce is not None:
        got_nonce = str(verdict_obj.get("nonce") or "").strip()
        if got_nonce != str(expected_nonce).strip():
            reasons.append("nonce_mismatch")
    if expected_wave_n is not None and "wave_n" in verdict_obj:
        got_wn = verdict_obj.get("wave_n")
        if isinstance(got_wn, bool) or not isinstance(got_wn, int) or got_wn != int(expected_wave_n):
            reasons.append("wave_n_mismatch")

    v_str = str(verdict_obj.get("verdict") or "").upper()
    if v_str not in _VALID_VERDICTS:
        reasons.append(f"invalid_verdict_value:{v_str}")

    def _strict_nonneg_int(val: Any, field: str) -> int:
        if isinstance(val, str) and not isinstance(val, bool) and _INT_STR_RE.fullmatch(val.strip()):
            if repair_mode == "on":
                repaired_fields.append(f"coerce_int:{field}")
                return int(val.strip())
            if repair_mode == "shadow":
                repaired_fields.append(f"would_coerce_int:{field}")
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            reasons.append(f"invalid_int:{field}")
            return 1
        return val

    open_p0 = _strict_nonneg_int(verdict_obj.get("open_p0"), "open_p0")
    open_p1 = _strict_nonneg_int(verdict_obj.get("open_p1"), "open_p1")
    open_p2 = _strict_nonneg_int(verdict_obj.get("open_p2"), "open_p2")

    defects = verdict_obj.get("reproducible_defects")
    if not isinstance(defects, list):
        reasons.append("reproducible_defects_not_list")
        defects = []

    repro_p0 = 0
    repro_p1 = 0
    repro_p2 = 0
    reclassified_p2 = 0
    normalized_defects: list[dict[str, Any]] = []
    for d in defects:
        if not isinstance(d, dict):
            reasons.append("defect_entry_not_object")
            continue
        raw_sev = str(d.get("severity") or "").strip().upper()
        sev = re.sub(r"[\s-]+", "_", raw_sev)
        repro = str(d.get("repro") or "").strip()
        d_file = str(d.get("file") or "").strip()
        if sev == "P0":
            # NEVER downgrade P0 to P2_ADVISORY (fail-closed)
            repro_p0 += 1
            if not repro or len(repro) < 6:
                reasons.append("p0_missing_repro")
            normalized_defects.append({**d, "severity": "P0", "file": d_file})
            continue
        if sev == "P1" and (not repro or len(repro) < 6):
            # Anti-oscillation deadband applies ONLY to subjective P1 style nits without repro
            reclassified_p2 += 1
            d_copy = dict(d)
            d_copy["original_severity"] = raw_sev
            d_copy["severity"] = "P2_ADVISORY"
            d_copy["reclassified_reason"] = "missing_repro_command_or_input"
            normalized_defects.append(d_copy)
            continue
        if sev == "P1":
            repro_p1 += 1
        elif sev in ("P2", "P2_ADVISORY"):
            repro_p2 += 1
        else:
            repro_p2 += 1
            reasons.append(f"unknown_defect_severity:{sev or 'EMPTY'}")
        normalized_defects.append({**d, "severity": sev, "file": d_file})

    effective_p0 = max(open_p0, repro_p0) if (repro_p0 > 0 or open_p0 > 0) else 0
    effective_p1 = max(open_p1, repro_p1) if (repro_p1 > 0 or open_p1 > 0) else 0
    if open_p0 == 0 and repro_p0 == 0 and open_p1 > 0 and repro_p1 == 0 and reclassified_p2 >= open_p1:
        effective_p1 = 0

    effective_p2 = max(open_p2, repro_p2) + reclassified_p2
    if v_str == "PASS" and (effective_p0 > 0 or effective_p1 > 0 or effective_p2 > 0):
        reasons.append("verdict_PASS_contradicts_open_p0_p1_or_p2")

    probes = verdict_obj.get("falsification_probes_checked")
    unique_probes: set[str] = set()
    probe_found_defect = False
    probe_unverifiable = False
    if not isinstance(probes, list):
        reasons.append(f"rubber_stamp_insufficient_probes:<{min_probes}")
        probes = []
    else:
        for pr in probes:
            if not isinstance(pr, dict) or not str(pr.get("probe") or "").strip():
                reasons.append("rubber_stamp_empty_probe_entry")
                continue
            p_norm = re.sub(r"\s+", " ", str(pr.get("probe")).strip().lower())
            unique_probes.add(p_norm)
            p_res = str(pr.get("result") or "").strip().upper()
            if p_res not in _VALID_PROBE_RESULTS:
                reasons.append(f"invalid_probe_result:{p_res or 'EMPTY'}")
            elif p_res == "DEFECT_FOUND":
                probe_found_defect = True
            elif p_res == "UNVERIFIABLE":
                probe_unverifiable = True
        if len(unique_probes) < min_probes:
            reasons.append(f"rubber_stamp_insufficient_probes:{len(unique_probes)}<{min_probes}")
    if v_str == "PASS" and probe_found_defect:
        reasons.append("verdict_PASS_contradicts_probe_DEFECT_FOUND")
    if v_str == "PASS" and probe_unverifiable:
        reasons.append("verdict_PASS_contradicts_probe_UNVERIFIABLE")

    unverified = verdict_obj.get("unverified_claims")
    if not isinstance(unverified, list):
        reasons.append("unverified_claims_not_list")
        unverified = ["unverified_claims_invalid"]
    clean_unverified = [
        str(u).strip()
        for u in unverified
        if str(u).strip() and not _EMPTY_CLAIM_SENTINEL_RE.fullmatch(str(u).strip())
    ]
    if v_str == "PASS" and clean_unverified:
        reasons.append("verdict_PASS_contradicts_unverified_claims")

    cites = verdict_obj.get("cited_files_and_lines")
    line_counts, file_ends_nl = _build_line_count_and_eof_map(target_root, evidence_files)
    valid_cite_keys: set[tuple[str, int, int]] = set()
    invalid_cites: list[str] = []
    if not isinstance(cites, list):
        reasons.append("cited_files_and_lines_not_list")
        cites = []
    else:
        for c in cites:
            cs = str(c).strip().replace("\\", "/")
            m = _CITE_LINE_RE.match(cs)
            if not m:
                invalid_cites.append(cs)
                continue
            c_file = m.group(1).strip().lstrip("./").lower()
            ln_start = int(m.group(2))
            ln_end = int(m.group(3)) if m.group(3) else ln_start
            matched_key = None
            if c_file in line_counts:
                matched_key = c_file
            else:
                suffix_matches = [ek for ek in line_counts if ek.endswith("/" + c_file) or ek == c_file]
                if len(suffix_matches) == 1:
                    matched_key = suffix_matches[0]
                elif len(suffix_matches) > 1:
                    invalid_cites.append(f"ambiguous_file:{cs}")
                    continue
                elif ".." not in c_file.split("/"):
                    # Anchored ancestor prefix match:
                    # When target_root is a subdirectory (e.g. <workspace>/projects/example-service),
                    # accept exact workspace-relative citations matching target_root relative to up to 4 ancestors
                    # (never stripping arbitrary prefixes).
                    try:
                        tr_res = target_root.resolve()
                        ws_floor = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd())).resolve()
                        cur_anc = tr_res
                        for _depth in range(4):
                            parent = cur_anc.parent
                            if parent == cur_anc:
                                break
                            cur_anc = parent
                            rel_anc = tr_res.relative_to(cur_anc).as_posix().lower().strip("/")
                            if rel_anc and c_file.startswith(rel_anc + "/"):
                                stripped = c_file[len(rel_anc) + 1 :]
                                if stripped in line_counts:
                                    matched_key = stripped
                                    break
                            if cur_anc == ws_floor:
                                break
                    except Exception:
                        pass
            if matched_key is None:
                invalid_cites.append(f"unknown_file:{cs}")
                continue
            max_ln = line_counts[matched_key]
            if max_ln <= 0:
                invalid_cites.append(f"unreadable_or_missing_file:{cs}")
                continue
            if (
                ln_start >= 1
                and ln_start <= max_ln
                and ln_end == max_ln + 1
                and file_ends_nl.get(matched_key, False)
            ):
                eof_warnings.append({
                    "kind": "citation_eof_plus_one",
                    "file": matched_key,
                    "ln_start": ln_start,
                    "ln_end": ln_end,
                    "eof": max_ln,
                })
                if repair_mode == "on":
                    repaired_fields.append(f"citation_eof_plus_one:{matched_key}:{ln_end}")
                    valid_cite_keys.add((matched_key, ln_start, max_ln))
                    continue
            if ln_start < 1 or ln_end < ln_start or ln_start > max_ln or ln_end > max_ln:
                invalid_cites.append(f"line_out_of_range:{cs}(eof={max_ln})")
                continue
            valid_cite_keys.add((matched_key, ln_start, ln_end))

    valid_cites = len(valid_cite_keys)
    eff_min_cites = min(min_citations, max(1, len(evidence_files)))
    if valid_cites < eff_min_cites:
        reasons.append(f"rubber_stamp_insufficient_valid_citations:{valid_cites}<{eff_min_cites}")
    if invalid_cites:
        reasons.append(f"invalid_citations:{','.join(invalid_cites[:4])}")

    # Optional Core-Requirements Completeness audit validation (4th Blind Red-Team lens)
    normalized_req_audit: list[dict[str, Any]] = []
    if expected_req_ids:
        raw_req_audit = verdict_obj.get("requirements_audit")
        if not isinstance(raw_req_audit, list):
            reasons.append("missing_requirements_audit_list")
            effective_p0 += len(expected_req_ids)
        else:
            exp_canon_by_low: dict[str, str] = {}
            for erid in expected_req_ids:
                ek = str(erid or "").strip()
                if ek:
                    exp_canon_by_low.setdefault(ek.lower(), ek)
            exp_files_by_low: dict[str, list[Any]] = {}
            if isinstance(expected_req_files, dict):
                for k_ef, v_ef in expected_req_files.items():
                    kk = str(k_ef or "").strip().lower()
                    if kk and isinstance(v_ef, list):
                        exp_files_by_low[kk] = v_ef

            seen_rids: dict[str, dict[str, Any]] = {}
            full_rev_by_key: dict[str, str] = {}
            for item in raw_req_audit:
                if not isinstance(item, dict):
                    reasons.append("requirements_audit_entry_not_object")
                    continue
                raw_rid = str(item.get("req_id") or item.get("id") or "").strip()
                rst = str(item.get("status") or "").strip().upper()
                rev = str(item.get("evidence") or "").strip()
                if not raw_rid:
                    reasons.append("requirements_audit_missing_req_id")
                    continue
                rid_key = raw_rid.lower()
                rid = exp_canon_by_low.get(rid_key, raw_rid)
                allowed_st = (_VALID_REQ_AUDIT_STATUSES | {"DELEGATED_TO_PEER_SHARD"}) if allow_delegated_reqs else _VALID_REQ_AUDIT_STATUSES
                if rst not in allowed_st:
                    reasons.append(f"requirements_audit_invalid_status:{rid}:{rst or 'EMPTY'}")
                    continue
                entry_norm = {"req_id": rid, "status": rst, "evidence": rev[:400]}
                _rk = {"OMITTED": 0, "STUBBED": 1, "PARTIAL": 2, "IMPLEMENTED_VERIFIED": 3, "DELEGATED_TO_PEER_SHARD": 4}
                if rid_key in seen_rids:
                    reasons.append(f"duplicate_requirements_audit_id:{rid}")
                    if _rk.get(rst, 0) < _rk.get(seen_rids[rid_key]["status"], 0):
                        seen_rids[rid_key] = entry_norm
                        full_rev_by_key[rid_key] = rev
                else:
                    seen_rids[rid_key] = entry_norm
                    full_rev_by_key[rid_key] = rev
                normalized_req_audit.append(entry_norm)

            missing_rids = [rid for rid in expected_req_ids if str(rid).strip().lower() not in seen_rids]
            if missing_rids:
                reasons.append(f"missing_requirements_audit_ids:{','.join(missing_rids[:6])}")
                effective_p0 += len(missing_rids)

            existing_p0_text = " ".join(
                f"{d.get('id','')} {d.get('repro','')}"
                for d in normalized_defects
                if str(d.get("severity") or "").upper() == "P0"
            )
            incomplete_rids: list[str] = []
            for rid in expected_req_ids:
                rid_key = str(rid).strip().lower()
                ent = seen_rids.get(rid_key)
                if ent is None:
                    continue
                rst = ent["status"]
                rev_full = full_rev_by_key.get(rid_key, ent["evidence"])
                rev = ent["evidence"]
                if rst == "DELEGATED_TO_PEER_SHARD" and allow_delegated_reqs:
                    continue
                if rst == "IMPLEMENTED_VERIFIED":
                    ev_cites = re.findall(r"([A-Za-z0-9_./\\-]+\.[A-Za-z0-9_]+):L?(\d+)(?:-L?(\d+))?", rev_full)
                    exp_f_norm: set[str] = set()
                    if exp_files_by_low:
                        for ef_raw in (exp_files_by_low.get(rid_key) or []):
                            ef_s = str(ef_raw or "").strip().replace("\\", "/")
                            while ef_s.startswith("./"):
                                ef_s = ef_s[2:]
                            if ef_s:
                                exp_f_norm.add(ef_s.lstrip("/").lower())
                    ev_has_valid_cite = False
                    ev_matches_expected = not bool(exp_f_norm)
                    for ec_f, ec_l1, ec_l2 in ev_cites:
                        cf = ec_f.replace("\\", "/")
                        while cf.startswith("./"):
                            cf = cf[2:]
                        cf = cf.lstrip("/").lower()
                        ln1 = int(ec_l1)
                        ln2 = int(ec_l2) if ec_l2 else ln1
                        if cf in line_counts:
                            mk = cf
                        else:
                            s_matches = [ek for ek in line_counts if ek.endswith("/" + cf)]
                            mk = s_matches[0] if len(s_matches) == 1 else None
                        if mk is not None and 1 <= ln1 <= ln2 <= line_counts[mk]:
                            ev_has_valid_cite = True
                            if exp_f_norm and (mk in exp_f_norm or any(mk.endswith("/" + ef) or ef.endswith("/" + mk) for ef in exp_f_norm)):
                                ev_matches_expected = True
                    if not ev_has_valid_cite:
                        reasons.append(f"requirements_audit_ungrounded_verified:{rid}")
                    elif not ev_matches_expected:
                        reasons.append(f"requirements_audit_irrelevant_evidence:{rid}")
                else:
                    incomplete_rids.append(f"{rid}:{rst}")
                    if not re.search(rf"(?<![A-Za-z0-9_-]){re.escape(rid)}(?![A-Za-z0-9_-])", existing_p0_text, re.IGNORECASE):
                        normalized_defects.append({
                            "id": f"REQ_{rid}_{rst}",
                            "severity": "P0",
                            "file": "dod_spec.json",
                            "line": 1,
                            "repro": f"requirements_audit:{rid}={rst}",
                            "impact": f"Core requirement {rid} is {rst}: {rev or 'no evidence'}",
                        })
                        effective_p0 += 1
            if incomplete_rids and v_str == "PASS":
                reasons.append(f"verdict_PASS_contradicts_incomplete_requirements:{','.join(incomplete_rids[:5])}")

    is_valid = len(reasons) == 0
    return {
        "worker_id": wid,
        "valid": is_valid,
        "status": "VALID" if is_valid else "RUBBER_STAMP_REJECTED",
        "verdict": v_str,
        "reject_reasons": reasons,
        "open_p0": effective_p0,
        "open_p1": effective_p1,
        "open_p2": effective_p2,
        "reproducible_defects": normalized_defects,
        "falsification_probes_checked": probes,
        "unverified_claims": clean_unverified,
        "valid_citations_count": valid_cites,
        "requirements_audit": normalized_req_audit,
        "repaired_fields": repaired_fields,
        "eof_plus_one_warnings": eof_warnings,
    }


def _vp_local_subclause_negated(clause: str, match_start: int, window: int = 24) -> bool:
    pre = clause[max(0, match_start - window):match_start]
    last_end = 0
    for br in _GREENGATE_SUBCLAUSE_BREAK_RE.finditer(pre):
        last_end = br.end()
    tail = pre[last_end:]
    if not tail.strip():
        return False
    if _GREENGATE_DOUBLE_NEG_RE.search(tail):
        return False
    if len(_POLAR_NEG_TOKEN_RE.findall(tail)) >= 2:
        return False
    return bool(_GREENGATE_META_NEG_RE.search(tail) or _GREENGATE_IMMEDIATE_NEG_RE.search(tail))


def _has_unnegated_10_of_10_claim(report_text: str) -> bool:
    """Return True if ANY 10/10, SATURATED_PASS, or GreenGate completion claim lacks immediate sub-clause negation."""
    for m in _TEN_CLAIM_RE.finditer(report_text):
        prefix = report_text[max(0, m.start() - 32) : m.start()]
        last_sep = max(prefix.rfind("."), prefix.rfind(";"), prefix.rfind("!"), prefix.rfind("\n"), prefix.rfind(","))
        local_prefix = prefix[last_sep + 1 :] if last_sep >= 0 else prefix
        last_br = 0
        for br in _GREENGATE_SUBCLAUSE_BREAK_RE.finditer(local_prefix):
            last_br = br.end()
        local_prefix = local_prefix[last_br:]
        if (
            _GREENGATE_DOUBLE_NEG_RE.search(local_prefix)
            or len(_POLAR_NEG_TOKEN_RE.findall(local_prefix)) >= 2
            or not _LOCAL_NEG_RE.search(local_prefix)
        ):
            return True
    for clause in re.split(r"[\r\n;.!]+", report_text):
        if not clause.strip():
            continue
        unneg_gg = [
            gm for gm in _GREENGATE_TOKEN_RE.finditer(clause)
            if not _vp_local_subclause_negated(clause, gm.start(), window=24)
        ]
        if not unneg_gg:
            continue
        unneg_pol = [
            pm for pm in _GREENGATE_CLAIM_POLARITY_RE.finditer(clause)
            if not _vp_local_subclause_negated(clause, pm.start(), window=24)
        ]
        if not unneg_pol:
            continue
        all_pol = list(_GREENGATE_CLAIM_POLARITY_RE.finditer(clause))
        neg_pol_segs = {
            clause.count(",", 0, pm.start())
            for pm in all_pol
            if _vp_local_subclause_negated(clause, pm.start(), window=24)
        }
        for gm in unneg_gg:
            g_seg = clause.count(",", 0, gm.start())
            for pm in unneg_pol:
                p_seg = clause.count(",", 0, pm.start())
                if p_seg == g_seg:
                    return True
                if pm.start() >= gm.end():
                    between = clause[gm.end():pm.start()]
                    if not _vp_local_subclause_negated(between, len(between), window=len(between)):
                        return True
                elif gm.start() >= pm.end() and (gm.start() - pm.end()) <= 16 and g_seg not in neg_pol_segs:
                    between = clause[pm.end():gm.start()]
                    if not _vp_local_subclause_negated(between, len(between), window=len(between)):
                        return True
    return False


_INLINE_HTML_TAGS = frozenset({
    "b", "strong", "i", "em", "code", "span", "mark", "small", "u",
    "sup", "sub", "font", "a", "abbr", "var", "kbd", "samp", "q",
    "cite", "s", "del", "ins",
})
_TABLE_CELL_TAGS = frozenset({"td", "th"})
_MD_EMPHASIS_RE = re.compile(r"(?:[*`]+|(?<![A-Za-z0-9_])_+|_+(?![A-Za-z0-9_]))")
_INTERNAL_UNDERSCORES_RE = re.compile(r"(?<=[A-Za-z0-9])_{2,}(?=[A-Za-z0-9])")
_CYR_P_SEV_RE = re.compile(r"[\u0420\u0440](?=[012])")
_CYR_OPEN_RE = re.compile(r"(?<![A-Za-z0-9\u0400-\u04FF])[oO\u043e\u041e][pP\u0440\u0420][eE\u0435\u0415][nN](?![A-Za-z0-9\u0400-\u04FF])")
_CYR_NONE_RE = re.compile(r"(?<![A-Za-z0-9\u0400-\u04FF])[nN][oO\u043e\u041e][nN][eE\u0435\u0415](?![A-Za-z0-9\u0400-\u04FF])")
_QUOTE_CHARS = frozenset("\"'«»“”‘’„‚")
_HS_WS_RE = re.compile(r"[^\S\r\n]+")


def _normalize_report_for_zero_scan(text: str) -> str:
    """Canonicalize HTML entities/tags, Unicode NFKC/Cf invisibles, quotes, emphasis, homoglyphs, and whitespace."""
    s = text
    for _ in range(10):
        unescaped = html.unescape(s)
        if unescaped == s:
            break
        s = unescaped
    if "<" in s:
        parts: list[str] = []

        class _PlainTextExtractor(HTMLParser):
            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                t = tag.lower()
                if t in _TABLE_CELL_TAGS:
                    parts.append(" | ")
                elif t not in _INLINE_HTML_TAGS:
                    parts.append(" ")

            def handle_endtag(self, tag: str) -> None:
                if tag.lower() not in _INLINE_HTML_TAGS:
                    parts.append(" ")

            def handle_data(self, data: str) -> None:
                parts.append(data)

        parser = _PlainTextExtractor(convert_charrefs=True)
        parser.feed(s)
        parser.close()
        s = "".join(parts)
    s = unicodedata.normalize("NFKC", s)
    s = "".join(ch for ch in s if ch not in _QUOTE_CHARS and unicodedata.category(ch) != "Cf")
    s = _CYR_P_SEV_RE.sub("P", s)
    s = _CYR_OPEN_RE.sub("open", s)
    s = _CYR_NONE_RE.sub("none", s)
    s = _MD_EMPHASIS_RE.sub("", s)
    s = _INTERNAL_UNDERSCORES_RE.sub("_", s)
    s = _HS_WS_RE.sub(" ", s)
    return s


def verify_report_claims(
    report_text: str,
    *,
    certificate: dict[str, Any],
    manifest: dict[str, Any] | None = None,
    require_cert_integrity: bool = False,
    allow_legacy_unsigned: bool = False,
    signing_key_path: Path | None = None,
) -> dict[str, Any]:
    """Post-synthesis claim-vs-artifact verifier (catches tampered certs, false 10/10, dropped jury rows, wrong counts)."""
    violations: list[dict[str, Any]] = []
    allow_10 = bool(certificate.get("allow_10_of_10_claim") is True)
    cert_verdict = str(certificate.get("verdict") or "")

    # 0. Verify certificate cryptographic & canonical integrity when required or certificate carries digest/attestation
    if require_cert_integrity or ("certificate_sha256" in certificate) or ("attestation" in certificate):
        eff_allow_legacy = allow_legacy_unsigned or (not require_cert_integrity and "attestation" not in certificate)
        cv = verify_certificate_dict(
            certificate,
            allow_legacy_unsigned=eff_allow_legacy,
            ignore_expiry=True,
            signing_key_path=signing_key_path,
        )
        if not cv["ok"]:
            allow_10 = False
            violations.append({
                "code": "CERTIFICATE_INTEGRITY_FAILED",
                "error_codes": cv.get("error_codes") or [],
                "errors": cv.get("errors") or [],
            })

    # 1. Per-match False 10/10 claim guard (raw + HTML/entity/Unicode-Cf normalized text)
    norm_report_text = _normalize_report_for_zero_scan(report_text)
    if not allow_10 and (_has_unnegated_10_of_10_claim(report_text) or _has_unnegated_10_of_10_claim(norm_report_text)):
        violations.append({
            "code": "FALSE_10_OF_10_CLAIM",
            "claimed": "10/10 or SATURATED_PASS",
            "actual": f"certificate.verdict={cert_verdict}, allow_10_of_10_claim={allow_10}",
        })

    # 2. Check optional machine-readable RSI_CLAIMS_JSON block if present
    m_claims = re.search(r"<!--\s*RSI_CLAIMS_JSON\s*(\{[\s\S]*?\})\s*-->", report_text)
    if m_claims:
        try:
            claims = json.loads(m_claims.group(1))
            if not isinstance(claims, dict):
                raise TypeError("claims_not_object")
            for k, code in (("open_p0", "METRIC_MISMATCH_P0"), ("open_p1", "METRIC_MISMATCH_P1"), ("open_p2", "METRIC_MISMATCH_P2")):
                if k in claims:
                    val = claims[k]
                    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                        raise TypeError(f"{k}_not_nonneg_int")
                    actual_v = certificate.get(k)
                    actual_int = int(actual_v) if isinstance(actual_v, int) and not isinstance(actual_v, bool) and actual_v >= 0 else -1
                    if val != actual_int:
                        violations.append({"code": code, "claimed": val, "actual": actual_v})
            if "worker_ids" in claims and isinstance(claims["worker_ids"], list) and manifest:
                disk_wids = {str(w.get("id") or w.get("worker_id")) for w in (manifest.get("workers") or []) if isinstance(w, dict)}
                rep_wids = {str(x) for x in claims["worker_ids"]}
                missing = sorted(disk_wids - rep_wids)
                if missing:
                    violations.append({"code": "DROPPED_JURY_SCORES", "missing_workers": missing})
            for sha_key, code in (("certificate_sha256", "CERT_SHA_MISMATCH"), ("target_tree_sha256", "TREE_SHA_MISMATCH")):
                if sha_key in claims:
                    claimed_sha = str(claims[sha_key] or "").strip().lower()
                    actual_sha = str(certificate.get(sha_key) or "").strip().lower()
                    if not claimed_sha or not actual_sha or claimed_sha != actual_sha:
                        violations.append({"code": code, "claimed": claimed_sha, "actual": actual_sha})
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            violations.append({"code": "INVALID_CLAIMS_JSON_BLOCK", "error": str(exc)})

    # 3. Check explicit "0/zero/no open P0/P1" prose against actual certificate P0/P1
    raw_p0 = certificate.get("open_p0")
    raw_p1 = certificate.get("open_p1")
    raw_p2 = certificate.get("open_p2")
    valid_p0 = isinstance(raw_p0, int) and not isinstance(raw_p0, bool) and raw_p0 >= 0
    valid_p1 = isinstance(raw_p1, int) and not isinstance(raw_p1, bool) and raw_p1 >= 0
    valid_p2 = isinstance(raw_p2, int) and not isinstance(raw_p2, bool) and raw_p2 >= 0
    invalid_count_keys = [
        k for k, is_valid in (("open_p0", valid_p0), ("open_p1", valid_p1), ("open_p2", valid_p2))
        if not is_valid
    ]
    strict_counts = require_cert_integrity or ("certificate_sha256" in certificate) or ("attestation" in certificate)
    if cert_verdict == "VALID_HALT":
        reported_invalid_keys = [k for k in invalid_count_keys if k in certificate and certificate.get(k) is not None]
    elif strict_counts:
        reported_invalid_keys = invalid_count_keys
    else:
        reported_invalid_keys = [k for k in invalid_count_keys if k in certificate]
    if reported_invalid_keys:
        violations.append({
            "code": "UNVERIFIED_DEFECT_COUNTS",
            "invalid_fields": reported_invalid_keys,
            "actual": f"open_p0={raw_p0}, open_p1={raw_p1}, open_p2={raw_p2}",
        })
    actual_p0 = raw_p0 if valid_p0 else -1
    actual_p1 = raw_p1 if valid_p1 else -1
    actual_p2 = raw_p2 if valid_p2 else -1
    _scan_text = _normalize_report_for_zero_scan(report_text)
    _sev_group = r"(P[012](?:(?:\s*[/,&]\s*(?:(?:and|or|term|term)\s+)?|\s+(?:and|or|term|term)\s+)P[012]){0,2})"
    _mod_group = r"(?:open|remaining|active|unresolved|known|confirmed|verified|pending|term\w*|term\w*|term\w*|term[term]term\w*|term\w*|term[term]term\w*)"
    _noun_group = r"(?:defects?|issues?|blockers?|findings?|bugs?|count|counts|total|totals|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term-term)"
    _zero_word = r"(?:0|zero|none|nil|null|term|term|term|term\w*)"
    _zero_val = rf"(?:{_zero_word}(?!\.\d)\b|\[\s*{_zero_word}\s*\]|\(\s*{_zero_word}\s*\))"
    _zero_pats = (
        rf"(?:\b(?:0|zero|no|none|nil|null)\b|\b(?:term|term|term\w*)\b)\s+(?:{_mod_group}\s+){{0,2}}(?:open_)?{_sev_group}\b",
        rf"(?:\b(?:0|zero|no|none|nil|null)\b|\b(?:term|term|term\w*)\b)\s+(?:{_mod_group}\s+){{0,2}}{_noun_group}\s*\(\s*{_sev_group}\s*\)",
        rf"(?<![A-Za-z0-9])(?:open_)?{_sev_group}(?:\s+(?:{_mod_group}|{_noun_group})){{0,2}}(?:\s+-\s+|\s*(?:==|=>|=|:|\||->|[\u2013\u2014\u2192]|\bis\b|\bare\b|\bterm(?:term|term[term]?)\b)\s*){_zero_val}",
        rf"(?<![A-Za-z0-9])(?:{_mod_group}\s+){{0,2}}(?:open_)?{_sev_group}(?:\s+(?:{_mod_group}|{_noun_group})){{0,2}}\s+(?:term|term|term|term\w*|none|nil|null|zero)\b",
    )
    _seen_false_zero_spans: set[tuple[int, int]] = set()
    for _zpat in _zero_pats:
        for _zm in re.finditer(_zpat, _scan_text, re.IGNORECASE):
            _span = _zm.span()
            if _span in _seen_false_zero_spans:
                continue
            _ztxt = _zm.group(1).upper()
            _bad_z = (
                ("P0" in _ztxt and (not valid_p0 or actual_p0 > 0))
                or ("P1" in _ztxt and (not valid_p1 or actual_p1 > 0))
                or ("P2" in _ztxt and (not valid_p2 or actual_p2 > 0))
            )
            if _bad_z:
                _seen_false_zero_spans.add(_span)
                violations.append({
                    "code": "FALSE_ZERO_DEFECT_CLAIM",
                    "claimed": _zm.group(0),
                    "actual": f"open_p0={raw_p0}, open_p1={raw_p1}, open_p2={raw_p2}",
                })

    # 4. Verify jury worker count if manifest provided and report cites N/M workers
    if manifest and isinstance(manifest.get("total"), int):
        expected_total = int(manifest["total"])
        expected_ok = int(manifest.get("ok_count") or 0)
        for m_ok in re.finditer(r"\b(\d+)\s*/\s*(\d+)\s+(?:OK|workers|term)\b", report_text, re.IGNORECASE):
            rep_ok, rep_tot = int(m_ok.group(1)), int(m_ok.group(2))
            if rep_tot == expected_total and rep_ok != expected_ok:
                violations.append({
                    "code": "WORKER_COUNT_MISMATCH",
                    "claimed": f"{rep_ok}/{rep_tot}",
                    "actual": f"{expected_ok}/{expected_total}",
                })

    return {
        "ok": len(violations) == 0,
        "violations": violations,
        "certificate_verdict": cert_verdict,
        "allow_10_of_10_claim": allow_10,
    }
