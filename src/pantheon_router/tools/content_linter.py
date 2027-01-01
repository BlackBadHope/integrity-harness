#!/usr/bin/env python3
"""Build-Time Content Hallucination & Hygiene Linter for Factorized Profession Banks.

Zero-LLM deterministic gate (<2s) validating:
  1. 100% NOT_MY_LAYER protocol token in abstain_trigger across all archetypes.
  2. All Archetype x Domain compiled cards pass schema, security lint, and byte budgets.
  3. Zero unprefixed nonexistent local file paths in compiled domain cards.
  4. Zero forbidden bleed patterns defined in `tools/lint_profile.json`.
  5. Zero nonexistent card-key citations or prompt budget overflows in `integration/envelope.py`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import time
from typing import Any

_BANK_ROOT_BOOTSTRAP = pathlib.Path(__file__).resolve().parent.parent
if str(_BANK_ROOT_BOOTSTRAP) not in sys.path:
    sys.path.insert(0, str(_BANK_ROOT_BOOTSTRAP))

from integration.envelope import MAX_TOTAL_CONTEXT_BYTES, build_worker_prompt  # noqa: E402
from schemas.compiler import (  # noqa: E402
    MAX_ARCHETYPE_BYTES,
    MAX_COMPILED_BYTES,
    MAX_DOMAIN_BYTES,
    compile_profession,
    resolve_bank_root,
)
from security.card_security_lint import lint_card_object  # noqa: E402

_FILE_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_/:.-])"
    r"((?:remote:|runtime-log:|runtime-state:|runtime:|https?://)?[A-Za-z0-9_./<>*-]+\."
    r"(?:py|json|jsonl|ps1|sh|yaml|yml|toml|ini|conf|cfg|log|sql|php|js|ts|md))"
    r"(?![A-Za-z0-9_.-])"
)
_EXPLICIT_NONLOCAL_PREFIXES = ("remote:", "runtime-log:", "runtime-state:", "runtime:", "http://", "https://")
_VIRTUAL_OR_REMOTE_UNIX_PREFIXES = ("/proc/", "/sys/", "/etc/", "/var/", "/opt/", "/usr/", "/dev/", "/ajax/", "/")
_KNOWN_TECH_PROPER_NOUNS = frozenset({
    "three.js", "node.js", "react.js", "next.js", "vue.js", "nuxt.js", "d3.js", "chart.js",
    "express.js", "angular.js", "svelte.js", "solid.js", "p5.js", "babylon.js", "pixi.js",
})
_LENS_LINE_RE = re.compile(r"Apply the Profession Card's ([^.\n]+?) and (?:verification|falsification) rigor")
_KNOWN_CARD_KEY_TOKENS = frozenset({
    "knife_heuristics",
    "failure_modes",
    "cognitive_loop",
    "abstain_trigger",
    "invariants",
    "anti_patterns",
    "anti-patterns",
})


def _load_lint_profile(bank: pathlib.Path) -> dict[str, Any]:
    prof_path = bank / "tools" / "lint_profile.json"
    if prof_path.is_file():
        return json.loads(prof_path.read_text(encoding="utf-8"))
    return {"forbidden_bleed_regexes": [], "forbidden_envelope_tokens": []}


def _iter_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_iter_strings(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            out.extend(_iter_strings(v, f"{prefix}[{idx}]"))
    return out


def _repo_ref_exists(ref: str, workspace_root: pathlib.Path, cache: dict[str, bool]) -> bool:
    norm = ref.lower().lstrip("./")
    if norm in cache:
        return cache[norm]
    if (workspace_root / norm).is_file():
        cache[norm] = True
        return True
    base = pathlib.PurePosixPath(norm).name
    for sub in ("", "schemas", "router", "integration", "security", "evals", "evolution", "tools"):
        d = workspace_root / sub if sub else workspace_root
        if (d / base).is_file():
            cache[norm] = True
            return True
    cache[norm] = False
    return False


def _check_local_path_refs(
    obj: dict[str, Any],
    *,
    source_id: str,
    workspace_root: pathlib.Path,
    ref_cache: dict[str, bool],
) -> list[dict[str, str]]:
    errs: list[dict[str, str]] = []
    for field, text in _iter_strings(obj):
        for m in _FILE_REF_RE.finditer(text):
            raw_ref = m.group(1).strip()
            low = raw_ref.lower()
            if any(low.startswith(p) for p in _EXPLICIT_NONLOCAL_PREFIXES):
                continue
            if any(low.startswith(p) for p in _VIRTUAL_OR_REMOTE_UNIX_PREFIXES):
                continue
            if low in _KNOWN_TECH_PROPER_NOUNS or "*" in raw_ref or "<" in raw_ref or ">" in raw_ref:
                continue
            if not _repo_ref_exists(raw_ref, workspace_root, ref_cache):
                errs.append({"source_id": source_id, "field": field, "ref": raw_ref})
    return errs


def _extract_cited_card_keys(prompt: str) -> list[str]:
    m = _LENS_LINE_RE.search(prompt)
    if not m:
        return []
    seg = m.group(1)
    return [tok for tok in re.findall(r"[a-zA-Z_-]+", seg) if tok in _KNOWN_CARD_KEY_TOKENS]


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _compile_mem(arch: dict[str, Any], dom: dict[str, Any]) -> dict[str, Any]:
    compiled = {
        "schema": "macro_moe.profession_card.v2",
        "id": f"{arch['id']}::{dom['id']}",
        "archetype_id": arch["id"],
        "domain_id": dom["id"],
        "layer": arch["layer_class"],
        "isco": dom.get("isco_code", "CUSTOM"),
        "cognitive_loop": arch["cognitive_loop"],
        "abstain_trigger": arch["abstain_trigger"],
        "scope": dom["scope_boundaries"],
        "failure_modes": dom["failure_modes"],
        "knife_heuristics": dom["knife_heuristics"],
    }
    compiled["card_sha256"] = _sha256_canonical(compiled)
    compiled["compiled_bytes"] = 0
    compiled["compiled_bytes"] = len(json.dumps(compiled, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    compiled["compiled_bytes"] = len(json.dumps(compiled, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return compiled


def run_content_lint(
    *,
    bank_root: pathlib.Path | str | None = None,
    workspace_root: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    bank = resolve_bank_root(bank_root)
    ws = resolve_bank_root(workspace_root) if workspace_root is not None else bank
    profile = _load_lint_profile(bank)
    bleed_rxs = [re.compile(str(p), re.IGNORECASE) for p in profile.get("forbidden_bleed_regexes", [])]
    env_bleed_tokens = [str(t) for t in profile.get("forbidden_envelope_tokens", [])]

    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    ref_cache: dict[str, bool] = {}

    reg_path = bank / "registry.v2.json"
    if not reg_path.is_file():
        errors.append({"check": "registry_missing", "path": str(reg_path)})
        expected_arch, expected_dom = 0, 0
    else:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        expected_arch = int(reg.get("archetype_count", 0))
        expected_dom = int(reg.get("domain_count", 0))

    # 1. Archetypes
    arch_objs: list[dict[str, Any]] = []
    abstain_missing: list[str] = []
    for p in sorted((bank / "archetypes").glob("*.json")):
        raw = p.read_bytes()
        if len(raw) > MAX_ARCHETYPE_BYTES:
            errors.append({"check": "archetype_budget", "id": p.stem, "bytes": len(raw), "limit": MAX_ARCHETYPE_BYTES})
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errors.append({"check": "archetype_json", "id": p.stem, "error": str(exc)})
            continue
        aid = str(obj.get("id") or "")
        if not aid:
            errors.append({"check": "archetype_schema", "id": p.stem, "error": "missing_id"})
            continue
        arch_objs.append(obj)
        abstain = str(obj.get("abstain_trigger") or "")
        if "NOT_MY_LAYER" not in abstain:
            abstain_missing.append(aid)
            errors.append({"check": "abstain_not_my_layer", "id": aid})

    if expected_arch and len(arch_objs) != expected_arch:
        errors.append({"check": "archetype_count", "actual": len(arch_objs), "expected": expected_arch})

    # 2. Domains & compiled cards
    dom_objs: list[dict[str, Any]] = []
    phantom_paths: list[dict[str, str]] = []
    internal_bleed: list[dict[str, str]] = []
    for p in sorted((bank / "domains").glob("*.json")):
        raw = p.read_bytes()
        if len(raw) > MAX_DOMAIN_BYTES:
            errors.append({"check": "domain_budget", "id": p.stem, "bytes": len(raw), "limit": MAX_DOMAIN_BYTES})
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errors.append({"check": "domain_json", "id": p.stem, "error": str(exc)})
            continue
        did = str(obj.get("id") or "")
        if not did:
            errors.append({"check": "domain_schema", "id": p.stem, "error": "missing_id"})
            continue
        dom_objs.append(obj)
        for rec in _check_local_path_refs(obj, source_id=did, workspace_root=ws, ref_cache=ref_cache):
            phantom_paths.append(rec)
            errors.append({"check": "phantom_local_path", **rec})
        for field, text in _iter_strings(obj):
            for rx in bleed_rxs:
                m = rx.search(text)
                if m:
                    rec = {"domain_id": did, "field": field, "pattern": rx.pattern}
                    internal_bleed.append(rec)
                    errors.append({"check": "internal_bleed", **rec})

    if expected_dom and len(dom_objs) != expected_dom:
        errors.append({"check": "domain_count", "actual": len(dom_objs), "expected": expected_dom})

    compiled_count = 0
    max_card_bytes = 0
    sample_cards: dict[str, dict[str, Any]] = {}
    for a_idx, arch in enumerate(arch_objs):
        for dom in dom_objs:
            card = compile_profession(arch["id"], dom["id"], bank_root=bank) if a_idx == 0 else _compile_mem(arch, dom)
            compiled_count += 1
            max_card_bytes = max(max_card_bytes, int(card["compiled_bytes"]))
            if int(card["compiled_bytes"]) > MAX_COMPILED_BYTES:
                errors.append({"check": "card_budget", "id": card["id"], "bytes": card["compiled_bytes"]})
            ok, lerrs = lint_card_object(card)
            if not ok:
                errors.append({"check": "security_lint", "id": card["id"], "errors": lerrs})
            if "NOT_MY_LAYER" not in str(card.get("abstain_trigger") or ""):
                errors.append({"check": "card_abstain_not_my_layer", "id": card["id"]})
            if dom["id"] not in sample_cards:
                sample_cards[dom["id"]] = card

    # 3. Envelope prompt hygiene checks
    envelope_checks = 0
    envelope_bleed_hits: list[dict[str, str]] = []
    envelope_key_mismatches: list[dict[str, Any]] = []
    for _did, card in sorted(sample_cards.items()):
        for mode in ("audit", "codegen", "freeform"):
            prompt, meta = build_worker_prompt(
                task_prompt="Verify domain constraints and evidence.",
                spine_text="Observed sample context.",
                compiled_card=card,
                output_mode=mode,
                bank_root=bank,
            )
            envelope_checks += 1
            if int(meta["prompt_bytes"]) > MAX_TOTAL_CONTEXT_BYTES:
                errors.append({"check": "envelope_budget", "id": card["id"], "mode": mode, "bytes": meta["prompt_bytes"]})
            for tok in env_bleed_tokens:
                if tok in prompt:
                    hit = {"id": card["id"], "mode": mode, "matched_term": tok}
                    envelope_bleed_hits.append(hit)
                    errors.append({"check": "envelope_bleed", **hit})
            if mode in ("codegen", "freeform"):
                for key in _extract_cited_card_keys(prompt):
                    norm_key = key.replace("-", "_")
                    if not card.get(norm_key):
                        mm = {"id": card["id"], "mode": mode, "nonexistent_key": key}
                        envelope_key_mismatches.append(mm)
                        errors.append({"check": "envelope_nonexistent_key", **mm})

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    expected_total = expected_arch * expected_dom
    return {
        "ok": len(errors) == 0,
        "elapsed_ms": elapsed_ms,
        "coverage": {
            "archetypes": len(arch_objs),
            "domains": len(dom_objs),
            "compiled_cards": compiled_count,
            "expected_cards": expected_total,
            "envelope_prompts_checked": envelope_checks,
        },
        "metrics": {
            "archetypes_missing_not_my_layer": len(abstain_missing),
            "max_card_bytes": max_card_bytes,
            "phantom_paths": len(phantom_paths),
            "internal_bleed": len(internal_bleed),
            "envelope_bleed_hits": len(envelope_bleed_hits),
            "envelope_key_mismatches": len(envelope_key_mismatches),
            "warning_count": len(warnings),
            "error_count": len(errors),
        },
        "warnings": warnings,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build-Time Content Hallucination Linter")
    parser.add_argument("--bank-root", type=pathlib.Path, default=None)
    parser.add_argument("--workspace-root", type=pathlib.Path, default=None)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    report = run_content_lint(bank_root=args.bank_root, workspace_root=args.workspace_root)
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        cov = report["coverage"]
        met = report["metrics"]
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"CONTENT_LINT {status} | cards={cov['compiled_cards']}/{cov['expected_cards']} "
            f"(archetypes={cov['archetypes']}, domains={cov['domains']}) "
            f"| errors={met['error_count']} warnings={met['warning_count']} | {report['elapsed_ms']}ms"
        )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
