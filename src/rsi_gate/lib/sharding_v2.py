"""Sharding v2: Wave-2+ Dirty-Shard Carryover, Per-Shard Surgical Retry, Prompt Compression & Telemetry.

Stdlib-only, fail-closed security primitives for RSI Convergence Gate:
1. Pillar 1 — Wave-2+ dirty-shard-only carryover with cryptographic prior-cert verification,
   Python AST reverse-dependency & modified-symbol caller closure, security-core blast radius,
   50% modified-file cap, and carryover age <= 2 cap.
2. Pillar 2 — Anti-cherry-picking surgical retry restricted strictly to 5 infra/format fault
   classes (`worker_failed_in_manifest`, `missing_reply`, `empty_reply`, `no_json_block`,
   `json_parse_error`), hard-denying schema-valid FAIL/INCOMPLETE, open P0/P1, DEFECT_FOUND,
   and all rubber_stamp/PASS-contradiction rejections, with per-attempt SHA-256 nonce binding
   and live disk TOCTOU checks.
3. Pillar 3 — Honest prompt boilerplate compression preserving INTRA-FILE AST CONTEXT and all
   cryptographic bindings.
4. Pillar 4 — Shard health telemetry & >8-shard batching guard.
"""
from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import posixpath
import re
from pathlib import Path
from typing import Any

from .cert_verify import verify_certificate_dict
from .crypto_bind import sha256_bytes, sha256_canonical
from .verdict_parser import extract_rt_verdict_json

MAX_CARRYOVER_MODIFIED_RATIO = 0.50
MAX_CARRYOVER_AGE = 2
MAX_RETRIES_PER_SHARD = 2
RECOMMENDED_MAX_SHARDS = 11

ALLOWED_RETRY_FAULT_CLASSES = frozenset({
    "worker_failed_in_manifest",
    "missing_reply",
    "empty_reply",
    "no_json_block",
    "json_parse_error",
})

_SECURITY_CORE_BASENAMES = frozenset({
    "cert_verify.py",
    "v5_security_ratchet.py",
    "crypto_bind.py",
    "rsi_gate.py",
    "sharding_v2.py",
    "verdict_parser.py",
    "redact.py",
    "blind_verify.py",
    "convergence_gate.py",
    "reality_probes.py",
    "ledger.py",
    "pacer_guard.py",
    "rsi_bus.py",
    "ticket_router.py",
    "win_file_lock.py",
})

_SECURITY_CORE_PATH_RE = re.compile(
    r"(?:cert_verify|v5_security_ratchet|crypto_bind|rsi_gate|sharding_v2|verdict_parser|blind_verify|convergence_gate|reality_probes|ledger|pacer_guard|rsi_bus|ticket_router|win_file_lock|redact|auth|security|hook|wall)",
    re.IGNORECASE,
)

_DIFF_SYMBOL_RE = re.compile(
    r"^[+-]\s*(?:async\s+def|def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
    r"|^[+-]([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=",
    re.MULTILINE,
)

_IGNORED_SYMBOLS = frozenset({
    "__init__", "__all__", "__name__", "__file__", "__doc__", "__main__",
    "__version__", "__author__", "__spec__", "__package__", "__path__",
    "main", "run", "test", "setup", "teardown", "args", "kwargs", "self", "cls",
    "get", "set", "load", "save", "read", "write", "open", "close", "start", "stop",
    "items", "keys", "values", "update", "copy", "clear", "pop", "add", "append",
    "True", "False", "None", "Any", "Path", "Dict", "List", "Set", "Tuple", "Optional",
})

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)


def norm_rel_key(rel_path: str) -> str:
    """Normalize a relative path safely (preserving leading dotfiles and collapsing ./ and //)."""
    s = str(rel_path or "").strip().replace("\\", "/")
    if not s:
        return ""
    norm = posixpath.normpath(s)
    if norm == ".":
        return ""
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lower() if os.name == "nt" else norm


def is_security_core_path(rel_path: str) -> bool:
    """Return True when a modified file touches security/gate/auth core paths."""
    norm = norm_rel_key(rel_path)
    if not norm:
        return False
    base = norm.rsplit("/", 1)[-1]
    if base in _SECURITY_CORE_BASENAMES:
        return True
    return bool(_SECURITY_CORE_PATH_RE.search(norm))


def _module_candidates_for_path(rel_path: str) -> set[str]:
    norm = norm_rel_key(rel_path)
    if not norm.endswith(".py"):
        return set()
    no_ext = norm[:-3]
    parts = [p for p in no_ext.split("/") if p]
    if not parts:
        return set()
    cands: set[str] = set()
    if parts[-1] == "__init__":
        parts = parts[:-1]
        if not parts:
            return set()
    for i in range(len(parts)):
        cands.add(".".join(parts[i:]))
    return cands


def _dotted_prefixes(dotted: str) -> set[str]:
    parts = [p for p in str(dotted or "").split(".") if p]
    return {".".join(parts[:k]) for k in range(1, len(parts) + 1)}


def _norm_mod_token(name: str) -> str:
    s = str(name or "").strip()
    return s.lower() if os.name == "nt" else s


def _add_valid_sym(syms: set[str], nm: str, *, min_len: int = 2) -> None:
    if len(nm) >= min_len and nm not in _IGNORED_SYMBOLS and not (nm.startswith("__") and nm.endswith("__")):
        syms.add(nm)


def _extract_top_level_symbols_from_source(source: str) -> set[str]:
    syms: set[str] = set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return syms

    def _visit_stmts(stmts: list[ast.stmt]) -> None:
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _add_valid_sym(syms, node.name)
            elif isinstance(node, ast.ClassDef):
                _add_valid_sym(syms, node.name)
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        _add_valid_sym(syms, item.name, min_len=3)
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        if tgt.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                            for el in node.value.elts:
                                if isinstance(el, ast.Constant) and isinstance(el.value, str):
                                    _add_valid_sym(syms, el.value.strip())
                        else:
                            _add_valid_sym(syms, tgt.id)
                    elif isinstance(tgt, (ast.Tuple, ast.List)):
                        for el in tgt.elts:
                            if isinstance(el, ast.Name):
                                _add_valid_sym(syms, el.id)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                _add_valid_sym(syms, node.target.id)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    if alias.asname:
                        _add_valid_sym(syms, alias.asname)
            elif isinstance(node, ast.If):
                _visit_stmts(node.body)
                _visit_stmts(node.orelse)
            elif isinstance(node, ast.Try):
                _visit_stmts(node.body)
                for h in node.handlers:
                    _visit_stmts(h.body)
                _visit_stmts(node.orelse)
                _visit_stmts(node.finalbody)

    _visit_stmts(tree.body)
    return syms


def _extract_symbols_from_diff(diff_text: str) -> set[str]:
    syms: set[str] = set()
    for m in _DIFF_SYMBOL_RE.finditer(diff_text or ""):
        nm = (m.group(1) or m.group(2) or "").strip()
        if len(nm) >= 2 and nm not in _IGNORED_SYMBOLS and not (nm.startswith("__") and nm.endswith("__")):
            syms.add(nm)
    return syms


def _resolve_relative_import(importer_rel: str, module: str | None, level: int) -> set[str]:
    norm = norm_rel_key(importer_rel)
    parts = [p for p in norm[:-3].split("/") if p] if norm.endswith(".py") else []
    pkg_parts = parts[:-1]
    if level < 1 or level > len(pkg_parts) + 1:
        return set()
    if level > 1:
        trim = level - 1
        pkg_parts = pkg_parts[:-trim]
    cands: set[str] = set()
    mod_parts = [p for p in (module or "").split(".") if p]
    full = pkg_parts + mod_parts
    if full:
        # Prefix-closure over every plausible source-root offset (covers pkg/__init__.py & pkg/sub/__init__.py)
        for start in range(len(pkg_parts) + 1):
            sub = full[start:]
            for end in range(1, len(sub) + 1):
                cands.add(".".join(sub[:end]))
    return cands


def _extract_call_str_arg(node: ast.Call, pos: int, kw_name: str) -> str | None:
    val_node: ast.AST | None = node.args[pos] if len(node.args) > pos else None
    if val_node is None:
        for kw in node.keywords:
            if kw.arg == kw_name:
                val_node = kw.value
                break
    if isinstance(val_node, ast.Constant) and isinstance(val_node.value, str):
        return val_node.value
    return None


def _scan_python_file_deps(file_path: Path, rel_path: str) -> tuple[bool, set[str], set[str]]:
    """Return (parse_ok, imported_module_names, referenced_symbol_names) for a Python file."""
    try:
        src = file_path.read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(src)
    except (OSError, SyntaxError, ValueError):
        return False, set(), set()

    imported_mods: set[str] = set()
    ref_syms: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                nm = _norm_mod_token(alias.name)
                if nm:
                    imported_mods.update(_dotted_prefixes(nm))
        elif isinstance(node, ast.ImportFrom):
            raw_mod = str(node.module or "").strip()
            mod_norm = _norm_mod_token(raw_mod)
            if node.level and node.level > 0:
                rel_cands = _resolve_relative_import(rel_path, mod_norm or None, int(node.level))
                imported_mods.update(rel_cands)
                for alias in node.names:
                    anm = str(alias.name or "").strip()
                    if anm and anm != "*":
                        anm_k = _norm_mod_token(anm)
                        imported_mods.update(_resolve_relative_import(rel_path, f"{mod_norm}.{anm_k}" if mod_norm else anm_k, int(node.level)))
                        ref_syms.add(anm)
            else:
                if mod_norm:
                    imported_mods.update(_dotted_prefixes(mod_norm))
                for alias in node.names:
                    anm = str(alias.name or "").strip()
                    if anm and anm != "*":
                        anm_k = _norm_mod_token(anm)
                        if mod_norm:
                            imported_mods.add(f"{mod_norm}.{anm_k}")
                        else:
                            imported_mods.add(anm_k)
                        ref_syms.add(anm)
        elif isinstance(node, ast.Call):
            fn = node.func
            fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if fn_name == "import_module":
                mod_arg = _extract_call_str_arg(node, 0, "name")
                pkg_arg = _extract_call_str_arg(node, 1, "package")
                if mod_arg:
                    if mod_arg.startswith("."):
                        lvl = len(mod_arg) - len(mod_arg.lstrip("."))
                        submod = _norm_mod_token(mod_arg[lvl:])
                        if pkg_arg:
                            pkg_parts = [p for p in _norm_mod_token(pkg_arg).split(".") if p]
                            if 1 <= lvl <= len(pkg_parts) + 1:
                                base = pkg_parts[: len(pkg_parts) - (lvl - 1)] if lvl > 1 else pkg_parts
                                full_parts = base + ([p for p in submod.split(".") if p] if submod else [])
                                if full_parts:
                                    imported_mods.update(_dotted_prefixes(".".join(full_parts)))
                        else:
                            imported_mods.update(_resolve_relative_import(rel_path, submod or None, lvl))
                    else:
                        imported_mods.update(_dotted_prefixes(_norm_mod_token(mod_arg)))
            elif fn_name == "__import__":
                mod_arg = _extract_call_str_arg(node, 0, "name")
                if mod_arg:
                    nm = _norm_mod_token(mod_arg)
                    if nm:
                        imported_mods.update(_dotted_prefixes(nm))
                        fl_node: ast.AST | None = node.args[3] if len(node.args) > 3 else None
                        if fl_node is None:
                            for kw in node.keywords:
                                if kw.arg == "fromlist":
                                    fl_node = kw.value
                                    break
                        if isinstance(fl_node, (ast.List, ast.Tuple)):
                            for el in fl_node.elts:
                                if isinstance(el, ast.Constant) and isinstance(el.value, str):
                                    s = el.value.strip()
                                    if s and s != "*":
                                        imported_mods.add(f"{nm}.{_norm_mod_token(s)}")
                                        ref_syms.add(s)
            elif fn_name == "get" and isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Attribute) and fn.value.attr == "modules":
                key_arg = _extract_call_str_arg(node, 0, "key")
                if key_arg:
                    imported_mods.update(_dotted_prefixes(_norm_mod_token(key_arg)))
        elif isinstance(node, ast.Subscript):
            if (
                isinstance(node.value, ast.Attribute)
                and node.value.attr == "modules"
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)
            ):
                imported_mods.update(_dotted_prefixes(_norm_mod_token(node.slice.value)))
        elif isinstance(node, ast.Name):
            ref_syms.add(node.id)
        elif isinstance(node, ast.Attribute):
            ref_syms.add(node.attr)

    return True, imported_mods, ref_syms


def compute_dirty_closure(
    *,
    target_root: Path,
    current_file_hashes: dict[str, str],
    prior_file_hashes: dict[str, str],
    diff_file_chunks: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute directly modified files, AST reverse-dep/symbol closure, security-core trigger, and 50% cap."""
    cur_norm = {norm_rel_key(k): str(v) for k, v in (current_file_hashes or {}).items()}
    pri_norm = {norm_rel_key(k): str(v) for k, v in (prior_file_hashes or {}).items()}

    modified_direct: set[str] = set()
    for k, sha in cur_norm.items():
        if pri_norm.get(k) != sha:
            modified_direct.add(k)
    deleted_files = {k for k in pri_norm if k not in cur_norm}
    all_changed = modified_direct | deleted_files

    total_tracked = len(cur_norm)
    modified_ratio = round(len(all_changed) / max(1, total_tracked), 4) if total_tracked > 0 else 1.0
    exceeds_cap = total_tracked == 0 or (len(all_changed) / max(1, total_tracked)) > MAX_CARRYOVER_MODIFIED_RATIO

    security_core_files = sorted(p for p in all_changed if is_security_core_path(p))
    security_core_triggered = bool(security_core_files)

    # Collect modified module names and modified top-level symbol names
    diff_by_path: dict[str, str] = {}
    for fc in (diff_file_chunks or []):
        if isinstance(fc, dict) and fc.get("path"):
            pk = norm_rel_key(str(fc["path"]))
            diff_by_path[pk] = diff_by_path.get(pk, "") + "\n" + str(fc.get("diff") or "")

    dirty_modules: set[str] = set()
    modified_symbols: set[str] = set()
    for p in all_changed:
        dirty_modules.update(_module_candidates_for_path(p))
        if p.endswith(".py"):
            fp = target_root / p
            if fp.is_file():
                try:
                    modified_symbols.update(_extract_top_level_symbols_from_source(fp.read_text(encoding="utf-8-sig", errors="replace")))
                except OSError:
                    pass
            if p in diff_by_path:
                modified_symbols.update(_extract_symbols_from_diff(diff_by_path[p]))

    # Parse all unchanged tracked Python files once
    unchanged_py = [p for p in sorted(cur_norm.keys()) if p not in all_changed and p.endswith(".py")]
    parsed_deps: dict[str, tuple[set[str], set[str]]] = {}
    reverse_dep_reasons: dict[str, list[str]] = {}

    for p in unchanged_py:
        fp = target_root / p
        ok_parse, imp_mods, ref_syms = _scan_python_file_deps(fp, p)
        if not ok_parse:
            reverse_dep_reasons.setdefault(p, []).append("parse_error_fail_closed")
            continue
        parsed_deps[p] = (imp_mods, ref_syms)

    # Fixed-point transitive invalidation via imports + modified-symbol references
    dirty_set: set[str] = set(all_changed) | set(reverse_dep_reasons.keys())
    for p in list(reverse_dep_reasons.keys()):
        dirty_modules.update(_module_candidates_for_path(p))

    changed_iter = True
    while changed_iter:
        changed_iter = False
        for p, (imp_mods, ref_syms) in parsed_deps.items():
            if p in dirty_set:
                continue
            hit_mods = sorted(imp_mods & dirty_modules)
            hit_syms = sorted(ref_syms & modified_symbols)
            if hit_mods or hit_syms:
                dirty_set.add(p)
                dirty_modules.update(_module_candidates_for_path(p))
                if p == "__init__.py" or p.endswith("/__init__.py"):
                    try:
                        modified_symbols.update(_extract_top_level_symbols_from_source((target_root / p).read_text(encoding="utf-8-sig", errors="replace")))
                    except OSError:
                        pass
                if hit_mods:
                    reverse_dep_reasons.setdefault(p, []).append(f"imports:{','.join(hit_mods[:3])}")
                if hit_syms:
                    reverse_dep_reasons.setdefault(p, []).append(f"symbol_ref:{','.join(hit_syms[:3])}")
                changed_iter = True

    reverse_dep_invalidated = sorted(p for p in dirty_set if p not in all_changed)
    clean_files = sorted(p for p in cur_norm.keys() if p not in dirty_set)

    return {
        "modified_files": sorted(modified_direct),
        "deleted_files": sorted(deleted_files),
        "reverse_dep_invalidated_files": reverse_dep_invalidated,
        "reverse_dep_reasons": reverse_dep_reasons,
        "dirty_files": sorted(dirty_set),
        "clean_files": clean_files,
        "total_tracked_files": total_tracked,
        "modified_ratio": modified_ratio,
        "exceeds_50pct_cap": exceeds_cap,
        "security_core_triggered": security_core_triggered,
        "security_core_files": security_core_files,
    }


def _resolve_prior_file_hashes(
    prior_cert: dict[str, Any],
    prior_evidence: dict[str, Any] | None,
) -> tuple[dict[str, str] | None, str | None]:
    cert_fh = prior_cert.get("file_hashes") if isinstance(prior_cert.get("file_hashes"), dict) else None
    ev_fh: dict[str, str] | None = None
    if prior_evidence is not None:
        if not isinstance(prior_evidence, dict) or prior_evidence.get("schema") != "rsi.evidence_bundle.v1":
            return None, "prior_evidence_invalid_schema"
        check_copy = {k: v for k, v in prior_evidence.items() if k != "evidence_sha256"}
        ev_sha = str(prior_evidence.get("evidence_sha256") or "").strip()
        if not ev_sha or sha256_canonical(check_copy) != ev_sha:
            return None, "prior_evidence_sha256_tampered"
        cert_ev_sha = str(prior_cert.get("evidence_sha256") or "").strip()
        if not cert_ev_sha or not hmac.compare_digest(cert_ev_sha, ev_sha):
            return None, "prior_evidence_cert_sha_mismatch"
        cert_tree_sha = str(prior_cert.get("audited_tree_sha256") or prior_cert.get("target_tree_sha256") or "").strip()
        ev_tree_sha = str(prior_evidence.get("target_tree_sha256") or "").strip()
        if not cert_tree_sha or not ev_tree_sha or not hmac.compare_digest(cert_tree_sha, ev_tree_sha):
            return None, "prior_evidence_tree_sha_mismatch"
        raw_fh = prior_evidence.get("file_hashes")
        if isinstance(raw_fh, dict) and raw_fh:
            ev_fh = {norm_rel_key(k): str(v) for k, v in raw_fh.items()}

    if cert_fh:
        norm_cert = {norm_rel_key(k): str(v) for k, v in cert_fh.items()}
        if ev_fh is not None and norm_cert != ev_fh:
            return None, "prior_cert_and_evidence_file_hashes_mismatch"
        return norm_cert, None
    if ev_fh is not None:
        return ev_fh, None
    return None, "prior_file_hashes_unavailable"


def _find_incomplete_multipart_paths(shards: list[dict[str, Any]]) -> set[str]:
    """Return normalized paths whose multi-part chunk coverage is inconsistent or incomplete."""
    part_totals_seen: dict[str, set[int]] = {}
    parts_covered: dict[str, set[int]] = {}
    for cs in shards:
        for entry in (cs.get("assigned_chunk_keys") or []):
            raw_p, p_idx, p_tot = entry[0], entry[1], entry[2]
            pk = norm_rel_key(str(raw_p))
            part_totals_seen.setdefault(pk, set()).add(int(p_tot))
            parts_covered.setdefault(pk, set()).add(int(p_idx))
    incomplete: set[str] = set()
    for pk, tots in part_totals_seen.items():
        if len(tots) != 1:
            incomplete.add(pk)
            continue
        pt = next(iter(tots))
        if pt > 1 and not all(idx in parts_covered.get(pk, set()) for idx in range(1, pt + 1)):
            incomplete.add(pk)
    return incomplete


def _extract_eligible_carried_shards(
    *,
    prior_cert: dict[str, Any],
    closure: dict[str, Any],
    current_file_hashes: dict[str, str],
    prior_file_hashes: dict[str, str],
    wave_n: int,
    truncated_chunk_paths: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Select strictly eligible clean PASS shards from a cryptographically verified prior certificate."""
    dirty_set = {norm_rel_key(p) for p in closure["dirty_files"]}
    trunc_set = {norm_rel_key(p) for p in truncated_chunk_paths}
    sec_triggered = bool(closure["security_core_triggered"])
    prior_wave = int(prior_cert.get("wave_n") or 0)
    prior_cert_sha = str(prior_cert.get("certificate_sha256") or "")
    prior_tree_sha = str(prior_cert.get("audited_tree_sha256") or prior_cert.get("target_tree_sha256") or "")
    cur_norm = {norm_rel_key(k): str(v) for k, v in current_file_hashes.items()}
    pri_norm = {norm_rel_key(k): str(v) for k, v in prior_file_hashes.items()}

    carried: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for pw in (prior_cert.get("workers") or []):
        if not isinstance(pw, dict):
            continue
        wid = str(pw.get("worker_id") or "").strip()
        if not wid:
            continue
        if pw.get("valid") is not True:
            skipped.append({"worker_id": wid, "reason": "not_valid"})
            continue
        if str(pw.get("verdict") or "").upper() != "PASS":
            skipped.append({"worker_id": wid, "reason": f"verdict_{pw.get('verdict')}"})
            continue
        if int(pw.get("open_p0") or 0) != 0 or int(pw.get("open_p1") or 0) != 0:
            skipped.append({"worker_id": wid, "reason": "open_defects"})
            continue
        if pw.get("unverified_claims"):
            skipped.append({"worker_id": wid, "reason": "unverified_claims_nonempty"})
            continue
        probes = pw.get("falsification_probes_checked")
        if isinstance(probes, list) and any(
            (not isinstance(pr, dict)) or str(pr.get("result") or "").upper() != "CONFIRMED_SAFE"
            for pr in probes
        ):
            skipped.append({"worker_id": wid, "reason": "probe_not_confirmed_safe"})
            continue

        lens_id = str(pw.get("lens_id") or "").strip()
        ack = pw.get("assigned_chunk_keys")
        if not lens_id or not isinstance(ack, list) or not ack:
            skipped.append({"worker_id": wid, "reason": "missing_shard_assignment_metadata"})
            continue

        origin_wave = int(pw.get("origin_wave_n") or prior_wave)
        if origin_wave <= 0 or origin_wave >= wave_n:
            skipped.append({"worker_id": wid, "reason": f"invalid_origin_wave:{origin_wave}"})
            continue
        age = wave_n - origin_wave
        if age > MAX_CARRYOVER_AGE:
            skipped.append({"worker_id": wid, "reason": f"carryover_age_exceeded:{age}>{MAX_CARRYOVER_AGE}"})
            continue

        if sec_triggered and lens_id == "RT_SECURITY_BYPASS_DRIFT":
            skipped.append({"worker_id": wid, "reason": "security_core_blast_radius"})
            continue

        assigned_files: list[str] = []
        valid_ack: list[list[Any]] = []
        dirty_reason: str | None = None
        for entry in ack:
            if not isinstance(entry, list) or len(entry) < 3:
                dirty_reason = "malformed_chunk_key"
                break
            raw_p, p_idx, p_tot = entry[0], entry[1], entry[2]
            if (
                not isinstance(raw_p, str)
                or not raw_p.strip()
                or isinstance(p_idx, bool)
                or not isinstance(p_idx, int)
                or isinstance(p_tot, bool)
                or not isinstance(p_tot, int)
                or p_tot < 1
                or (p_tot == 1 and p_idx not in (0, 1))
                or (p_tot > 1 and (p_idx < 1 or p_idx > p_tot))
            ):
                dirty_reason = "malformed_chunk_key"
                break
            pk = norm_rel_key(raw_p)
            if pk in dirty_set:
                dirty_reason = f"dirty_file:{pk}"
                break
            if pk not in cur_norm or pk not in pri_norm or cur_norm[pk] != pri_norm[pk]:
                dirty_reason = f"hash_changed_or_missing:{pk}"
                break
            if pk in trunc_set:
                dirty_reason = f"current_chunk_truncated:{pk}"
                break
            if raw_p not in assigned_files:
                assigned_files.append(raw_p)
            valid_ack.append([raw_p, p_idx, p_tot, int(entry[3]) if len(entry) >= 4 and isinstance(entry[3], int) else 0])

        if dirty_reason is not None:
            skipped.append({"worker_id": wid, "reason": dirty_reason})
            continue

        shard_hashes = {norm_rel_key(p): cur_norm[norm_rel_key(p)] for p in assigned_files}
        carried.append({
            "worker_id": wid,
            "lens_id": lens_id,
            "assigned_files": assigned_files,
            "assigned_chunk_keys": valid_ack,
            "origin_wave_n": origin_wave,
            "origin_tree_sha256": str(pw.get("origin_tree_sha256") or prior_tree_sha),
            "origin_cert_sha256": str(pw.get("origin_cert_sha256") or prior_cert_sha),
            "carryover_age": age,
            "file_hashes": shard_hashes,
        })

    # Fail-closed fixed-point multi-part completeness: cascading eviction ensures no orphaned partial split file remains.
    # Keyed by normalized path pk across fleet lenses to match cmd_build_rt_pack/cmd_evaluate round-robin lens union.
    while True:
        incomplete_multipart = _find_incomplete_multipart_paths(carried)
        if not incomplete_multipart:
            break
        filtered: list[dict[str, Any]] = []
        evicted_any = False
        for cs in carried:
            c_keys = {norm_rel_key(str(e[0])) for e in cs["assigned_chunk_keys"]}
            bad = sorted(c_keys & incomplete_multipart)
            if bad:
                skipped.append({"worker_id": cs["worker_id"], "reason": f"incomplete_multipart_file:{bad[0]}"})
                evicted_any = True
            else:
                filtered.append(cs)
        carried = filtered
        if not evicted_any:
            break

    return carried, skipped


def plan_wave_carryover(
    *,
    bundle: dict[str, Any],
    prior_cert_path: Path,
    prior_evidence_path: Path | None,
    wave_n: int,
    target_root: Path,
    signing_key_path: Path | None = None,
) -> dict[str, Any]:
    """Cryptographically verify prior cert & plan Wave-2+ clean-shard carryover fail-closed."""
    if not prior_cert_path.is_file():
        return {"ok": False, "error": f"prior_cert_missing:{prior_cert_path}"}
    try:
        prior_cert = json.loads(prior_cert_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return {"ok": False, "error": f"prior_cert_corrupt:{type(exc).__name__}:{exc}"}

    cv = verify_certificate_dict(
        prior_cert,
        check_disk=False,
        check_ledger=False,
        ignore_expiry=False,
        signing_key_path=signing_key_path,
    )
    if not cv.get("ok"):
        return {
            "ok": False,
            "error": "prior_cert_verification_failed",
            "error_codes": cv.get("error_codes") or [],
            "errors": cv.get("errors") or [],
        }

    if str(prior_cert.get("run_id") or "") != str(bundle.get("run_id") or ""):
        return {"ok": False, "error": "prior_cert_run_id_mismatch"}
    if prior_cert.get("post_edit_drift") is not False:
        return {"ok": False, "error": "prior_cert_had_post_edit_drift"}
    prior_wave = prior_cert.get("wave_n")
    if isinstance(prior_wave, bool) or not isinstance(prior_wave, int) or prior_wave < 1 or prior_wave >= int(wave_n):
        return {"ok": False, "error": f"prior_cert_invalid_wave:{prior_wave}>={wave_n}"}
    prior_root = str(prior_cert.get("target_root") or "").strip()
    if prior_root:
        if os.path.normcase(str(Path(prior_root).resolve())) != os.path.normcase(str(target_root.resolve())):
            return {"ok": False, "error": "prior_cert_target_root_mismatch"}

    prior_ev: dict[str, Any] | None = None
    if prior_evidence_path is not None:
        if not prior_evidence_path.is_file():
            return {"ok": False, "error": f"prior_evidence_missing:{prior_evidence_path}"}
        try:
            prior_ev = json.loads(prior_evidence_path.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            return {"ok": False, "error": f"prior_evidence_corrupt:{type(exc).__name__}"}

    prior_fh, fh_err = _resolve_prior_file_hashes(prior_cert, prior_ev)
    if prior_fh is None:
        return {"ok": False, "error": fh_err or "prior_file_hashes_unavailable"}

    diff_obj = bundle.get("diff") or {}
    file_chunks = diff_obj.get("file_chunks") if isinstance(diff_obj.get("file_chunks"), list) else []
    cur_fh = bundle.get("file_hashes") or {}

    closure = compute_dirty_closure(
        target_root=target_root,
        current_file_hashes=cur_fh,
        prior_file_hashes=prior_fh,
        diff_file_chunks=file_chunks,
    )

    if closure["exceeds_50pct_cap"]:
        return {
            "ok": True,
            "carryover_active": False,
            "fallback_reason": "modified_ratio_exceeds_50pct",
            "prior_cert_sha256": str(prior_cert.get("certificate_sha256") or ""),
            "prior_wave_n": prior_wave,
            "closure": closure,
            "carried_over_shards": [],
            "skipped_prior_shards": [],
        }

    trunc_paths = {
        norm_rel_key(str(fc.get("path") or ""))
        for fc in file_chunks
        if isinstance(fc, dict) and fc.get("truncated")
    }
    carried, skipped = _extract_eligible_carried_shards(
        prior_cert=prior_cert,
        closure=closure,
        current_file_hashes=cur_fh,
        prior_file_hashes=prior_fh,
        wave_n=int(wave_n),
        truncated_chunk_paths=trunc_paths,
    )

    # Check if any shard exceeded carryover_age — if ALL shards would be carried over with 0 dirty chunks,
    # caller decides fallback to full wave so an empty task pack is never emitted.
    return {
        "ok": True,
        "carryover_active": bool(carried),
        "fallback_reason": None if carried else "no_eligible_clean_shards",
        "prior_cert_sha256": str(prior_cert.get("certificate_sha256") or ""),
        "prior_wave_n": prior_wave,
        "closure": closure,
        "carried_over_shards": carried,
        "skipped_prior_shards": skipped,
    }


def build_carryover_artifact(
    *,
    plan: dict[str, Any],
    bundle: dict[str, Any],
    wave_n: int,
    pack_nonce: str,
    pack_sha256: str,
    prior_cert_path: Path,
    prior_evidence_path: Path | None,
) -> dict[str, Any]:
    """Build signed/hashed companion carryover provenance manifest bound to tree, evidence, pack, and prior cert."""
    closure = plan["closure"]
    doc: dict[str, Any] = {
        "schema": "rsi.shard_carryover.v1",
        "run_id": str(bundle.get("run_id") or ""),
        "wave_n": int(wave_n),
        "target_tree_sha256": str(bundle.get("target_tree_sha256") or ""),
        "evidence_sha256": str(bundle.get("evidence_sha256") or ""),
        "pack_nonce": str(pack_nonce),
        "pack_sha256": str(pack_sha256),
        "prior_cert_path": str(prior_cert_path.resolve()),
        "prior_cert_sha256": str(plan["prior_cert_sha256"]),
        "prior_evidence_path": str(prior_evidence_path.resolve()) if prior_evidence_path else None,
        "prior_wave_n": int(plan["prior_wave_n"]),
        "modified_files": list(closure["modified_files"]),
        "reverse_dep_invalidated_files": list(closure["reverse_dep_invalidated_files"]),
        "security_core_triggered": bool(closure["security_core_triggered"]),
        "modified_ratio": float(closure["modified_ratio"]),
        "carried_over_shards": list(plan["carried_over_shards"]),
    }
    doc["carryover_sha256"] = sha256_canonical(doc)
    return doc


def verify_carryover_artifact(
    *,
    carryover_path: Path,
    bundle: dict[str, Any],
    current_file_hashes: dict[str, str],
    current_tree_sha: str,
    expected_ev_sha: str,
    wave_n: int,
    target_root: Path,
    expected_pack_nonce: str | None = None,
    expected_pack_sha256: str | None = None,
    prior_cert_override: Path | None = None,
    prior_evidence_override: Path | None = None,
    signing_key_path: Path | None = None,
) -> dict[str, Any]:
    """Independently re-verify carryover manifest, prior cert crypto, live hashes, AST closure & caps."""
    if not carryover_path.is_file():
        return {"ok": False, "error": f"carryover_missing:{carryover_path}"}
    try:
        doc = json.loads(carryover_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return {"ok": False, "error": f"carryover_corrupt:{type(exc).__name__}"}

    if not isinstance(doc, dict) or doc.get("schema") != "rsi.shard_carryover.v1":
        return {"ok": False, "error": "carryover_invalid_schema"}

    stored_sha = str(doc.get("carryover_sha256") or "").strip().lower()
    check_copy = {k: v for k, v in doc.items() if k != "carryover_sha256"}
    if not stored_sha or not hmac.compare_digest(stored_sha, sha256_canonical(check_copy)):
        return {"ok": False, "error": "carryover_sha256_tampered"}

    if str(doc.get("run_id") or "") != str(bundle.get("run_id") or ""):
        return {"ok": False, "error": "carryover_run_id_mismatch"}
    if doc.get("wave_n") != int(wave_n):
        return {"ok": False, "error": f"carryover_wave_mismatch:{doc.get('wave_n')}!={wave_n}"}
    if str(doc.get("target_tree_sha256") or "") != str(current_tree_sha):
        return {"ok": False, "error": "carryover_tree_sha_mismatch"}
    if str(doc.get("evidence_sha256") or "") != str(expected_ev_sha):
        return {"ok": False, "error": "carryover_evidence_sha_mismatch"}
    if expected_pack_nonce and str(doc.get("pack_nonce") or "") != str(expected_pack_nonce):
        return {"ok": False, "error": "carryover_pack_nonce_mismatch"}
    if expected_pack_sha256 and str(doc.get("pack_sha256") or "") != str(expected_pack_sha256):
        return {"ok": False, "error": "carryover_pack_sha_mismatch"}

    pc_path = prior_cert_override or (Path(str(doc["prior_cert_path"])) if doc.get("prior_cert_path") else None)
    if pc_path is None or not pc_path.is_file():
        return {"ok": False, "error": "carryover_prior_cert_missing"}
    pe_path = prior_evidence_override or (Path(str(doc["prior_evidence_path"])) if doc.get("prior_evidence_path") else None)

    live_bundle = dict(bundle)
    live_bundle["file_hashes"] = dict(current_file_hashes)
    live_plan = plan_wave_carryover(
        bundle=live_bundle,
        prior_cert_path=pc_path,
        prior_evidence_path=pe_path,
        wave_n=int(wave_n),
        target_root=target_root,
        signing_key_path=signing_key_path,
    )
    if not live_plan.get("ok"):
        return {"ok": False, "error": f"carryover_reverify_failed:{live_plan.get('error')}"}
    if str(live_plan.get("prior_cert_sha256") or "") != str(doc.get("prior_cert_sha256") or ""):
        return {"ok": False, "error": "carryover_prior_cert_sha_mismatch"}
    if live_plan["closure"]["exceeds_50pct_cap"]:
        return {"ok": False, "error": "carryover_cap_exceeded_50pct"}

    live_by_wid = {s["worker_id"]: s for s in live_plan["carried_over_shards"]}
    claimed = doc.get("carried_over_shards")
    if not isinstance(claimed, list) or not claimed:
        return {"ok": False, "error": "carryover_empty_shards"}

    verified_shards: list[dict[str, Any]] = []
    seen_wids: set[str] = set()
    for cs in claimed:
        if not isinstance(cs, dict):
            return {"ok": False, "error": "carryover_shard_not_dict"}
        wid = str(cs.get("worker_id") or "")
        if not wid or wid in seen_wids:
            return {"ok": False, "error": f"carryover_duplicate_worker_id:{wid}"}
        seen_wids.add(wid)
        live_s = live_by_wid.get(wid)
        if live_s is None:
            return {"ok": False, "error": f"carryover_shard_no_longer_eligible:{wid}"}
        if (
            live_s["lens_id"] != cs.get("lens_id")
            or live_s["assigned_chunk_keys"] != cs.get("assigned_chunk_keys")
            or live_s["origin_wave_n"] != cs.get("origin_wave_n")
            or live_s["origin_cert_sha256"] != cs.get("origin_cert_sha256")
            or live_s["file_hashes"] != cs.get("file_hashes")
        ):
            return {"ok": False, "error": f"carryover_shard_provenance_mismatch:{wid}"}
        verified_shards.append(live_s)

    incomplete_mp = _find_incomplete_multipart_paths(verified_shards)
    if incomplete_mp:
        return {"ok": False, "error": f"carryover_incomplete_multipart:{sorted(incomplete_mp)[0]}"}

    return {
        "ok": True,
        "carryover_sha256": stored_sha,
        "prior_cert_sha256": live_plan["prior_cert_sha256"],
        "prior_wave_n": live_plan["prior_wave_n"],
        "closure": live_plan["closure"],
        "verified_shards": verified_shards,
    }


# ---------------------------------------------------------------------------
# Pillar 2: Anti-Cherry-Picking Surgical Retry
# ---------------------------------------------------------------------------

def derive_retry_nonce(pack_nonce: str, task_id: str, attempt_n: int) -> str:
    """Deterministic per-attempt nonce bound to (pack_nonce, task_id, attempt_n)."""
    raw = f"{str(pack_nonce).strip()}:{str(task_id).strip()}:attempt{int(attempt_n)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


def classify_worker_retry_eligibility(
    *,
    manifest_worker: dict[str, Any] | None,
    raw_section: str | None,
    worker_eval: dict[str, Any],
) -> dict[str, Any]:
    """Fail-closed anti-cherry-picking retry gate (EV #18430 + EV #18451).

    ALLOWED ONLY for:
      - worker_failed_in_manifest
      - missing_reply
      - empty_reply
      - no_json_block
      - json_parse_error
    HARD DENIED for schema-valid FAIL/INCOMPLETE, open P0/P1, DEFECT_FOUND,
    rubber_stamp_*, verdict_PASS_contradicts_*, or any parsed verdict rejection.
    """
    wid = str(worker_eval.get("worker_id") or (manifest_worker.get("id") if isinstance(manifest_worker, dict) else "") or "")
    if worker_eval.get("valid") is True:
        verdict_u = str(worker_eval.get("verdict") or "").upper()
        if verdict_u == "PASS" and int(worker_eval.get("open_p0") or 0) == 0 and int(worker_eval.get("open_p1") or 0) == 0:
            return {"worker_id": wid, "eligible": False, "fault_class": "already_passed", "deny_reason": "ALREADY_PASSED"}
        if verdict_u == "FAIL":
            return {"worker_id": wid, "eligible": False, "fault_class": "valid_fail", "deny_reason": "DENIED_VALID_FAIL"}
        if verdict_u == "INCOMPLETE":
            return {"worker_id": wid, "eligible": False, "fault_class": "valid_incomplete", "deny_reason": "DENIED_VALID_INCOMPLETE"}
        return {"worker_id": wid, "eligible": False, "fault_class": "valid_non_pass", "deny_reason": f"DENIED_VALID_{verdict_u or 'NON_PASS'}"}

    reasons = [str(r) for r in (worker_eval.get("reject_reasons") or [])]

    # HARD DENY FIRST (never bypass via manifest_worker.ok == False!):
    # any open defect, DEFECT_FOUND probe, rubber_stamp, PASS contradiction, or parsed verdict in raw_section
    if int(worker_eval.get("open_p0") or 0) > 0 or int(worker_eval.get("open_p1") or 0) > 0:
        return {"worker_id": wid, "eligible": False, "fault_class": "open_defects", "deny_reason": "DENIED_OPEN_DEFECTS"}
    probes = worker_eval.get("falsification_probes_checked") or []
    if any(isinstance(p, dict) and str(p.get("result") or "").upper() == "DEFECT_FOUND" for p in probes):
        return {"worker_id": wid, "eligible": False, "fault_class": "defect_found", "deny_reason": "DENIED_DEFECT_FOUND"}
    for r in reasons:
        if r.startswith("rubber_stamp_"):
            return {"worker_id": wid, "eligible": False, "fault_class": "rubber_stamp", "deny_reason": f"DENIED_RUBBER_STAMP:{r}"}
        if r.startswith("verdict_PASS_contradicts_"):
            return {"worker_id": wid, "eligible": False, "fault_class": "pass_contradiction", "deny_reason": f"DENIED_PASS_CONTRADICTION:{r}"}

    if isinstance(raw_section, str) and raw_section.strip():
        parsed_early = extract_rt_verdict_json(raw_section.strip())
        if parsed_early is not None:
            v_str = str(parsed_early.get("verdict") or "").upper()
            if v_str == "FAIL":
                return {"worker_id": wid, "eligible": False, "fault_class": "parsed_fail", "deny_reason": "DENIED_VALID_FAIL"}
            if v_str == "INCOMPLETE":
                return {"worker_id": wid, "eligible": False, "fault_class": "parsed_incomplete", "deny_reason": "DENIED_VALID_INCOMPLETE"}
            return {
                "worker_id": wid,
                "eligible": False,
                "fault_class": "parsed_verdict_rejected",
                "deny_reason": f"DENIED_PARSED_VERDICT_REJECTED:{reasons[0] if reasons else 'schema_rejected'}",
            }

    # Only after hard-deny checks pass, check manifest transport/infra failure
    if isinstance(manifest_worker, dict):
        ok_flag = (manifest_worker.get("ok") is True) if ("ok" in manifest_worker) else (str(manifest_worker.get("status") or "").upper() == "OK")
        if not ok_flag:
            return {"worker_id": wid, "eligible": True, "fault_class": "worker_failed_in_manifest", "deny_reason": None}

    if any(r.startswith("worker_failed_in_manifest:") for r in reasons):
        return {"worker_id": wid, "eligible": True, "fault_class": "worker_failed_in_manifest", "deny_reason": None}

    # Inspect raw reply section when worker ran in manifest
    if raw_section is None:
        return {"worker_id": wid, "eligible": True, "fault_class": "missing_reply", "deny_reason": None}
    stripped = raw_section.strip()
    if not stripped:
        return {"worker_id": wid, "eligible": True, "fault_class": "empty_reply", "deny_reason": None}

    # No valid rsi.rt_verdict.v1 JSON object could be parsed — distinguish json_parse_error vs no_json_block
    has_fence = bool(_JSON_FENCE_RE.search(stripped))
    has_schema_hint = ("rsi.rt_verdict.v1" in stripped) or ("target_tree_sha256" in stripped and "{" in stripped)
    if has_fence or has_schema_hint:
        return {"worker_id": wid, "eligible": True, "fault_class": "json_parse_error", "deny_reason": None}
    return {"worker_id": wid, "eligible": True, "fault_class": "no_json_block", "deny_reason": None}


def rebind_retry_task_prompt(
    *,
    task: dict[str, Any],
    pack_nonce: str,
    attempt_n: int,
    fault_class: str,
) -> dict[str, Any]:
    """Clone an rt_pack task with deterministic per-attempt retry nonce and recomputed prompt_sha256."""
    tid = str(task.get("id") or "").strip()
    pack_nonce_s = str(pack_nonce or "").strip()
    if not pack_nonce_s:
        raise ValueError(f"empty_pack_nonce:{tid}")
    retry_nonce = derive_retry_nonce(pack_nonce_s, tid, attempt_n)
    orig_prompt = str(task.get("prompt") or "")

    # Surgically replace only JSON nonce field occurrences (compact and indented forms)
    new_prompt = orig_prompt.replace(f'"nonce":"{pack_nonce_s}"', f'"nonce":"{retry_nonce}"')
    new_prompt = new_prompt.replace(f'"nonce": "{pack_nonce_s}"', f'"nonce": "{retry_nonce}"')
    if new_prompt == orig_prompt:
        raise ValueError(f"pack_nonce_not_found_in_prompt:{tid}")

    new_task = dict(task)
    new_bnd = dict(task.get("binding") or {})
    new_bnd["pack_nonce"] = pack_nonce
    new_bnd["nonce"] = retry_nonce
    new_bnd["retry_attempt"] = int(attempt_n)
    new_bnd["retry_fault_class"] = str(fault_class)
    new_bnd["prompt_bytes"] = len(new_prompt.encode("utf-8"))
    new_bnd["prompt_sha256"] = sha256_bytes(new_prompt.encode("utf-8"))
    new_task["binding"] = new_bnd
    new_task["prompt"] = new_prompt
    return new_task


# ---------------------------------------------------------------------------
# Pillar 3: Honest Prompt Boilerplate Compression
# ---------------------------------------------------------------------------

def compress_compact_evidence(compact_evidence: dict[str, Any]) -> dict[str, Any]:
    """Compress boilerplate in compact_evidence without losing any crypto binding or safety semantics."""
    out = dict(compact_evidence)

    # 1. Collapse SKIPPED_WITH_REASON optional probes ONLY (never coerce non-optional or explicit False)
    skipped_probes: list[str] = []
    for key in ("process_parity", "live_distributions", "runtime_probe_digest"):
        val = out.get(key)
        if not isinstance(val, dict):
            continue
        if val.get("optional_skipped_not_unverified") is False:
            continue
        st = str(val.get("probe_status") or val.get("status") or "").upper()
        if st == "SKIPPED_WITH_REASON":
            skipped_probes.append(key)
            out.pop(key, None)
    if skipped_probes:
        out["skipped_optional_probes"] = skipped_probes
        out["optional_skipped_not_unverified"] = True

    # 2. Strip redundant dev_quality_gate modified_files lists when PASS/NOOP
    dqg = out.get("dev_quality_gate")
    if isinstance(dqg, dict):
        dqg_st = str(dqg.get("status") or "").upper()
        if dqg_st in ("PASS", "NOOP") and not dqg.get("findings"):
            dqg_copy = {
                k: v for k, v in dqg.items()
                if k not in ("modified_files", "findings", "suppressed_count")
            }
            if isinstance(dqg_copy.get("summary"), dict):
                dqg_copy["summary"] = {
                    sk: sv for sk, sv in dqg_copy["summary"].items()
                    if sk != "modified_files"
                }
            out["dev_quality_gate"] = dqg_copy

    # 3. Strip verbose per-file fresh_session_probe.results when failure_count == 0
    fsp = out.get("fresh_session_probe")
    if isinstance(fsp, dict):
        fsp_st = str(fsp.get("probe_status") or "").upper()
        fail_cnt = int(fsp.get("failure_count") or 0)
        if fsp_st == "PASS" and fail_cnt == 0:
            out["fresh_session_probe"] = {
                "probe_status": "PASS",
                "checked_count": int(fsp.get("checked_count") or 0),
                "skipped_count": int(fsp.get("skipped_count") or 0),
                "failure_count": 0,
            }

    # 4. Compact ast_hostile_checks ONLY when PASS with ALL finding lists empty
    ast_c = out.get("ast_hostile_checks")
    if isinstance(ast_c, dict) and str(ast_c.get("probe_status") or "").upper() == "PASS":
        finding_keys = ("tautologies", "syntax_errors", "regex_proxy_warnings", "mock_only_tests", "stub_or_not_implemented")
        if not any(ast_c.get(fk) for fk in finding_keys):
            out["ast_hostile_checks"] = {
                "probe_status": "PASS",
                "checked_files": int(ast_c.get("checked_files") or 0),
            }

    return out


# ---------------------------------------------------------------------------
# Pillar 4: Shard Health Telemetry & Batching Guard
# ---------------------------------------------------------------------------

def fold_overflow_shards(
    shards: list[list[dict[str, Any]]],
    max_shards: int,
) -> list[list[dict[str, Any]]]:
    """Fold overflow shards (>max_shards) into the least-loaded bins by UTF-8 byte size."""
    cap = max(1, int(max_shards))
    if not shards or len(shards) <= cap:
        return [list(b) for b in shards]

    def _bin_bytes(items: list[dict[str, Any]]) -> int:
        return sum(len(str(ch.get("diff") or "").encode("utf-8")) for ch in items)

    folded: list[list[dict[str, Any]]] = [list(b) for b in shards[:cap]]
    loads = [_bin_bytes(b) for b in folded]
    extras = sorted(shards[cap:], key=_bin_bytes, reverse=True)
    for extra in extras:
        target_i = min(range(len(folded)), key=lambda i: loads[i])
        folded[target_i].extend(extra)
        loads[target_i] += _bin_bytes(extra)
    return folded


def compute_shard_health(
    *,
    prompt_bytes_list: list[int],
    diff_bytes_list: list[int] | None = None,
    raw_diff_bytes_list: list[int] | None = None,
    ast_ctx_bytes_list: list[int] | None = None,
    recommended_max_shards: int = RECOMMENDED_MAX_SHARDS,
) -> dict[str, Any]:
    """Compute honest per-pack raw diff vs AST context vs boilerplate telemetry, skew & shard-count guard."""
    n = len(prompt_bytes_list)
    raw_list = raw_diff_bytes_list if raw_diff_bytes_list is not None else (diff_bytes_list if diff_bytes_list is not None else [0] * n)
    ast_list = ast_ctx_bytes_list if ast_ctx_bytes_list is not None else [0] * n
    if len(raw_list) != n or len(ast_list) != n or (diff_bytes_list is not None and len(diff_bytes_list) != n):
        raise ValueError(f"shard_health_length_mismatch:prompt={n},raw={len(raw_list)},ast={len(ast_list)}")
    if n == 0:
        return {
            "shard_count": 0,
            "recommended_max_shards": int(recommended_max_shards),
            "large_pack_warning": False,
            "min_prompt_bytes": 0,
            "max_prompt_bytes": 0,
            "imbalance_ratio": 0.0,
            "avg_raw_diff_bytes": 0.0,
            "raw_diff_payload_ratio": 0.0,
            "avg_ast_ctx_bytes": 0.0,
            "avg_boilerplate_bytes": 0.0,
            "avg_diff_bytes": 0.0,
            "diff_payload_ratio": 0.0,
        }
    total_prompt = 0
    total_raw = 0
    total_ast = 0
    total_boiler = 0
    clamped_prompts: list[int] = []
    for p, r, a in zip(prompt_bytes_list, raw_list, ast_list):
        p_i = max(0, int(p))
        r_i = min(p_i, max(0, int(r)))
        a_i = min(p_i - r_i, max(0, int(a)))
        b_i = p_i - r_i - a_i
        clamped_prompts.append(p_i)
        total_prompt += p_i
        total_raw += r_i
        total_ast += a_i
        total_boiler += b_i
    avg_raw = round(total_raw / n, 1)
    raw_ratio = round(min(1.0, total_raw / max(1, total_prompt)), 4)
    avg_ast = round(total_ast / n, 1)
    avg_boiler = round(total_boiler / n, 1)
    avg_prompt = total_prompt / n
    max_prompt = max(clamped_prompts)
    min_prompt = min(clamped_prompts)
    imbalance_ratio = round(max_prompt / max(1.0, avg_prompt), 4) if max_prompt > 0 else 0.0
    return {
        "shard_count": n,
        "recommended_max_shards": int(recommended_max_shards),
        "large_pack_warning": n > int(recommended_max_shards),
        "min_prompt_bytes": min_prompt,
        "max_prompt_bytes": max_prompt,
        "imbalance_ratio": imbalance_ratio,
        "avg_raw_diff_bytes": avg_raw,
        "raw_diff_payload_ratio": raw_ratio,
        "avg_ast_ctx_bytes": avg_ast,
        "avg_boilerplate_bytes": avg_boiler,
        "avg_diff_bytes": avg_raw,
        "diff_payload_ratio": raw_ratio,
    }
