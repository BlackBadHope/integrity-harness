#!/usr/bin/env python3
"""Zero-Hallucination Evidence Verifier (0-LLM deterministic factual verifier).

Eliminates verified factual-error classes before any
specialist or arbiter verdict is emitted:
  1. Inference-from-absence (`capability_absent`): scans authoritative registry/dirs
     and rejects any negative claim falsified on disk.
  2. Manual LLM miscounting (`metric_count`): deterministically recomputes counts
     over workspace files, JSON arrays, or read-only SQLite tables (never trusts LLM math).
  3. Unproven causal attribution (`causal_root_cause`): verifies that claimed root-cause
     markers actually appear in the cited runtime trace/log artifact.
  4. Code citation drift (`code_defect` / `citation` / `evidence_refs`): verifies
     workspace-jailed file existence, exact line bounds, AST symbol presence, and snippets.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import urllib.parse
import time
from typing import Any

from schemas.compiler import resolve_bank_root

REPO_ROOT = resolve_bank_root()
MAX_CLAIMS = 64
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SCAN_FILES = 200
MAX_SCAN_FILE_BYTES = 1 * 1024 * 1024

_VALID_CLAIM_TYPES = frozenset({
    "code_defect",
    "citation",
    "metric_count",
    "capability_absent",
    "causal_root_cause",
})

_SECRET_PATH_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:\.env(?:\.[^/\\]+)?|secrets(?:\.[^/\\]+)?|credentials[^/\\]*|service_account[^/\\]*|"
    r"[^/\\]*_keys\.json|registry\.local\.json|\.netrc|\.npmrc|"
    r"id_ed25519|id_rsa|cookies[^/\\]*|[^/\\]*\.token|"
    r"[^/\\]*\.(?:pem|key|p12|pfx|jks))(?:$|[/\\])"
)
_SAFE_SQL_COUNT_RE = re.compile(
    r"(?is)^\s*SELECT\s+COUNT\s*\(\s*(?:\*|[A-Za-z_][A-Za-z0-9_]*)\s*\)\s+FROM\s+[A-Za-z_][A-Za-z0-9_]*"
    r"(?:\s+WHERE\s+[A-Za-z0-9_.'\"=<>!\s(),%-]+)?\s*$"
)
_SQL_FORBIDDEN_KW_RE = re.compile(
    r"(?i)(?:;|--|\*/|/\*|\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|DETACH|PRAGMA|VACUUM|UNION|LOAD_EXTENSION|ZEROBLOB|RANDOMBLOB)\b)"
)
_EVIDENCE_REF_RE = re.compile(
    r"^(?P<path>[A-Za-z0-9_./\\-]+\.(?:py|js|ts|tsx|jsx|css|json|md|ps1|sh|yaml|yml|toml|sql|php))"
    r"(?::L?(?P<l1>\d+)(?:-L?(?P<l2>\d+))?)?(?::(?P<sym>[A-Za-z_][A-Za-z0-9_.]*))?$"
)
_SCAN_EXTS = frozenset({".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".md", ".yaml", ".yml", ".toml", ".ps1", ".sh", ".php"})


def _resolve_jailed_path(raw_path: str, workspace_root: pathlib.Path) -> tuple[pathlib.Path | None, str]:
    raw = str(raw_path or "").strip()
    if not raw or "\x00" in raw:
        return None, "empty_or_null_path"
    if _SECRET_PATH_RE.search(raw):
        return None, "secret_path_blocked"
    root = pathlib.Path(workspace_root).resolve()
    cand = pathlib.Path(raw)
    if not cand.is_absolute():
        cand = root / cand
    try:
        resolved = cand.resolve()
    except OSError:
        return None, "path_resolve_error"
    if _SECRET_PATH_RE.search(str(resolved)):
        return None, "secret_path_blocked"
    try:
        resolved.relative_to(root)
    except ValueError:
        return None, "path_outside_workspace"
    return resolved, ""


def _read_text_bounded(path: pathlib.Path, max_bytes: int = MAX_FILE_BYTES) -> tuple[str | None, str]:
    if not path.is_file():
        return None, "file_not_found"
    try:
        sz = path.stat().st_size
    except OSError:
        return None, "stat_failed"
    if sz > max_bytes:
        return None, f"file_too_large:{sz}"
    try:
        return path.read_text(encoding="utf-8", errors="replace"), ""
    except OSError as exc:
        return None, f"read_error:{type(exc).__name__}"


def _ast_symbol_in_range(source: str, symbol: str, line_start: int, line_end: int) -> tuple[bool, str]:
    """Verify via Python AST that `symbol` (func/class/method/name) overlaps [line_start, line_end]."""
    sym = str(symbol or "").strip()
    if not sym:
        return True, ""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, f"python_syntax_error:{exc.lineno}"
    parts = [p for p in sym.split(".") if p]
    target_leaf = parts[-1]
    parent_cls = parts[-2] if len(parts) >= 2 else None

    tol_lo = max(1, line_start - 2)
    tol_hi = line_end + 2

    def _overlaps(node: ast.AST) -> bool:
        n_lo = int(getattr(node, "lineno", 0) or 0)
        n_hi = int(getattr(node, "end_lineno", n_lo) or n_lo)
        if n_lo <= 0:
            return False
        return not (n_hi < tol_lo or n_lo > tol_hi)

    for node in ast.walk(tree):
        if parent_cls is not None:
            if isinstance(node, ast.ClassDef) and node.name == parent_cls:
                for child in node.body:
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and child.name == target_leaf:
                        if _overlaps(child):
                            return True, ""
        else:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == target_leaf:
                if _overlaps(node):
                    return True, ""
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == target_leaf and _overlaps(node):
                        return True, ""
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == target_leaf:
                if _overlaps(node):
                    return True, ""
    # Strict AST fallback: never bypass parent_cls, and match only real code nodes (not comments/strings)
    if parent_cls:
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == target_leaf and _overlaps(node):
                if isinstance(node.value, ast.Name) and node.value.id == parent_cls:
                    return True, ""
        return False, f"symbol_not_found_in_range:{sym}@L{line_start}-L{line_end}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == target_leaf and _overlaps(node):
            return True, ""
        if isinstance(node, ast.Attribute) and node.attr == target_leaf and _overlaps(node):
            return True, ""
    return False, f"symbol_not_found_in_range:{sym}@L{line_start}-L{line_end}"


def _verify_single_citation(cit: dict[str, Any], workspace_root: pathlib.Path) -> tuple[bool, list[str], dict[str, Any]]:
    errs: list[str] = []
    if not isinstance(cit, dict):
        return False, ["citation_not_object"], {}
    raw_path = str(cit.get("path") or "").strip()
    resolved, perr = _resolve_jailed_path(raw_path, workspace_root)
    if resolved is None:
        return False, [perr], {"path": raw_path}
    text, rerr = _read_text_bounded(resolved)
    if text is None:
        return False, [rerr], {"path": raw_path}
    lines = text.splitlines()
    total_lines = len(lines)

    l1 = cit.get("line_start", cit.get("line"))
    l2 = cit.get("line_end", l1)
    if l1 is not None:
        if isinstance(l1, bool) or isinstance(l2, bool):
            return False, ["invalid_line_numbers"], {"path": raw_path}
        try:
            i1 = int(l1)
            i2 = int(l2) if l2 is not None else i1
        except (TypeError, ValueError):
            return False, ["invalid_line_numbers"], {"path": raw_path}
        if i1 < 1 or i2 < i1 or i2 > max(1, total_lines):
            errs.append(f"line_range_out_of_bounds:L{i1}-L{i2}/{total_lines}")
            return False, errs, {"path": raw_path, "total_lines": total_lines}
    else:
        i1, i2 = 1, max(1, total_lines)

    window = "\n".join(lines[i1 - 1 : i2])
    symbol = str(cit.get("symbol") or "").strip()
    if symbol:
        if resolved.suffix.lower() == ".py":
            sym_ok, sym_err = _ast_symbol_in_range(text, symbol, i1, i2)
            if not sym_ok:
                errs.append(sym_err)
        else:
            if symbol not in window:
                errs.append(f"symbol_not_found_in_range:{symbol}@L{i1}-L{i2}")

    must_contain = cit.get("must_contain")
    if isinstance(must_contain, str) and must_contain:
        if must_contain not in window:
            errs.append(f"snippet_not_found:{must_contain[:60]}")
    elif isinstance(must_contain, list):
        for sn in must_contain:
            if isinstance(sn, str) and sn and sn not in window:
                errs.append(f"snippet_not_found:{sn[:60]}")

    must_not = cit.get("must_not_contain")
    if must_not is not None:
        if isinstance(must_not, str):
            if must_not and must_not in window:
                errs.append(f"forbidden_snippet_present:{must_not[:60]}")
        elif isinstance(must_not, list):
            for sn in must_not:
                if not isinstance(sn, str):
                    errs.append("invalid_must_not_contain_item")
                elif sn and sn in window:
                    errs.append(f"forbidden_snippet_present:{sn[:60]}")
        else:
            errs.append("invalid_must_not_contain_type")

    receipt = {
        "path": str(resolved.relative_to(pathlib.Path(workspace_root).resolve())).replace("\\", "/"),
        "line_start": i1,
        "line_end": i2,
        "total_lines": total_lines,
        "window_sha256": hashlib.sha256(window.encode("utf-8")).hexdigest()[:16],
    }
    return len(errs) == 0, errs, receipt


def _verify_metric_count(claim: dict[str, Any], workspace_root: pathlib.Path) -> tuple[bool, list[str], dict[str, Any]]:
    raw_exp = claim.get("expected_count")
    if isinstance(raw_exp, bool) or raw_exp is None:
        return False, ["expected_count_required"], {}
    try:
        expected = int(raw_exp)
    except (TypeError, ValueError):
        return False, ["invalid_expected_count"], {}

    source_kind = str(claim.get("source_kind") or "").strip().lower()
    raw_path = str(claim.get("source_path") or "").strip()
    resolved, perr = _resolve_jailed_path(raw_path, workspace_root)
    if resolved is None:
        return False, [perr], {"source_path": raw_path}

    if source_kind == "regex_in_file":
        pattern = str(claim.get("pattern") or "")
        if not pattern:
            return False, ["regex_pattern_required"], {}
        text, rerr = _read_text_bounded(resolved)
        if text is None:
            return False, [rerr], {}
        if len(pattern) > 256:
            return False, ["regex_pattern_too_long"], {}
        try:
            rx = re.compile(pattern, re.MULTILINE)
        except re.error as exc:
            return False, [f"invalid_regex:{exc}"], {}
        actual = sum(1 for _ in rx.finditer(text))
        if actual != expected:
            return False, [f"metric_count_mismatch:expected={expected},actual={actual}"], {"expected": expected, "actual": actual}
        return True, [], {"source_kind": source_kind, "expected": expected, "actual": actual}

    if source_kind == "json_list":
        text, rerr = _read_text_bounded(resolved)
        if text is None:
            return False, [rerr], {}
        try:
            obj: Any = json.loads(text)
        except json.JSONDecodeError as exc:
            return False, [f"invalid_json:{exc.msg}"], {}
        jpath = str(claim.get("json_path") or "").strip()
        if jpath:
            for part in jpath.split("."):
                if isinstance(obj, dict) and part in obj:
                    obj = obj[part]
                else:
                    return False, [f"json_path_missing:{jpath}"], {}
        if not isinstance(obj, list):
            return False, ["json_target_not_list"], {}
        filt_eq = claim.get("filter_eq") if isinstance(claim.get("filter_eq"), dict) else {}
        filt_neq = claim.get("filter_neq") if isinstance(claim.get("filter_neq"), dict) else {}
        filt_in = claim.get("filter_in") if isinstance(claim.get("filter_in"), dict) else {}
        matched = 0
        for item in obj:
            if not isinstance(item, dict) and (filt_eq or filt_neq or filt_in):
                continue
            ok_item = True
            for k, v in filt_eq.items():
                if item.get(k) != v:
                    ok_item = False
                    break
            if ok_item:
                for k, v in filt_neq.items():
                    if item.get(k) == v:
                        ok_item = False
                        break
            if ok_item:
                for k, vals in filt_in.items():
                    if not isinstance(vals, list) or item.get(k) not in vals:
                        ok_item = False
                        break
            if ok_item:
                matched += 1
        if matched != expected:
            return False, [f"metric_count_mismatch:expected={expected},actual={matched}"], {"expected": expected, "actual": matched}
        return True, [], {"source_kind": source_kind, "expected": expected, "actual": matched, "total_items": len(obj)}

    if source_kind == "sqlite_count":
        sql = str(claim.get("sql") or "").strip()
        if not sql or _SQL_FORBIDDEN_KW_RE.search(sql) or not _SAFE_SQL_COUNT_RE.fullmatch(sql):
            return False, ["unsafe_or_invalid_sqlite_count_sql"], {}
        if len(re.findall(r"(?i)\bSELECT\b", sql)) != 1:
            return False, ["nested_select_forbidden"], {}
        if not resolved.is_file():
            return False, ["file_not_found"], {}
        quoted_posix = urllib.parse.quote(resolved.as_posix(), safe="/:")
        uri = f"file:{quoted_posix}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=3.0)
            try:
                def _ro_auth(action: int, arg1: Any, arg2: Any, db_name: Any, trigger: Any) -> int:
                    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION):
                        return sqlite3.SQLITE_OK
                    return sqlite3.SQLITE_DENY
                _ops = [0]
                def _prog() -> int:
                    _ops[0] += 1000
                    return 1 if _ops[0] > 100000 else 0
                conn.execute("PRAGMA query_only = ON")
                conn.set_authorizer(_ro_auth)
                conn.set_progress_handler(_prog, 1000)
                row = conn.execute(sql).fetchone()
                actual = int(row[0]) if row else 0
            finally:
                conn.close()
        except Exception as exc:
            return False, [f"sqlite_query_error:{type(exc).__name__}"], {}
        if actual != expected:
            return False, [f"metric_count_mismatch:expected={expected},actual={actual}"], {"expected": expected, "actual": actual}
        return True, [], {"source_kind": source_kind, "expected": expected, "actual": actual}

    return False, [f"unsupported_source_kind:{source_kind}"], {}


def _verify_capability_absent(claim: dict[str, Any], workspace_root: pathlib.Path) -> tuple[bool, list[str], dict[str, Any]]:
    auth_paths = claim.get("authority_paths")
    absent_patterns = claim.get("absent_patterns")
    if not isinstance(auth_paths, list) or not auth_paths:
        return False, ["authority_paths_required_for_negative_claim"], {}
    if not isinstance(absent_patterns, list) or not absent_patterns:
        return False, ["absent_patterns_required_for_negative_claim"], {}

    compiled: list[tuple[str, re.Pattern[str]]] = []
    for p in absent_patterns:
        if not isinstance(p, str) or not p.strip():
            return False, ["empty_absent_pattern"], {}
        try:
            compiled.append((p, re.compile(p)))
        except re.error as exc:
            return False, [f"invalid_absent_regex:{exc}"], {}

    for pat_str, _rx in compiled:
        if len(pat_str) > 256:
            return False, ["absent_pattern_too_long"], {}
    files_to_scan: list[pathlib.Path] = []
    for raw_ap in auth_paths:
        resolved, perr = _resolve_jailed_path(str(raw_ap or ""), workspace_root)
        if resolved is None:
            return False, [perr], {"authority_path": raw_ap}
        if resolved.is_file():
            files_to_scan.append(resolved)
        elif resolved.is_dir():
            for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d != "__pycache__" and not (pathlib.Path(dirpath) / d).is_symlink())
                for fn in sorted(filenames):
                    fp = pathlib.Path(dirpath) / fn
                    if fp.is_symlink() or fp.suffix.lower() not in _SCAN_EXTS:
                        continue
                    safe_fp, _fp_err = _resolve_jailed_path(str(fp), workspace_root)
                    if safe_fp is None or not safe_fp.is_file():
                        continue
                    files_to_scan.append(safe_fp)
                    if len(files_to_scan) > MAX_SCAN_FILES:
                        return False, ["scan_file_limit_exceeded"], {"authority_path": raw_ap, "limit": MAX_SCAN_FILES}
        else:
            return False, [f"authority_path_not_found:{raw_ap}"], {}

    if not files_to_scan:
        return False, ["authority_scan_empty"], {}

    root = pathlib.Path(workspace_root).resolve()
    hits: list[str] = []
    for fp in files_to_scan[:MAX_SCAN_FILES]:
        txt, rerr = _read_text_bounded(fp, max_bytes=MAX_SCAN_FILE_BYTES)
        if txt is None:
            continue
        for pat_str, rx in compiled:
            m = rx.search(txt)
            if m:
                ln = txt.count("\n", 0, m.start()) + 1
                rel = str(fp.relative_to(root)).replace("\\", "/")
                hits.append(f"negative_claim_falsified:{pat_str[:40]}@{rel}:{ln}")
                if len(hits) >= 5:
                    break
        if len(hits) >= 5:
            break

    if hits:
        return False, hits, {"files_scanned": len(files_to_scan)}
    return True, [], {"files_scanned": len(files_to_scan), "patterns_checked": len(compiled)}


def _verify_causal_root_cause(claim: dict[str, Any], workspace_root: pathlib.Path) -> tuple[bool, list[str], dict[str, Any]]:
    errs: list[str] = []
    cits = claim.get("citations") or []
    cit_receipts: list[dict[str, Any]] = []
    if isinstance(cits, list) and cits:
        for c in cits:
            ok_c, cerrs, crec = _verify_single_citation(c, workspace_root)
            cit_receipts.append(crec)
            if not ok_c:
                errs.extend(cerrs)

    trace_path = str(claim.get("trace_path") or "").strip()
    markers = claim.get("observed_markers")
    if not trace_path or not isinstance(markers, list) or not markers:
        errs.append("causal_claim_requires_trace_path_and_observed_markers")
        return False, errs, {"citations": cit_receipts}

    resolved, perr = _resolve_jailed_path(trace_path, workspace_root)
    if resolved is None:
        errs.append(perr)
        return False, errs, {"citations": cit_receipts, "trace_path": trace_path}
    text, rerr = _read_text_bounded(resolved)
    if text is None:
        errs.append(rerr)
        return False, errs, {"citations": cit_receipts, "trace_path": trace_path}

    matched_markers: list[str] = []
    for mk in markers:
        if not isinstance(mk, str) or not mk.strip():
            errs.append("empty_observed_marker")
            continue
        if mk not in text:
            errs.append(f"causal_trace_marker_not_observed:{mk[:60]}")
        else:
            matched_markers.append(mk[:60])

    receipt = {
        "citations": cit_receipts,
        "trace_path": str(resolved.relative_to(pathlib.Path(workspace_root).resolve())).replace("\\", "/"),
        "trace_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16],
        "matched_markers": matched_markers,
    }
    return len(errs) == 0, errs, receipt


def verify_claim(claim: dict[str, Any], *, workspace_root: pathlib.Path = REPO_ROOT) -> dict[str, Any]:
    """Deterministically verify one structured FindingClaimV1 against live workspace state."""
    workspace_root = resolve_bank_root(workspace_root)
    if not isinstance(claim, dict):
        return {"ok": False, "claim_id": "", "claim_type": "", "drop_reasons": ["claim_not_object"], "receipt": {}}
    cid = str(claim.get("claim_id") or claim.get("id") or "").strip() or "unnamed"
    ctype = str(claim.get("claim_type") or "code_defect").strip().lower()
    if ctype not in _VALID_CLAIM_TYPES:
        return {
            "ok": False,
            "claim_id": cid,
            "claim_type": ctype,
            "drop_reasons": [f"unsupported_claim_type:{ctype}"],
            "receipt": {},
        }

    if ctype in ("code_defect", "citation"):
        cits = claim.get("citations")
        if not isinstance(cits, list) or not cits:
            return {
                "ok": False,
                "claim_id": cid,
                "claim_type": ctype,
                "drop_reasons": ["citations_required"],
                "receipt": {},
            }
        errs: list[str] = []
        receipts: list[dict[str, Any]] = []
        for c in cits:
            ok_c, cerrs, crec = _verify_single_citation(c, workspace_root)
            receipts.append(crec)
            if not ok_c:
                errs.extend(cerrs)
        return {
            "ok": len(errs) == 0,
            "claim_id": cid,
            "claim_type": ctype,
            "drop_reasons": errs,
            "receipt": {"citations": receipts},
        }

    if ctype == "metric_count":
        ok_m, merrs, mrec = _verify_metric_count(claim, workspace_root)
        return {"ok": ok_m, "claim_id": cid, "claim_type": ctype, "drop_reasons": merrs, "receipt": mrec}

    if ctype == "capability_absent":
        ok_n, nerrs, nrec = _verify_capability_absent(claim, workspace_root)
        return {"ok": ok_n, "claim_id": cid, "claim_type": ctype, "drop_reasons": nerrs, "receipt": nrec}

    ok_r, rerrs, rrec = _verify_causal_root_cause(claim, workspace_root)
    return {"ok": ok_r, "claim_id": cid, "claim_type": ctype, "drop_reasons": rerrs, "receipt": rrec}


def verify_evidence_refs(
    evidence_refs: list[str] | tuple[str, ...],
    *,
    workspace_root: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Parse & verify string evidence_refs (e.g. 'path/file.py:10-25:func') from WorkerEnvelopeV1."""
    workspace_root = resolve_bank_root(workspace_root)
    grounded: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for idx, raw_ref in enumerate(list(evidence_refs or [])[:MAX_CLAIMS]):
        s = str(raw_ref or "").strip()
        m = _EVIDENCE_REF_RE.fullmatch(s)
        if not m:
            dropped.append({"ref": s, "drop_reasons": ["unparseable_evidence_ref"]})
            continue
        cit: dict[str, Any] = {"path": m.group("path")}
        if m.group("l1"):
            cit["line_start"] = int(m.group("l1"))
            cit["line_end"] = int(m.group("l2") or m.group("l1"))
        if m.group("sym"):
            cit["symbol"] = m.group("sym")
        res = verify_claim(
            {"claim_id": f"ref_{idx}", "claim_type": "citation", "citations": [cit]},
            workspace_root=workspace_root,
        )
        if res["ok"]:
            grounded.append({"ref": s, "receipt": res["receipt"]})
        else:
            dropped.append({"ref": s, "drop_reasons": res["drop_reasons"]})
    total = len(grounded) + len(dropped)
    return {
        "ok": total > 0 and len(dropped) == 0,
        "grounded_count": len(grounded),
        "dropped_count": len(dropped),
        "precision_ratio": round(len(grounded) / total, 4) if total else 0.0,
        "grounded": grounded,
        "dropped": dropped,
    }


def verify_findings_batch(
    claims: list[dict[str, Any]],
    *,
    workspace_root: pathlib.Path | str | None = None,
    evidence_refs: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Fail-closed compiler over specialist claims: drops any unverified fact before emission."""
    workspace_root = resolve_bank_root(workspace_root)
    t0 = time.perf_counter()
    if not isinstance(claims, list):
        return {
            "ok": False,
            "status": "INVALID_INPUT",
            "error": "claims_must_be_list",
            "grounded_claims": [],
            "dropped_claims": [],
        }
    if len(claims) > MAX_CLAIMS:
        return {
            "ok": False,
            "status": "INVALID_INPUT",
            "error": f"too_many_claims:max={MAX_CLAIMS}",
            "grounded_claims": [],
            "dropped_claims": [],
        }

    grounded: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for cl in claims:
        vr = verify_claim(cl, workspace_root=workspace_root)
        entry = {
            "claim_id": vr["claim_id"],
            "claim_type": vr["claim_type"],
            "summary": str(cl.get("summary") or "")[:240] if isinstance(cl, dict) else "",
            "severity": str(cl.get("severity") or "P2").upper() if isinstance(cl, dict) else "P2",
            "receipt": vr["receipt"],
        }
        if vr["ok"]:
            grounded.append(entry)
        else:
            entry["drop_reasons"] = vr["drop_reasons"]
            dropped.append(entry)

    ref_report = None
    if evidence_refs:
        ref_report = verify_evidence_refs(evidence_refs, workspace_root=workspace_root)

    total = len(grounded) + len(dropped)
    refs_ok = True if ref_report is None else bool(ref_report["ok"])
    all_grounded = (total > 0 and len(dropped) == 0 and refs_ok) or (total == 0 and ref_report is not None and refs_ok)
    if total == 0 and ref_report is None:
        status = "GROUNDED_EMPTY"
    elif all_grounded:
        status = "GROUNDED_PASS"
    else:
        status = "UNVERIFIED_DROPPED"

    return {
        "ok": all_grounded,
        "schema": "macro_moe.evidence_verifier.v1",
        "status": status,
        "allow_verdict_emission": all_grounded,
        "grounded_count": len(grounded),
        "dropped_count": len(dropped),
        "precision_ratio": round(len(grounded) / total, 4) if total else (ref_report["precision_ratio"] if ref_report else 0.0),
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "grounded_claims": grounded,
        "dropped_claims": dropped,
        "evidence_refs_report": ref_report,
    }
