"""Fail-closed AST context extractor, class hook analyzer & stdlib rebinding guard.

Implements Pillar 4 of architecture_v12.md.
"""
from __future__ import annotations

import ast
import re
import sys
from typing import Any, Callable

from .redact import SecretLeakResidualError, redact_text

_STDLIB_MODULES = frozenset(getattr(sys, "stdlib_module_names", ()))
_DYNAMIC_CALL_NAMES = frozenset({"getattr", "setattr", "delattr", "eval", "exec", "__import__"})
_MULTILINE_SECRET_RE = re.compile(
    r"(?s)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----)"
)


def _redact_multiline_with_len(text: str, redact_fn: Callable[[str], tuple[str, int]] = redact_text) -> tuple[str, int]:
    """Redact contiguous multi-line secrets to [REDACTED_LEN=<N>] and run residual fail-closed check."""
    if not text:
        return "", 0
    hits = 0

    def _repl_block(m: re.Match[str]) -> str:
        nonlocal hits
        hits += 1
        return f"[REDACTED_LEN={len(m.group(1))}]"

    out = _MULTILINE_SECRET_RE.sub(_repl_block, text)
    out, extra_hits = redact_fn(out)
    hits += extra_hits
    # Normalize any [REDACTED:rule] markers in contiguous text? Keep exact existing markers;
    # run residual multi-line check for private key headers.
    if "-----BEGIN " in out and "PRIVATE KEY-----" in out:
        raise SecretLeakResidualError("Residual multiline private key header survived redaction")
    return out, hits


def _expr_root_and_chain(node: ast.AST) -> tuple[str | None, list[str]]:
    if isinstance(node, ast.Call):
        return _expr_root_and_chain(node.func)
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.reverse()
        return cur.id, parts
    return None, []


def _collect_import_bindings(tree: ast.Module) -> tuple[dict[str, tuple[str, bool]], set[str], list[str]]:
    """Build binding map: local_name -> (resolved_qualname, is_stdlib).

    Also tracks locally shadowed names and attribute reassignments targeting imported stdlib modules.
    """
    bindings: dict[str, tuple[str, bool]] = {}
    local_defs: set[str] = set()
    stdlib_rebinds: list[str] = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                top = alias.name.split(".", 1)[0]
                bindings[local] = (alias.name, top in _STDLIB_MODULES)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                for alias in node.names:
                    local = alias.asname or alias.name
                    bindings[local] = (f".{node.module or ''}.{alias.name}", False)
            else:
                mod = node.module or ""
                top = mod.split(".", 1)[0]
                is_std = top in _STDLIB_MODULES
                for alias in node.names:
                    local = alias.asname or alias.name
                    bindings[local] = (f"{mod}.{alias.name}" if mod else alias.name, is_std)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            local_defs.add(node.name)
            if node.name in bindings:
                bindings[node.name] = (f"local:{node.name}", False)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    local_defs.add(tgt.id)
                    bindings[tgt.id] = (f"local:{tgt.id}", False)
                elif isinstance(tgt, ast.Attribute):
                    root, chain = _expr_root_and_chain(tgt)
                    if root and root in bindings:
                        qual, is_std = bindings[root]
                        if is_std:
                            stdlib_rebinds.append(f"{root}.{'.'.join(chain)}")
        elif isinstance(node, ast.AnnAssign):
            tgt = node.target
            if isinstance(tgt, ast.Name) and node.value is not None:
                local_defs.add(tgt.id)
                bindings[tgt.id] = (f"local:{tgt.id}", False)
            elif isinstance(tgt, ast.Attribute) and node.value is not None:
                root, chain = _expr_root_and_chain(tgt)
                if root and root in bindings:
                    _, is_std = bindings[root]
                    if is_std:
                        stdlib_rebinds.append(f"{root}.{'.'.join(chain)}")

    # Also detect attribute reassignments inside functions/classes targeting imported stdlib modules!
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else ([node.target] if node.value is not None else [])
            for tgt in targets:
                if isinstance(tgt, ast.Attribute):
                    root, chain = _expr_root_and_chain(tgt)
                    if root and root in bindings and bindings[root][1]:
                        rebind_str = f"{root}.{'.'.join(chain)}"
                        if rebind_str not in stdlib_rebinds:
                            stdlib_rebinds.append(rebind_str)

    return bindings, local_defs, sorted(set(stdlib_rebinds))


def _classify_decorator(
    dec: ast.AST,
    bindings: dict[str, tuple[str, bool]],
    local_defs: set[str],
    stdlib_rebinds: set[str],
) -> tuple[str, str]:
    """Return (label, status) where status in {'stdlib','non_stdlib','unresolvable','stdlib_rebound'}."""
    root, chain = _expr_root_and_chain(dec)
    if not root:
        return ast.unparse(dec)[:120], "unresolvable"
    full_name = f"{root}.{'.'.join(chain)}" if chain else root
    if full_name in stdlib_rebinds or any(rb.startswith(full_name + ".") or full_name == rb for rb in stdlib_rebinds):
        return full_name, "stdlib_rebound"
    if root in local_defs:
        return full_name, "non_stdlib"
    if root in bindings:
        qual, is_std = bindings[root]
        resolved = f"{qual}.{'.'.join(chain)}" if chain else qual
        if is_std:
            return resolved, "stdlib"
        return resolved, "non_stdlib"
    return full_name, "unresolvable"


def _direct_callees(fn_node: ast.AST) -> tuple[set[str], list[str]]:
    """Return (direct_callee_names, dynamic_call_reasons)."""
    callees: set[str] = set()
    dyn: list[str] = []
    for node in ast.walk(fn_node):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if isinstance(f, ast.Name):
            if f.id in _DYNAMIC_CALL_NAMES:
                dyn.append(f"dynamic_call:{f.id}")
            else:
                callees.add(f.id)
        elif isinstance(f, ast.Attribute):
            root, chain = _expr_root_and_chain(f)
            full = f"{root}.{'.'.join(chain)}" if root else ""
            if full.endswith("import_module"):
                dyn.append(f"dynamic_call:{full}")
            elif root and chain:
                callees.add(full)
                callees.add(chain[-1])
        elif isinstance(f, ast.Subscript):
            dyn.append("dynamic_call:dispatch_subscript")
        else:
            dyn.append(f"dynamic_call:{type(f).__name__}")
    return callees, sorted(set(dyn))


def _slice_lines(lines: list[str], node: ast.AST) -> str:
    start = max(1, int(getattr(node, "lineno", 1)))
    end = max(start, int(getattr(node, "end_lineno", start)))
    return "".join(lines[start - 1 : end])


def extract_ast_security_context(
    source_text: str,
    *,
    target_lines: set[int] | None = None,
    max_utf8_bytes: int = 12000,
    file_path: str = "<source>",
    allowlisted_validators: set[str] | None = None,
    security_critical: bool = True,
    redact_fn: Callable[[str], tuple[str, int]] = redact_text,
) -> dict[str, Any]:
    """Extract enclosing AST context, class hooks, non-stdlib decorators & fail-closed flags."""
    if not isinstance(max_utf8_bytes, int) or isinstance(max_utf8_bytes, bool) or max_utf8_bytes < 1:
        raise ValueError(f"invalid_max_utf8_bytes:{max_utf8_bytes!r}")

    lines = source_text.splitlines(keepends=True)
    try:
        tree = ast.parse(source_text, filename=file_path)
    except SyntaxError as exc:
        return {
            "ok": False,
            "incomplete": True,
            "truncated": False,
            "reasons": [f"syntax_error:{exc.lineno}"],
            "utf8_bytes": 0,
            "max_utf8_bytes": max_utf8_bytes,
            "context_text": "",
            "extracted_symbols": [],
            "class_hooks": [],
            "non_stdlib_decorators": [],
            "stdlib_rebinds": [],
            "dynamic_calls": [],
            "deep_callees": [],
            "redaction_hits": 0,
        }

    bindings, local_defs, stdlib_rebinds = _collect_import_bindings(tree)
    rebind_set = set(stdlib_rebinds)
    validators = set(allowlisted_validators or ())

    top_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    top_classes: dict[str, ast.ClassDef] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_funcs[node.name] = node
        elif isinstance(node, ast.ClassDef):
            top_classes[node.name] = node

    # Locate enclosing functions/methods and their enclosing classes
    selected_funcs: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef, ast.ClassDef | None]] = []
    selected_classes_only: list[ast.ClassDef] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = set(range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1))
            if target_lines is None or (span & target_lines):
                selected_funcs.append((node.name, node, None))
        elif isinstance(node, ast.ClassDef):
            c_span = set(range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1))
            if target_lines is not None and not (c_span & target_lines):
                continue
            matched_methods = 0
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    m_span = set(range(item.lineno, getattr(item, "end_lineno", item.lineno) + 1))
                    if target_lines is None or (m_span & target_lines):
                        selected_funcs.append((f"{node.name}.{item.name}", item, node))
                        matched_methods += 1
            if matched_methods == 0:
                selected_classes_only.append(node)

    reasons: list[str] = []
    class_hooks: list[str] = []
    non_stdlib_decorators: list[str] = []
    dynamic_calls: list[str] = []
    deep_callees: list[str] = []
    extracted_symbols: list[str] = []
    chunks: list[str] = []
    seen_chunks: set[str] = set()
    seen_classes: set[str] = set()

    def _add_chunk(key: str, text: str) -> None:
        if key not in seen_chunks:
            seen_chunks.add(key)
            chunks.append(f"# --- {key} ---\n{text.rstrip()}\n")

    if stdlib_rebinds:
        reasons.extend(f"stdlib_attr_rebind:{rb}" for rb in stdlib_rebinds)

    one_hop_helpers: set[str] = set()

    for sym_name, fn_node, cls_node in selected_funcs:
        extracted_symbols.append(sym_name)
        _add_chunk(sym_name, _slice_lines(lines, fn_node))

        # Check decorators on changed/selected function
        for dec in fn_node.decorator_list:
            label, status = _classify_decorator(dec, bindings, local_defs, rebind_set)
            if status == "non_stdlib":
                non_stdlib_decorators.append(f"{sym_name}@{label}")
                if label in top_funcs:
                    one_hop_helpers.add(label)
            elif status == "stdlib_rebound":
                non_stdlib_decorators.append(f"{sym_name}@{label}")
                reasons.append(f"stdlib_decorator_rebound:{label}")
            elif status == "unresolvable":
                non_stdlib_decorators.append(f"{sym_name}@{label}")
                reasons.append(f"unresolvable_decorator:{sym_name}@{label}")

        # Enclosing class hooks (decorators, non-default metaclass=, __init_subclass__)
        if cls_node is not None and cls_node.name not in seen_classes:
            seen_classes.add(cls_node.name)
            for dec in cls_node.decorator_list:
                label, status = _classify_decorator(dec, bindings, local_defs, rebind_set)
                class_hooks.append(f"{cls_node.name}@{label}")
                if status in ("non_stdlib", "stdlib_rebound"):
                    non_stdlib_decorators.append(f"{cls_node.name}@{label}")
                    if label in top_funcs:
                        one_hop_helpers.add(label)
                if status == "stdlib_rebound":
                    reasons.append(f"stdlib_decorator_rebound:{label}")
                elif status == "unresolvable":
                    reasons.append(f"unresolvable_class_decorator:{cls_node.name}@{label}")

            for kw in cls_node.keywords:
                if kw.arg == "metaclass":
                    m_label = ast.unparse(kw.value)
                    class_hooks.append(f"{cls_node.name}:metaclass={m_label}")
                    if m_label in top_classes:
                        _add_chunk(f"metaclass:{m_label}", _slice_lines(lines, top_classes[m_label]))
                    elif m_label != "type":
                        reasons.append(f"unresolvable_metaclass:{cls_node.name}:{m_label}")

            for item in cls_node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "__init_subclass__":
                    class_hooks.append(f"{cls_node.name}.__init_subclass__")
                    _add_chunk(f"{cls_node.name}.__init_subclass__", _slice_lines(lines, item))

        # 1-hop direct callees & dynamic calls
        callees, dyn = _direct_callees(fn_node)
        dynamic_calls.extend(dyn)
        for c in sorted(callees):
            if c in top_funcs:
                one_hop_helpers.add(c)

    # Also process classes matched on header/body outside any method
    for cls_node in selected_classes_only:
        if cls_node.name in seen_classes:
            continue
        seen_classes.add(cls_node.name)
        extracted_symbols.append(cls_node.name)
        _add_chunk(cls_node.name, _slice_lines(lines, cls_node))
        for dec in cls_node.decorator_list:
            label, status = _classify_decorator(dec, bindings, local_defs, rebind_set)
            class_hooks.append(f"{cls_node.name}@{label}")
            if status in ("non_stdlib", "stdlib_rebound"):
                non_stdlib_decorators.append(f"{cls_node.name}@{label}")
                if label in top_funcs:
                    one_hop_helpers.add(label)
            if status == "stdlib_rebound":
                reasons.append(f"stdlib_decorator_rebound:{label}")
            elif status == "unresolvable":
                reasons.append(f"unresolvable_class_decorator:{cls_node.name}@{label}")
        for kw in cls_node.keywords:
            if kw.arg == "metaclass":
                m_label = ast.unparse(kw.value)
                class_hooks.append(f"{cls_node.name}:metaclass={m_label}")
                if m_label in top_classes:
                    _add_chunk(f"metaclass:{m_label}", _slice_lines(lines, top_classes[m_label]))
                elif m_label != "type":
                    reasons.append(f"unresolvable_metaclass:{cls_node.name}:{m_label}")
        for item in cls_node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "__init_subclass__":
                class_hooks.append(f"{cls_node.name}.__init_subclass__")
                _add_chunk(f"{cls_node.name}.__init_subclass__", _slice_lines(lines, item))

    # Process 1-hop helpers + their decorators + 2-hop allowlisted validators
    two_hop_candidates: set[str] = set()
    for h_name in sorted(one_hop_helpers):
        h_node = top_funcs[h_name]
        if h_name not in extracted_symbols:
            extracted_symbols.append(f"helper:{h_name}")
        _add_chunk(f"helper:{h_name}", _slice_lines(lines, h_node))
        for dec in h_node.decorator_list:
            label, status = _classify_decorator(dec, bindings, local_defs, rebind_set)
            if status in ("non_stdlib", "stdlib_rebound"):
                non_stdlib_decorators.append(f"{h_name}@{label}")
            if status == "stdlib_rebound":
                reasons.append(f"stdlib_decorator_rebound:{label}")
            elif status == "unresolvable":
                reasons.append(f"unresolvable_decorator:{h_name}@{label}")
        h_callees, h_dyn = _direct_callees(h_node)
        dynamic_calls.extend(h_dyn)
        for hc in sorted(h_callees):
            if hc in top_funcs and hc not in one_hop_helpers:
                two_hop_candidates.add(hc)

    # 2-hop allowlisted validators & >2-hop security-critical check
    for v_name in sorted(two_hop_candidates):
        if v_name in validators:
            v_node = top_funcs[v_name]
            _add_chunk(f"validator_2hop:{v_name}", _slice_lines(lines, v_node))
            v_callees, v_dyn = _direct_callees(v_node)
            dynamic_calls.extend(v_dyn)
            for vc in sorted(v_callees):
                if vc in top_funcs and vc not in one_hop_helpers and vc not in two_hop_candidates and security_critical:
                    deep_callees.append(vc)
        elif security_critical:
            deep_callees.append(v_name)

    if dynamic_calls:
        reasons.extend(sorted(set(dynamic_calls)))
    if deep_callees:
        reasons.extend(f"callee_exceeds_2hop:{c}" for c in sorted(set(deep_callees)))

    raw_context = "\n".join(chunks)
    redacted_context, redaction_hits = _redact_multiline_with_len(raw_context, redact_fn=redact_fn)

    # Enforce dynamic UTF-8 byte budget (Cyrillic = 2 B/char)
    ctx_bytes = len(redacted_context.encode("utf-8"))
    truncated = False
    if ctx_bytes > max_utf8_bytes:
        truncated = True
        reasons.append("CONTEXT_TRUNCATED")
        encoded = redacted_context.encode("utf-8")[:max_utf8_bytes]
        redacted_context = encoded.decode("utf-8", errors="ignore")
        ctx_bytes = len(redacted_context.encode("utf-8"))

    dedup_reasons = sorted(set(reasons))
    incomplete = bool(dedup_reasons)
    return {
        "ok": not incomplete,
        "incomplete": incomplete,
        "truncated": truncated,
        "reasons": dedup_reasons,
        "utf8_bytes": ctx_bytes,
        "max_utf8_bytes": max_utf8_bytes,
        "context_text": redacted_context,
        "extracted_symbols": extracted_symbols,
        "class_hooks": sorted(set(class_hooks)),
        "non_stdlib_decorators": sorted(set(non_stdlib_decorators)),
        "stdlib_rebinds": stdlib_rebinds,
        "dynamic_calls": sorted(set(dynamic_calls)),
        "deep_callees": sorted(set(deep_callees)),
        "redaction_hits": redaction_hits,
    }
