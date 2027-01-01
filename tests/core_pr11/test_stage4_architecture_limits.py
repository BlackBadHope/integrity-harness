"""Stage 4 Architectural Invariant Checks (V1-V6): file/function limits & zero private infra refs."""
from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
MAX_FILE_LINES = 1000
MAX_FUNC_LINES = 150


def test_v3_no_release_file_exceeds_1000_lines_and_no_function_exceeds_150_lines() -> None:
    """V3: Every Python file in src/ <= 1,000 lines and every function/method <= 150 lines."""
    oversized_files: list[tuple[str, int]] = []
    oversized_funcs: list[tuple[str, str, int]] = []

    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        text = py_file.read_text(encoding="utf-8")
        lines = text.splitlines()
        if len(lines) > MAX_FILE_LINES:
            oversized_files.append((rel, len(lines)))
        tree = ast.parse(text, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno is not None:
                span = node.end_lineno - node.lineno + 1
                if span > MAX_FUNC_LINES:
                    oversized_funcs.append((rel, node.name, span))

    assert not oversized_files, f"Files exceeding {MAX_FILE_LINES} lines (V3): {oversized_files}"
    assert not oversized_funcs, f"Functions exceeding {MAX_FUNC_LINES} lines (V3): {oversized_funcs}"


def test_v4_v5_v6_no_private_infra_refs_or_model_weights_in_release() -> None:
    """V4/V5/V6: Zero touch_ledger, zero operator-tools/legacy broker refs, zero binary weights."""
    forbidden_filenames = {"touch_ledger.py", "delegated_scope_lease.py", "_legacy_delegate.py"}
    forbidden_tokens = ("operator-tools", "integrityd")

    found_files: list[str] = []
    found_tokens: list[tuple[str, str]] = []
    found_bins = [p.relative_to(SRC_ROOT).as_posix() for p in SRC_ROOT.rglob("*.bin")]

    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        if py_file.name in forbidden_filenames:
            found_files.append(rel)
        text = py_file.read_text(encoding="utf-8")
        for tok in forbidden_tokens:
            if tok in text:
                found_tokens.append((rel, tok))

    assert not found_files, f"Forbidden legacy files present (V4/V5): {found_files}"
    assert not found_tokens, f"Private infrastructure references present (V5): {found_tokens}"
    assert not found_bins, f"Binary model weights present in base package (V6): {found_bins}"
