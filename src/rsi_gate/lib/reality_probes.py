"""Auto-'term term' deterministic local reality probes (<5s, zero-LLM, zero-mock, read-only)."""
from __future__ import annotations

import ast
import difflib
import io
import json
import math
import os
import re
import stat
import statistics
import subprocess
import sys
import tempfile
import tokenize
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto_bind import normalize_rel_path, sha256_bytes
from .redact import SecretLeakResidualError, is_secret_path, redact_text

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DEFAULT_DEV_QUALITY_GATE = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd())) / "dev_quality_gate.py"

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
    "node_modules", "build", "dist", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", "backups", "archive", "archives", "rollback",
    "artifacts", "work", "state",
})

_TEST_FILE_RE = re.compile(r"(?:^|[\\/])(?:tests?|probes?)[\\/]|(?:^|[\\/])test_[^\\/]+\.py$|_test\.py$", re.IGNORECASE)
_MOCK_MARKER_RE = re.compile(r"(?:\b(?:unittest\.mock|MagicMock|AsyncMock|monkeypatch\.setattr|mocker\.patch|mock\.patch)\b|(?<!\.)\bpatch\s*\()")
_VERIFIER_NAME_RE = re.compile(r"(?:verify_|check_|validate_|audit_)[^\\/]*\.py$", re.IGNORECASE)
_COMMENT_STUB_RE = re.compile(r"^\s*#\s*(?:TODO|FIXME|XXX|STUB)(?:\([^)]*\))?(?:\s*:|\s+\S)", re.IGNORECASE)
_HOLLOW_503_TOKEN_RE = re.compile(
    r"(?:[a-z0-9_]*_not_configured|not_implemented|placeholder|coming_soon|\bstub(?:bed)?\b)",
    re.IGNORECASE,
)
_HUNK_LINE_HDR_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
MAX_MIRROR_IMPORT_PATHS = 8
MAX_MIRROR_PROBE_SCRIPTS = 8
DEFAULT_MAX_COLD_START_FILES = 12
MAX_COLD_START_FILES_CAP = 64


def _decode_text_bytes(raw: bytes) -> str:
    """Decode UTF-32/UTF-16/UTF-8 BOM bytes cleanly (handles Windows PowerShell Tee-Object)."""
    if raw.startswith(b"\xff\xfe\x00\x00") or raw.startswith(b"\x00\x00\xfe\xff"):
        return raw.decode("utf-32", errors="replace")
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def _norm_diff_lines(fp: Path) -> list[str]:
    """Read lines with normalized LF endings so CRLF/LF changes never pollute unified diffs."""
    if not fp.is_file():
        return []
    try:
        txt = _decode_text_bytes(fp.read_bytes()).replace("\r\n", "\n").replace("\r", "\n")
    except OSError:
        return []
    return txt.splitlines(keepends=True)


def _extract_git_chunk_rel(part_lines: list[str]) -> str:
    """Extract relative path reliably from a git diff chunk (handles spaces and non-ASCII)."""
    for ln in part_lines[:8]:
        s = ln.rstrip("\r\n")
        if s.startswith("+++ b/"):
            return s[6:].strip()
        if s.startswith('+++ "b/') and s.endswith('"'):
            return s[7:-1].strip()
    if part_lines:
        hdr = part_lines[0].rstrip("\r\n")
        if hdr.startswith("diff --git a/"):
            rest = hdr[len("diff --git a/"):]
            # Split symmetric "path b/path" safely by finding midpoint
            marker = " b/"
            idx = rest.find(marker)
            while idx != -1:
                left = rest[:idx]
                right = rest[idx + len(marker):]
                if left == right:
                    return right
                idx = rest.find(marker, idx + 1)
    return "unknown"


def _extract_python_outline(fp: Path, max_entries: int = 45) -> str:
    """Build a compact AST outline (class/def names and line ranges) for cross-file context."""
    if fp.suffix.lower() != ".py" or not fp.exists():
        return ""
    try:
        src = _decode_text_bytes(fp.read_bytes())
        tree = ast.parse(src, filename=fp.name)
    except Exception:
        return ""
    items: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = [a.arg for a in node.args.args[:6]]
            sig = f"def {node.name}({', '.join(args)})"
            items.append(f"L{node.lineno}-{getattr(node, 'end_lineno', node.lineno)}: {sig}")
        elif isinstance(node, ast.ClassDef):
            methods = [
                n.name for n in node.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            ][:10]
            items.append(
                f"L{node.lineno}-{getattr(node, 'end_lineno', node.lineno)}: class {node.name}({', '.join(methods)})"
            )
        if len(items) >= max_entries:
            break
    return "; ".join(items)


def _safe_unparse(node: ast.AST | None, max_len: int = 48) -> str:
    if node is None:
        return ""
    try:
        raw = ast.unparse(node).replace("\r", " ").replace("\n", " ").strip()
    except Exception:
        return ""
    if not raw:
        return ""
    red, _ = redact_text(raw)
    if len(red) > max_len:
        return red[: max_len - 3] + "..."
    return red


def extract_python_intrafile_symbols(fp: Path, max_symbols: int = 90) -> dict[str, Any]:
    """Extract compact, secret-redacted intra-file AST symbol signatures for split/non-workspace .py files."""
    if fp.suffix.lower() != ".py" or fp.is_symlink() or not fp.exists() or is_secret_path(fp):
        return {}
    try:
        if is_secret_path(fp.resolve()):
            return {}
    except OSError:
        return {}
    try:
        src = _decode_text_bytes(fp.read_bytes())
        tree = ast.parse(src, filename=fp.name)
    except Exception:
        return {}
    imports: list[str] = []
    seen_imp: set[str] = set()
    symbols: list[dict[str, Any]] = []

    def _redact_sig(sig_raw: str, max_len: int) -> str:
        red, _ = redact_text(sig_raw)
        return red[:max_len]

    for node in tree.body:
        l1 = int(getattr(node, "lineno", 0) or 0)
        l2 = int(getattr(node, "end_lineno", l1) or l1)
        if isinstance(node, ast.Import):
            for alias in node.names:
                tok = alias.asname or alias.name
                if tok not in seen_imp and len(imports) < 20:
                    seen_imp.add(tok)
                    imports.append(tok)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names[:6]:
                tok = f"{mod}.{alias.name}" if mod else alias.name
                if tok not in seen_imp and len(imports) < 20:
                    seen_imp.add(tok)
                    imports.append(tok)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if len(symbols) >= max_symbols:
                continue
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            defaults = list(node.args.defaults)
            pad = len(pos_args) - len(defaults)
            arg_strs: list[str] = []
            for idx, arg in enumerate(pos_args[:8]):
                if idx >= pad and (idx - pad) < len(defaults):
                    d_s = _safe_unparse(defaults[idx - pad], 64)
                    if d_s:
                        # Redact with parameter name attached so secret_assign catches password/api_key defaults
                        a_red, _ = redact_text(f"{arg.arg}={d_s}")
                        arg_strs.append(a_red[:40])
                    else:
                        arg_strs.append(arg.arg)
                else:
                    arg_strs.append(arg.arg)
            if node.args.vararg:
                arg_strs.append(f"*{node.args.vararg.arg}")
            if node.args.kwonlyargs:
                for kw in node.args.kwonlyargs[:4]:
                    arg_strs.append(kw.arg)
            if node.args.kwarg:
                arg_strs.append(f"**{node.args.kwarg.arg}")
            ret_s = _safe_unparse(node.returns, 24)
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            sig = _redact_sig(f"{prefix} {node.name}({', '.join(arg_strs)})" + (f" -> {ret_s}" if ret_s else ""), 140)
            symbols.append({
                "name": node.name,
                "kind": "async_def" if isinstance(node, ast.AsyncFunctionDef) else "def",
                "l1": l1,
                "l2": l2,
                "sig": sig,
            })
        elif isinstance(node, ast.ClassDef):
            if len(symbols) >= max_symbols:
                continue
            methods = [
                n.name for n in node.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            ][:10]
            sig = _redact_sig(f"class {node.name}({', '.join(methods)})", 140)
            symbols.append({
                "name": node.name,
                "kind": "class",
                "l1": l1,
                "l2": l2,
                "sig": sig,
            })
        elif isinstance(node, ast.Assign):
            if len(symbols) >= max_symbols:
                continue
            val_s = _safe_unparse(node.value, 80)
            for t in node.targets[:3]:
                if isinstance(t, ast.Name) and len(symbols) < max_symbols:
                    raw_sig = f"{t.id} = {val_s}" if val_s else t.id
                    symbols.append({
                        "name": t.id,
                        "kind": "const",
                        "l1": l1,
                        "l2": l2,
                        "sig": _redact_sig(raw_sig, 120),
                    })
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if len(symbols) >= max_symbols:
                continue
            ann_s = _safe_unparse(node.annotation, 24)
            val_s = _safe_unparse(node.value, 80)
            if val_s:
                val_red, _ = redact_text(f"{node.target.id} = {val_s}")
                val_part = val_red.split("=", 1)[1].strip() if "=" in val_red else val_red
                raw_sig = f"{node.target.id}: {ann_s} = {val_part}"
            else:
                raw_sig = f"{node.target.id}: {ann_s}"
            symbols.append({
                "name": node.target.id,
                "kind": "const",
                "l1": l1,
                "l2": l2,
                "sig": _redact_sig(raw_sig, 120),
            })

    if not imports and not symbols:
        return {}
    return {"imports": imports, "symbols": symbols}


def _run_ro(cmd: list[str], *, cwd: Path | None = None, timeout: float = 3.0, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            env=env,
            creationflags=_NO_WINDOW,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        return 124, str(exc.stdout or ""), f"TIMEOUT({timeout}s)"
    except OSError as exc:
        return 127, "", f"OSERROR:{type(exc).__name__}:{exc}"


def _git_root_for(target_root: Path) -> Path:
    rc_top, top_out, _ = _run_ro(["git", "rev-parse", "--show-toplevel"], cwd=target_root, timeout=1.5)
    return Path(top_out.strip()) if rc_top == 0 and top_out.strip() else target_root


def discover_git_dirty_files(target_root: Path) -> list[Path]:
    """Discover all modified + untracked non-ignored files under target_root via git status -z (NUL-safe)."""
    rc, out, _ = _run_ro(["git", "status", "--porcelain", "-z", "-uall", "--", "."], cwd=target_root, timeout=2.5)
    if rc != 0:
        return []
    git_root = _git_root_for(target_root)
    resolved_target = target_root.resolve()
    files: list[Path] = []
    tokens = out.split("\0")
    i = 0
    while i < len(tokens):
        rec = tokens[i]
        i += 1
        if len(rec) < 4:
            continue
        status = rec[:2]
        raw_rel = rec[3:]
        # In -z mode, rename/copy records emit the original path as the next NUL token
        if status[0] in ("R", "C") or status[1] in ("R", "C"):
            i += 1
        if "D" in status:
            continue
        cand = (git_root / raw_rel).resolve()
        try:
            cand.relative_to(resolved_target)
        except ValueError:
            continue
        rel_parts = cand.relative_to(resolved_target).parts
        if cand.is_file() and not any(pt in SKIP_DIRS for pt in rel_parts):
            files.append(cand)
    return files


def _has_skip_dir_rel(fp: Path, target_root: Path) -> bool:
    try:
        rel_parts = fp.resolve().relative_to(target_root.resolve()).parts
    except ValueError:
        rel_parts = fp.parts
    return any(pt in SKIP_DIRS for pt in rel_parts)


def _git_rel_path(fp: Path, target_root: Path) -> str:
    try:
        return fp.resolve().relative_to(target_root.resolve()).as_posix()
    except ValueError:
        return fp.as_posix()


def discover_git_untracked_files(target_root: Path) -> set[str]:
    """Return normalized relative paths of untracked non-ignored files under target_root."""
    rc, out, _ = _run_ro(["git", "ls-files", "--others", "--exclude-standard", "-z", "--", "."], cwd=target_root, timeout=2.0)
    if rc != 0 or not out:
        return set()
    res: set[str] = set()
    for rel in out.split("\0"):
        if not rel:
            continue
        fp = (target_root / rel).resolve()
        if fp.is_file() and not _has_skip_dir_rel(fp, target_root):
            res.add(normalize_rel_path(fp, target_root))
    return res


def resolve_target_files(
    target_root: Path,
    explicit_files: list[str] | None,
    *,
    enforce_dirty_completeness: bool = True,
) -> tuple[list[Path], list[str]]:
    """Resolve explicit/globbed target files and detect omitted dirty files in git."""
    resolved: dict[str, Path] = {}
    if explicit_files:
        for pat in explicit_files:
            p = Path(pat)
            if p.is_absolute() and p.is_file():
                resolved[normalize_rel_path(p, target_root)] = p
            elif any(ch in pat for ch in "*?["):
                for match in target_root.glob(pat):
                    if match.is_file() and not _has_skip_dir_rel(match, target_root):
                        resolved[normalize_rel_path(match, target_root)] = match
            else:
                cand = target_root / pat
                if cand.is_file():
                    resolved[normalize_rel_path(cand, target_root)] = cand
                elif cand.is_dir():
                    for f in cand.rglob("*"):
                        if f.is_file() and not _has_skip_dir_rel(f, target_root):
                            resolved[normalize_rel_path(f, target_root)] = f

    dirty = discover_git_dirty_files(target_root)
    omitted_dirty: list[str] = []
    if not resolved:
        if dirty:
            for d in dirty:
                resolved[normalize_rel_path(d, target_root)] = d
        else:
            for f in target_root.rglob("*.py"):
                if f.is_file() and not _has_skip_dir_rel(f, target_root):
                    resolved[normalize_rel_path(f, target_root)] = f
    elif enforce_dirty_completeness and dirty:
        for d in dirty:
            rel = normalize_rel_path(d, target_root)
            if rel not in resolved and not is_secret_path(d):
                omitted_dirty.append(rel)

    return [resolved[k] for k in sorted(resolved.keys())], sorted(omitted_dirty)


_ENCLOSING_MAX_FILE_BYTES = 2 * 1024 * 1024
_ENCLOSING_MAX_RAW_SNIPPET_BYTES = 65536
_ENCLOSING_MAX_LINES_PER_FN = 60
_ENCLOSING_MAX_TOTAL_BYTES = 6000
_ENCLOSING_MAX_LINE_CHARS = 300
_ENCLOSING_SAFETY_MARGIN_BYTES = 1024
_ENCLOSING_DISPATCH_BYTE_CAP = 26500
_ENCLOSING_LINE_SPLIT_RE = re.compile(r"\r\n|\r|\n")


def _parse_post_hunk_ranges(diff_text: str) -> list[tuple[int, int]]:
    """Parse post-image (+) unified diff hunk ranges; pure deletions anchor at max(1, a)."""
    ranges: list[tuple[int, int]] = []
    for ln in _ENCLOSING_LINE_SPLIT_RE.split(diff_text):
        m = _HUNK_LINE_HDR_RE.match(ln)
        if not m:
            continue
        start = int(m.group(1))
        count = int(m.group(2)) if m.group(2) is not None else 1
        if count == 0:
            a = max(1, start)
            ranges.append((a, a))
        else:
            ranges.append((start, start + max(count, 1) - 1))
    return ranges


def _clamp_utf8_prefix(s: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    enc = s.encode("utf-8")
    if len(enc) <= max_bytes:
        return s
    return enc[:max_bytes].decode("utf-8", errors="ignore")


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted((min(a, b), max(a, b)) for a, b in intervals if a >= 1 and b >= 1)
    if not ordered:
        return []
    merged: list[tuple[int, int]] = [ordered[0]]
    for a, b in ordered[1:]:
        pa, pb = merged[-1]
        if a <= pb + 1:
            merged[-1] = (pa, max(pb, b))
        else:
            merged.append((a, b))
    return merged


def _fn_header_bounds(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int, int]:
    """Return (header_start, header_end, omitted_decorator_count) excluding nested def/class decorators."""
    decs = fn.decorator_list or []
    omitted_decs = max(0, len(decs) - 5)
    if decs:
        header_start = decs[-5].lineno if len(decs) > 5 else decs[0].lineno
    else:
        header_start = fn.lineno
    if fn.body:
        s0 = fn.body[0]
        s0_decs = getattr(s0, "decorator_list", None)
        first_body_line = s0_decs[0].lineno if s0_decs else s0.lineno
        header_end = max(fn.lineno, first_body_line - 1)
    else:
        header_end = fn.lineno
    return header_start, header_end, omitted_decs


def _docstring_range(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int] | None:
    if not fn.body:
        return None
    s0 = fn.body[0]
    if (
        isinstance(s0, ast.Expr)
        and isinstance(getattr(s0, "value", None), ast.Constant)
        and isinstance(s0.value.value, str)
    ):
        end_ln = getattr(s0, "end_lineno", s0.lineno) or s0.lineno
        return (s0.lineno, end_ln)
    return None


def _extract_enclosing_function_snippets(
    fp: Path,
    post_hunk_ranges: list[tuple[int, int]],
    *,
    max_lines_per_fn: int = _ENCLOSING_MAX_LINES_PER_FN,
    max_total_bytes: int = _ENCLOSING_MAX_TOTAL_BYTES,
    max_line_chars: int = _ENCLOSING_MAX_LINE_CHARS,
    max_raw_snippet_bytes: int = _ENCLOSING_MAX_RAW_SNIPPET_BYTES,
) -> list[dict[str, Any]]:
    """Extract secret-redacted AST enclosing-function header/context slices for narrow diff hunks.

    Fail-soft on non-.py, oversized, symlink/reparse, syntax/IO errors; fail-closed on
    SecretLeakResidualError and pre-redaction >64KiB raw snippets (ReDoS/memory guard).
    """
    if not post_hunk_ranges:
        return []
    if fp.suffix.lower() != ".py" or is_secret_path(fp):
        return []
    if _has_unsafe_symlink_ancestor(fp) or _is_reparse_or_symlink_path(fp):
        return []
    try:
        st = os.lstat(fp)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _ENCLOSING_MAX_FILE_BYTES:
            return []
        raw_bytes = fp.read_bytes()
    except OSError:
        return []
    if len(raw_bytes) > _ENCLOSING_MAX_FILE_BYTES:
        return []
    try:
        src = raw_bytes.decode("utf-8-sig")
        tree = ast.parse(src, filename=fp.name)
    except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError, OSError):
        return []

    # AST-aligned split: avoids str.splitlines() drift on \x0b/\x0c/\u2028/\u2029
    lines = _ENCLOSING_LINE_SPLIT_RE.split(src)
    total_lines = len(lines)
    if total_lines == 0:
        return []

    fn_records: list[dict[str, Any]] = []

    def _walk(node: ast.AST, cls_stack: list[str], fn_stack: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                _walk(child, cls_stack + [child.name], fn_stack)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_start = child.decorator_list[0].lineno if child.decorator_list else child.lineno
                fn_end = getattr(child, "end_lineno", child.lineno) or child.lineno
                qual = ".".join(cls_stack)
                full_qual = f"{qual}.{child.name}" if qual else child.name
                fn_records.append({
                    "node": child,
                    "class_qualname": qual,
                    "qualname": full_qual,
                    "fn_start": fn_start,
                    "fn_end": fn_end,
                    "depth": len(fn_stack),
                    "outer": fn_stack[-1] if fn_stack else None,
                })
                _walk(child, cls_stack, fn_stack + [(full_qual, child)])
            else:
                _walk(child, cls_stack, fn_stack)

    _walk(tree, [], [])
    if not fn_records:
        return []

    # Match every post-image hunk line against [fn_start, fn_end], pick innermost enclosing fn(s)
    selected: dict[tuple[str, int, int], dict[str, Any]] = {}
    hunk_anchor_by_key: dict[tuple[str, int, int], int] = {}
    hunk_lines_set: set[int] = set()
    for h_start, h_end in post_hunk_ranges:
        for ln_no in range(max(1, h_start), min(total_lines, h_end) + 1):
            hunk_lines_set.add(ln_no)
            covering = [rec for rec in fn_records if rec["fn_start"] <= ln_no <= rec["fn_end"]]
            if not covering:
                continue
            inner = max(covering, key=lambda r: (r["depth"], -(r["fn_end"] - r["fn_start"])))
            key = (inner["class_qualname"], inner["fn_start"], inner["fn_end"])
            selected[key] = inner
            prev = hunk_anchor_by_key.get(key)
            hunk_anchor_by_key[key] = h_start if prev is None else min(prev, h_start)

    out_items: list[dict[str, Any]] = []
    budget_left = max(0, int(max_total_bytes))
    for key in sorted(selected.keys(), key=lambda k: (k[1], k[2], k[0])):
        if budget_left <= 0:
            break
        rec = selected[key]
        fn = rec["node"]
        fn_start = rec["fn_start"]
        fn_end = rec["fn_end"]
        h_start = hunk_anchor_by_key[key]
        h_header_start, h_header_end, omitted_decs = _fn_header_bounds(fn)
        span = fn_end - fn_start + 1

        intervals: list[tuple[int, int]] = [(h_header_start, h_header_end)]
        doc_rng = _docstring_range(fn)
        if span <= max_lines_per_fn:
            if h_start > h_header_end + 1:
                intervals.append((h_header_end + 1, min(fn_end, h_start - 1)))
        else:
            if doc_rng is not None:
                intervals.append(doc_rng)
            body_start = (doc_rng[1] + 1) if doc_rng is not None else (h_header_end + 1)
            if body_start <= fn_end and body_start < h_start:
                intervals.append((body_start, min(fn_end, body_start + 14, h_start - 1)))
            if h_start > fn_start:
                pre_lo = max(fn_start, h_start - 8)
                pre_hi = min(fn_end, h_start - 1)
                if pre_lo <= pre_hi:
                    intervals.append((pre_lo, pre_hi))

        merged = _merge_intervals(intervals)
        raw_lines: list[str] = []
        outer_header_txt = ""
        if rec["outer"] is not None:
            outer_qual, outer_fn = rec["outer"]
            oh_s, oh_e, o_omit = _fn_header_bounds(outer_fn)
            o_lines = [lines[i - 1] for i in range(max(1, oh_s), min(total_lines, oh_e) + 1)]
            if o_omit > 0:
                o_lines.insert(0, f"# ... ({o_omit} earlier decorators omitted)")
            cand_outer = "\n".join(o_lines)
            if len(cand_outer.encode("utf-8")) <= 600:
                outer_header_txt = cand_outer
            else:
                outer_header_txt = f"# [OUTER_SCOPE_OMITTED: {outer_qual}]"

        if outer_header_txt:
            raw_lines.append(outer_header_txt)
        if omitted_decs > 0:
            raw_lines.append(f"# ... ({omitted_decs} earlier decorators omitted)")

        prev_end: int | None = None
        for a, b in merged:
            for ln_no in range(max(1, a), min(total_lines, b) + 1):
                if ln_no in hunk_lines_set:
                    continue
                if prev_end is not None and ln_no > prev_end + 1:
                    raw_lines.append("# ...")
                raw_lines.append(lines[ln_no - 1])
                prev_end = ln_no

        if not raw_lines:
            continue
        joined = "\n".join(raw_lines)
        if len(joined.encode("utf-8")) > max_raw_snippet_bytes:
            _sz_lbl = "64KiB" if max_raw_snippet_bytes == 65536 else f"{max_raw_snippet_bytes}B"
            safe_txt = f"# [ENCLOSING_SCOPE_OMITTED: raw_snippet_exceeds_{_sz_lbl}]"
            red_hits = 0
        else:
            # Redact ONCE over whole unclamped snippet (prevents cross-line/col-300 split secrets)
            # Propagate SecretLeakResidualError fail-closed!
            safe_txt, red_hits = redact_text(joined)

        clamped_lines = [
            ln if len(ln) <= max_line_chars else (ln[:max_line_chars] + "...")
            for ln in _ENCLOSING_LINE_SPLIT_RE.split(safe_txt)
        ]
        _fn_sig_re = re.compile(rf"^\s*(?:async\s+)?def\s+{re.escape(fn.name)}\b")
        _sig_matches = [ln for ln in clamped_lines if _fn_sig_re.match(ln)]
        sig_line = _sig_matches[-1] if _sig_matches else ""
        if not sig_line and 1 <= fn.lineno <= total_lines:
            _raw_def = lines[fn.lineno - 1]
            if len(_raw_def.encode("utf-8")) > max_raw_snippet_bytes:
                _sz_lbl = "64KiB" if max_raw_snippet_bytes == 65536 else f"{max_raw_snippet_bytes}B"
                sig_line = f"# [DEF_HEADER_OMITTED: raw_def_exceeds_{_sz_lbl}]"
            else:
                _red_def, _def_hits = redact_text(_raw_def)
                red_hits += _def_hits
                sig_line = _red_def if len(_red_def) <= max_line_chars else (_red_def[:max_line_chars] + "...")
        if not sig_line:
            sig_line = clamped_lines[0] if clamped_lines else ""
        doc_lines_cnt = (doc_rng[1] - doc_rng[0] + 1) if doc_rng is not None else 0
        snippet_txt = "\n".join(clamped_lines)
        snip_bytes = len(snippet_txt.encode("utf-8"))
        if snip_bytes > budget_left:
            sig_bytes = len(sig_line.encode("utf-8"))
            if sig_line and sig_bytes <= budget_left:
                snippet_txt = sig_line
                snip_bytes = sig_bytes
            else:
                break
        out_items.append({
            "qualname": rec["qualname"],
            "class_qualname": rec["class_qualname"],
            "lineno": fn.lineno,
            "end_lineno": fn_end,
            "omitted_decorators": omitted_decs,
            "docstring_lines": doc_lines_cnt,
            "min_header": sig_line,
            "text": snippet_txt,
            "redaction_hits": red_hits,
            "bytes": snip_bytes,
        })
        budget_left -= snip_bytes

    return out_items


def _budget_enclosing_contexts(
    per_file: list[tuple[str, list[dict[str, Any]]]],
    *,
    base_prompt_bytes: int = 0,
    max_total_bytes: int = _ENCLOSING_MAX_TOTAL_BYTES,
    dispatch_byte_cap: int = _ENCLOSING_DISPATCH_BYTE_CAP,
    safety_margin_bytes: int = _ENCLOSING_SAFETY_MARGIN_BYTES,
) -> tuple[dict[str, str], int]:
    """Deterministic two-pass UTF-8 water-filling budget across surviving files."""
    available = max(0, min(int(max_total_bytes), int(dispatch_byte_cap) - int(base_prompt_bytes) - int(safety_margin_bytes)))
    remaining_available = available
    survivors: list[tuple[str, str, str, int, int]] = []
    merged_per_file: dict[str, list[dict[str, Any]]] = {}
    for rel_path, items in per_file:
        if items:
            merged_per_file.setdefault(rel_path, []).extend(items)
    # (rel_path, delim_prefix, full_text, min_header_text, min_header_bytes, delim_bytes)
    for rel_path, items in sorted(merged_per_file.items(), key=lambda kv: kv[0]):
        if not items:
            continue
        delim = f"# [ENCLOSING_SCOPE_READ_ONLY] {rel_path}\n"
        delim_b = len((delim + "\n").encode("utf-8"))
        min_hdr_txt = "\n".join(it["min_header"] for it in items if it.get("min_header"))
        min_hdr_b = len(min_hdr_txt.encode("utf-8"))
        if delim_b + min_hdr_b > remaining_available:
            continue
        remaining_available -= (delim_b + min_hdr_b)
        full_txt = "\n\n".join(it["text"] for it in items)
        survivors.append((rel_path, delim, full_txt, min_hdr_txt, min_hdr_b, delim_b))

    if not survivors:
        return {}, 0

    total_delim = sum(s[5] for s in survivors)
    effective_budget = max(0, available - total_delim)
    total_min_hdr = sum(s[4] for s in survivors)
    surplus = max(0, effective_budget - total_min_hdr)

    # Pass 1: fair water-filling of surplus across surviving file bodies
    needs = [max(0, len(s[2].encode("utf-8")) - s[4]) for s in survivors]
    alloc_extra = [0] * len(survivors)
    active = list(range(len(survivors)))
    rem_s = surplus
    while active and rem_s > 0:
        share = rem_s // len(active)
        if share == 0:
            for idx in active:
                if rem_s <= 0:
                    break
                if needs[idx] > alloc_extra[idx]:
                    alloc_extra[idx] += 1
                    rem_s -= 1
            break
        satisfied = [idx for idx in active if needs[idx] <= alloc_extra[idx] + share]
        if not satisfied:
            for idx in active:
                alloc_extra[idx] += share
                rem_s -= share
            break
        for idx in satisfied:
            grant = max(0, needs[idx] - alloc_extra[idx])
            alloc_extra[idx] += grant
            rem_s -= grant
        active = [idx for idx in active if idx not in set(satisfied)]

    rendered: dict[str, str] = {}
    total_bytes = 0
    for i, (rel_path, delim, full_txt, min_hdr_txt, min_hdr_b, delim_b) in enumerate(survivors):
        cap_b = min_hdr_b + alloc_extra[i]
        body = _clamp_utf8_prefix(full_txt, cap_b)
        if min_hdr_txt and min_hdr_txt.split("\n")[0] not in body and min_hdr_b <= cap_b:
            body = min_hdr_txt
        # Pass 2: trim trailing prologue/docstring lines if multi-line overshoot occurred (rare)
        while body and len((delim + body + "\n").encode("utf-8")) > (delim_b + cap_b):
            body = "\n".join(body.split("\n")[:-1])
        rendered[rel_path] = body
        total_bytes += len((delim + body + "\n").encode("utf-8"))

    if (int(base_prompt_bytes) + total_bytes) > int(dispatch_byte_cap) and total_bytes > 0:
        raise RuntimeError(
            f"enclosing_context_budget_overflow:{base_prompt_bytes}+{total_bytes}>{dispatch_byte_cap}"
        )
    return rendered, total_bytes


def collect_unified_diff(
    target_root: Path,
    files: list[Path],
    *,
    diff_base: str | None = None,
    max_chars: int = 18000,
) -> dict[str, Any]:
    """Build secret-redacted unified diff from git or backup directory."""
    source = "none"
    chunks: list[str] = []
    chunk_meta: list[dict[str, Any]] = []
    intrafile_symbols: dict[str, dict[str, Any]] = {}
    redaction_hits = 0
    omitted_file_cap = False
    skipped_unsafe_symlinks: list[str] = []

    def _add_chunk(
        rel: str,
        text: str,
        fp: Path | None = None,
        *,
        truncated_lines: bool = False,
        raw_bytes: int | None = None,
        raw_chars: int | None = None,
        included_override: int | None = None,
    ) -> None:
        chunks.append(text)
        enc_items: list[dict[str, Any]] = []
        if fp is not None and fp.suffix.lower() == ".py" and not is_secret_path(fp):
            enc_items = _extract_enclosing_function_snippets(fp, _parse_post_hunk_ranges(text))
        chunk_meta.append({
            "path": rel,
            "truncated": truncated_lines,
            "outline": _extract_python_outline(fp) if (fp is not None and not is_secret_path(fp)) else "",
            "raw_bytes": raw_bytes,
            "raw_chars": raw_chars,
            "included_override": included_override,
            "enclosing_items": enc_items,
        })
        if fp is not None and fp.suffix.lower() == ".py" and not is_secret_path(fp) and rel not in intrafile_symbols:
            sym_tbl = extract_python_intrafile_symbols(fp)
            if sym_tbl:
                intrafile_symbols[rel] = sym_tbl

    if diff_base == "last-good":
        source = "last_good"
        for fp in files:
            rel = normalize_rel_path(fp, target_root)
            if is_secret_path(fp):
                _add_chunk(rel, f"--- a/{rel}\n+++ b/{rel}\n[REDACTED_SECRET_FILE]\n", fp)
                continue
            new_lines = _norm_diff_lines(fp)
            lg_fp = Path(str(fp) + ".last_good")
            if lg_fp.exists():
                old_lines = _norm_diff_lines(lg_fp)
                d = list(difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3))
                if d:
                    _add_chunk(rel, "".join(d), fp)
            elif new_lines:
                preview = "\n".join(f"+{ln.rstrip()}" for ln in new_lines)
                _add_chunk(rel, f"--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(new_lines)} @@\n{preview}\n", fp, truncated_lines=False)
    elif diff_base and (_is_reparse_or_symlink_path(Path(diff_base)) or Path(diff_base).is_dir()):
        base_dir = Path(diff_base)
        if _has_unsafe_symlink_ancestor(base_dir):
            source = "unsafe_symlink_diff_base"
            omitted_file_cap = True
            skipped_unsafe_symlinks.append(str(base_dir))
        else:
            source = "backup_dir"
            for fp in files:
                rel = normalize_rel_path(fp, target_root)
                if is_secret_path(fp):
                    _add_chunk(rel, f"--- a/{rel}\n+++ b/{rel}\n[REDACTED_SECRET_FILE]\n", fp)
                    continue
                new_lines = _norm_diff_lines(fp)
                old_fp = base_dir / rel
                if _has_unsafe_symlink_ancestor(old_fp):
                    omitted_file_cap = True
                    skipped_unsafe_symlinks.append(rel)
                    _add_chunk(
                        rel,
                        f"--- a/{rel}\n+++ b/{rel}\n# [SKIPPED_UNSAFE_SYMLINK_DIFF_BASE: {rel}]\n",
                        fp,
                        truncated_lines=True,
                        included_override=0,
                    )
                    continue
                old_lines = _norm_diff_lines(old_fp)
                d = list(difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=5))
                if d:
                    _add_chunk(rel, "".join(d), fp)
    else:
        git_ref = diff_base or "HEAD"
        untracked_rels = discover_git_untracked_files(target_root)
        rel_args = [_git_rel_path(fp, target_root) for fp in files if not is_secret_path(fp)]
        git_diff_seen = False
        if rel_args:
            rc, out, _ = _run_ro(["git", "-c", "core.quotepath=false", "diff", "--unified=5", git_ref, "--", *rel_args[:120]], cwd=target_root, timeout=3.0)
            if rc == 0 and out.strip():
                source = f"git:{git_ref}"
                git_diff_seen = True
                if len(rel_args) > 120:
                    omitted_file_cap = True
                # Split git diff into per-file chunks so fair budgeting prevents file-1 starvation
                cur_part: list[str] = []
                for ln in out.splitlines(keepends=True):
                    if ln.startswith("diff --git "):
                        if cur_part:
                            cur_rel = _extract_git_chunk_rel(cur_part)
                            _add_chunk(cur_rel, "".join(cur_part), (target_root / cur_rel) if cur_rel != "unknown" else None)
                        cur_part = [ln]
                    else:
                        cur_part.append(ln)
                if cur_part:
                    cur_rel = _extract_git_chunk_rel(cur_part)
                    _add_chunk(cur_rel, "".join(cur_part), (target_root / cur_rel) if cur_rel != "unknown" else None)
        # ALWAYS append synthetic diffs for untracked files (fixes P0 diff blindness when tracked+untracked mix)
        synth_targets = [fp for fp in files if normalize_rel_path(fp, target_root) in untracked_rels] if git_diff_seen else list(files)
        if not git_diff_seen and synth_targets:
            source = "snapshot"
        elif git_diff_seen and synth_targets:
            source = f"git:{git_ref}+untracked"
        if len(synth_targets) > 40:
            omitted_file_cap = True
        for fp in synth_targets[:40]:
            rel = normalize_rel_path(fp, target_root)
            if is_secret_path(fp):
                _add_chunk(rel, f"--- /dev/null\n+++ b/{rel}\n[REDACTED_SECRET_FILE]\n", fp)
                continue
            if fp.exists() and fp.stat().st_size <= 250_000:
                lines = _decode_text_bytes(fp.read_bytes()).splitlines()
                preview = "\n".join(f"+{ln}" for ln in lines)
                _add_chunk(rel, f"--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(lines)} @@\n{preview}\n", fp, truncated_lines=False)
            elif fp.exists():
                fsize = fp.stat().st_size
                _add_chunk(
                    rel,
                    f"--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,1 @@\n# ...[FILE_EXCEEDS_250KB_CAP ({fsize}B)]...\n",
                    fp,
                    truncated_lines=True,
                    raw_bytes=fsize,
                    raw_chars=fsize,
                    included_override=0,
                )

    # Prepend compact file manifest and fairly budget per-chunk chars so late files are never amputated
    manifest_lines = [f"# DIFF_FILES ({len(files)} total, source={source}):"]
    for fp in files[:60]:
        rel = normalize_rel_path(fp, target_root)
        sz = fp.stat().st_size if fp.exists() else 0
        manifest_lines.append(f"#   {rel} ({sz}B)")
    manifest_hdr = "\n".join(manifest_lines) + "\n"

    raw_diff = manifest_hdr + "\n".join(chunks)
    redacted_chunks: list[str] = []
    redaction_hits = 0
    hdr_red, h_hits = redact_text(manifest_hdr)
    redaction_hits += h_hits
    for ch in chunks:
        rch, ch_hits = redact_text(ch)
        redaction_hits += ch_hits
        redacted_chunks.append(rch)

    truncated = (
        omitted_file_cap
        or any(bool(m.get("truncated")) for m in chunk_meta)
        or (len(files) > 40 and source == "snapshot")
    )
    body_budget = max(1200, max_chars - len(hdr_red) - 64)
    total_body_len = sum(len(c) + 1 for c in redacted_chunks)
    if total_body_len <= body_budget:
        redacted = hdr_red + "\n".join(redacted_chunks)
    else:
        truncated = True
        # Water-filling fair budget: small diffs use only their actual length and
        # redistribute leftover chars to larger diffs instead of wasting budget.
        n_chunks = len(redacted_chunks)
        alloc = [0] * n_chunks
        remaining_idxs = list(range(n_chunks))
        remaining_budget = max(350 * n_chunks, body_budget - n_chunks * 32)
        while remaining_idxs:
            share = max(350, remaining_budget // len(remaining_idxs))
            small = [i for i in remaining_idxs if len(redacted_chunks[i]) <= share]
            if not small:
                for i in remaining_idxs:
                    alloc[i] = share
                break
            for i in small:
                alloc[i] = len(redacted_chunks[i])
                remaining_budget = max(0, remaining_budget - len(redacted_chunks[i]))
            remaining_idxs = [i for i in remaining_idxs if i not in set(small)]
        budgeted: list[str] = []
        for i, c in enumerate(redacted_chunks):
            cap = max(350, alloc[i])
            if len(c) > cap:
                budgeted.append(c[:cap] + "\n...[FILE_DIFF_TRUNCATED]...")
            else:
                budgeted.append(c)
        redacted = hdr_red + "\n".join(budgeted)
        if len(redacted) > max_chars:
            redacted = redacted[:max_chars] + "\n...[DIFF_TRUNCATED]..."
    file_chunks_out: list[dict[str, Any]] = []
    fc_budget = 240_000
    n_rc = len(redacted_chunks)
    if n_rc > 0:
        # Fair water-filling across file_chunks so one huge file never starves later files
        fc_alloc = [0] * n_rc
        rem_idxs = list(range(n_rc))
        rem_b = fc_budget
        while rem_idxs:
            share = max(400, rem_b // len(rem_idxs))
            small = [i for i in rem_idxs if len(redacted_chunks[i]) <= share]
            if not small:
                for i in rem_idxs:
                    fc_alloc[i] = share
                break
            for i in small:
                fc_alloc[i] = len(redacted_chunks[i])
                rem_b = max(0, rem_b - len(redacted_chunks[i]))
            rem_idxs = [i for i in rem_idxs if i not in set(small)]
        for idx, rch in enumerate(redacted_chunks):
            meta = chunk_meta[idx] if idx < len(chunk_meta) else {"path": f"chunk_{idx}", "truncated": False, "outline": ""}
            cap = fc_alloc[idx]
            rch_bytes = len(rch.encode("utf-8"))
            raw_c_meta = meta.get("raw_chars")
            raw_b_meta = meta.get("raw_bytes")
            full_chars = max(len(rch), int(raw_c_meta) if isinstance(raw_c_meta, int) and not isinstance(raw_c_meta, bool) and raw_c_meta > 0 else 0)
            full_bytes = max(rch_bytes, int(raw_b_meta) if isinstance(raw_b_meta, int) and not isinstance(raw_b_meta, bool) and raw_b_meta > 0 else 0)
            if len(rch) <= cap:
                chunk_txt = rch
                ch_trunc = bool(meta.get("truncated"))
                kept_chars = len(rch)
                kept_bytes = rch_bytes
            else:
                kept = rch[:cap]
                chunk_txt = kept + "\n...[CHUNK_BUNDLE_CAP]..."
                ch_trunc = True
                kept_chars = len(kept)
                kept_bytes = len(kept.encode("utf-8"))
            inc_ov = meta.get("included_override")
            if isinstance(inc_ov, int) and not isinstance(inc_ov, bool) and inc_ov >= 0:
                inc_chars = min(full_chars, inc_ov)
                inc_bytes = min(full_bytes, inc_ov)
            else:
                inc_chars = min(full_chars, kept_chars)
                inc_bytes = min(full_bytes, kept_bytes)
            entry_fc: dict[str, Any] = {
                "path": meta["path"],
                "chars": full_chars,
                "bytes": full_bytes,
                "included_chars": inc_chars,
                "included_bytes": inc_bytes,
                "truncated": ch_trunc,
                "outline": str(meta.get("outline") or ""),
                "diff": chunk_txt,
            }
            if meta.get("enclosing_items"):
                entry_fc["_enclosing_items"] = meta["enclosing_items"]
            file_chunks_out.append(entry_fc)

    per_file_enc = [
        (str(fc["path"]), fc.pop("_enclosing_items"))
        for fc in file_chunks_out
        if "_enclosing_items" in fc
    ]
    if per_file_enc:
        base_bytes_est = len(redacted.encode("utf-8"))
        rendered_enc, _ = _budget_enclosing_contexts(per_file_enc, base_prompt_bytes=base_bytes_est)
        for fc in file_chunks_out:
            enc_txt = rendered_enc.get(str(fc["path"]))
            if enc_txt:
                fc["enclosing_context"] = enc_txt
    if any(bool(fc.get("truncated")) for fc in file_chunks_out):
        truncated = True
    return {
        "source": source,
        "truncated": truncated,
        "total_chars": len(raw_diff),
        "redaction_hits": redaction_hits,
        "unified_diff": redacted,
        "file_chunks": file_chunks_out,
        "intrafile_symbols": intrafile_symbols,
        "skipped_unsafe_symlinks": skipped_unsafe_symlinks,
    }


def _is_reparse_or_symlink_path(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
    except OSError:
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(p):
                return True
        except OSError:
            return True
    try:
        lst = os.lstat(p)
        if getattr(lst, "st_file_attributes", 0) & 0x400:
            return True
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def _has_unsafe_symlink_ancestor(path: Path) -> bool:
    raw_p = Path(str(path))
    if not raw_p.is_absolute():
        try:
            anchored = Path(os.getcwd()) / raw_p
        except OSError:
            return True
    else:
        anchored = raw_p
    candidates: list[Path] = []
    parts = anchored.parts
    if parts:
        acc = Path(parts[0])
        candidates.append(acc)
        for part in parts[1:]:
            acc = acc / part
            candidates.append(acc)
    try:
        norm_p = Path(os.path.abspath(str(raw_p)))
        candidates.append(norm_p)
        candidates.extend(norm_p.parents)
    except OSError:
        return True
    seen: set[str] = set()
    for anc in candidates:
        key = str(anc)
        if key in seen:
            continue
        seen.add(key)
        if _is_reparse_or_symlink_path(anc):
            return True
    return False


def _dir_contains_unsafe_symlink(root_dir: Path, max_entries: int = 4000) -> bool:
    """Fail closed if any internal file or subdirectory inside root_dir is a symlink/junction/reparse point."""
    checked = 0
    try:
        for dp, dns, fns in os.walk(root_dir, followlinks=False):
            dp_p = Path(dp)
            if _is_reparse_or_symlink_path(dp_p):
                return True
            for name in list(dns) + list(fns):
                checked += 1
                if checked > max_entries:
                    # Fail closed when scan budget is exceeded so symlinks past max_entries cannot slip through
                    return True
                if _is_reparse_or_symlink_path(dp_p / name):
                    return True
            dns[:] = [d for d in dns if d not in ("__pycache__", ".pytest_cache", ".git", "node_modules")]
    except OSError:
        return True
    return False


def _norm_rel_key_rp(raw_p: str) -> str:
    """Normalize relative posix path without stripping leading dots from dot-directories like .github/."""
    s = str(raw_p or "").strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/").lower()


def _extract_added_lines_by_file(diff_obj: dict[str, Any] | None) -> dict[str, set[int]]:
    """Parse added new-file line numbers per normalized relative path from a collect_unified_diff result."""
    if not isinstance(diff_obj, dict):
        return {}
    out: dict[str, set[int]] = {}

    def _scan_diff_text(rel_hint: str, diff_text: str) -> None:
        cur_rel = _norm_rel_key_rp(rel_hint)
        cur_line = 0
        in_hunk = False
        for raw_ln in diff_text.splitlines():
            if raw_ln.startswith("+++ b/"):
                cur_rel = _norm_rel_key_rp(raw_ln[6:])
                in_hunk = False
                continue
            if raw_ln.startswith('+++ "b/') and raw_ln.endswith('"'):
                cur_rel = _norm_rel_key_rp(raw_ln[7:-1])
                in_hunk = False
                continue
            if raw_ln.startswith("+++ ") and not raw_ln.startswith("+++ /dev/null"):
                cand = raw_ln[4:].strip().split("\t", 1)[0].strip()
                if cand.startswith("b/"):
                    cand = cand[2:]
                cur_rel = _norm_rel_key_rp(cand)
                in_hunk = False
                continue
            m_h = _HUNK_LINE_HDR_RE.match(raw_ln)
            if m_h:
                cur_line = int(m_h.group(1))
                in_hunk = True
                continue
            if not in_hunk or not cur_rel:
                continue
            if raw_ln.startswith("+") and not raw_ln.startswith("+++"):
                out.setdefault(cur_rel, set()).add(cur_line)
                cur_line += 1
            elif raw_ln.startswith("-") and not raw_ln.startswith("---"):
                continue
            elif raw_ln.startswith("\\"):
                continue
            else:
                cur_line += 1

    fcs = diff_obj.get("file_chunks")
    if isinstance(fcs, list) and fcs:
        for fc in fcs:
            if isinstance(fc, dict):
                _scan_diff_text(str(fc.get("path") or ""), str(fc.get("diff") or ""))
    elif isinstance(diff_obj.get("unified_diff"), str) and diff_obj.get("unified_diff"):
        _scan_diff_text("", str(diff_obj["unified_diff"]))
    return out


def _is_not_implemented_raise(node: ast.AST) -> bool:
    if not isinstance(node, ast.Raise):
        return False
    exc = node.exc
    if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
        return True
    if isinstance(exc, ast.Attribute) and exc.attr == "NotImplementedError":
        return True
    if isinstance(exc, ast.Call):
        if isinstance(exc.func, ast.Name) and exc.func.id == "NotImplementedError":
            return True
        if isinstance(exc.func, ast.Attribute) and exc.func.attr == "NotImplementedError":
            return True
    return False


def _eval_const_int(expr: ast.AST, *, _depth: int = 0) -> int | None:
    """Safely evaluate constant integer literals and simple arithmetic (e.g. 500 + 3 -> 503) without eval()."""
    if _depth > 8:
        return None
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, int) and not isinstance(expr.value, bool):
            return expr.value
        return None
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub)):
        val = _eval_const_int(expr.operand, _depth=_depth + 1)
        if val is None:
            return None
        return val if isinstance(expr.op, ast.UAdd) else -val
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod)):
        lv = _eval_const_int(expr.left, _depth=_depth + 1)
        rv = _eval_const_int(expr.right, _depth=_depth + 1)
        if lv is None or rv is None:
            return None
        if isinstance(expr.op, ast.Add):
            return lv + rv
        if isinstance(expr.op, ast.Sub):
            return lv - rv
        if isinstance(expr.op, ast.Mult):
            return lv * rv
        if rv == 0:
            return None
        if isinstance(expr.op, ast.FloorDiv):
            return lv // rv
        return lv % rv
    return None


def _contains_nested_not_implemented_raise(stmt_list: list[ast.stmt]) -> bool:
    """Return True if stmt_list raises NotImplementedError before Return/Yield, including inside nested control blocks."""
    for st in stmt_list:
        if isinstance(st, (ast.Return, ast.Yield, ast.YieldFrom)):
            break
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if _is_not_implemented_raise(st):
            return True
        if isinstance(st, ast.If):
            if _contains_nested_not_implemented_raise(st.body) or _contains_nested_not_implemented_raise(st.orelse):
                return True
        elif isinstance(st, (ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            for attr in ("body", "orelse", "finalbody"):
                sub_b = getattr(st, attr, None)
                if isinstance(sub_b, list) and _contains_nested_not_implemented_raise(sub_b):
                    return True
            for h in (getattr(st, "handlers", None) or []):
                if _contains_nested_not_implemented_raise(getattr(h, "body", [])):
                    return True
    return False


def _extract_inline_comment(line: str) -> str:
    """Return trailing `# ...` comment from a single source line, ignoring `#` inside single/double/triple quotes."""
    in_quote: str | None = None
    idx = 0
    n = len(line)
    while idx < n:
        ch = line[idx]
        if in_quote is not None:
            if ch == "\\":
                idx += 2
                continue
            if line.startswith(in_quote, idx):
                idx += len(in_quote)
                in_quote = None
                continue
            idx += 1
            continue
        if ch in ("'", '"'):
            if line.startswith(ch * 3, idx):
                in_quote = ch * 3
                idx += 3
            else:
                in_quote = ch
                idx += 1
            continue
        if ch == "#":
            return line[idx:]
        idx += 1
    return ""


def _node_contains_503_hollow_stub(node: ast.AST) -> str | None:
    """Return matched hollow token iff AST executable node pairs HTTP 503 literal/expr with a stub/unconfigured token."""
    has_503 = False
    matched_tok: str | None = None
    for sub in ast.walk(node):
        if isinstance(sub, (ast.Constant, ast.BinOp, ast.UnaryOp)) and _eval_const_int(sub) == 503:
            has_503 = True
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            m = _HOLLOW_503_TOKEN_RE.search(sub.value)
            if m:
                matched_tok = m.group(0)
        elif isinstance(sub, ast.Attribute) and sub.attr in ("SERVICE_UNAVAILABLE", "HTTP_503_SERVICE_UNAVAILABLE"):
            has_503 = True
        elif isinstance(sub, ast.Name) and sub.id in ("SERVICE_UNAVAILABLE", "HTTP_503_SERVICE_UNAVAILABLE"):
            has_503 = True
    if has_503 and matched_tok:
        return matched_tok
    return None


def _is_non_goal_exempt(rel_lower: str, symbol: str, exemptions: set[str]) -> bool:
    if not exemptions:
        return False
    if rel_lower in exemptions:
        return True
    sym_low = str(symbol or "").strip().lower()
    if sym_low and f"{rel_lower}:{sym_low}" in exemptions:
        return True
    return False


def probe_ast_tautologies(
    target_root: Path,
    files: list[Path],
    *,
    diff_obj: dict[str, Any] | None = None,
    non_goal_exemptions: set[str] | None = None,
) -> dict[str, Any]:
    """Probe 1: Detect algebraic tautologies (x/x, a==a, assert True), stub bodies, mock-only tests, regex proxies."""
    tautologies: list[dict[str, Any]] = []
    mock_only_tests: list[dict[str, Any]] = []
    stubs: list[dict[str, Any]] = []
    hollow_runtime_stubs: list[dict[str, Any]] = []
    regex_proxies: list[dict[str, Any]] = []
    syntax_errors: list[dict[str, Any]] = []
    added_lines_map = _extract_added_lines_by_file(diff_obj)
    exemptions = {_norm_rel_key_rp(str(x)) for x in (non_goal_exemptions or set()) if str(x).strip()}
    diff_scoped = diff_obj is not None

    for fp in files:
        if fp.suffix.lower() != ".py" or not fp.exists() or is_secret_path(fp):
            continue
        rel = normalize_rel_path(fp, target_root)
        src = fp.read_text(encoding="utf-8-sig", errors="replace")
        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError as exc:
            syntax_errors.append({"file": rel, "line": exc.lineno or 0, "msg": exc.msg})
            continue

        is_test = bool(_TEST_FILE_RE.search(rel))
        is_verifier = bool(_VERIFIER_NAME_RE.search(rel))

        # AST-based verifier regex-as-compiler proxy check (avoids re.compile() false negative)
        if is_verifier:
            has_regex = False
            has_real_parser = False
            for sub in ast.walk(tree):
                if isinstance(sub, ast.Call):
                    fn = sub.func
                    if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                        if fn.value.id == "re" and fn.attr in ("search", "match", "findall", "compile", "sub", "fullmatch"):
                            has_regex = True
                        elif (fn.value.id == "ast" and fn.attr == "parse") or (
                            fn.value.id == "json" and fn.attr in ("loads", "load")
                        ) or (fn.value.id == "subprocess" and fn.attr in ("run", "Popen", "check_output")) or (
                            fn.value.id == "sqlite3" and fn.attr == "connect"
                        ):
                            has_real_parser = True
                    elif isinstance(fn, ast.Name) and fn.id == "compile":
                        has_real_parser = True
            if has_regex and not has_real_parser:
                regex_proxies.append({"file": rel, "reason": "verifier_uses_regex_without_real_parser_or_compiler"})

        typing_proto_aliases: set[str] = set()
        typing_mod_aliases: set[str] = set()
        for imp_node in ast.walk(tree):
            if isinstance(imp_node, ast.ImportFrom) and imp_node.module in ("typing", "typing_extensions"):
                for alias in imp_node.names:
                    if alias.name == "Protocol":
                        typing_proto_aliases.add(alias.asname or "Protocol")
            elif isinstance(imp_node, ast.Import):
                for alias in imp_node.names:
                    if alias.name in ("typing", "typing_extensions"):
                        typing_mod_aliases.add(alias.asname or alias.name)
        proto_method_lines: set[int] = set()
        for cls_node in ast.walk(tree):
            if isinstance(cls_node, ast.ClassDef):
                is_real_protocol = False
                for b in cls_node.bases:
                    if isinstance(b, ast.Name) and b.id in typing_proto_aliases:
                        is_real_protocol = True
                    elif isinstance(b, ast.Attribute) and b.attr == "Protocol" and isinstance(b.value, ast.Name) and b.value.id in typing_mod_aliases:
                        is_real_protocol = True
                if is_real_protocol:
                    for item in cls_node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            proto_method_lines.add(item.lineno)

        for node in ast.walk(tree):
            # Algebraic tautologies: x / x, x - x, x % x, x // x
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Sub, ast.Mod)):
                if not isinstance(node.left, ast.Constant) and ast.dump(node.left) == ast.dump(node.right):
                    tautologies.append({
                        "file": rel,
                        "line": getattr(node, "lineno", 0),
                        "pattern": f"identical_operands_{type(node.op).__name__}",
                    })
            elif isinstance(node, ast.Compare):
                # Check ALL adjacent operand pairs in single or chained comparisons (excluding NaN idiom x != x)
                operands = [node.left, *node.comparators]
                for op, lhs, rhs in zip(node.ops, operands, operands[1:]):
                    if isinstance(op, (ast.Eq, ast.LtE, ast.GtE, ast.Lt, ast.Gt, ast.Is, ast.IsNot)):
                        if not isinstance(lhs, ast.Constant) and ast.dump(lhs) == ast.dump(rhs):
                            tautologies.append({
                                "file": rel,
                                "line": getattr(node, "lineno", 0),
                                "pattern": f"self_compare_{type(op).__name__}",
                            })
                        elif isinstance(lhs, ast.Constant) and isinstance(rhs, ast.Constant) and lhs.value == rhs.value and isinstance(op, (ast.Eq, ast.LtE, ast.GtE, ast.Is)):
                            tautologies.append({
                                "file": rel,
                                "line": getattr(node, "lineno", 0),
                                "pattern": f"const_self_compare_{type(op).__name__}",
                            })
            elif isinstance(node, ast.Assert):
                t_node = node.test
                if isinstance(t_node, ast.Constant) and bool(t_node.value):
                    tautologies.append({
                        "file": rel,
                        "line": getattr(node, "lineno", 0),
                        "pattern": "assert_true_literal",
                    })
                elif isinstance(t_node, ast.UnaryOp) and isinstance(t_node.op, ast.Not) and isinstance(t_node.operand, ast.Constant) and not bool(t_node.operand.value):
                    tautologies.append({
                        "file": rel,
                        "line": getattr(node, "lineno", 0),
                        "pattern": "assert_not_false_literal",
                    })
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stmts = list(node.body)
                if stmts and isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant) and isinstance(stmts[0].value.value, str):
                    stmts = stmts[1:]
                decs = {
                    (d.id if isinstance(d, ast.Name) else (d.attr if isinstance(d, ast.Attribute) else ""))
                    for d in node.decorator_list
                }
                rel_low = _norm_rel_key_rp(rel)
                file_added = added_lines_map.get(rel_low, set())
                fn_end_ln = int(getattr(node, "end_lineno", node.lineno) or node.lineno)
                fn_in_added = (not diff_scoped) or any(node.lineno <= ln <= fn_end_ln for ln in file_added)
                is_proto_method = node.lineno in proto_method_lines

                is_abstract_proto_stub = bool(
                    is_proto_method
                    and len(stmts) == 1
                    and (
                        isinstance(stmts[0], ast.Pass)
                        or (isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant) and stmts[0].value.value is Ellipsis)
                    )
                )
                if not is_test and not is_abstract_proto_stub and not (decs & {"abstractmethod", "overload"}):
                    # 1. Single-statement stub (NotImplementedError / pass / ...)
                    found_uncond_stub = False
                    if len(stmts) == 1:
                        st = stmts[0]
                        if _is_not_implemented_raise(st):
                            found_uncond_stub = True
                        elif isinstance(st, ast.Pass) or (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis):
                            if not node.name.startswith("_"):
                                found_uncond_stub = True
                    # 2. Multi-statement / nested-control-block NotImplementedError (stopping at inner defs/return)
                    if not found_uncond_stub:
                        found_uncond_stub = _contains_nested_not_implemented_raise(stmts)
                    if found_uncond_stub and not _is_non_goal_exempt(rel_low, node.name, exemptions):
                        stubs.append({
                            "file": rel,
                            "line": node.lineno,
                            "symbol": node.name,
                            "in_added_diff": fn_in_added,
                        })

                    # 3. AST-scoped hollow runtime 503 stub (single-node OR split across statements/nested blocks in same function)
                    fn_single_flagged = False
                    fn_split_found: tuple[int, str, bool] | None = None

                    def _walk_hollow_stmts(
                        stmt_list: list[ast.stmt],
                        inside_if: bool,
                    ) -> tuple[int | None, bool, bool, tuple[int, str] | None, bool, bool]:
                        nonlocal fn_single_flagged, fn_split_found
                        blk_503_ln: int | None = None
                        blk_503_added = False
                        blk_503_cond = inside_if
                        blk_hollow_tok: tuple[int, str] | None = None
                        blk_hollow_added = False
                        blk_hollow_cond = inside_if

                        def _merge_child(
                            c_503_ln: int | None,
                            c_503_added: bool,
                            c_503_cond: bool,
                            c_htok: tuple[int, str] | None,
                            c_h_added: bool,
                            c_h_cond: bool,
                        ) -> None:
                            nonlocal blk_503_ln, blk_503_added, blk_503_cond, blk_hollow_tok, blk_hollow_added, blk_hollow_cond
                            if c_503_ln is not None:
                                if blk_503_ln is None or (c_503_added and not blk_503_added):
                                    blk_503_ln = c_503_ln
                                    blk_503_cond = c_503_cond
                                blk_503_added = blk_503_added or c_503_added
                            if c_htok is not None:
                                if blk_hollow_tok is None or (c_h_added and not blk_hollow_added):
                                    blk_hollow_tok = c_htok
                                    blk_hollow_cond = c_h_cond
                                blk_hollow_added = blk_hollow_added or c_h_added

                        for st in stmt_list:
                            st_ln = getattr(st, "lineno", node.lineno)
                            st_end = getattr(st, "end_lineno", st_ln) or st_ln
                            st_in_added = (not diff_scoped) or any(ln in file_added for ln in range(st_ln, st_end + 1))
                            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                                continue
                            if isinstance(st, ast.If):
                                _merge_child(*_walk_hollow_stmts(st.body, True))
                                _merge_child(*_walk_hollow_stmts(st.orelse, True))
                                continue
                            if isinstance(st, (ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                                for attr in ("body", "orelse", "finalbody"):
                                    sub_b = getattr(st, attr, None)
                                    if isinstance(sub_b, list):
                                        _merge_child(*_walk_hollow_stmts(sub_b, True if attr in ("orelse",) else inside_if))
                                for h in (getattr(st, "handlers", None) or []):
                                    _merge_child(*_walk_hollow_stmts(getattr(h, "body", []), True))
                                continue
                            if isinstance(st, (ast.Return, ast.Raise, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Expr)):
                                has_503 = False
                                hollow_tok = ""
                                for sub in ast.walk(st):
                                    if isinstance(sub, (ast.Constant, ast.BinOp, ast.UnaryOp)) and _eval_const_int(sub) == 503:
                                        has_503 = True
                                    elif isinstance(sub, ast.Constant) and isinstance(sub.value, str) and _HOLLOW_503_TOKEN_RE.search(sub.value):
                                        hollow_tok = sub.value[:80]
                                    elif isinstance(sub, ast.Attribute) and sub.attr in ("SERVICE_UNAVAILABLE", "HTTP_503_SERVICE_UNAVAILABLE"):
                                        has_503 = True
                                    elif isinstance(sub, ast.Name) and sub.id in ("SERVICE_UNAVAILABLE", "HTTP_503_SERVICE_UNAVAILABLE"):
                                        has_503 = True
                                if has_503 and hollow_tok:
                                    if st_in_added and not _is_non_goal_exempt(rel_low, node.name, exemptions):
                                        fn_single_flagged = True
                                        hollow_runtime_stubs.append({
                                            "file": rel,
                                            "line": st_ln,
                                            "symbol": node.name,
                                            "kind": "http_503_hollow_stub",
                                            "token": hollow_tok,
                                            "unconditional": not inside_if,
                                        })
                                elif has_503:
                                    if blk_503_ln is None or st_in_added:
                                        blk_503_ln = st_ln
                                        blk_503_cond = inside_if
                                    blk_503_added = blk_503_added or st_in_added
                                elif hollow_tok:
                                    if blk_hollow_tok is None or st_in_added:
                                        blk_hollow_tok = (st_ln, hollow_tok)
                                        blk_hollow_cond = inside_if
                                    blk_hollow_added = blk_hollow_added or st_in_added
                        if (
                            (not fn_single_flagged)
                            and fn_split_found is None
                            and blk_503_ln is not None
                            and blk_hollow_tok is not None
                            and ((not diff_scoped) or blk_503_added or blk_hollow_added)
                        ):
                            eff_ln = blk_hollow_tok[0] if (blk_hollow_added and not blk_503_added) else blk_503_ln
                            fn_split_found = (eff_ln, blk_hollow_tok[1], (not inside_if) and (not blk_503_cond) and (not blk_hollow_cond))
                        return blk_503_ln, blk_503_added, blk_503_cond, blk_hollow_tok, blk_hollow_added, blk_hollow_cond

                    _walk_hollow_stmts(stmts, False)
                    if (not fn_single_flagged) and fn_split_found is not None:
                        if not _is_non_goal_exempt(rel_low, node.name, exemptions):
                            hollow_runtime_stubs.append({
                                "file": rel,
                                "line": fn_split_found[0],
                                "symbol": node.name,
                                "kind": "http_503_hollow_stub_split",
                                "token": fn_split_found[1],
                                "unconditional": fn_split_found[2],
                            })

                if is_test and node.name.startswith("test_"):
                    fn_src = ast.get_source_segment(src, node) or ""
                    has_mock = bool(_MOCK_MARKER_RE.search(fn_src))
                    has_assert = False
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Assert):
                            has_assert = True
                            break
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                            if sub.func.attr.startswith("assert") or (isinstance(sub.func.value, ast.Name) and sub.func.value.id == "pytest" and sub.func.attr == "raises"):
                                has_assert = True
                                break
                    if has_mock and not has_assert and not _is_non_goal_exempt(rel_low, node.name, exemptions):
                        mock_only_tests.append({
                            "file": rel,
                            "line": node.lineno,
                            "test": node.name,
                            "reason": "mock_without_assertion",
                            "in_added_diff": fn_in_added,
                        })

        # 4. Tokenize COMMENT-only scan for TODO:/FIXME:/XXX:/STUB: on diff-added lines (never matches string literals!)
        if not is_test and diff_scoped:
            rel_low = _norm_rel_key_rp(rel)
            file_added = added_lines_map.get(rel_low, set())
            if file_added and not _is_non_goal_exempt(rel_low, "", exemptions):
                try:
                    for tok_info in tokenize.generate_tokens(io.StringIO(src).readline):
                        if tok_info.type == tokenize.COMMENT:
                            c_ln = tok_info.start[0]
                            if c_ln in file_added and _COMMENT_STUB_RE.search(tok_info.string):
                                hollow_runtime_stubs.append({
                                    "file": rel,
                                    "line": c_ln,
                                    "symbol": "<comment>",
                                    "kind": "added_todo_fixme_comment",
                                    "token": tok_info.string.strip()[:120],
                                    "unconditional": True,
                                })
                except (tokenize.TokenError, IndentationError):
                    # Exclude interior lines of multi-line string literals; parse trailing # comments outside quotes
                    multiline_str_inner: set[int] = set()
                    for s_node in ast.walk(tree):
                        if isinstance(s_node, ast.Constant) and isinstance(s_node.value, str):
                            s_a = getattr(s_node, "lineno", 0) or 0
                            s_b = getattr(s_node, "end_lineno", s_a) or s_a
                            if s_a >= 1 and s_b > s_a:
                                multiline_str_inner.update(range(s_a + 1, s_b + 1))
                    for ln_no, raw_ln in enumerate(src.splitlines(), 1):
                        if ln_no not in file_added or ln_no in multiline_str_inner:
                            continue
                        inline_c = _extract_inline_comment(raw_ln)
                        if inline_c and _COMMENT_STUB_RE.search(inline_c):
                            hollow_runtime_stubs.append({
                                "file": rel,
                                "line": ln_no,
                                "symbol": "<comment>",
                                "kind": "added_todo_fixme_comment",
                                "token": inline_c.strip()[:120],
                                "unconditional": True,
                            })

    blocking_stubs = [s for s in stubs if s.get("in_added_diff", True)]
    blocking_mock_only = [m for m in mock_only_tests if m.get("in_added_diff", True)]
    blocking_hollow = list(hollow_runtime_stubs)
    status = "FAIL" if (syntax_errors or tautologies or blocking_stubs or blocking_hollow or blocking_mock_only) else "PASS"
    return {
        "probe_status": status,
        "syntax_errors": syntax_errors,
        "tautologies": tautologies,
        "mock_only_tests": mock_only_tests,
        "stub_or_not_implemented": stubs,
        "hollow_runtime_stubs": hollow_runtime_stubs,
        "blocking_stubs_count": len(blocking_stubs),
        "blocking_hollow_stubs_count": len(blocking_hollow),
        "blocking_mock_only_count": len(blocking_mock_only),
        "regex_proxy_warnings": regex_proxies,
    }


def probe_process_parity(
    target_root: Path,
    files: list[Path],
    *,
    watch_proc_regex: str | None = None,
) -> dict[str, Any]:
    """Probe 2: Detect stale live daemon PIDs older than the newest modified target file (Bug Class 2)."""
    if not watch_proc_regex:
        return {"probe_status": "SKIPPED_WITH_REASON", "reason": "no_watch_proc_regex_configured", "checked": False, "stale_pids": []}

    newest_mtime = 0.0
    for fp in files:
        if fp.exists() and fp.is_file():
            newest_mtime = max(newest_mtime, fp.stat().st_mtime)

    if newest_mtime <= 0.0:
        return {"probe_status": "PASS", "checked": True, "stale_pids": [], "matched_pids": 0}

    try:
        proc_pat = re.compile(watch_proc_regex, re.IGNORECASE)
    except re.error as exc:
        return {"probe_status": "FAIL", "checked": False, "reason": f"invalid_watch_proc_regex:{exc}", "stale_pids": []}

    stale_pids: list[dict[str, Any]] = []
    matched = 0
    if os.name == "nt":
        ps_cmd = (
            "Get-CimInstance Win32_Process | "
            "Where-Object { $_.CommandLine } | "
            "Select-Object ProcessId, Name, CreationDate, CommandLine | ConvertTo-Json -Compress"
        )
        rc, out, err = _run_ro(["powershell", "-NoProfile", "-Command", ps_cmd], timeout=3.0)
        if rc != 0 or not out.strip():
            return {"probe_status": "SKIPPED_WITH_REASON", "checked": False, "reason": f"cim_query_failed:rc={rc}", "stale_pids": []}
        try:
            rows = json.loads(out)
        except json.JSONDecodeError:
            return {"probe_status": "SKIPPED_WITH_REASON", "checked": False, "reason": "cim_json_parse_failed", "stale_pids": []}
        if isinstance(rows, dict):
            rows = [rows]
        skip_pids = {os.getpid(), os.getppid()}
        for row in rows:
            if not isinstance(row, dict):
                continue
            pid = int(row.get("ProcessId") or 0)
            if pid in skip_pids:
                continue
            cmdline = str(row.get("CommandLine") or "")
            name = str(row.get("Name") or "")
            if not proc_pat.search(cmdline) and not proc_pat.search(name):
                continue
            matched += 1
            raw_dt = str(row.get("CreationDate") or "")
            start_ts: float | None = None
            m_ms = re.search(r"/Date\((\d+)(?:[+-]\d{4})?\)/", raw_dt)
            if m_ms:
                start_ts = int(m_ms.group(1)) / 1000.0
            else:
                try:
                    start_ts = datetime.fromisoformat(raw_dt.replace("Z", "+00:00")).timestamp()
                except ValueError:
                    start_ts = None
            if start_ts is not None and start_ts + 2.0 < newest_mtime:
                red_cmd, _ = redact_text(cmdline)
                stale_pids.append({
                    "pid": pid,
                    "name": name,
                    "start_utc": datetime.fromtimestamp(start_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "older_than_target_s": round(newest_mtime - start_ts, 1),
                    "cmdline_redacted": red_cmd[:220],
                })
    else:
        rc, out, _ = _run_ro(["ps", "-eo", "pid=,etimes=,comm=,args="], timeout=3.0)
        if rc != 0:
            return {"probe_status": "SKIPPED_WITH_REASON", "checked": False, "reason": f"ps_query_failed:rc={rc}", "stale_pids": []}
        now_s = datetime.now(timezone.utc).timestamp()
        skip_pids = {os.getpid(), os.getppid()}
        for ln in out.splitlines():
            parts = ln.strip().split(None, 3)
            if len(parts) < 3:
                continue
            try:
                pid = int(parts[0])
                etimes = float(parts[1])
            except ValueError:
                continue
            if pid in skip_pids:
                continue
            name = parts[2]
            cmdline = parts[3] if len(parts) > 3 else name
            if not proc_pat.search(cmdline) and not proc_pat.search(name):
                continue
            matched += 1
            start_ts = now_s - etimes
            if start_ts + 2.0 < newest_mtime:
                red_cmd, _ = redact_text(cmdline)
                stale_pids.append({
                    "pid": pid,
                    "name": name,
                    "start_utc": datetime.fromtimestamp(start_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "older_than_target_s": round(newest_mtime - start_ts, 1),
                    "cmdline_redacted": red_cmd[:220],
                })

    return {
        "probe_status": "FAIL" if stale_pids else "PASS",
        "checked": True,
        "matched_pids": matched,
        "stale_pids": stale_pids,
    }


def probe_live_distributions(telemetry_json: Path | None = None) -> dict[str, Any]:
    """Probe 3: Detect zero-jitter robotic cadence & zero-call tools from live state JSON (Bug Class 1 & 3)."""
    if telemetry_json is None:
        return {"probe_status": "SKIPPED_WITH_REASON", "reason": "no_telemetry_json_supplied", "zero_jitter_anomalies": [], "zero_call_symbols": []}
    if not telemetry_json.exists():
        return {"probe_status": "FAIL", "reason": f"telemetry_json_missing:{telemetry_json}", "zero_jitter_anomalies": [], "zero_call_symbols": []}

    try:
        data = json.loads(telemetry_json.read_text(encoding="utf-8-sig", errors="replace"))
    except Exception as exc:
        return {"probe_status": "FAIL", "reason": f"telemetry_parse_error:{type(exc).__name__}", "zero_jitter_anomalies": [], "zero_call_symbols": []}

    ts_vals: list[float] = []
    for key in ("submits", "submit_timestamps", "timestamps", "events"):
        raw = data.get(key) if isinstance(data, dict) else None
        if isinstance(raw, list):
            for item in raw[-500:]:
                if isinstance(item, (int, float)):
                    ts_vals.append(float(item))
                elif isinstance(item, dict):
                    for tk in ("ts", "timestamp", "time"):
                        if isinstance(item.get(tk), (int, float)):
                            ts_vals.append(float(item[tk]))
                            break
            if ts_vals:
                break

    ts_vals.sort()
    deltas = [round(ts_vals[i] - ts_vals[i - 1], 3) for i in range(1, len(ts_vals)) if ts_vals[i] >= ts_vals[i - 1]]
    cadence: dict[str, Any] = {"n_deltas": len(deltas)}
    anomalies: list[dict[str, Any]] = []
    if len(deltas) >= 5:
        med = statistics.median(deltas)
        sd = statistics.stdev(deltas)
        p95_idx = min(len(deltas) - 1, max(0, int(math.ceil(0.95 * len(deltas))) - 1))
        sorted_d = sorted(deltas)
        cadence.update({
            "min_s": sorted_d[0],
            "p50_s": round(med, 3),
            "p95_s": sorted_d[p95_idx],
            "max_s": sorted_d[-1],
            "stddev_s": round(sd, 4),
            "unique_100ms_buckets": len({round(d, 1) for d in deltas}),
        })
        if (med > 0.0 and sd < 0.05 * med) or (med == 0.0 and sd == 0.0):
            anomalies.append({
                "file": telemetry_json.name,
                "reason": "zero_delta_robotic_burst" if med == 0.0 else "zero_jitter_robotic_cadence",
                "p50_s": round(med, 3),
                "stddev_s": round(sd, 4),
            })

    zero_calls: list[str] = []
    if isinstance(data, dict):
        tool_stats = data.get("tool_calls") or data.get("tools") or data.get("metrics")
        if isinstance(tool_stats, dict):
            for sym, val in tool_stats.items():
                raw_cnt = val.get("calls") if isinstance(val, dict) else val
                cnt = raw_cnt if (isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool)) else None
                if cnt == 0:
                    zero_calls.append(str(sym))

    return {
        "probe_status": "FAIL" if anomalies else "PASS",
        "cadence_stats": cadence,
        "zero_jitter_anomalies": anomalies,
        "zero_call_symbols": sorted(zero_calls)[:50],
    }


_POSIX_ONLY_STDLIB_RE = re.compile(
    r"ModuleNotFoundError:\s*No module named '(fcntl|pwd|grp|termios|resource|posix|syslog|pty|tty)'"
)


def _win_to_wsl_path(raw: str) -> str | None:
    """Convert a Windows drive path (C:\\foo\\bar) to WSL /mnt/c/foo/bar."""
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", raw)
    if not m:
        return None
    drive = m.group(1).lower()
    rest = m.group(2).replace("\\", "/")
    return f"/mnt/{drive}/{rest}"


def _detect_wsl_distro() -> str | None:
    """Delegate WSL2 distro selection to hardened lib/posix_sandbox.select_wsl_distro()."""
    from .posix_sandbox import MirrorError, select_wsl_distro

    try:
        return select_wsl_distro()
    except MirrorError:
        return None


def _run_wsl_cold_start_fallback(
    target_root: Path,
    py_files: list[Path],
    validated_import_paths: list[str],
    script: str,
    win_results: list[dict[str, Any]],
    *,
    truncated: bool = False,
    skipped_count: int = 0,
    enforce_abi: bool = True,
) -> dict[str, Any] | None:
    """If every Windows import failure is a POSIX-only stdlib module, verify via hermetic v12 WSL2 sandbox."""
    if os.name != "nt":
        return None
    from .posix_sandbox import is_all_posix_stdlib_failures, run_wsl_sandboxed_imports

    all_posix, posix_mods = is_all_posix_stdlib_failures(win_results)
    if not all_posix:
        return None
    failed_items = [r for r in win_results if r.get("rc") != 0]
    _ = script  # Retained in signature for caller backwards compatibility; v12 uses trusted 2-process runner.
    return run_wsl_sandboxed_imports(
        target_root,
        py_files=py_files,
        validated_import_paths=validated_import_paths,
        enforce_abi=enforce_abi,
        truncated=truncated,
        skipped_count=skipped_count,
        posix_fallback_modules=posix_mods,
        windows_failures_replaced=len(failed_items),
    )


def probe_fresh_session_imports(
    target_root: Path,
    files: list[Path],
    *,
    max_files: int = DEFAULT_MAX_COLD_START_FILES,
    import_paths: list[Path] | None = None,
) -> dict[str, Any]:
    """Probe 4: Isolated cold-start subprocess (`python -I`) with read-only `--import-path` package overlay for partial prod mirrors."""
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1 or max_files > MAX_COLD_START_FILES_CAP:
        return {
            "probe_status": "FAIL",
            "checked_count": 0,
            "failure_count": 1,
            "truncated": False,
            "skipped_count": 0,
            "results": [{"file": "<max_files>", "rc": 1, "exception": f"invalid_max_files:{max_files!r}"}],
        }
    all_py = [
        fp for fp in files
        if fp.suffix.lower() == ".py" and fp.exists() and not is_secret_path(fp) and not _TEST_FILE_RE.search(normalize_rel_path(fp, target_root))
    ]
    py_files = all_py[:max_files]
    skipped_imp = max(0, len(all_py) - len(py_files))
    if not py_files:
        return {"probe_status": "SKIPPED_WITH_REASON", "reason": "no_runtime_py_files", "results": [], "truncated": False, "skipped_count": 0}

    validated_import_paths: list[str] = []
    if import_paths:
        if len(import_paths) > MAX_MIRROR_IMPORT_PATHS:
            return {
                "probe_status": "FAIL",
                "checked_count": 0,
                "failure_count": 1,
                "truncated": False,
                "skipped_count": 0,
                "results": [{"file": "<import_path>", "rc": 1, "exception": f"import_paths_exceed_max:{len(import_paths)}>{MAX_MIRROR_IMPORT_PATHS}"}],
            }
        for raw_ip in import_paths:
            ip = Path(raw_ip)
            if _has_unsafe_symlink_ancestor(ip):
                return {
                    "probe_status": "FAIL",
                    "checked_count": 0,
                    "failure_count": 1,
                    "truncated": False,
                    "skipped_count": 0,
                    "results": [{"file": "<import_path>", "rc": 1, "exception": f"unsafe_symlink_import_path:{ip}"}],
                }
            try:
                res_ip = ip.resolve(strict=True)
            except OSError:
                return {
                    "probe_status": "FAIL",
                    "checked_count": 0,
                    "failure_count": 1,
                    "truncated": False,
                    "skipped_count": 0,
                    "results": [{"file": "<import_path>", "rc": 1, "exception": f"import_path_missing:{ip}"}],
                }
            if not res_ip.is_dir():
                return {
                    "probe_status": "FAIL",
                    "checked_count": 0,
                    "failure_count": 1,
                    "truncated": False,
                    "skipped_count": 0,
                    "results": [{"file": "<import_path>", "rc": 1, "exception": f"import_path_not_dir:{res_ip}"}],
                }
            if _dir_contains_unsafe_symlink(res_ip):
                return {
                    "probe_status": "FAIL",
                    "checked_count": 0,
                    "failure_count": 1,
                    "truncated": False,
                    "skipped_count": 0,
                    "results": [{"file": "<import_path>", "rc": 1, "exception": f"unsafe_internal_symlink_in_import_path:{res_ip}"}],
                }
            validated_import_paths.append(str(res_ip))

    results: list[dict[str, Any]] = []
    failures = 0
    with tempfile.TemporaryDirectory(prefix="rsi_cold_") as tmp_dir:
        scrubbed_env = {
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
            "PATH": os.environ.get("PATH", ""),
            "TEMP": tmp_dir,
            "TMP": tmp_dir,
            "HOME": tmp_dir,
            "USERPROFILE": tmp_dir,
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        # Batch check in a single isolated interpreter with package __path__ overlay for partial mirrors
        script = (
            "import ast, importlib, importlib.util, json, os, pathlib, sys, types\n"
            "root = pathlib.Path(sys.argv[1]).resolve()\n"
            "imp_paths = [pathlib.Path(x).resolve() for x in json.loads(sys.argv[2])]\n"
            "paths = sys.argv[3:]\n"
            "sys.path.insert(0, str(root))\n"
            "for ip in imp_paths:\n"
            "    if str(ip) not in sys.path:\n"
            "        sys.path.append(str(ip))\n"
            "def _has_relative_import(fp):\n"
            "    try:\n"
            "        tree = ast.parse(fp.read_text(encoding='utf-8-sig', errors='replace'))\n"
            "        return any(isinstance(n, ast.ImportFrom) and (n.level or 0) > 0 for n in ast.walk(tree))\n"
            "    except Exception:\n"
            "        return False\n"
            "def _load_real_or_ns_pkg(sub_name, candidate_dirs):\n"
            "    if sub_name in sys.modules:\n"
            "        mod = sys.modules[sub_name]\n"
            "        if not hasattr(mod, '__path__'):\n"
            "            raise ImportError(f'non_package_sys_module_collision:{sub_name}')\n"
            "        ex = list(getattr(mod, '__path__', []))\n"
            "        for d in candidate_dirs:\n"
            "            if str(d) not in ex:\n"
            "                ex.append(str(d))\n"
            "        mod.__path__ = ex\n"
            "        return\n"
            "    init_file = next((pathlib.Path(d) / '__init__.py' for d in candidate_dirs if (pathlib.Path(d) / '__init__.py').is_file()), None)\n"
            "    if init_file is not None:\n"
            "        spec = importlib.util.spec_from_file_location(sub_name, str(init_file), submodule_search_locations=[str(d) for d in candidate_dirs])\n"
            "        mod = importlib.util.module_from_spec(spec)\n"
            "        mod.__path__ = [str(d) for d in candidate_dirs]\n"
            "        sys.modules[sub_name] = mod\n"
            "        try:\n"
            "            spec.loader.exec_module(mod)\n"
            "        except Exception:\n"
            "            sys.modules.pop(sub_name, None)\n"
            "            raise\n"
            "    else:\n"
            "        mod = types.ModuleType(sub_name)\n"
            "        mod.__package__ = sub_name\n"
            "        mod.__path__ = [str(d) for d in candidate_dirs]\n"
            "        sys.modules[sub_name] = mod\n"
            "def _ensure_overlay_pkg(pkg_name, leaf_dirs, pkg_rel_parts):\n"
            "    parts = pkg_name.split('.')\n"
            "    for i in range(len(parts)):\n"
            "        sub = '.'.join(parts[:i+1])\n"
            "        if i == len(parts) - 1:\n"
            "            cands = list(leaf_dirs)\n"
            "        else:\n"
            "            sub_rel = pathlib.Path(*pkg_rel_parts[:i+1])\n"
            "            cands = []\n"
            "            if (root / sub_rel).is_dir():\n"
            "                cands.append(str(root / sub_rel))\n"
            "            for ip in imp_paths:\n"
            "                if (ip / sub_rel).is_dir():\n"
            "                    cands.append(str(ip / sub_rel))\n"
            "        _load_real_or_ns_pkg(sub, cands)\n"
            "def _dedup_overlay_dirs(base_dir, extras):\n"
            "    out_d = []\n"
            "    seen_d = set()\n"
            "    for cand in [base_dir] + list(extras):\n"
            "        try:\n"
            "            rc = str(pathlib.Path(cand).resolve())\n"
            "        except OSError:\n"
            "            rc = str(cand)\n"
            "        rk = os.path.normcase(rc)\n"
            "        if rk not in seen_d:\n"
            "            seen_d.add(rk)\n"
            "            out_d.append(rc)\n"
            "    return out_d\n"
            "def _find_overlay_package(fp, rel):\n"
            "    fp_parent_k = os.path.normcase(str(fp.parent.resolve()))\n"
            "    if len(rel.parts) > 1:\n"
            "        pkg_rel = pathlib.Path(*rel.parts[:-1])\n"
            "        pkg_name = '.'.join(rel.parts[:-1])\n"
            "        extra_dirs = []\n"
            "        for ip in imp_paths:\n"
            "            cand_d = ip / pkg_rel\n"
            "            try:\n"
            "                if cand_d.is_dir() and os.path.normcase(str(cand_d.resolve())) != fp_parent_k:\n"
            "                    extra_dirs.append(str(cand_d))\n"
            "            except OSError:\n"
            "                continue\n"
            "        if (fp.parent / '__init__.py').exists() or extra_dirs:\n"
            "            return pkg_name, _dedup_overlay_dirs(fp.parent, extra_dirs), rel.parts[:-1]\n"
            "    if imp_paths and _has_relative_import(fp):\n"
            "        for ip in imp_paths:\n"
            "            try:\n"
            "                if (ip / '__init__.py').exists() and (ip / fp.name).exists():\n"
            "                    if str(ip.parent) not in sys.path:\n"
            "                        sys.path.append(str(ip.parent))\n"
            "                    return ip.name, _dedup_overlay_dirs(fp.parent, [ip]), (ip.name,)\n"
            "                subs = sorted(ip.iterdir()) if ip.is_dir() else []\n"
            "            except OSError:\n"
            "                continue\n"
            "            for sub in subs:\n"
            "                try:\n"
            "                    if sub.is_dir() and (sub / '__init__.py').exists() and (sub / fp.name).exists():\n"
            "                        return sub.name, _dedup_overlay_dirs(fp.parent, [sub]), (sub.name,)\n"
            "                except OSError:\n"
            "                    continue\n"
            "    return None, [], ()\n"
            "out = []\n"
            "for idx, p in enumerate(paths):\n"
            "    try:\n"
            "        fp = pathlib.Path(p).resolve()\n"
            "        rel = fp.relative_to(root)\n"
            "        pkg_name, overlay_dirs, pkg_parts = _find_overlay_package(fp, rel)\n"
            "        resolved_via = 'target_root'\n"
            "        if pkg_name and overlay_dirs:\n"
            "            _ensure_overlay_pkg(pkg_name, overlay_dirs, pkg_parts)\n"
            "            if fp.stem != '__init__':\n"
            "                mod_name = f'{pkg_name}.{fp.stem}'\n"
            "                spec = importlib.util.spec_from_file_location(mod_name, str(fp))\n"
            "                mod = importlib.util.module_from_spec(spec)\n"
            "                mod.__package__ = pkg_name\n"
            "                sys.modules[mod_name] = mod\n"
            "                try:\n"
            "                    spec.loader.exec_module(mod)\n"
            "                except Exception:\n"
            "                    sys.modules.pop(mod_name, None)\n"
            "                    raise\n"
            "            resolved_via = 'import_path_overlay' if len(overlay_dirs) > 1 else 'target_root_pkg'\n"
            "        else:\n"
            "            spec = importlib.util.spec_from_file_location(f'_rsi_cold_{idx}', str(fp))\n"
            "            mod = importlib.util.module_from_spec(spec)\n"
            "            sys.modules[spec.name] = mod\n"
            "            try:\n"
            "                spec.loader.exec_module(mod)\n"
            "            except Exception:\n"
            "                sys.modules.pop(spec.name, None)\n"
            "                raise\n"
            "        out.append({'path': p, 'rc': 0, 'exc': None, 'resolved_via': resolved_via})\n"
            "    except Exception as e:\n"
            "        out.append({'path': p, 'rc': 1, 'exc': f'{type(e).__name__}: {str(e)[:200]}', 'resolved_via': 'failed'})\n"
            "print(json.dumps(out))\n"
        )
        rc, out, err = _run_ro(
            [sys.executable, "-I", "-c", script, str(target_root), json.dumps(validated_import_paths), *[str(p) for p in py_files]],
            cwd=target_root,
            timeout=8.0 if validated_import_paths else 4.0,
            env=scrubbed_env,
        )
        if rc == 0 and out.strip():
            try:
                parsed = json.loads(out.strip().splitlines()[-1])
                for item in parsed:
                    rel = normalize_rel_path(Path(item["path"]), target_root)
                    ok = item.get("rc") == 0
                    if not ok:
                        failures += 1
                    results.append({
                        "file": rel,
                        "rc": item.get("rc", 1),
                        "exception": item.get("exc"),
                        "resolved_via": item.get("resolved_via") or "target_root",
                    })
            except Exception as exc:
                failures += 1
                results.append({"file": "<batch>", "rc": 1, "exception": f"ParseError:{exc}"})
        else:
            failures += 1
            red_err, _ = redact_text(err[-400:])
            results.append({"file": "<batch>", "rc": rc, "exception": red_err or "cold_start_subprocess_failed"})

    if failures and os.name == "nt":
        wsl_res = _run_wsl_cold_start_fallback(
            target_root,
            py_files,
            validated_import_paths,
            script,
            results,
            truncated=bool(skipped_imp > 0),
            skipped_count=skipped_imp,
            enforce_abi=True,
        )
        if wsl_res is not None:
            wsl_res["truncated"] = bool(skipped_imp > 0)
            wsl_res["skipped_count"] = skipped_imp
            return wsl_res

    return {
        "probe_status": "FAIL" if failures else "PASS",
        "checked_count": len(py_files),
        "failure_count": failures,
        "import_paths_count": len(validated_import_paths),
        "truncated": bool(skipped_imp > 0),
        "skipped_count": skipped_imp,
        "results": results,
    }


def run_dev_quality_gate_probe(
    target_root: Path,
    files: list[Path],
    *,
    quality_gate_json: Path | None = None,
    diff_base: str | None = None,
    test_dir: Path | None = None,
    probe_scripts: list[Path] | None = None,
) -> dict[str, Any]:
    """Run or load dev_quality_gate.py --json."""
    if quality_gate_json is not None:
        if not quality_gate_json.exists():
            return {"status": "MISSING", "reason": f"file_not_found:{quality_gate_json}", "sha256": None, "summary": {}}
        raw = quality_gate_json.read_bytes()
        try:
            data = json.loads(_decode_text_bytes(raw))
        except Exception as exc:
            return {"status": "FAIL", "reason": f"invalid_json:{type(exc).__name__}", "sha256": sha256_bytes(raw), "summary": {}}
        p0 = int(data.get("p0_count") or len([f for f in data.get("findings", []) if isinstance(f, dict) and f.get("severity") == "P0"]))
        verdict = str(data.get("status") or data.get("verdict") or ("PASS" if p0 == 0 else "P0_FAIL"))
        return {
            "status": "PASS" if verdict in ("PASS", "WARN", "NOOP") and p0 == 0 else "FAIL",
            "verdict": verdict,
            "p0_count": p0,
            "sha256": sha256_bytes(raw),
            "summary": {k: data.get(k) for k in ("status", "verdict", "exit_code", "p0_count", "warn_count", "modified_files", "elapsed_ms") if k in data},
        }

    if not DEFAULT_DEV_QUALITY_GATE.exists():
        return {"status": "MISSING", "reason": "dev_quality_gate_script_missing", "sha256": None, "summary": {}}

    cmd = [sys.executable, str(DEFAULT_DEV_QUALITY_GATE), "--repo-root", str(target_root), "--json"]
    if diff_base and (_is_reparse_or_symlink_path(Path(diff_base)) or Path(diff_base).is_dir()):
        db_path = Path(diff_base)
        if _has_unsafe_symlink_ancestor(db_path):
            return {"status": "FAIL", "rc": 1, "reason": f"unsafe_symlink_diff_base:{db_path}", "sha256": None, "summary": {}}
        try:
            db_res = db_path.resolve(strict=True)
        except OSError:
            return {"status": "FAIL", "rc": 1, "reason": f"diff_base_missing:{db_path}", "sha256": None, "summary": {}}
        if not db_res.is_dir():
            return {"status": "FAIL", "rc": 1, "reason": f"diff_base_not_dir:{db_res}", "sha256": None, "summary": {}}
        if _dir_contains_unsafe_symlink(db_res):
            return {"status": "FAIL", "rc": 1, "reason": f"unsafe_internal_symlink_in_diff_base:{db_res}", "sha256": None, "summary": {}}
        cmd.extend(["--backup-dir", str(db_res)])
    if test_dir is not None:
        td_path = Path(test_dir)
        if _has_unsafe_symlink_ancestor(td_path):
            return {"status": "FAIL", "rc": 1, "reason": f"unsafe_symlink_test_dir:{td_path}", "sha256": None, "summary": {}}
        try:
            td_res = td_path.resolve(strict=True)
        except OSError:
            return {"status": "FAIL", "rc": 1, "reason": f"test_dir_missing:{td_path}", "sha256": None, "summary": {}}
        if not td_res.is_dir():
            return {"status": "FAIL", "rc": 1, "reason": f"test_dir_not_dir:{td_res}", "sha256": None, "summary": {}}
        if _dir_contains_unsafe_symlink(td_res):
            return {"status": "FAIL", "rc": 1, "reason": f"unsafe_internal_symlink_in_test_dir:{td_res}", "sha256": None, "summary": {}}
        cmd.extend(["--test-dir", str(td_res)])
    valid_probes: list[Path] = []
    if probe_scripts:
        seen_probes: set[str] = set()
        for raw_ps in probe_scripts:
            ps_path = Path(raw_ps)
            if _has_unsafe_symlink_ancestor(ps_path):
                return {"status": "FAIL", "rc": 1, "reason": f"unsafe_symlink_probe_script:{ps_path}", "sha256": None, "summary": {}}
            try:
                ps_res = ps_path.resolve(strict=True)
            except OSError:
                return {"status": "FAIL", "rc": 1, "reason": f"probe_script_missing:{ps_path}", "sha256": None, "summary": {}}
            if not ps_res.is_file():
                return {"status": "FAIL", "rc": 1, "reason": f"probe_script_not_file:{ps_res}", "sha256": None, "summary": {}}
            pk = os.path.normcase(str(ps_res))
            if pk in seen_probes:
                continue
            seen_probes.add(pk)
            valid_probes.append(ps_res)
        if len(valid_probes) > MAX_MIRROR_PROBE_SCRIPTS:
            return {"status": "FAIL", "rc": 1, "reason": f"probe_scripts_exceed_max:{len(valid_probes)}>{MAX_MIRROR_PROBE_SCRIPTS}", "sha256": None, "summary": {}}
        for ps_res in valid_probes:
            cmd.extend(["--probe-script", str(ps_res)])
    py_rels = [normalize_rel_path(fp, target_root) for fp in files if fp.suffix.lower() == ".py"]
    if py_rels:
        cmd.extend(["--files", *py_rels[:60]])

    dqg_timeout = min(30.0, 8.0 + 3.0 * len(valid_probes)) if (test_dir is not None or valid_probes) else 5.0
    rc, out, err = _run_ro(cmd, cwd=target_root, timeout=dqg_timeout)
    raw_bytes = out.encode("utf-8")
    if not out.strip() and rc != 0:
        red_err, _ = redact_text(err[-300:])
        return {"status": "FAIL", "rc": rc, "reason": f"empty_output_rc_{rc}:{red_err}", "sha256": sha256_bytes(raw_bytes), "summary": {}}
    try:
        data = json.loads(out) if out.strip() else {}
    except json.JSONDecodeError:
        red_err, _ = redact_text(err[-300:])
        return {"status": "FAIL", "rc": rc, "reason": f"non_json_output:{red_err}", "sha256": sha256_bytes(raw_bytes), "summary": {}}

    p0 = int(data.get("p0_count") or len([f for f in data.get("findings", []) if isinstance(f, dict) and f.get("severity") == "P0"]))
    verdict = str(data.get("status") or data.get("verdict") or ("PASS" if rc == 0 else "P0_FAIL"))
    passed = (rc in (0, 2)) and p0 == 0 and verdict != "P0_FAIL"
    return {
        "status": "PASS" if passed else "FAIL",
        "rc": rc,
        "verdict": verdict,
        "p0_count": p0,
        "sha256": sha256_bytes(raw_bytes),
        "findings_preview": (data.get("findings") or [])[:15],
        "summary": {k: data.get(k) for k in ("status", "verdict", "exit_code", "p0_count", "warn_count", "modified_files", "elapsed_ms") if k in data},
    }


def parse_runtime_probe_log(probe_log: Path | None) -> dict[str, Any]:
    """Digest a pytest or live-probe transcript without leaking secrets."""
    if probe_log is None:
        return {"status": "SKIPPED_WITH_REASON", "reason": "no_probe_log_supplied", "present": False, "pytest_or_probe_rc": None, "passed": 0, "failed": 0, "skipped": 0, "transcript_sha256": None, "stderr_tail_redacted": ""}
    if not probe_log.exists():
        return {"status": "FAIL", "present": False, "error": f"probe_log_missing:{probe_log}", "pytest_or_probe_rc": 1, "passed": 0, "failed": 1, "skipped": 0, "transcript_sha256": None, "stderr_tail_redacted": ""}

    raw_bytes = probe_log.read_bytes()
    txt = _decode_text_bytes(raw_bytes)
    pass_matches = re.findall(r"\b(\d+)\s+passed\b", txt, re.IGNORECASE)
    fail_matches = re.findall(r"\b(\d+)\s+(?:failed|errors?)\b", txt, re.IGNORECASE)
    skip_matches = re.findall(r"\b(\d+)\s+skipped\b", txt, re.IGNORECASE)
    passed = int(pass_matches[-1]) if pass_matches else 0
    failed = sum(int(m) for m in fail_matches)
    skipped = int(skip_matches[-1]) if skip_matches else 0
    json_ok_false = False
    _dec = json.JSONDecoder()
    for _m in re.finditer(r"(?m)^\s*\{", txt):
        try:
            _parsed, _ = _dec.raw_decode(txt[_m.start():].lstrip())
            if isinstance(_parsed, dict) and _parsed.get("ok") is False:
                json_ok_false = True
                break
        except ValueError:
            continue
    if (
        "Traceback (most recent call last)" in txt
        or "P0_FAIL" in txt
        or re.search(r"\bno tests ran\b", txt, re.IGNORECASE)
        or re.search(r"^ERROR:\s+", txt, re.MULTILINE)
        or re.search(r"\bcollected\s+0\s+items\b", txt, re.IGNORECASE)
        or re.search(r"(?m)^\s*(?:[A-Z0-9_]+_)?RC=(?:-\d+|0*[1-9]\d*)\s*$", txt)
        or json_ok_false
    ):
        failed = max(failed, 1)
    status = "PASS" if (failed == 0 and passed > 0) else "FAIL"
    tail_red, _ = redact_text(txt[-1600:])
    return {
        "status": status,
        "present": True,
        "path": str(probe_log),
        "pytest_or_probe_rc": 0 if status == "PASS" else 1,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "transcript_sha256": sha256_bytes(raw_bytes),
        "stderr_tail_redacted": tail_red,
    }
