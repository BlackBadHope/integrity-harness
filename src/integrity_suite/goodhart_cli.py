"""Git-diff AST Goodhart gate (`integrity goodhart`) for real CI and local pre-push checks."""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from integrity_suite.demo import _ensure_subpackage_paths


def _git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )


def _git_ref_exists(repo: Path, ref: str) -> bool:
    if not ref:
        return False
    return _git(repo, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"]).returncode == 0


def _git_show_text(repo: Path, ref: str, rel_posix: str) -> str:
    res = _git(repo, ["show", f"{ref}:{rel_posix}"])
    if res.returncode != 0:
        return ""
    return res.stdout.decode("utf-8-sig", errors="replace")


def _parse_name_status_z(raw: bytes) -> list[tuple[str, str, str]]:
    """Parse `git diff --name-status -z -M` into (status_code, old_rel, new_rel)."""
    tokens = [t.decode("utf-8", errors="replace") for t in raw.split(b"\x00") if t]
    out: list[tuple[str, str, str]] = []
    i = 0
    while i < len(tokens):
        code = tokens[i]
        i += 1
        if not code:
            continue
        lead = code[0].upper()
        if lead in ("R", "C"):
            if i + 1 >= len(tokens):
                break
            old_p = tokens[i].replace("\\", "/")
            new_p = tokens[i + 1].replace("\\", "/")
            i += 2
            out.append((lead, old_p, new_p))
        else:
            if i >= len(tokens):
                break
            p = tokens[i].replace("\\", "/")
            i += 1
            out.append((lead, p, p))
    return out


def run_goodhart_git_check(
    repo_root: Path | str = ".",
    *,
    base_ref: str = "",
    head_ref: str = "HEAD",
) -> dict[str, Any]:
    """Run `check_goodhart_ast` across all changed Python files between `base_ref` and `head_ref`."""
    _ensure_subpackage_paths()
    from rsi_gate.convergence_gate import check_goodhart_ast

    repo = Path(repo_root).resolve()
    resolved_base = (base_ref or "").strip()
    if resolved_base.startswith("-") or (head_ref or "").strip().startswith("-"):
        return {
            "ok": False,
            "repo": str(repo),
            "base_ref": resolved_base,
            "head_ref": head_ref,
            "checked_files": 0,
            "violations": ["goodhart_invalid_ref_option_injection"],
        }
    if not resolved_base:
        if _git_ref_exists(repo, "HEAD~1"):
            resolved_base = "HEAD~1"
        else:
            return {
                "ok": True,
                "repo": str(repo),
                "base_ref": None,
                "head_ref": head_ref,
                "checked_files": 0,
                "violations": [],
                "note": "initial_commit_or_shallow_clone_no_parent",
            }
    elif not _git_ref_exists(repo, resolved_base):
        return {
            "ok": False,
            "repo": str(repo),
            "base_ref": resolved_base,
            "head_ref": head_ref,
            "checked_files": 0,
            "violations": [f"goodhart_invalid_base_ref:{resolved_base}"],
        }

    diff_res = _git(repo, ["diff", "--name-status", "-z", "-M", f"{resolved_base}..{head_ref}"])
    if diff_res.returncode != 0:
        err = diff_res.stderr.decode("utf-8", errors="replace").strip()
        return {
            "ok": False,
            "repo": str(repo),
            "base_ref": resolved_base,
            "head_ref": head_ref,
            "checked_files": 0,
            "violations": [f"goodhart_git_diff_failed:{err}"],
        }

    changes = _parse_name_status_z(diff_res.stdout)
    checked_files = 0
    violations: list[str] = []

    for status, old_rel, new_rel in changes:
        target_rel = new_rel if status != "D" else old_rel
        if not target_rel.endswith(".py"):
            continue
        checked_files += 1
        before_src = "" if status == "A" else _git_show_text(repo, resolved_base, old_rel)
        after_src = "" if status == "D" else _git_show_text(repo, head_ref, new_rel)
        file_violations = check_goodhart_ast(before_src, after_src, file_path=target_rel)
        violations.extend(file_violations)

    return {
        "ok": len(violations) == 0,
        "repo": str(repo),
        "base_ref": resolved_base,
        "head_ref": head_ref,
        "checked_files": checked_files,
        "violations": violations,
    }
