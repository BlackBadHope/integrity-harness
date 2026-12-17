#!/usr/bin/env python3
"""Fail-closed OPSEC scanner for clean-room public exports. Exits non-zero on any finding."""
from __future__ import annotations

from pathlib import Path
import re
import sys

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Windows user path", re.compile(r"[A-Za-z]:[/\\]Users[/\\]", re.IGNORECASE)),
    ("Windows non-system drive path", re.compile(r"\b[D-Z]:[/\\][A-Za-z0-9_.-]+[/\\]", re.IGNORECASE)),
    ("RFC 1918 10.x", re.compile(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")),
    ("RFC 1918 192.168.x", re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
    ("RFC 1918 172.16-31.x", re.compile(r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b")),
    ("CGNAT 100.64-127.x", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("Internal port :189xx", re.compile(r":189\d{2}\b")),
    ("Local mDNS/LAN domain", re.compile(r"\b[a-z0-9-]+\.(?:local|lan|internal)\b", re.IGNORECASE)),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("OpenAI/Anthropic key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9\-_]{20,}\b")),
]

SKIP_DIRS = {".venv", "__pycache__", ".pytest_cache"}


def scan_tree(root: Path, allow_root_git: bool = False) -> list[str]:
    findings: list[str] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if ".git" in rel_parts:
            if allow_root_git and rel_parts[0] == ".git":
                continue
            if path.name == ".git":
                findings.append(f"[GIT_DIR] Forbidden .git directory present: {path}")
            continue
        if not path.is_file():
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for label, rx in FORBIDDEN_PATTERNS:
            for idx, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    findings.append(f"[{label}] {path.relative_to(root)}:{idx}: {line.strip()[:120]}")
    return findings


def main() -> int:
    allow_root_git = "--allow-root-git" in sys.argv
    pos = [a for a in sys.argv[1:] if not a.startswith("--")]
    target = Path(pos[0]) if pos else Path(".")
    findings = scan_tree(target.resolve(), allow_root_git=allow_root_git)
    if findings:
        print(f"OPSEC FAIL: {len(findings)} finding(s) detected:")
        for f in findings:
            print("  -", f)
        return 1
    print(f"OPSEC PASS: 0 findings across {target.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
