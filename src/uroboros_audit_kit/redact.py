"""Linear-time secret redactor and bounded fail-tail cutter (redacts BEFORE cutting)."""

from __future__ import annotations

import re
from collections.abc import Iterable

TAIL_CHARS = 600
OUT_LINES = 40
OUT_BYTES = 4000

_KEY = (
    r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|auth(?:orization)?|"
    r"cookie|session[_-]?id|private[_-]?key|preshared[_-]?key|(?:wpa_)?psk|community)"
)
_QV = r"(?:\"[^\"\n]*\"|'[^'\n]*')"


class _LineRule:
    """Linear-time keyword + form redactor with no open backtracking gap."""

    def __init__(self, keyword: str, form: str) -> None:
        self.kw = re.compile(keyword, re.I)
        self.form = re.compile(form, re.I)

    def sub(self, repl: str, text: str) -> str:
        if not self.kw.search(text):
            return text
        out: list[str] = []
        for ln in text.split("\n"):
            m = self.kw.search(ln)
            out.append(ln if m is None else ln[: m.end()] + self.form.sub(repl, ln[m.end() :]))
        return "\n".join(out)


_RULES: list[tuple[re.Pattern[str] | _LineRule, str]] = [
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
        "[REDACTED KEY]",
    ),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(rf"(?i)({_KEY}[\"']?\s*[=:]\s*)(?!\[REDACTED)(?:{_QV}|[\"']?[^\s\"',;&]+)"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk-ant-|sk-|ghp_|gho_|github_pat_|glpat-|xox[abpr]-)[A-Za-z0-9_-]{10,}"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"), "[REDACTED]"),
    (re.compile(r"(?i)\b(auth\s+(?:sha(?:-?[0-9]+)?|md5)\s+)(?!\[REDACTED)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(priv\s+(?:aes(?:-?[0-9]+)?(?:\s+[0-9]{3})?|3?des)\s+)(?!\[REDACTED)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(message-digest-key\s+[0-9]+\s+md5\s+(?:[0-9]\s+)?)(?!\[REDACTED)\S+"), r"\1[REDACTED]"),
    (_LineRule(r"\bsshpass\b", r"(\s-p\s*)(?!\[REDACTED)\S+"), r"\1[REDACTED]"),
    (_LineRule(r"\bcurl\b", r"(\s(?:-u|--user)[\s=]*['\"]?[^:\s'\"]*:)(?!\[REDACTED)[^\s'\"]+"), r"\1[REDACTED]"),
    (
        re.compile(rf"(?i)\b(identified\s+(?:with\s+\S+\s+)?by\s+(?:password\s+)?)(?!\[REDACTED)(?:{_QV}|\S+)"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b((?:pass(?:word|wd|phrase)?|secret|community|psk|pre-shared-key|key-string|authentication-key)"
            rf"\s+(?:level\s+[0-9]{{1,2}}\s+)?(?:[0-9]{{1,2}}\s+)?)(?!\[REDACTED)(?:{_QV}|[^\s\"',;]+)"
        ),
        r"\1[REDACTED]",
    ),
    (_LineRule(r"\b(?:radius|tacacs\+?)", r"(\bkey\s+(?:[0-9]{1,2}\s+)?)(?!\[REDACTED)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,15}://[^/\s:@]+:)[^@\s/]+@"), r"\1[REDACTED]@"),
    (_LineRule(r"\b(?:mysql|mysqldump|mariadb)", r"(\s-p)(?!\[REDACTED)(\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?m)^(\s*\S+\s+\*\s+)(?!\[REDACTED)\S+(\s+(?:\*|[0-9.]+)\s*)$"), r"\1[REDACTED]\2"),
]

_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
_B64 = re.compile(r"[A-Za-z0-9+/=]+\r?")
_SNMP_CLI = re.compile(r"(\s-[AX]\s*)(?!\[REDACTED)\S+")


def _pem_body(text: str) -> str:
    """Redact orphaned base64 lines immediately above a PEM END marker in one linear pass."""
    if "PRIVATE KEY-----" not in text:
        return text
    lines = text.split("\n")
    drop = [False] * len(lines)
    for i, ln in enumerate(lines):
        if not _END.search(ln):
            continue
        j = i - 1
        while j >= 0 and not drop[j] and _B64.fullmatch(lines[j]):
            drop[j] = True
            j -= 1
    out: list[str] = []
    prev = False
    for ln, d in zip(lines, drop, strict=True):
        if d and not prev:
            out.append("[REDACTED KEY BODY]\r" if ln.endswith("\r") else "[REDACTED KEY BODY]")
        elif not d:
            out.append(ln)
        prev = d
    return "\n".join(out)


def _snmp_cli(text: str) -> str:
    if "snmp" not in text.lower():
        return text
    return "\n".join(_SNMP_CLI.sub(r"\1[REDACTED]", ln) if "snmp" in ln.lower() else ln for ln in text.split("\n"))


def redact(text: str, values: Iterable[str] = ()) -> str:
    """Redact known secrets, PEM keys, and CLI credentials in linear time."""
    for v in sorted({str(v) for v in values if v and len(str(v)) >= 6}, key=len, reverse=True):
        text = text.replace(v, "[REDACTED]")
    text = _RULES[0][0].sub(_RULES[0][1], text)
    text = _snmp_cli(_pem_body(text))
    for rx, sub in _RULES[1:]:
        text = rx.sub(sub, text)
    return text


def tail(text: str, values: Iterable[str] = (), *, max_chars: int = TAIL_CHARS) -> str:
    return redact((text or "").strip(), values)[-max_chars:]


def out_tail(
    text: str,
    values: Iterable[str] = (),
    *,
    max_lines: int = OUT_LINES,
    max_bytes: int = OUT_BYTES,
) -> tuple[str, bool]:
    """Return `(redacted_tail, was_cut)` — redaction runs BEFORE truncation."""
    red = redact((text or "").rstrip("\n"), values)
    lines = red.splitlines()
    cut = len(lines) > max_lines
    t = "\n".join(lines[-max_lines:])
    b = t.encode("utf-8")
    if len(b) > max_bytes:
        cut = True
        t = b[-max_bytes:].decode("utf-8", "ignore")
        if "\n" in t:
            t = t.split("\n", 1)[1]
    return t, cut
