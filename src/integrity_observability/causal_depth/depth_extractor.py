#!/usr/bin/env python3
"""Causal Cognitive-Depth & Context-Pollution Feature Extractor v2 (Read-Only, Zero-Leak).

Streams raw IDE-Host transcript.jsonl files directly (never trusts downstream
aggregates), extracting BOTH turn-level (for within-session fixed-effects causal
attribution) and session-level cognitive-depth metrics, pre-treatment task classes,
pre-first-step injection loads, epistemic grounding signals, and guarded owner pushback.

Invariants enforced mechanically:
  1. Zero raw user/model text, zero secrets/IPs/usernames in emitted records
     (optional HMAC keying via OBSERVATORY_HASH_SALT).
  2. Strict pre-cutoff filtering BEFORE committing any turn/event rows so
     sum(session_counts) == len(turn_rows) holds identically (zero pre-cutoff leaks).
  3. Bounded memory caps (MAX_TRANSCRIPT_BYTES=64MiB, MAX_JSONL_LINE_BYTES=4MiB)
     with explicit diagnostics counters (malformed_lines, oversized_lines, unparsed_ts_lines,
     fifo_drift_turns).
  4. Strict post-execution verification (`verified_after_edit` counted ONLY on successful
     GENERIC outcomes for edited files or strict test/lint/compile commands).
  5. Pre-treatment `prompt_task_type` (from USER_INPUT only) separated cleanly from
     descriptive `observed_tool_profile` to eliminate collider stratification bias.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import math
import os
import posixpath
import re
import stat
import statistics
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DEFAULT_BRAIN_DIR = Path(os.path.expandvars(r"%USERPROFILE%\.gemini\ide_host\brain"))
DEFAULT_REPO_ROOT = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd()))

MAX_TRANSCRIPT_BYTES = 64 * 1024 * 1024  # 64 MiB hard OOM guard
MAX_JSONL_LINE_BYTES = 4 * 1024 * 1024   # 4 MiB per-line cap

_EFFORT_SUFFIXES = ("-xhigh", "-high", "-medium", "-med", "-low")

_BOOK_DOMAIN_RE = re.compile(
    r"(?:\b(?:book|novel|sequel|manuscript|trilogy|protagonist|fanfic)\b|"
    r"(?<![term-term])(?:term[term]?|term[term]?|term[term]|term[term]?)(?![term-term])|"
    r"[/\\]books[/\\])",
    re.I,
)
_BROWSER_PROMPT_RE = re.compile(
    r"(?:\b(?:browser|playwright|webpage|website|localhost:\d+|chrome|dom|css|html|frontend|screenshot|ui\s+audit|landing\s+page)\b|"
    r"(?<![term-term])(?:term\w*|term\w*|term\w*|term\w*|term\w*|term[term]?|term[term])(?![term-term]))",
    re.I,
)
_OPS_PROMPT_RE = re.compile(
    r"(?:\b(?:ssh|scp|bgp|dhcp|nft|iptables|systemctl|firewall|vlan|dns|snmp|router|switch|server)\b|"
    r"(?<![term-term])(?:term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term)(?![term-term]))",
    re.I,
)
_CODE_EDIT_PROMPT_RE = re.compile(
    r"(?:\b(?:fix|patch|refactor|implement|rewrite|edit|update|upgrade|build|create|deploy|pytest|unittest|script|hook|module|bug|pr)\b|"
    r"(?<![term-term])(?:term\w*|term\w*|term\w*|term\w*|term\w*|term[term]\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*)(?![term-term]))",
    re.I,
)
_AUDIT_PROMPT_RE = re.compile(
    r"(?:\b(?:audit|review|analy[sz]e|investigate|diagnose|benchmark|verify|compare|explain|why|check|metric|degradation|pantheon|rsi)\b|"
    r"(?<![term-term])(?:term\w*|term\w*|term\w*|term\w*|term[term]\w*|term\w*|term\w*|term|term\w*|term\w*|term\w*)(?![term-term]))",
    re.I,
)
_NON_TECH_EXEMPT_PROMPT_RE = re.compile(
    r"(?:\b(?:medical|doctor|symptom|clinic|hospital|pharmacy|legal|lawsuit|contract|attorney|tax|accounting|invoice|recipe|cooking|agriculture|farming|construction|logistics|shipping|flight|hotel|travel|music|lyrics|poetry|school|homework|essay)\b|"
    r"(?<![term-term])(?:term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*|term\w*)(?![term-term]))",
    re.I,
)

_CODE_EXTS = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".php", ".ps1", ".sh",
    ".css", ".html", ".sql", ".json", ".yaml", ".yml", ".toml",
    ".c", ".cpp", ".go", ".rs",
})
_OPS_CMD_RE = re.compile(
    r"\b(?:ssh|scp|plink|bgp|dhcp|nft|iptables|systemctl|ping|tracert|nslookup)\b",
    re.I,
)
# Strict post-edit verification command matcher anchored at shell segment head (after quote-aware prefix strip)
_STRICT_VERIFY_SEG_HEAD_RE = re.compile(
    r"^\s*"
    r"(?:(?:python(?:3|\d+(?:\.\d+)?)?|py)\s+(?:-m\s+(?:pytest|unittest|py_compile|mypy|ruff|flake8)\b|[^\s;|&]*?(?:dev_quality_gate|rsi_gate)\.py\b)|"
    r"(?:pytest|unittest|mypy|ruff|flake8|eslint|tsc)\b|"
    r"(?:npm|pnpm|yarn)\s+(?:test|run\s+(?:test|build|lint|typecheck))\b|"
    r"node\s+--check\b|php\s+-l\b|cargo\s+(?:test|check)\b|go\s+test\b|dotnet\s+test\b)",
    re.I,
)
# Metadata / dry-run flags that do NOT execute verification tests/checks
_NON_VERIFY_FLAG_RE = re.compile(
    r"(?:^|\s)(?:--version|--help|--collect-only|--co|--show-config|--fixtures|--fixtures-per-test|--markers|--setup-plan|--setup-only|--cache-show|--list-tests|--no-run|-h|-V)(?:\s|$)",
)
_EXIT_OR_RETURN_NUM_RE = re.compile(
    r"^\s*(?:exit|return)\s+([+-]?[0-9]+)(?:\s|$)",
    re.I | re.ASCII,
)
_UNCONDITIONAL_ABORT_RE = re.compile(
    r"^\s*(?:exit|return)(?:\s|$)",
    re.I | re.ASCII,
)
_SHELL_ENV_ASSIGN_HEAD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Trivial/no-op shell segment matcher (also catches pipelines like `echo 1 | cat` and `python -c "print(1)"`!)
_TRIVIAL_SHELL_SEG_RE = re.compile(
    r"^\s*(?:echo|printf|pwd|true|false|cls|clear|cd|sl|ls|dir|get-location|write-output|write-host|sleep|start-sleep|exit|whoami|hostname|date|get-date)\b.*$"
    r"|^\s*(?:cat|head|tail|more|less|tee)\s*$"
    r"|^\s*(?:python(?:3|\d+(?:\.\d+)?)?|py)\s+-c\s+['\"]\s*(?:pass|\.\.\.|print\s*\([^)]*\))\s*['\"]\s*$",
    re.I,
)


def _strip_ansi_c_dollar_prefix(seg: str) -> str:
    """Quote-awarely remove only the leading `$` of unquoted odd-dollar ANSI-C `$'...'` literals (preserving `\"$'\"`, `$$'`, and `$null`)."""
    out: list[str] = []
    quote = ""
    ansi_c = False
    prev_unquoted_dollar = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if quote:
            out.append(ch)
            if ch == "\\" and (quote == '"' or ansi_c) and i + 1 < n:
                i += 1
                out.append(seg[i])
            elif ch == quote:
                quote = ""
                ansi_c = False
            i += 1
            continue
        if ch in ("'", '"'):
            if ch == "'" and prev_unquoted_dollar and out and out[-1] == "$":
                out.pop()
                ansi_c = True
            else:
                ansi_c = False
            quote = ch
            prev_unquoted_dollar = False
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            prev_unquoted_dollar = False
            out.append(ch)
            i += 1
            out.append(seg[i])
            i += 1
            continue
        prev_unquoted_dollar = (ch == "$" and not prev_unquoted_dollar)
        out.append(ch)
        i += 1
    return "".join(out)


_EXEC_BUILTIN_HEAD_RE = re.compile(r"^\s*exec(?=$|[\s<>])", re.I)


def _unquote_shell_word(raw_tgt: str) -> str:
    """Single-pass POSIX/Bash quote-aware unquoter (literal `'...'`, POSIX `"..."`, ANSI-C `$'...'` hex/octal/unicode escapes)."""
    out_chars: list[str] = []
    q = ""
    ac = False
    pd = False
    k = 0
    m_len = len(raw_tgt)
    _ansi_map = {
        "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f",
        "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\",
        "'": "'", '"': '"', "?": "?",
    }
    while k < m_len:
        c = raw_tgt[k]
        if q == "'":
            if c == "'":
                q = ""
                ac = False
                k += 1
                continue
            if ac and c == "\\" and k + 1 < m_len:
                nxt = raw_tgt[k + 1]
                if nxt in _ansi_map:
                    out_chars.append(_ansi_map[nxt])
                    k += 2
                    continue
                if nxt == "x":
                    hm = re.match(r"[0-9A-Fa-f]{1,2}", raw_tgt[k + 2 :])
                    if hm:
                        out_chars.append(chr(int(hm.group(0), 16)))
                        k += 2 + len(hm.group(0))
                        continue
                if nxt == "u":
                    um = re.match(r"[0-9A-Fa-f]{1,4}", raw_tgt[k + 2 :])
                    if um:
                        out_chars.append(chr(int(um.group(0), 16)))
                        k += 2 + len(um.group(0))
                        continue
                if nxt == "U":
                    Um = re.match(r"[0-9A-Fa-f]{1,8}", raw_tgt[k + 2 :])
                    if Um:
                        cp = int(Um.group(0), 16)
                        if cp <= 0x10FFFF:
                            out_chars.append(chr(cp))
                            k += 2 + len(Um.group(0))
                            continue
                if nxt in "01234567":
                    om = re.match(r"[0-7]{1,3}", raw_tgt[k + 1 :])
                    if om:
                        out_chars.append(chr(int(om.group(0), 8) & 0xFF))
                        k += 1 + len(om.group(0))
                        continue
                out_chars.append("\\")
                out_chars.append(nxt)
                k += 2
                continue
            # POSIX single quotes preserve every character (including `\`) literally
            out_chars.append(c)
            k += 1
            continue
        if q == '"':
            if c == '"':
                q = ""
                k += 1
                continue
            if c == "\\" and k + 1 < m_len:
                if raw_tgt[k + 1 : k + 3] == "\r\n":
                    k += 3
                    continue
                nxt = raw_tgt[k + 1]
                if nxt in ('"', "\\", "$", "`"):
                    out_chars.append(nxt)
                    k += 2
                    continue
                if nxt in ("\n", "\r"):
                    k += 2
                    continue
                out_chars.append("\\")
                out_chars.append(nxt)
                k += 2
                continue
            out_chars.append(c)
            k += 1
            continue
        if c == "\\" and k + 1 < m_len:
            if raw_tgt[k + 1 : k + 3] == "\r\n":
                k += 3
                continue
            if raw_tgt[k + 1] in ("\n", "\r"):
                k += 2
                continue
            pd = False
            out_chars.append(raw_tgt[k + 1])
            k += 2
            continue
        if c == "'":
            if pd and out_chars and out_chars[-1] == "$":
                out_chars.pop()
                ac = True
            else:
                ac = False
            q = "'"
            pd = False
            k += 1
            continue
        if c == '"':
            q = '"'
            pd = False
            k += 1
            continue
        pd = (c == "$" and not pd)
        out_chars.append(c)
        k += 1
    return "".join(out_chars)


def _has_output_suppression(seg: str) -> bool:
    """Quote-awarely detect output suppression to /dev/null (full posixpath.normpath), NUL (incl. \\\\.\\NUL), $null, Out-Null, or stdio close (>&-/1>&-/2>&-)."""
    if not seg:
        return False
    n = len(seg)
    quote = ""
    ansi_c = False
    prev_unquoted_dollar = False
    i = 0

    def _consume_redir_target(start: int) -> tuple[str, int]:
        """Consume a single shell redirect target word respecting quotes & escapes, stopping at unquoted delimiters."""
        p = start
        q = ""
        ac = False
        pd = False
        while p < n:
            c = seg[p]
            if q == "'":
                if ac and c == "\\" and p + 1 < n:
                    p += 2
                    continue
                if c == "'":
                    q = ""
                    ac = False
                p += 1
                continue
            if q == '"':
                if c == "\\" and p + 1 < n:
                    p += 2
                    continue
                if c == '"':
                    q = ""
                p += 1
                continue
            if c in (" ", "\t", "\r", "\n", ";", "&", "|", "(", ")", "{", "}", "<", ">"):
                break
            if c == "\\" and p + 1 < n:
                if seg[p + 1 : p + 3] == "\r\n":
                    p += 3
                    continue
                if seg[p + 1] in ("\n", "\r"):
                    p += 2
                    continue
                pd = False
                p += 2
                continue
            if c == "'":
                q = "'"
                ac = pd
                pd = False
                p += 1
                continue
            if c == '"':
                q = '"'
                pd = False
                p += 1
                continue
            pd = (c == "$" and not pd)
            p += 1
        return seg[start:p], p

    def _is_null_target(raw_tgt: str) -> bool:
        if not raw_tgt:
            return False
        # Preserve Windows device-namespace `\\.\NUL` / `\\?\NUL` before POSIX backslash unquoting
        raw_noq = _strip_ansi_c_dollar_prefix(raw_tgt).replace('"', "").replace("'", "")
        if re.fullmatch(r"\\\\[.?]\\NUL", raw_noq, re.I):
            return True
        unquoted = _unquote_shell_word(raw_tgt)
        if re.fullmatch(r"(?:\\\\[.?]\\)?NUL|\$null", unquoted, re.I):
            return True
        if unquoted.startswith("/"):
            norm_tgt = posixpath.normpath(unquoted)
            if norm_tgt.startswith("//"):
                norm_tgt = "/" + norm_tgt.lstrip("/")
            if norm_tgt.lower() == "/dev/null":
                return True
        return False

    while i < n:
        ch = seg[i]
        if quote == "'":
            if ansi_c and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                quote = ""
                ansi_c = False
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                quote = ""
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if seg[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            if seg[i + 1] in ("\n", "\r"):
                i += 2
                continue
            prev_unquoted_dollar = False
            i += 2
            continue
        if ch == "'":
            quote = "'"
            ansi_c = prev_unquoted_dollar
            prev_unquoted_dollar = False
            i += 1
            continue
        if ch == '"':
            quote = '"'
            prev_unquoted_dollar = False
            i += 1
            continue
        # Unquoted PowerShell `Out-Null` cmdlet at command/pipe position (not test paths like `tests/out-null/` or `-k out-null`)
        if (ch == "O" or ch == "o") and seg[i : i + 8].lower() == "out-null":
            after_ok = (i + 8 >= n) or (not (seg[i + 8].isalnum() or seg[i + 8] in ("_", "-", "/", "\\")))
            if after_ok:
                prev_nb = i - 1
                while prev_nb >= 0 and seg[prev_nb] in (" ", "\t"):
                    prev_nb -= 1
                if prev_nb < 0 or seg[prev_nb] in ("|", ";", "&", "(", "{"):
                    return True
        # Unquoted output redirection operator `>` (including `>>`, `>|`, `>&`, `&>`, `&>>`, `*>`, `1>`, `2>`, `{fd}>`, `>&-`)
        if ch == ">":
            prev_unquoted_dollar = False
            # Detect Bash named-FD allocation `{var}>` (allocates FD >= 10, never redirects stdout/stderr)
            is_named_fd = False
            if i > 0 and seg[i - 1] == "}":
                brace = seg.rfind("{", 0, i)
                if (
                    brace >= 0
                    and (brace == 0 or seg[brace - 1] in (" ", "\t", ";", "|", "&", "(", ")", "{", "}"))
                    and re.fullmatch(r"\{[A-Za-z_][A-Za-z0-9_]*\}", seg[brace:i])
                ):
                    is_named_fd = True
            # Determine any immediately preceding unquoted numeric/`*`/`&` FD prefix
            fd_prefix = ""
            if not is_named_fd:
                fd_start = i
                while fd_start > 0 and seg[fd_start - 1] in "0123456789*&":
                    fd_start -= 1
                fd_prefix = seg[fd_start:i]
                # Only treat `fd_prefix` as an explicit FD when preceded by boundary (whitespace/operator/start);
                # otherwise e.g. `test2>/dev/null` has `2` as part of command word and empty implicit FD (stdout).
                if fd_prefix and fd_start > 0 and seg[fd_start - 1] not in (" ", "\t", ";", "|", "&", "(", ")", "{", "}"):
                    fd_prefix = ""
            # Check stdio FD close: `>&-`, `0*1>&-`, `0*2>&-`, `&>&-` (never `{fd}>&-` or `3>&-`)
            if i + 2 < n and seg[i + 1] == "&" and seg[i + 2] == "-":
                if not is_named_fd and (not fd_prefix or re.fullmatch(r"0*[12]|&", fd_prefix)):
                    return True
                i += 3
                continue
            # Advance past `>`, `>>`, `>|`, `>&`
            op_end = i + 1
            if op_end < n and seg[op_end] in (">", "|", "&"):
                op_end += 1
            # Skip horizontal whitespace between redirect operator and target
            t_pos = op_end
            while t_pos < n and seg[t_pos] in (" ", "\t"):
                t_pos += 1
            raw_tgt, next_i = _consume_redir_target(t_pos)
            # Suppress stdout/stderr/PowerShell streams 1-6/`*`/`&` (ignore named FDs & high FDs like `10>/dev/null`)
            fd_affects_output = (not is_named_fd) and ((not fd_prefix) or bool(re.fullmatch(r"0*[1-6]|[*&]", fd_prefix)))
            if fd_affects_output and _is_null_target(raw_tgt):
                return True
            i = max(op_end, next_i)
            continue
        prev_unquoted_dollar = (ch == "$" and not prev_unquoted_dollar)
        i += 1
    return False
# Non-zero (positive OR negative) exit code or test/typecheck/collection failure output inside `run_command` wrapped as status="DONE"
# Note: `-?[1-9]\d*` catches `-1`, `-1073741819`, `1`, `2` while strictly avoiding false-positive on `"0 failed"` or `"0 errors"`!
_CMD_FAIL_OUTPUT_RE = re.compile(
    r"(?:(?:exit\s*code|exited\s+with\s+code|returncode)\s*[:=]\s*-?[1-9]\d*\b|"
    r"\b[1-9]\d*\s+(?:failed|errors?)\b|\bFAILED\s*\([^)]*\b(?:errors|failures)=[1-9]\d*|"
    r"\berror\s+TS\d+\b|\bTraceback\s+\(most\s+recent\s+call\s+last\)|\bSyntaxError:|\bAssertionError\b)",
    re.I,
)


def _split_shell_quote_aware(cmd: str) -> list[tuple[str, str]]:
    """Split a shell command into (segment, trailing_operator) tuples respecting single/double quotes and escapes."""
    s = (cmd or "").strip()
    if not s:
        return []
    out: list[tuple[str, str]] = []
    buf: list[str] = []
    quote = ""
    ansi_c = False
    prev_unquoted_dollar = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and (quote == '"' or ansi_c) and i + 1 < n:
                i += 1
                buf.append(s[i])
            elif ch == quote:
                quote = ""
                ansi_c = False
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            ansi_c = (ch == "'" and prev_unquoted_dollar)
            prev_unquoted_dollar = False
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            # POSIX line continuation: unquoted `\<newline>` is deleted BEFORE token recognition (preserves `prev_unquoted_dollar`!)
            if s[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            if s[i + 1] in ("\n", "\r"):
                i += 2
                continue
            prev_unquoted_dollar = False
            buf.append(ch)
            i += 1
            buf.append(s[i])
            i += 1
            continue
        # POSIX §2.3 Rule 10: `#` starts a comment at beginning-of-word, after `(` / `)` (incl. `$(#...)`),
        # or standalone group `{`/`}` at start of segment — NEVER inside `${#var}` or brace expansion `echo {#a,#b}`!
        if ch == "#" and (
            not buf
            or buf[-1] in (" ", "\t", "(", ")")
            or (buf[-1] in ("{", "}") and "".join(buf).strip() in ("{", "}"))
        ):
            prev_unquoted_dollar = False
            while i < n and s[i] not in ("\n", "\r"):
                i += 1
            continue
        if s[i : i + 2] == "\r\n":
            prev_unquoted_dollar = False
            out.append(("".join(buf).strip(), ";"))
            buf = []
            i += 2
            continue
        if ch in ("\n", "\r"):
            prev_unquoted_dollar = False
            out.append(("".join(buf).strip(), ";"))
            buf = []
            i += 1
            continue
        if s[i : i + 2] in (">|", ">&", "<&", "&>"):
            prev_unquoted_dollar = False
            buf.append(s[i : i + 2])
            i += 2
            continue
        if s[i : i + 2] in ("||", "&&"):
            prev_unquoted_dollar = False
            out.append(("".join(buf).strip(), s[i : i + 2]))
            buf = []
            i += 2
            continue
        if ch in ("|", ";", "&"):
            prev_unquoted_dollar = False
            out.append(("".join(buf).strip(), ch))
            buf = []
            i += 1
            continue
        prev_unquoted_dollar = (ch == "$" and not prev_unquoted_dollar)
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail or not out:
        out.append((tail, ""))
    return [(seg, op) for seg, op in out if seg]


def _strip_outer_parens(seg: str) -> str:
    s = (seg or "").strip()
    pairs_map = {"(": ")", "{": "}"}
    while len(s) >= 2 and s[0] in pairs_map and s[-1] == pairs_map[s[0]]:
        open_ch = s[0]
        close_ch = pairs_map[open_ch]
        depth = 0
        wraps_all = True
        quote = ""
        ansi_c = False
        prev_unquoted_dollar = False
        i = 0
        n = len(s)
        while i < n:
            ch = s[i]
            if quote:
                if ch == "\\" and (quote == '"' or ansi_c) and i + 1 < n:
                    i += 2
                    continue
                if ch == quote:
                    quote = ""
                    ansi_c = False
                i += 1
                continue
            if ch in ("'", '"'):
                quote = ch
                ansi_c = (ch == "'" and prev_unquoted_dollar)
                prev_unquoted_dollar = False
                i += 1
                continue
            if ch == "\\" and i + 1 < n:
                prev_unquoted_dollar = False
                i += 2
                continue
            prev_unquoted_dollar = (ch == "$" and not prev_unquoted_dollar)
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0 and i < n - 1:
                    wraps_all = False
                    break
            i += 1
        if wraps_all and depth == 0 and not quote:
            s = s[1:-1].strip()
        else:
            break
    return s


def _strip_group_edge_delims(seg: str) -> str:
    """Unwrap balanced outer ()/{} and unbalanced quote-aware leading/trailing group opener/closer tokens."""
    s = _strip_outer_parens(seg)
    while True:
        prev = s
        p_opn, p_cls = _count_unquoted_group_delims(s, ("(", ")"))
        b_opn, b_cls = _count_unquoted_group_delims(s, ("{", "}"))
        if s.startswith("(") and p_opn > p_cls:
            s = s[1:].strip()
        elif s.startswith("{") and b_opn > b_cls:
            s = s[1:].strip()
        p_opn, p_cls = _count_unquoted_group_delims(s, ("(", ")"))
        b_opn, b_cls = _count_unquoted_group_delims(s, ("{", "}"))
        if s.endswith(")") and p_cls > p_opn:
            s = s[:-1].strip()
        elif s.endswith("}") and b_cls > b_opn:
            s = s[:-1].strip()
        s = _strip_outer_parens(s)
        if s == prev:
            break
    return s


def _parse_structured_exit_code(val: Any) -> int | None:
    """Parse structured integer exit_code (int, integer-valued float, or ASCII signed-int string); reject bool."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if math.isfinite(val) and val.is_integer():
            return int(val)
        return None
    if isinstance(val, str):
        s = val.strip()
        if re.fullmatch(r"-?[0-9]+", s, re.ASCII):
            return int(s)
        return None
    return None


def _is_trivial_shell_cmd(cmd: str) -> bool:
    pairs = _split_shell_quote_aware(cmd)
    if not pairs:
        return True
    return all(bool(_TRIVIAL_SHELL_SEG_RE.match(_strip_outer_parens(seg))) for seg, _op in pairs)


def _count_unquoted_group_delims(seg: str, chars: tuple[str, str] = ("({", ")}")) -> tuple[int, int]:
    """Count unquoted shell group openers and closers in a command segment."""
    open_chars, close_chars = chars
    opens = 0
    closes = 0
    quote = ""
    ansi_c = False
    prev_unquoted_dollar = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if quote:
            if ch == "\\" and (quote == '"' or ansi_c) and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = ""
                ansi_c = False
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            ansi_c = (ch == "'" and prev_unquoted_dollar)
            prev_unquoted_dollar = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if seg[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            if seg[i + 1] in ("\n", "\r"):
                i += 2
                continue
            prev_unquoted_dollar = False
            i += 2
            continue
        prev_unquoted_dollar = (ch == "$" and not prev_unquoted_dollar)
        if ch in open_chars:
            opens += 1
        elif ch in close_chars:
            closes += 1
        i += 1
    return opens, closes


def _leading_open_parens(seg: str) -> int:
    s = seg.lstrip()
    cnt = 0
    for ch in s:
        if ch == "(":
            cnt += 1
        elif ch in ("{", " ", "\t"):
            continue
        else:
            break
    return cnt


def _consume_shell_word(s: str, start: int) -> int:
    """Return end index of one POSIX shell word starting at `start`, respecting quotes, escapes & odd-dollar $'...'."""
    n = len(s)
    i = start
    quote = ""
    ansi_c = False
    prev_unquoted_dollar = False
    while i < n:
        ch = s[i]
        if quote:
            if ch == "\\" and (quote == '"' or ansi_c) and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = ""
                ansi_c = False
            i += 1
            continue
        if ch in (" ", "\t"):
            break
        if ch in ("'", '"'):
            quote = ch
            ansi_c = (ch == "'" and prev_unquoted_dollar)
            prev_unquoted_dollar = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if s[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            if s[i + 1] in ("\n", "\r"):
                i += 2
                continue
            prev_unquoted_dollar = False
            i += 2
            continue
        prev_unquoted_dollar = (ch == "$" and not prev_unquoted_dollar)
        i += 1
    return i


def _strip_shell_cmd_prefixes(seg: str, *, strip_negation: bool = True) -> str:
    """Quote-awarely strip leading `VAR=val`, `builtin`, `command`, `time` (and optionally `!`) prefixes."""
    s = seg
    n = len(s)
    i = 0
    while i < n:
        while i < n and s[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break
        w_end = _consume_shell_word(s, i)
        if w_end >= n or s[w_end] not in (" ", "\t"):
            break
        w = s[i:w_end]
        wl = w.lower()
        if _SHELL_ENV_ASSIGN_HEAD_RE.match(w):
            i = w_end
            continue
        if strip_negation and w == "!":
            i = w_end
            continue
        if wl == "builtin":
            j = w_end
            while j < n and s[j] in (" ", "\t"):
                j += 1
            if j < n:
                nw_end = _consume_shell_word(s, j)
                if s[j:nw_end] == "--" and nw_end < n and s[nw_end] in (" ", "\t"):
                    i = nw_end
                    continue
            i = w_end
            continue
        if wl == "time":
            j = w_end
            while j < n and s[j] in (" ", "\t"):
                j += 1
            if j < n:
                nw_end = _consume_shell_word(s, j)
                if s[j:nw_end] == "-p" and nw_end < n and s[nw_end] in (" ", "\t"):
                    i = nw_end
                    continue
            i = w_end
            continue
        if wl == "command":
            # Strip `command [-p] [--]`, but NEVER `command -v` / `command -V` (path query only!)
            j = w_end
            is_query = False
            while j < n:
                k = j
                while k < n and s[k] in (" ", "\t"):
                    k += 1
                if k >= n:
                    break
                nw_end = _consume_shell_word(s, k)
                nw = s[k:nw_end]
                if nw in ("-v", "-V", "-pv", "-vp", "-pV", "-Vp"):
                    is_query = True
                    break
                if nw == "-p" and nw_end < n and s[nw_end] in (" ", "\t"):
                    j = nw_end
                    continue
                if nw == "--" and nw_end < n and s[nw_end] in (" ", "\t"):
                    j = nw_end
                    break
                break
            if is_query:
                break
            i = j
            continue
        break
    return s[i:].lstrip()


def _is_explicit_fail_seg(seg: str) -> bool:
    """Return True iff segment unconditionally exits non-zero (accounting for `!` negation parity & POSIX mod-256 exit)."""
    s_cur = _strip_shell_cmd_prefixes(_strip_group_edge_delims(seg), strip_negation=False)
    neg = False
    while s_cur.startswith("!") and len(s_cur) >= 2 and s_cur[1] in (" ", "\t"):
        neg = not neg
        s_cur = _strip_shell_cmd_prefixes(s_cur[1:], strip_negation=False)
    if not s_cur:
        return False
    if neg:
        # `! true` / `! :` unconditionally exits 1; `! false` exits 0!
        return bool(re.match(r"^(?:true|:)(?:\s|$)", s_cur, re.I))
    if re.match(r"^false(?:\s|$)", s_cur, re.I):
        return True
    m = _EXIT_OR_RETURN_NUM_RE.match(s_cur)
    if m:
        return (int(m.group(1)) % 256) != 0
    return False


def _exec_process_operand(seg: str) -> str | None:
    """Return the post-option utility operand string if `exec` replaces the shell process, else `None` (pure FD redirection)."""
    m = re.match(r"^\s*exec(?=$|[\s<>])(.*)$", seg, re.I)
    if not m:
        return None
    rest = (m.group(1) or "").strip()
    if not rest:
        return None
    # Scan shell words via unified quote-aware `_consume_shell_word` (handles compound quotes, odd-dollar `$$'`,
    # numeric FDs `3>/tmp/log`, Bash named-FD allocation `{fd}>/tmp/log`, AND attached redirects like `false>/dev/null`).
    _redir_word_re = re.compile(r"^(?:[0-9]+|[*&]|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:>>|>\||>&|<&|&>|<>|>|<)(.*)$")

    def _split_attached_redir(w: str) -> tuple[str, str]:
        """Split a shell word into (command_prefix, attached_redir) at the first unquoted `<`/`>` (preserving standalone FD prefixes)."""
        if _redir_word_re.match(w):
            return "", w
        q = ""
        ac = False
        pd = False
        k = 0
        wl = len(w)
        while k < wl:
            c = w[k]
            if q == "'":
                if ac and c == "\\" and k + 1 < wl:
                    k += 2
                    continue
                if c == "'":
                    q = ""
                    ac = False
                k += 1
                continue
            if q == '"':
                if c == "\\" and k + 1 < wl:
                    k += 2
                    continue
                if c == '"':
                    q = ""
                k += 1
                continue
            if c == "\\" and k + 1 < wl:
                pd = False
                k += 2
                continue
            if c == "'":
                q = "'"
                ac = pd
                pd = False
                k += 1
                continue
            if c == '"':
                q = '"'
                pd = False
                k += 1
                continue
            if c in (">", "<"):
                return w[:k], w[k:]
            pd = (c == "$" and not pd)
            k += 1
        return w, ""

    toks: list[str] = []
    pos = 0
    n_r = len(rest)
    while pos < n_r:
        while pos < n_r and rest[pos] in (" ", "\t"):
            pos += 1
        if pos >= n_r:
            break
        w_end = _consume_shell_word(rest, pos)
        word = rest[pos:w_end]
        pos = w_end
        cmd_part, redir_part = _split_attached_redir(word)
        if cmd_part:
            toks.append(cmd_part)
        if redir_part:
            rm = _redir_word_re.match(redir_part)
            if rm and not rm.group(1):
                # Space-separated redirect target: consume the immediately following word as well
                while pos < n_r and rest[pos] in (" ", "\t"):
                    pos += 1
                if pos < n_r:
                    pos = _consume_shell_word(rest, pos)
    # Strip POSIX/Bash exec options including combined short flags (`-c`, `-l`, `-cl`, `-ca name`, `-caname`, `-aname`, `--`)
    i = 0
    while i < len(toks):
        tok = toks[i]
        if tok == "--":
            i += 1
            break
        if len(tok) >= 2 and tok.startswith("-") and not tok.startswith("--"):
            valid_opt = True
            consumed_arg_inline = False
            needs_next_arg = False
            for idx_c, opt_ch in enumerate(tok[1:]):
                if opt_ch in ("c", "l"):
                    continue
                if opt_ch == "a":
                    if idx_c + 1 < len(tok) - 1:
                        consumed_arg_inline = True
                    else:
                        needs_next_arg = True
                    break
                valid_opt = False
                break
            if valid_opt:
                if consumed_arg_inline:
                    i += 1
                    continue
                if needs_next_arg:
                    if i + 1 < len(toks):
                        i += 2
                        continue
                    break
                i += 1
                continue
        break
    if i >= len(toks):
        return None
    return " ".join(toks[i:])


def _is_exec_process_replace(seg: str) -> bool:
    """Return True iff `exec` segment supplies a utility operand (replacing the shell process), vs pure fd redirection like `exec 2>&1`."""
    return _exec_process_operand(seg) is not None


def _is_exec_subshell_fail(seg: str) -> bool:
    """Return True iff `exec <utility>` inside a subshell `(...)` replaces the subshell with an unconditionally failing command."""
    operand = _exec_process_operand(seg)
    if not operand:
        return False
    if _is_explicit_fail_seg(operand):
        return True
    first_tok = operand.split(None, 1)[0]
    unq = _unquote_shell_word(first_tok)
    return posixpath.basename(unq).lower() == "false"


def _is_strict_verify_cmd(cmd: str) -> bool:
    pairs = _split_shell_quote_aware(cmd)
    if not pairs or all(bool(_TRIVIAL_SHELL_SEG_RE.match(_strip_outer_parens(seg))) for seg, _op in pairs):
        return False
    # Track total group depth (`()` + `{}`) for closing pipe/bg/redirect checks, enclosing group entry indices
    # for `false && (a; pytest)` / `true || { a; pytest; }` short-circuits, AND subshell depth (`()` only)
    # for `exit`/`return` reachability (`{ exit 0; }; cmd` aborts current shell, whereas `(exit 0); cmd` is a subshell).
    depths_after: list[int] = []
    paren_exec: list[int] = []
    paren_after: list[int] = []
    enclosing_entries: list[list[int]] = []
    closed_group_entries: dict[int, list[int]] = {}
    closed_group_entry: dict[int, int] = {}
    group_stack: list[int] = []
    cur_depth = 0
    cur_paren = 0
    for seg_idx, (seg, _op) in enumerate(pairs):
        opn, cls = _count_unquoted_group_delims(seg)
        for _ in range(opn):
            group_stack.append(seg_idx - 1)
        enclosing_entries.append(list(group_stack))
        popped_list: list[int] = []
        for _ in range(min(cls, len(group_stack))):
            popped_list.append(group_stack.pop())
        if popped_list:
            closed_group_entries[seg_idx] = popped_list
            closed_group_entry[seg_idx] = popped_list[-1]
        cur_depth = max(0, cur_depth + opn - cls)
        depths_after.append(cur_depth)
        p_opn, p_cls = _count_unquoted_group_delims(seg, ("(", ")"))
        paren_exec.append(cur_paren + _leading_open_parens(seg))
        cur_paren = max(0, cur_paren + p_opn - p_cls)
        paren_after.append(cur_paren)

    def _and_chain_fails(start_k: int, min_idx: int, verify_paren_depth: int, start_avail: int | None = None) -> bool:
        """Return True if the `&&`-chain ending at `start_k` (within `[min_idx, start_k]`) unconditionally fails."""
        j = start_k
        j_avail = len(closed_group_entries.get(j, ())) if start_avail is None else start_avail
        visited: set[tuple[int, int]] = set()
        while j >= min_idx:
            state = (j, j_avail)
            if state in visited:
                break
            visited.add(state)
            entries = closed_group_entries.get(j, ())
            grp_entry: int | None = None
            grp_inner_avail = 0
            if j_avail > 0 and entries:
                cand_idx = j_avail - 1
                while cand_idx >= 0 and entries[cand_idx] < min_idx - 1:
                    cand_idx -= 1
                if cand_idx >= 0 and entries[cand_idx] < j:
                    grp_entry = entries[cand_idx]
                    grp_inner_avail = cand_idx
            if grp_entry is not None:
                inner_lo = max(min_idx, grp_entry + 1)
                # Check whether any unconditionally reached segment inside `[inner_lo, j)` aborts this closed group's
                # own subshell with non-zero status (e.g. `(exit 1; echo a) && pytest` or `(exec false; echo a) && pytest`),
                # while allowing inner closed subshells (`((exit 1); echo a) && pytest`), conditional guards, and `(exec true)`.
                for m_idx in range(inner_lo, j):
                    if pairs[m_idx][1] not in (";", "&&", "||"):
                        continue
                    if min(paren_after[m_idx:j]) < paren_exec[m_idx]:
                        continue
                    m_uncond = m_idx == inner_lo or pairs[m_idx - 1][1] == ";"
                    if not m_uncond and (m_idx - 1 == inner_lo or pairs[m_idx - 2][1] == ";"):
                        if pairs[m_idx - 1][1] == "||" and _is_explicit_fail_seg(pairs[m_idx - 1][0]):
                            m_uncond = True
                        elif pairs[m_idx - 1][1] == "&&":
                            lhs_m = _strip_shell_cmd_prefixes(_strip_group_edge_delims(pairs[m_idx - 1][0]), strip_negation=False)
                            if re.match(r"^(?:true|:)(?:\s|$)", lhs_m, re.I):
                                m_uncond = True
                    if not m_uncond:
                        continue
                    m_clean = _strip_shell_cmd_prefixes(_strip_group_edge_delims(pairs[m_idx][0]))
                    if _UNCONDITIONAL_ABORT_RE.match(m_clean) and _is_explicit_fail_seg(pairs[m_idx][0]):
                        return True
                    if _EXEC_BUILTIN_HEAD_RE.match(m_clean):
                        if paren_exec[m_idx] <= verify_paren_depth:
                            if _is_exec_process_replace(m_clean):
                                return True
                        elif _is_exec_subshell_fail(m_clean):
                            return True
                if grp_inner_avail == 0 and not _strip_group_edge_delims(pairs[j][0]) and j > inner_lo and pairs[j - 1][1] == ";":
                    if _and_chain_fails(j - 1, inner_lo, verify_paren_depth):
                        return True
                else:
                    if _and_chain_fails(j, inner_lo, verify_paren_depth, grp_inner_avail):
                        return True
                if grp_entry >= min_idx and pairs[grp_entry][1] == "&&":
                    j = grp_entry
                    j_avail = len(closed_group_entries.get(j, ()))
                    continue
                break
            inner_clean = _strip_shell_cmd_prefixes(_strip_group_edge_delims(pairs[j][0]))
            if _is_explicit_fail_seg(pairs[j][0]) or _UNCONDITIONAL_ABORT_RE.match(inner_clean):
                return True
            if _EXEC_BUILTIN_HEAD_RE.match(inner_clean):
                if paren_exec[j] <= verify_paren_depth:
                    if _is_exec_process_replace(inner_clean):
                        return True
                elif _is_exec_subshell_fail(inner_clean):
                    return True
            if j > min_idx and pairs[j - 1][1] == "&&":
                j -= 1
                j_avail = len(closed_group_entries.get(j, ()))
            else:
                break
        return False

    for idx, (seg, op) in enumerate(pairs):
        s_clean = _strip_shell_cmd_prefixes(_strip_group_edge_delims(seg), strip_negation=False)
        if _STRICT_VERIFY_SEG_HEAD_RE.match(s_clean) and not _NON_VERIFY_FLAG_RE.search(s_clean) and not _has_output_suppression(s_clean):
            # Reject ANY downstream `|| <non-failing-fallback>` OR any non-empty `;` / `&` command after the verify segment
            # (since `; <cmd>` / `& <cmd>` overwrites the verify command's exit code regardless of `<cmd>`'s body, e.g. `python -c "0"`).
            for post_idx in range(idx, len(pairs) - 1):
                post_op = pairs[post_idx][1]
                nxt_clean = _strip_group_edge_delims(pairs[post_idx + 1][0])
                if post_op == "||" and not _is_explicit_fail_seg(nxt_clean):
                    return False
                if post_op in (";", "&") and nxt_clean:
                    return False
            # Reject short-circuited `&&` / `||` both immediately preceding `idx`, preceding ANY enclosing shell group,
            # AND jumping across arbitrarily nested closed compound groups (`{ false && (echo a; echo b); } && pytest`),
            # plus earlier `exit`/`return`/`exec`.
            check_starts = {idx - 1} | {e for e in enclosing_entries[idx] if e >= 0}
            for start_k in check_starts:
                if start_k >= 0 and pairs[start_k][1] == "&&" and _and_chain_fails(start_k, 0, paren_exec[idx]):
                    return False
                k = start_k
                while k >= 0 and pairs[k][1] == "||":
                    if not _is_explicit_fail_seg(pairs[k][0]):
                        return False
                    k = closed_group_entry[k] if (k in closed_group_entry and closed_group_entry[k] < k) else (k - 1)
            for prev_idx in range(idx):
                ep = paren_exec[prev_idx]
                if pairs[prev_idx][1] in (";", "&&", "||") and ep <= paren_exec[idx] and min(paren_after[prev_idx:idx]) >= ep:
                    # Skip `prev_idx` ONLY if its immediately preceding LHS is an unconditional start of a list
                    # (never part of a mixed `true || false && exit 1` or `false && true || exit 1` chain!)
                    prev_short_circuited = False
                    if (
                        prev_idx > 0
                        and (prev_idx == 1 or pairs[prev_idx - 2][1] not in ("&&", "||"))
                        and (prev_idx - 1) not in closed_group_entry
                    ):
                        lhs_op = pairs[prev_idx - 1][1]
                        if lhs_op == "&&" and _is_explicit_fail_seg(pairs[prev_idx - 1][0]):
                            prev_short_circuited = True
                        elif lhs_op == "||":
                            lhs_clean = _strip_shell_cmd_prefixes(_strip_group_edge_delims(pairs[prev_idx - 1][0]), strip_negation=False)
                            if re.match(r"^(?:true|:)(?:\s|$)", lhs_clean, re.I):
                                prev_short_circuited = True
                    if prev_short_circuited:
                        continue
                    prev_clean = _strip_shell_cmd_prefixes(_strip_group_edge_delims(pairs[prev_idx][0]))
                    if _UNCONDITIONAL_ABORT_RE.match(prev_clean):
                        return False
                    if _EXEC_BUILTIN_HEAD_RE.match(prev_clean) and (
                        _has_output_suppression(prev_clean) or _is_exec_process_replace(prev_clean)
                    ):
                        return False
            if op in ("&", "|"):
                return False
            # If this verify segment is inside one or more open shell groups, check EVERY closing segment
            # that closes an enclosing group for trailing `|` / `&` or group-level output suppression!
            active_depth = depths_after[idx]
            if active_depth > 0:
                min_seen = active_depth
                for j in range(idx + 1, len(pairs)):
                    if depths_after[j] < min_seen:
                        min_seen = depths_after[j]
                        if pairs[j][1] in ("&", "|") or _has_output_suppression(pairs[j][0]):
                            return False
                        if min_seen == 0:
                            break
            return True
    return False


def _safe_nonneg_int(val: Any) -> tuple[int, bool]:
    """Safely coerce a token/metric field to non-negative int; returns (value, malformed_flag)."""
    if val is None:
        return 0, False
    if isinstance(val, bool):
        return 0, True
    if isinstance(val, int):
        return (val, False) if val >= 0 else (0, True)
    if isinstance(val, float):
        if math.isfinite(val) and val >= 0 and val.is_integer():
            return int(val), False
        return 0, True
    if isinstance(val, str):
        s = val.strip()
        if s.isascii() and s.isdigit():
            return int(s), False
        return 0, True
    return 0, True


def _extract_call_id(obj: dict[str, Any], keys: tuple[str, ...]) -> str:
    """Extract call ID preserving falsy integer 0 (rejecting bool and empty strings)."""
    for k in keys:
        v = obj.get(k)
        if v is None or isinstance(v, bool):
            continue
        s = str(v).strip()
        if s:
            return s
    return ""
# Shell commands that read files (anchored at segment head for read_files_seen tracking)
_SHELL_READ_CMD_HEAD_RE = re.compile(
    r"^\s*(?:get-content|gc|cat|type|select-string|head|tail|more|less)\b",
    re.I,
)
_SHELL_PATH_TOKEN_RE = re.compile(
    r"""(?:"([^"]+\.[A-Za-z0-9]{1,8})"|'([^']+\.[A-Za-z0-9]{1,8})'|([A-Za-z]:[/\\][^\s;|&"'`]+\.[A-Za-z0-9]{1,8}))"""
)

_ROT_HOP_RE = re.compile(r"\b(?:rot_hop|rotation_hop|hop)\s*[=:]\s*(\d+)\b", re.I)
_DURATION_S_RE = re.compile(r"\bDuration:\s*(\d+(?:\.\d+)?)\s*s\b", re.I)
_CREATED_AT_RE = re.compile(r"Created At:\s*([0-9T:\-+.Z]+)")
_COMPLETED_AT_RE = re.compile(r"Completed At:\s*([0-9T:\-+.Z]+)")

_PANTHEON_HDR_RE = re.compile(
    r"PANTHEON ACTIVE PROFESSION\s*\(\s*([A-Z0-9_]+)[^)]*?\bprob=([0-9.]+)",
    re.I,
)
_PANTHEON_OMNI_CLUSTER_RE = re.compile(r"OMNI::(MC_[A-Z0-9_]+)::", re.I)
_OMNI_NON_TECH_CLUSTERS = frozenset({
    "MC_MEDICINE_HEALTH",
    "MC_FINANCE_BUSINESS",
    "MC_LAW_GOV_POLICY",
    "MC_EDUCATION_ARTS",
    "MC_AGRICULTURE_ENV",
    "MC_HOSPITALITY_SERVICE",
    "MC_CONSTRUCTION_TRADES",
    "MC_TRANSPORT_LOGISTICS",
})

# Transparent, versioned (pushback_v2) owner depth/quality dissatisfaction patterns.
# Strictly evaluated on USER_EXPLICIT follow-up turns AFTER stripping code blocks,
# quoted lines, <SYSTEM_MESSAGE>, and <ADDITIONAL_METADATA>, with meta-audit guard.
PUSHBACK_VERSION = "pushback_v2"
_PUSHBACK_META_GUARD_RE = re.compile(
    r"(?:_PUSHBACK_PATTERNS|match_owner_pushback|pushback_v\d|owner_pushback_next|Pasted\s*·)",
    re.I,
)
_FENCED_CODE_RE = re.compile(r"```.*?```", re.S)
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_SYS_MSG_BLOCK_RE = re.compile(r"<SYSTEM_MESSAGE>.*?</SYSTEM_MESSAGE>", re.S | re.I)
_PUSHBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shallow_depth", re.compile(r"(?:term\s+term\s+term|term|term\s+term|term\s+term|shallow|superficial)", re.I)),
    ("wrong_focus", re.compile(r"(?:term\s+term\s+term\b|term\s+term\s+term\s+term\s+term|term\s+term\s+term|term\s+term\s+term|term\s+term|wrong\s+question)", re.I)),
    ("hallucination_or_lie", re.compile(r"(?:term|term|term|term|term|term[term]|term\b|hallucinat)", re.I)),
    ("unverified_claim", re.compile(r"(?:term\s+term\s+term|term\s+term|term\s+term|term\s+term|term\s+term\s+term)", re.I)),
    ("degradation_call", re.compile(r"(?:term[term]|term|term\s+term|term\s+term|term\s+term)", re.I)),
)

# Strict epistemic self-falsification markers (NO generic discourse fillers like "however"/"wait"/"hold on"!)
# Evaluated ONLY on model `thinking` trace (never bare visible prose, preventing Goodhart gaming).
_STRICT_FALSIFY_RE = re.compile(
    r"(?:\b(?:falsif\w*|counterexample|confounder|alternative\s+(?:hypothesis|explanation)|leave[\s-]one[\s-]out|"
    r"noise\s+floor|placebo|reverse\s+causality|selection\s+bias|null\s+hypothesis|contradict\w*|refut\w*|disprov\w*|"
    r"could\s+be\s+wrong|might\s+be\s+biased|false\s+positive|collider\s+bias)\b|"
    r"(?:term\w*|term\w*|term\w+\s+term\w*|term\w+\s+term\w*|term\w*|"
    r"term\w+\s+term\w*|term\s+term|term\s+term))",
    re.I,
)

_MD_FILE_LINK_RE = re.compile(r"\[[^\]]*\]\(file:///[^)]+\)")
_L1_META_RE = re.compile(
    r"(?:\[AUTO-GO\]|\bHYPOTHESIS\s*\(UNVERIFIED\)|\bSATURATED_PASS\b|\bVALID_HALT\b|"
    r"term\s+term:|turn_ref=|registration_id=|\[PANTHEON\s+ACTIVE\s+PROFESSION\]|<details\b)",
)
_L1_WIN_PATH_RE = re.compile(
    r"(?<!file:///)(?<![A-Za-z0-9/])([A-Za-z]:\\(?:Users|Workspace|Windows|Program\s+Files)[^\s)\]`\"']+)"
)
_L1_LINE_REF_RE = re.compile(
    r"(?<!#)(?::L\d+(?:-L?\d+)?\b|\.(?:py|md|json|jsonl|js|ts|ps1|sh|yaml|yml|toml|sql|php|css|html):\d+(?:-\d+)?\b)"
)

_MCP_NON_READ_TOOLS = frozenset({
    "integrity_admission_current_turn",
    "integrity_append_event",
    "integrity_turn_memory_close",
    "integrity_turn_memory_open",
    "integrity_peer_write_request",
    "integrity_peer_write_respond",
    "web_apply_write",
})


def _keyed_digest(text: str, length: int) -> str:
    salt = os.environ.get("OBSERVATORY_HASH_SALT", "")
    raw = text.encode("utf-8", "ignore")
    if salt:
        return hmac.new(salt.encode("utf-8"), raw, hashlib.sha256).hexdigest()[:length]
    return hashlib.sha256(raw).hexdigest()[:length]


def session_hash(cid: str) -> str:
    return _keyed_digest(cid, 12)


def parse_iso_ts(raw: Any) -> float | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except Exception:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def ts_to_utc_str(ts: float | None) -> str:
    if ts is None:
        return ""
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def split_model_effort(raw_model: str) -> tuple[str, str]:
    m = str(raw_model or "").strip().lower()
    if not m:
        return "", ""
    for suf in _EFFORT_SUFFIXES:
        if m.endswith(suf):
            eff = suf[1:]
            return m[: -len(suf)], ("medium" if eff == "med" else eff)
    return m, ""


def extract_text(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        out: list[str] = []
        for item in val:
            if isinstance(item, dict):
                t = item.get("text") or item.get("content") or ""
                if t:
                    out.append(str(t))
            elif isinstance(item, str):
                out.append(item)
        return "\n".join(out)
    if isinstance(val, dict):
        return str(val.get("text") or val.get("content") or "")
    return ""


def _extract_path_arg(targs: dict[str, Any]) -> str:
    for key in ("Path", "path", "AbsolutePath", "TargetFile", "file_path", "filepath"):
        val = targs.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().strip('"').strip("'")
    nested = targs.get("Arguments")
    if isinstance(nested, dict):
        for key in ("Path", "path", "AbsolutePath", "TargetFile", "file_path", "filepath"):
            val = nested.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().strip('"').strip("'")
    return ""


def _extract_shell_read_paths(cmd: str) -> list[str]:
    if not cmd:
        return []
    found: list[str] = []
    for seg, _op in _split_shell_quote_aware(cmd):
        seg_head = _strip_shell_cmd_prefixes(_strip_group_edge_delims(seg))
        if not _SHELL_READ_CMD_HEAD_RE.match(seg_head):
            continue
        for m in _SHELL_PATH_TOKEN_RE.finditer(seg_head):
            tok = m.group(1) or m.group(2) or m.group(3) or ""
            if tok:
                found.append(tok)
    return found


def normalize_path_key(raw_path: str, *, repo_root: Path = DEFAULT_REPO_ROOT) -> str:
    """Return anonymized stable hash of a canonicalized file path without storing usernames/paths."""
    p = str(raw_path or "").strip().strip('"').strip("'").replace("\\", "/")
    if not p:
        return ""
    has_drive = len(p) >= 2 and p[1] == ":" and p[0].isalpha()
    if not has_drive and not p.startswith("/"):
        root_posix = str(repo_root).replace("\\", "/").rstrip("/")
        p = f"{root_posix}/{p}"
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        drive = p[:2].lower()
        rest = p[2:]
        if not rest.startswith("/"):
            rest = "/" + rest
        canon = drive + posixpath.normpath(rest).lower()
    else:
        canon = posixpath.normpath(p).lower()
    return _keyed_digest(canon, 16)


def parse_admission_ms(content: str) -> int | None:
    m_dur = _DURATION_S_RE.search(content)
    if m_dur:
        try:
            return int(round(float(m_dur.group(1)) * 1000))
        except Exception:
            pass
    m_c = _CREATED_AT_RE.search(content)
    m_e = _COMPLETED_AT_RE.search(content)
    if m_c and m_e:
        t0 = parse_iso_ts(m_c.group(1))
        t1 = parse_iso_ts(m_e.group(1))
        if t0 is not None and t1 is not None and t1 >= t0:
            return int(round((t1 - t0) * 1000))
    return None


def classify_prompt_task_type(first_user_text: str, role: str) -> str:
    """Strictly pre-treatment task classifier using ONLY the opening USER_INPUT text (zero tool-call leakage!)."""
    if role == "worker" or not first_user_text.strip():
        return "worker_task" if role == "worker" else "general_chat"
    head = first_user_text.split("<ADDITIONAL_METADATA>", 1)[0][:3000]
    if _BOOK_DOMAIN_RE.search(head):
        return "book_writing"
    if _BROWSER_PROMPT_RE.search(head):
        return "browser_ui"
    if _OPS_PROMPT_RE.search(head):
        return "ops_infra"
    if _CODE_EDIT_PROMPT_RE.search(head):
        return "code_edit"
    if _AUDIT_PROMPT_RE.search(head):
        return "audit_ro"
    return "general_chat"


def _is_turn_prompt_technical(turn_user_text: str, prompt_task_type: str) -> bool:
    """Determine if a turn's own user prompt is technical (avoiding FP misroute flags on genuine civil topics)."""
    head = turn_user_text.split("<ADDITIONAL_METADATA>", 1)[0][:2000]
    if head.strip():
        if _NON_TECH_EXEMPT_PROMPT_RE.search(head) or _BOOK_DOMAIN_RE.search(head):
            return False
        if _CODE_EDIT_PROMPT_RE.search(head) or _OPS_PROMPT_RE.search(head) or _BROWSER_PROMPT_RE.search(head) or _AUDIT_PROMPT_RE.search(head):
            return True
    return prompt_task_type in ("code_edit", "ops_infra", "audit_ro", "browser_ui")


def match_owner_pushback(text: str) -> str:
    """Return matched pushback pattern id or empty string after stripping code/quotes/system blocks."""
    if not text:
        return ""
    core = text.split("<ADDITIONAL_METADATA>", 1)[0]
    core = _SYS_MSG_BLOCK_RE.sub(" ", core)
    core = _FENCED_CODE_RE.sub(" ", core)
    core = _INLINE_CODE_RE.sub(" ", core)
    # Strip markdown blockquotes (> ...) so pasted model/ChatGPT/Claude reports don't trigger owner pushback
    kept_lines = [ln for ln in core.splitlines() if not ln.lstrip().startswith(">")]
    cleaned = "\n".join(kept_lines).strip()
    if not cleaned:
        return ""
    if _PUSHBACK_META_GUARD_RE.search(cleaned):
        return ""
    for code, pat in _PUSHBACK_PATTERNS:
        if pat.search(cleaned):
            return code
    return ""


def compute_causal_depth_tier(
    *,
    distinct_primary_sources: int,
    thinking_chars: int,
    falsification_signals: int,
    self_correction_events: int,
    reread_after_edit_fail: int,
    edits_attempted: int,
    read_before_edit_ok: int,
    verified_after_edit: int,
    repeat_fail_loops: int,
    final_reply_chars: int,
) -> tuple[int, float]:
    """Deterministic, Goodhart-resistant cognitive-depth rubric (D0..D4 + 0..100 score).

    Measures epistemic & reasoning depth — NOT mechanical tool volume or visible prose buzzwords:
      - Grounding (0..30): independent non-trivial primary sources verified (capped at 3+ sources)
      - Reasoning & Falsification (0..30): active thinking + strict thinking-only falsification
        OR behavioral self-correction / re-read after edit failure
      - Edit/Action Discipline (0..25): read-before-edit AND post-edit live verification on successful GENERIC
      - Coherence / Non-Thrashing (0..15): penalized for blind identical-fail retry loops or empty replies
    """
    grounding = min(30.0, distinct_primary_sources * 10.0)
    think_pts = min(15.0, (thinking_chars / 600.0) * 15.0) if thinking_chars > 0 else 0.0
    epistemic_evidence = falsification_signals + self_correction_events + reread_after_edit_fail
    falsify_pts = min(15.0, epistemic_evidence * 5.0)
    reasoning = think_pts + falsify_pts

    if edits_attempted > 0:
        rbe_ratio = read_before_edit_ok / edits_attempted
        vae_ratio = 1.0 if verified_after_edit > 0 else 0.0
        discipline = 15.0 * rbe_ratio + 10.0 * vae_ratio
    else:
        discipline = 15.0 if distinct_primary_sources >= 2 else (8.0 if distinct_primary_sources == 1 else 0.0)

    coherence = 15.0 if final_reply_chars >= 80 else (7.0 if final_reply_chars > 0 else 0.0)
    coherence = max(0.0, coherence - min(15.0, repeat_fail_loops * 5.0))

    score = round(min(100.0, max(0.0, grounding + reasoning + discipline + coherence)), 2)

    # Discrete tier D0..D4 (strict behavioral + active-thinking gates)
    has_deep_epistemic = (thinking_chars >= 120 and falsification_signals >= 1) or (
        self_correction_events >= 1 or reread_after_edit_fail >= 1
    )
    if distinct_primary_sources == 0 and thinking_chars < 100:
        tier = 0
    elif distinct_primary_sources < 2:
        tier = 1
    elif not has_deep_epistemic:
        tier = 2
    elif edits_attempted > 0 and (
        read_before_edit_ok == edits_attempted
        and verified_after_edit > 0
        and repeat_fail_loops == 0
    ):
        tier = 4
    elif edits_attempted == 0 and distinct_primary_sources >= 3 and epistemic_evidence >= 2 and thinking_chars >= 200 and repeat_fail_loops == 0:
        tier = 4
    else:
        tier = 3

    return tier, score


@dataclass
class TurnRecord:
    session_hash: str
    turn_index: int
    ts_utc: str
    day: str
    iso_week: str
    role: str
    prompt_task_type: str
    observed_tool_profile: str
    task_type: str  # alias for pre-treatment prompt_task_type (backward compatibility)
    model: str
    effort: str
    # --- Cognitive Input / Treatment Features ---
    context_tokens_start: int | None
    context_tokens_peak: int | None
    pre_first_step_injected_chars: int
    pre_first_step_injected_msgs: int
    pre_turn_injected_chars: int
    pre_turn_injected_msgs: int
    pantheon_mode: str  # none|planetary|omni_world|infra_ops|other
    pantheon_prob: float | None
    pantheon_omni_cluster: str
    pantheon_misroute_flag: int
    pantheon_advisory_count: int
    arbiter_injected_chars: int
    stack_card_injected_chars: int
    qgov_injected_chars: int
    peephole_fragmentation_events: int
    scope_lock_interrupts: int
    other_hook_denies: int
    stop_blocks: int
    admission_ms: int | None
    is_rotation: int
    rotation_hop: int
    fifo_drift_tainted: int
    # --- Cognitive Depth & Epistemic Outcomes ---
    planner_steps: int
    thinking_steps: int
    thinking_chars: int
    thinking_chars_per_step: float
    thinking_step_ratio: float
    output_tokens: int
    final_reply_chars: int
    tool_calls: int
    primary_reads: int
    distinct_primary_sources: int
    edits_attempted: int
    edits_succeeded: int
    edits_missed_target: int
    edits_missed_other: int
    blind_edits: int
    reread_after_edit_fail: int
    verified_after_edit: int
    falsification_signals: int
    self_correction_events: int
    repeat_fail_loops: int
    non_hook_tool_errors: int
    transport_errors: int
    l1_leak_flag: int
    causal_depth_tier: int
    depth_composite_score: float
    # --- Next-turn Owner Signal (STRICTLY next USER_EXPLICIT turn only) ---
    has_next_owner_turn: int
    owner_pushback_next: int | None
    owner_pushback_code: str


@dataclass
class SessionDepthRecord:
    session_hash: str
    start_utc: str
    day: str
    iso_week: str
    role: str
    rotation_hop: int
    prompt_task_type: str
    observed_tool_profile: str
    task_type: str  # alias for pre-treatment prompt_task_type
    model: str
    effort: str
    multi_model_flag: int
    turns_count: int
    planner_steps: int
    tool_calls: int
    thinking_chars_total: int
    thinking_chars_per_step: float
    thinking_step_ratio: float
    primary_reads_total: int
    distinct_primary_sources_total: int
    distinct_primary_sources_unique_session: int
    edits_attempted: int
    edits_succeeded: int
    edits_missed_target: int
    edits_missed_other: int
    blind_edits: int
    reread_after_edit_fail_total: int
    verified_edit_turns: int
    edit_turns_total: int
    falsification_signals_total: int
    falsification_per_10steps: float
    self_correction_events_total: int
    repeat_fail_loops_total: int
    peephole_fragmentation_total: int
    scope_lock_interrupts_total: int
    other_hook_denies_total: int
    stop_blocks_total: int
    fifo_drift_turns: int
    pre_first_step_injected_chars_median: int
    pre_turn_injected_chars_median: int
    pantheon_turns: int
    pantheon_omni_turns: int
    pantheon_misroute_turns: int
    max_context_tokens: int | None
    admission_ms_median: int | None
    transport_errors_total: int
    l1_leak_turns: int
    mean_depth_score: float
    step_weighted_depth_score: float
    median_depth_tier: float
    owner_pushback_turns: int
    owner_eval_turns: int


def _iso_week_from_day(day: str) -> str:
    if not day or len(day) < 10:
        return ""
    try:
        y, w, _ = dt.date.fromisoformat(day[:10]).isocalendar()
    except ValueError:
        return ""
    return f"{y}-W{w:02d}"


def extract_transcript_depth(
    tpath: Path,
    cid: str,
    *,
    cutoff_ts: float,
) -> tuple[SessionDepthRecord | None, list[TurnRecord], dict[str, Any]]:
    """Extract session & turn-level cognitive depth records from one transcript.jsonl."""
    diag: dict[str, Any] = {
        "excluded_reason": "",
        "pending_nonempty_eof": False,
        "malformed_lines": 0,
        "oversized_lines": 0,
        "unparsed_ts_lines": 0,
        "malformed_token_fields": 0,
        "fifo_drift_turns": 0,
    }
    if tpath.is_symlink():
        diag["excluded_reason"] = "symlink_blocked"
        return None, [], diag

    shash = session_hash(cid)

    events: list[dict[str, Any]] = []
    first_ts: float | None = None
    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(tpath), open_flags)
    except OSError:
        diag["excluded_reason"] = "symlink_blocked" if tpath.is_symlink() else "unreadable"
        return None, [], diag
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                diag["excluded_reason"] = "unreadable"
                return None, [], diag
            if st.st_mtime < cutoff_ts:
                diag["excluded_reason"] = "mtime_pre_cutoff"
                return None, [], diag
            if st.st_size > MAX_TRANSCRIPT_BYTES:
                diag["excluded_reason"] = "oversized_transcript"
                return None, [], diag
            line_idx = 0
            while True:
                raw_line = fh.readline(MAX_JSONL_LINE_BYTES + 1)
                if not raw_line:
                    break
                line_idx += 1
                if len(raw_line) > MAX_JSONL_LINE_BYTES and not raw_line.endswith(b"\n"):
                    diag["oversized_lines"] += 1
                    # Drain remainder of oversized line in bounded chunks without allocating full line
                    while True:
                        chunk = fh.readline(65536)
                        if not chunk or chunk.endswith(b"\n"):
                            break
                    continue
                if len(raw_line) > MAX_JSONL_LINE_BYTES:
                    diag["oversized_lines"] += 1
                    continue
                if line_idx == 1 and raw_line.startswith(b"\xef\xbb\xbf"):
                    raw_line = raw_line[3:]
                if not raw_line.strip():
                    continue
                try:
                    d = json.loads(raw_line)
                except Exception:
                    diag["malformed_lines"] += 1
                    continue
                if not isinstance(d, dict):
                    diag["malformed_lines"] += 1
                    continue
                raw_ts = d.get("created_at") or d.get("timestamp")
                ts = parse_iso_ts(raw_ts)
                if raw_ts is not None and ts is None:
                    diag["unparsed_ts_lines"] += 1
                if ts is not None and (first_ts is None or ts < first_ts):
                    first_ts = ts
                events.append(d)
    except OSError:
        diag["excluded_reason"] = "unreadable"
        return None, [], diag

    eff_start = first_ts if first_ts is not None else st.st_mtime
    if eff_start < cutoff_ts:
        diag["excluded_reason"] = "start_pre_cutoff"
        return None, [], diag
    if not events:
        diag["excluded_reason"] = "empty"
        return None, [], diag

    # Pass 1: Determine session-level role, rotation_hop, primary model,
    # STRICTLY PRE-TREATMENT prompt_task_type, and DESCRIPTIVE observed_tool_profile.
    user_inputs: list[tuple[int, str, str]] = []
    model_counts: dict[str, int] = {}
    has_book_tool = False
    has_browser_tool = False
    has_code_edit_tool = False
    has_ops_tool = False
    has_ro_tool = False
    total_tool_calls_scan = 0

    for idx, d in enumerate(events):
        stype = str(d.get("type") or "")
        if stype == "USER_INPUT":
            src = str(d.get("source") or "")
            txt = extract_text(d.get("content") or d.get("text"))
            user_inputs.append((idx, src, txt))
        elif stype == "PLANNER_RESPONSE":
            rm = str(d.get("model") or "").strip().lower()[:64]
            if rm:
                model_counts[rm] = model_counts.get(rm, 0) + 1
            for tc in (d.get("tool_calls") or []):
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or "")
                if tname in ("update_steps", "update_focus"):
                    continue
                total_tool_calls_scan += 1
                targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                rp = _extract_path_arg(targs)
                if tname in ("edit_file", "write_file"):
                    if Path(rp).suffix.lower() in _CODE_EXTS:
                        has_code_edit_tool = True
                    if _BOOK_DOMAIN_RE.search(rp):
                        has_book_tool = True
                elif tname == "invoke_subagent":
                    if str(targs.get("TypeName") or "").strip().strip('"').lower() == "browser":
                        has_browser_tool = True
                elif tname == "call_mcp_tool":
                    tn_val = str(targs.get("ToolName") or "").lower()
                    if "browser" in tn_val:
                        has_browser_tool = True
                    has_ro_tool = True
                elif tname == "run_command":
                    cmd = str(targs.get("CommandLine") or targs.get("command") or "")
                    if _OPS_CMD_RE.search(cmd):
                        has_ops_tool = True
                    has_ro_tool = True
                elif tname in ("read_file", "search_web", "list_resources"):
                    has_ro_tool = True

    if not user_inputs and not model_counts and total_tool_calls_scan == 0:
        diag["excluded_reason"] = "empty"
        return None, [], diag

    role = "worker"
    rotation_hop = 0
    first_txt = ""
    if user_inputs:
        first_txt = user_inputs[0][2]
        if "[0K-ROTATION" in first_txt or "[AI-HANDOFF FROM " in first_txt:
            role = "rotation"
            mh = _ROT_HOP_RE.search(first_txt)
            rotation_hop = int(mh.group(1)) if mh else 1
        else:
            role = "human_root"

    prompt_task_type = classify_prompt_task_type(first_txt, role)

    if has_book_tool or (first_txt and _BOOK_DOMAIN_RE.search(first_txt[:2000])):
        observed_tool_profile = "book_writing"
    elif has_browser_tool:
        observed_tool_profile = "browser_ui"
    elif has_code_edit_tool:
        observed_tool_profile = "code_edit"
    elif has_ops_tool:
        observed_tool_profile = "ops_infra"
    elif has_ro_tool:
        observed_tool_profile = "audit_ro"
    elif total_tool_calls_scan == 0:
        observed_tool_profile = "chat_only"
    else:
        observed_tool_profile = "other"

    primary_raw = max(model_counts.items(), key=lambda kv: (kv[1], kv[0]))[0] if model_counts else ""
    sess_model, sess_effort = split_model_effort(primary_raw)
    multi_model_flag = 1 if len(model_counts) > 1 else 0

    # Pass 2: Segment into logical turns
    turn_slices: list[tuple[int, int, str]] = []
    if user_inputs:
        for k, (uidx, _src, utxt) in enumerate(user_inputs):
            end_i = user_inputs[k + 1][0] if k + 1 < len(user_inputs) else len(events)
            turn_slices.append((uidx, end_i, utxt))
    else:
        turn_slices.append((0, len(events), ""))

    read_files_seen: set[str] = set()
    session_distinct_sources: set[str] = set()
    turn_records: list[TurnRecord] = []

    for t_num, (s_i, e_i, utxt) in enumerate(turn_slices, 1):
        # Strictly require next_src == "USER_EXPLICIT" (never empty/unknown sources!)
        has_next = 0
        pb_flag: int | None = None
        pb_code = ""
        if user_inputs and t_num < len(turn_slices):
            next_src = user_inputs[t_num][1]
            if next_src == "USER_EXPLICIT":
                has_next = 1
                pb_code = match_owner_pushback(user_inputs[t_num][2])
                pb_flag = 1 if pb_code else 0

        is_turn_technical = _is_turn_prompt_technical(utxt, prompt_task_type)

        turn_ts: float | None = None
        t_models: dict[str, int] = {}
        ctx_start: int | None = None
        ctx_peak: int | None = None

        pre_step1_inj_chars = 0
        pre_step1_inj_msgs = 0
        inj_chars = 0
        inj_msgs = 0
        pan_mode = "none"
        pan_prob: float | None = None
        pan_omni_cluster = ""
        pan_misroute = 0
        pan_adv_count = 0
        arbiter_chars = 0
        stack_chars = 0
        qgov_chars = 0

        peephole_ev = 0
        scope_lock_ev = 0
        other_hook_ev = 0
        stop_blk_ev = 0
        adm_ms_list: list[int] = []
        fifo_drift = 0

        p_steps = 0
        th_steps = 0
        th_chars = 0
        out_tok = 0
        final_vis_chars = 0
        t_calls = 0
        prim_reads = 0
        distinct_sources: set[str] = set()
        ed_att = 0
        ed_succ = 0
        ed_miss_target = 0
        ed_miss_other = 0
        blind_ed = 0
        reread_after_ed_fail = 0
        edited_code_files_in_turn: set[str] = set()
        edited_noncode_files_in_turn: set[str] = set()
        unverified_code_files_in_turn: set[str] = set()
        unverified_noncode_files_in_turn: set[str] = set()
        failed_edit_files_in_turn: set[str] = set()
        code_verified_ed = 0
        noncode_verified_ed = 0
        falsify_sig = 0
        self_corr = 0
        repeat_fail = 0
        non_hook_err = 0
        transp_err = 0
        l1_leak = 0

        # Pending tool call metadata dicts (supports tool_call_id matching + FIFO fallback)
        pending: list[dict[str, Any]] = []
        last_fail_sig = ""
        had_tool_error_earlier = False
        last_failed_tool_name = ""
        last_failed_pkey = ""

        for d in events[s_i:e_i]:
            ts = parse_iso_ts(d.get("created_at") or d.get("timestamp"))
            if ts is not None and turn_ts is None:
                turn_ts = ts
            stype = str(d.get("type") or "")

            if stype == "SYSTEM_MESSAGE":
                c_str = str(d.get("content") or "")
                clen = len(c_str)
                inj_chars += clen
                inj_msgs += 1
                if p_steps == 0:
                    pre_step1_inj_chars += clen
                    pre_step1_inj_msgs += 1
                if "PANTHEON_ADVISORY_BEGIN" in c_str or "PANTHEON ACTIVE PROFESSION" in c_str:
                    pan_adv_count += 1
                    # Preserve first advisory in turn (do not overwrite!)
                    if pan_adv_count == 1:
                        m_h = _PANTHEON_HDR_RE.search(c_str)
                        if m_h:
                            ns_raw = m_h.group(1).upper()
                            try:
                                pan_prob = float(m_h.group(2))
                            except ValueError:
                                pan_prob = None
                            if "OMNI" in ns_raw:
                                pan_mode = "omni_world"
                            elif "PLANETARY" in ns_raw:
                                pan_mode = "planetary"
                            elif "INFRA" in ns_raw or "NETOPS" in ns_raw:
                                pan_mode = "infra_ops"
                            else:
                                pan_mode = "other"
                        elif "OMNI_WORLD" in c_str:
                            pan_mode = "omni_world"
                        elif "PLANETARY" in c_str:
                            pan_mode = "planetary"
                        else:
                            pan_mode = "other"
                        mc_m = _PANTHEON_OMNI_CLUSTER_RE.search(c_str)
                        if mc_m:
                            pan_omni_cluster = mc_m.group(1).upper()
                            if is_turn_technical and pan_omni_cluster in _OMNI_NON_TECH_CLUSTERS:
                                pan_misroute = 1
                if "ARBITER CONTINUITY" in c_str:
                    arbiter_chars += clen
                if "STACK_CARD_V1" in c_str:
                    stack_chars += clen
                if "QUALITY GOVERNOR" in c_str:
                    qgov_chars += clen

                low_s = c_str.lower()
                is_stop = (
                    "injected by a stop hook" in low_s
                    or ("dev quality gate" in low_s and ("stop" in low_s or "blocked" in low_s or "run dev_quality_gate" in low_s))
                    or (("turn memory" in low_s or "integrity_turn_memory_close" in low_s) and ("stop" in low_s or "blocked" in low_s or "not closed" in low_s or "must close" in low_s))
                    or ("quality governor" in low_s and ("blocked" in low_s or "stop" in low_s))
                    or "missing-card-guard" in low_s
                )
                if is_stop:
                    stop_blk_ev += 1
                continue

            if stype == "ERROR_MESSAGE":
                transp_err += 1
                # Transport stream drops do NOT grant self_correction_events credit!
                if pending:
                    fifo_drift = 1
                    # Preserve ID-keyed parallel tool calls; drop only un-ID'd FIFO entries
                    pending = [x for x in pending if x.get("id")]
                continue

            if stype == "PLANNER_RESPONSE":
                p_steps += 1
                rm = str(d.get("model") or "").strip().lower()[:64]
                if rm:
                    t_models[rm] = t_models.get(rm, 0) + 1
                inp, b_inp = _safe_nonneg_int(d.get("input_tokens"))
                cr, b_cr = _safe_nonneg_int(d.get("cache_read_tokens"))
                cw, b_cw = _safe_nonneg_int(d.get("cache_creation_tokens"))
                ot, b_ot = _safe_nonneg_int(d.get("output_tokens"))
                diag["malformed_token_fields"] += int(b_inp) + int(b_cr) + int(b_cw) + int(b_ot)
                out_tok += ot
                ctx = inp + cr + cw
                if ctx > 0:
                    if ctx_start is None:
                        ctx_start = ctx
                    if ctx_peak is None or ctx > ctx_peak:
                        ctx_peak = ctx

                th = d.get("thinking")
                if isinstance(th, str) and th.strip():
                    th_steps += 1
                    th_chars += len(th)
                    falsify_sig += len(_STRICT_FALSIFY_RE.findall(th))

                if d.get("error"):
                    transp_err += 1

                tcalls = d.get("tool_calls")
                if isinstance(tcalls, list) and tcalls:
                    for tc in tcalls:
                        if not isinstance(tc, dict):
                            continue
                        tname = str(tc.get("name") or "")
                        tc_id = _extract_call_id(tc, ("id", "call_id", "tool_call_id"))
                        targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                        if tname in ("update_steps", "update_focus"):
                            pending.append({
                                "id": tc_id, "tname": tname, "pkey": "", "is_adm": False,
                                "is_strict_verify_cmd": False, "is_mcp_read_file": False,
                                "shell_read_pkeys": [], "is_edit_op": False, "is_code_file": False,
                                "is_trivial_cmd": True, "sig_key": tname, "primary_src_key": "",
                            })
                            continue
                        t_calls += 1
                        rp = _extract_path_arg(targs)
                        pkey = normalize_path_key(rp)
                        is_code_file = Path(rp).suffix.lower() in _CODE_EXTS if rp else False
                        is_adm = False
                        is_strict_ver = False
                        is_mcp_rf = False
                        is_trivial_cmd = False
                        shell_read_pkeys: list[str] = []
                        is_edit_op = False
                        primary_src_key = ""
                        sig_key = f"{tname}:{pkey}"

                        if tname == "read_file":
                            if pkey:
                                primary_src_key = f"file:{pkey}"
                        elif tname == "run_command":
                            cmd = str(targs.get("CommandLine") or targs.get("command") or "").strip()
                            cmd_h = _keyed_digest(cmd[:400], 12)
                            sig_key = f"cmd:{cmd_h}"
                            is_trivial_cmd = _is_trivial_shell_cmd(cmd)
                            if cmd and not is_trivial_cmd:
                                primary_src_key = f"cmd:{cmd_h}"
                            if _is_strict_verify_cmd(cmd):
                                is_strict_ver = True
                            shell_read_pkeys = [normalize_path_key(sp) for sp in _extract_shell_read_paths(cmd) if sp]
                        elif tname == "call_mcp_tool":
                            tn_val = str(targs.get("ToolName") or "").strip().strip('"').strip("'")
                            args_blob = json.dumps(targs.get("Arguments") or {}, sort_keys=True, ensure_ascii=False)[:400]
                            arg_h = _keyed_digest(args_blob, 10)
                            sig_key = f"mcp:{tn_val}:{arg_h}"
                            if tn_val == "integrity_admission_current_turn":
                                is_adm = True
                            elif tn_val not in _MCP_NON_READ_TOOLS:
                                primary_src_key = f"mcp:{tn_val}:{arg_h}"
                                if "read_file" in tn_val.lower():
                                    is_mcp_rf = True
                        elif tname == "integrity_admission_current_turn":
                            is_adm = True
                        elif tname == "edit_file":
                            ed_att += 1
                            is_edit_op = True
                            if (not pkey) or (pkey not in read_files_seen):
                                blind_ed += 1
                        elif tname == "write_file":
                            ed_att += 1
                            is_edit_op = True
                            raw_ow = targs.get("Overwrite") if "Overwrite" in targs else targs.get("overwrite")
                            if raw_ow is None and isinstance(targs.get("Arguments"), dict):
                                nested_args = targs["Arguments"]
                                raw_ow = nested_args.get("Overwrite") if "Overwrite" in nested_args else nested_args.get("overwrite")
                            is_overwrite = bool(raw_ow is True or str(raw_ow or "").strip().lower() == "true")
                            if (not pkey) or (is_overwrite and pkey not in read_files_seen):
                                blind_ed += 1
                        elif tname == "search_web":
                            q_str = str(targs.get("query") or "")
                            q_h = _keyed_digest(q_str[:200], 10)
                            primary_src_key = f"web:{q_h}"

                        pending.append({
                            "id": tc_id, "tname": tname, "pkey": pkey, "is_adm": is_adm,
                            "is_strict_verify_cmd": is_strict_ver, "is_mcp_read_file": is_mcp_rf,
                            "shell_read_pkeys": shell_read_pkeys, "is_edit_op": is_edit_op,
                            "is_code_file": is_code_file, "is_trivial_cmd": is_trivial_cmd,
                            "sig_key": sig_key, "primary_src_key": primary_src_key,
                        })
                else:
                    vis = extract_text(d.get("content") or d.get("response") or "")
                    if vis.strip():
                        final_vis_chars += len(vis)
                        status_u = str(d.get("status") or "").upper()
                        if status_u in ("", "DONE") and role in ("human_root", "rotation"):
                            scrubbed = _MD_FILE_LINK_RE.sub("", vis)
                            if _L1_META_RE.search(scrubbed) or _L1_WIN_PATH_RE.search(scrubbed) or _L1_LINE_REF_RE.search(scrubbed):
                                l1_leak = 1
                continue

            if stype == "GENERIC":
                g_id = _extract_call_id(d, ("tool_call_id", "call_id", "id"))
                item: dict[str, Any] | None = None
                if g_id and pending:
                    for pi, cand in enumerate(pending):
                        if cand.get("id") == g_id:
                            item = pending.pop(pi)
                            break
                if item is None:
                    if g_id:
                        # Unmatched non-empty tool_call_id MUST NOT steal a differently-ID'd pending call!
                        fifo_drift = 1
                        for pi, cand in enumerate(pending):
                            if not cand.get("id"):
                                item = pending.pop(pi)
                                break
                    elif pending:
                        # Un-ID'd GENERIC prefers an un-ID'd pending call; NEVER silently steal an ID-keyed pending call!
                        for pi, cand in enumerate(pending):
                            if not cand.get("id"):
                                item = pending.pop(pi)
                                break
                        if item is None:
                            fifo_drift = 1
                    if item is None:
                        fifo_drift = 1
                        item = {
                            "id": "", "tname": "", "pkey": "", "is_adm": False,
                            "is_strict_verify_cmd": False, "is_mcp_read_file": False,
                            "shell_read_pkeys": [], "is_edit_op": False, "is_code_file": False,
                            "sig_key": "", "primary_src_key": "",
                        }

                tname = item["tname"]
                pkey = item["pkey"]
                is_adm = bool(item["is_adm"])
                is_strict_ver = bool(item["is_strict_verify_cmd"])
                is_mcp_rf = bool(item["is_mcp_read_file"])
                shell_read_pkeys = item["shell_read_pkeys"]
                is_edit_op = bool(item["is_edit_op"])
                is_code_file = bool(item.get("is_code_file"))
                sig_key = item["sig_key"]

                c_str = str(d.get("content") or "")
                e_str = str(d.get("error") or "")
                status_u = str(d.get("status") or "").upper()
                sample = (e_str + "\n" + c_str[:1600]) if c_str else e_str
                low = sample.lower()

                if is_adm:
                    ams = parse_admission_ms(c_str)
                    if ams is not None:
                        adm_ms_list.append(ams)

                if "no summary returned from generatecontent" in low:
                    transp_err += 1

                parsed_ec = _parse_structured_exit_code(d.get("exit_code"))
                structured_nonzero = (parsed_ec is not None and parsed_ec != 0)
                is_cmd_nonzero = (tname == "run_command") and (
                    structured_nonzero or bool(_CMD_FAIL_OUTPUT_RE.search(c_str))
                )
                is_err = (
                    status_u == "ERROR"
                    or bool(e_str)
                    or is_cmd_nonzero
                    or ("encountered error in tool execution" in low)
                    or ("encountered error in step execution" in low)
                )
                is_hook = is_err and (
                    "denied by pre-tool hook" in low
                    or ("pre-tool hook" in low and "denied" in low)
                    or "g3-subagent-hard-shed" in low
                )

                if is_hook:
                    if any(k in low for k in ("[token-guard:g2-size]", "[token-guard:g2-turn-budget]", "[token-guard:g2-dup]")):
                        peephole_ev += 1
                    elif any(k in low for k in ("g3 scope lock", "peer-dirty-worktree-conflict", "g3-subagent-hard-shed", "sensitive-read-blocked", "p0-3", "read plane pending", "integrity_admission")):
                        scope_lock_ev += 1
                    else:
                        other_hook_ev += 1
                    if sig_key and sig_key == last_fail_sig:
                        repeat_fail += 1
                    last_fail_sig = sig_key
                    if tname:
                        had_tool_error_earlier = True
                        last_failed_tool_name = tname
                        last_failed_pkey = pkey
                elif is_err:
                    non_hook_err += 1
                    if tname in ("edit_file", "write_file"):
                        if pkey:
                            failed_edit_files_in_turn.add(pkey)
                        if tname == "edit_file" and any(k in low for k in ("target", "not found", "mismatch", "could not find", "no edits were applied", "multiple", "ambiguous")) and "artifact directory" not in low:
                            ed_miss_target += 1
                        else:
                            ed_miss_other += 1
                    if sig_key and sig_key == last_fail_sig:
                        repeat_fail += 1
                    last_fail_sig = sig_key
                    if tname:
                        had_tool_error_earlier = True
                        last_failed_tool_name = tname
                        last_failed_pkey = pkey
                else:
                    # Successful tool execution!
                    prim_src_key = str(item.get("primary_src_key") or "")
                    if prim_src_key:
                        prim_reads += 1
                        distinct_sources.add(prim_src_key)
                    if (tname == "read_file" or is_mcp_rf) and pkey:
                        read_files_seen.add(pkey)
                        if pkey in failed_edit_files_in_turn:
                            reread_after_ed_fail += 1
                            failed_edit_files_in_turn.discard(pkey)
                        # Re-reading only verifies non-code edits; code edits MUST pass tests/lint/compile!
                        if pkey in unverified_noncode_files_in_turn:
                            unverified_noncode_files_in_turn.discard(pkey)
                            noncode_verified_ed += 1
                    elif tname in ("edit_file", "write_file") and is_edit_op:
                        ed_succ += 1
                        edit_key = pkey or f"__unnamed_edit_{ed_succ}"
                        if pkey and tname == "write_file":
                            read_files_seen.add(pkey)
                        if is_code_file:
                            edited_code_files_in_turn.add(edit_key)
                            unverified_code_files_in_turn.add(edit_key)
                        else:
                            edited_noncode_files_in_turn.add(edit_key)
                            unverified_noncode_files_in_turn.add(edit_key)
                    elif tname == "run_command":
                        for spk in shell_read_pkeys:
                            if spk:
                                read_files_seen.add(spk)
                        if (edited_code_files_in_turn or edited_noncode_files_in_turn) and is_strict_ver:
                            unverified_code_files_in_turn.clear()
                            unverified_noncode_files_in_turn.clear()
                            code_verified_ed += 1

                    # Credit self_correction ONLY on same-file recovery when a file path failed (no cross-file D3 Goodhart!)
                    is_triv = bool(item.get("is_trivial_cmd"))
                    if last_failed_pkey:
                        same_target_recovery = bool(pkey and pkey == last_failed_pkey)
                    else:
                        same_target_recovery = (
                            (last_failed_tool_name == "run_command" and is_strict_ver)
                            or (tname == last_failed_tool_name and tname not in ("read_file", "edit_file", "write_file"))
                        )
                    is_substantive_recovery = (
                        had_tool_error_earlier
                        and not is_triv
                        and tname not in ("update_steps", "update_focus", "")
                        and same_target_recovery
                    )
                    if is_substantive_recovery:
                        self_corr += 1
                        had_tool_error_earlier = False
                        last_failed_tool_name = ""
                        last_failed_pkey = ""
                    last_fail_sig = ""

        # Trailing unverified edits (code OR non-code) invalidate earlier verification in the same turn!
        if edited_code_files_in_turn:
            verified_after_ed = 0 if (unverified_code_files_in_turn or unverified_noncode_files_in_turn) else code_verified_ed
        elif edited_noncode_files_in_turn:
            verified_after_ed = 0 if unverified_noncode_files_in_turn else (code_verified_ed + noncode_verified_ed)
        else:
            verified_after_ed = 0

        if pending:
            diag["pending_nonempty_eof"] = True
        if fifo_drift:
            diag["fifo_drift_turns"] += 1

        session_distinct_sources.update(distinct_sources)

        tm_raw = max(t_models.items(), key=lambda kv: (kv[1], kv[0]))[0] if t_models else primary_raw
        t_mod, t_eff = split_model_effort(tm_raw)
        eff_t_ts = turn_ts if turn_ts is not None else eff_start
        t_utc = ts_to_utc_str(eff_t_ts)
        t_day = t_utc[:10]

        rbe_ok = max(0, ed_att - blind_ed)
        d_tier, d_score = compute_causal_depth_tier(
            distinct_primary_sources=len(distinct_sources),
            thinking_chars=th_chars,
            falsification_signals=falsify_sig,
            self_correction_events=self_corr,
            reread_after_edit_fail=reread_after_ed_fail,
            edits_attempted=ed_att,
            read_before_edit_ok=rbe_ok,
            verified_after_edit=verified_after_ed,
            repeat_fail_loops=repeat_fail,
            final_reply_chars=final_vis_chars,
        )

        turn_records.append(TurnRecord(
            session_hash=shash,
            turn_index=t_num,
            ts_utc=t_utc,
            day=t_day,
            iso_week=_iso_week_from_day(t_day),
            role=role,
            prompt_task_type=prompt_task_type,
            observed_tool_profile=observed_tool_profile,
            task_type=prompt_task_type,
            model=t_mod,
            effort=t_eff,
            context_tokens_start=ctx_start,
            context_tokens_peak=ctx_peak,
            pre_first_step_injected_chars=pre_step1_inj_chars,
            pre_first_step_injected_msgs=pre_step1_inj_msgs,
            pre_turn_injected_chars=inj_chars,
            pre_turn_injected_msgs=inj_msgs,
            pantheon_mode=pan_mode,
            pantheon_prob=pan_prob,
            pantheon_omni_cluster=pan_omni_cluster,
            pantheon_misroute_flag=pan_misroute,
            pantheon_advisory_count=pan_adv_count,
            arbiter_injected_chars=arbiter_chars,
            stack_card_injected_chars=stack_chars,
            qgov_injected_chars=qgov_chars,
            peephole_fragmentation_events=peephole_ev,
            scope_lock_interrupts=scope_lock_ev,
            other_hook_denies=other_hook_ev,
            stop_blocks=stop_blk_ev,
            admission_ms=int(round(statistics.median(adm_ms_list))) if adm_ms_list else None,
            is_rotation=1 if role == "rotation" else 0,
            rotation_hop=rotation_hop,
            fifo_drift_tainted=fifo_drift,
            planner_steps=p_steps,
            thinking_steps=th_steps,
            thinking_chars=th_chars,
            thinking_chars_per_step=round(th_chars / p_steps, 2) if p_steps else 0.0,
            thinking_step_ratio=round(th_steps / p_steps, 4) if p_steps else 0.0,
            output_tokens=out_tok,
            final_reply_chars=final_vis_chars,
            tool_calls=t_calls,
            primary_reads=prim_reads,
            distinct_primary_sources=len(distinct_sources),
            edits_attempted=ed_att,
            edits_succeeded=ed_succ,
            edits_missed_target=ed_miss_target,
            edits_missed_other=ed_miss_other,
            blind_edits=blind_ed,
            reread_after_edit_fail=reread_after_ed_fail,
            verified_after_edit=verified_after_ed,
            falsification_signals=falsify_sig,
            self_correction_events=self_corr,
            repeat_fail_loops=repeat_fail,
            non_hook_tool_errors=non_hook_err,
            transport_errors=transp_err,
            l1_leak_flag=l1_leak,
            causal_depth_tier=d_tier,
            depth_composite_score=d_score,
            has_next_owner_turn=has_next,
            owner_pushback_next=pb_flag,
            owner_pushback_code=pb_code,
        ))

    # Build session rollup STRICTLY from turn_records so reconciliation is guaranteed by construction!
    s_utc = ts_to_utc_str(eff_start)
    s_day = s_utc[:10]
    tot_psteps = sum(t.planner_steps for t in turn_records)
    tot_th_steps = sum(t.thinking_steps for t in turn_records)
    tot_th_chars = sum(t.thinking_chars for t in turn_records)
    tot_fals = sum(t.falsification_signals for t in turn_records)
    adms = [t.admission_ms for t in turn_records if t.admission_ms is not None]
    ctxs = [t.context_tokens_peak for t in turn_records if t.context_tokens_peak is not None]
    edit_turns = [t for t in turn_records if t.edits_attempted > 0]
    eval_turns = [t for t in turn_records if t.has_next_owner_turn == 1]

    step_w_score = (
        round(sum(t.depth_composite_score * max(1, t.planner_steps) for t in turn_records) / sum(max(1, t.planner_steps) for t in turn_records), 2)
        if turn_records
        else 0.0
    )

    sess_rec = SessionDepthRecord(
        session_hash=shash,
        start_utc=s_utc,
        day=s_day,
        iso_week=_iso_week_from_day(s_day),
        role=role,
        rotation_hop=rotation_hop,
        prompt_task_type=prompt_task_type,
        observed_tool_profile=observed_tool_profile,
        task_type=prompt_task_type,
        model=sess_model,
        effort=sess_effort,
        multi_model_flag=multi_model_flag,
        turns_count=len(turn_records),
        planner_steps=tot_psteps,
        tool_calls=sum(t.tool_calls for t in turn_records),
        thinking_chars_total=tot_th_chars,
        thinking_chars_per_step=round(tot_th_chars / tot_psteps, 2) if tot_psteps else 0.0,
        thinking_step_ratio=round(tot_th_steps / tot_psteps, 4) if tot_psteps else 0.0,
        primary_reads_total=sum(t.primary_reads for t in turn_records),
        distinct_primary_sources_total=sum(t.distinct_primary_sources for t in turn_records),
        distinct_primary_sources_unique_session=len(session_distinct_sources),
        edits_attempted=sum(t.edits_attempted for t in turn_records),
        edits_succeeded=sum(t.edits_succeeded for t in turn_records),
        edits_missed_target=sum(t.edits_missed_target for t in turn_records),
        edits_missed_other=sum(t.edits_missed_other for t in turn_records),
        blind_edits=sum(t.blind_edits for t in turn_records),
        reread_after_edit_fail_total=sum(t.reread_after_edit_fail for t in turn_records),
        verified_edit_turns=sum(1 for t in edit_turns if t.verified_after_edit > 0),
        edit_turns_total=len(edit_turns),
        falsification_signals_total=tot_fals,
        falsification_per_10steps=round((tot_fals / tot_psteps) * 10.0, 4) if tot_psteps else 0.0,
        self_correction_events_total=sum(t.self_correction_events for t in turn_records),
        repeat_fail_loops_total=sum(t.repeat_fail_loops for t in turn_records),
        peephole_fragmentation_total=sum(t.peephole_fragmentation_events for t in turn_records),
        scope_lock_interrupts_total=sum(t.scope_lock_interrupts for t in turn_records),
        other_hook_denies_total=sum(t.other_hook_denies for t in turn_records),
        stop_blocks_total=sum(t.stop_blocks for t in turn_records),
        fifo_drift_turns=sum(t.fifo_drift_tainted for t in turn_records),
        pre_first_step_injected_chars_median=int(round(statistics.median(t.pre_first_step_injected_chars for t in turn_records))),
        pre_turn_injected_chars_median=int(round(statistics.median(t.pre_turn_injected_chars for t in turn_records))),
        pantheon_turns=sum(1 for t in turn_records if t.pantheon_mode != "none"),
        pantheon_omni_turns=sum(1 for t in turn_records if t.pantheon_mode == "omni_world"),
        pantheon_misroute_turns=sum(t.pantheon_misroute_flag for t in turn_records),
        max_context_tokens=max(ctxs) if ctxs else None,
        admission_ms_median=int(round(statistics.median(adms))) if adms else None,
        transport_errors_total=sum(t.transport_errors for t in turn_records),
        l1_leak_turns=sum(t.l1_leak_flag for t in turn_records),
        mean_depth_score=round(statistics.fmean(t.depth_composite_score for t in turn_records), 2),
        step_weighted_depth_score=step_w_score,
        median_depth_tier=round(statistics.median(t.causal_depth_tier for t in turn_records), 2),
        owner_pushback_turns=sum(1 for t in eval_turns if t.owner_pushback_next == 1),
        owner_eval_turns=len(eval_turns),
    )
    return sess_rec, turn_records, diag


def _is_reparse_or_junction(path: Path) -> bool:
    """Detect symlinks, Windows junctions, and NTFS reparse points; return False on absent path, fail closed on other OSError."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if path.is_symlink():
        return True
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & 0x400)


def extract_corpus(
    brain_dir: Path = DEFAULT_BRAIN_DIR,
    *,
    cutoff_utc: str = "2026-12-01T00:00:00Z",
) -> dict[str, Any]:
    """Extract all sessions & turns >= cutoff_utc with mechanical reconciliation verification."""
    cutoff_ts = parse_iso_ts(cutoff_utc)
    if cutoff_ts is None:
        raise ValueError(f"Invalid cutoff_utc: {cutoff_utc!r}")

    sessions: list[dict[str, Any]] = []
    turns: list[dict[str, Any]] = []
    excluded: dict[str, int] = {
        "mtime_pre_cutoff": 0,
        "start_pre_cutoff": 0,
        "empty": 0,
        "unreadable": 0,
        "oversized_transcript": 0,
        "symlink_blocked": 0,
    }
    diagnostics: dict[str, int] = {
        "pending_eof_sessions": 0,
        "malformed_lines": 0,
        "oversized_lines": 0,
        "unparsed_ts_lines": 0,
        "malformed_token_fields": 0,
        "fifo_drift_turns": 0,
    }

    abs_brain = brain_dir.absolute()
    for anc in (abs_brain, *abs_brain.parents):
        if anc.parent == anc:
            break
        if _is_reparse_or_junction(anc):
            raise RuntimeError(f"Symlink/junction/reparse disallowed on brain_dir or ancestor: {anc}")
    if not brain_dir.is_dir():
        raise FileNotFoundError(f"brain_dir not found: {brain_dir}")
    resolved_brain = brain_dir.resolve()
    seen_canonical_files: set[Path] = set()

    for name in sorted(os.listdir(brain_dir)):
        sdir = brain_dir / name
        sys_dir = sdir / ".system_generated"
        logs_dir = sys_dir / "logs"
        tp = logs_dir / "transcript.jsonl"
        if (
            _is_reparse_or_junction(sdir)
            or _is_reparse_or_junction(sys_dir)
            or _is_reparse_or_junction(logs_dir)
            or _is_reparse_or_junction(tp)
        ):
            excluded["symlink_blocked"] += 1
            continue
        if not tp.is_file():
            continue
        try:
            resolved_tp = tp.resolve()
            if not resolved_tp.is_relative_to(resolved_brain):
                excluded["symlink_blocked"] += 1
                continue
        except OSError:
            excluded["unreadable"] += 1
            continue
        if resolved_tp in seen_canonical_files:
            excluded["symlink_blocked"] += 1
            continue
        seen_canonical_files.add(resolved_tp)
        srec, trecs, diag = extract_transcript_depth(tp, name, cutoff_ts=cutoff_ts)
        diagnostics["malformed_lines"] += int(diag.get("malformed_lines") or 0)
        diagnostics["oversized_lines"] += int(diag.get("oversized_lines") or 0)
        diagnostics["unparsed_ts_lines"] += int(diag.get("unparsed_ts_lines") or 0)
        diagnostics["malformed_token_fields"] += int(diag.get("malformed_token_fields") or 0)
        diagnostics["fifo_drift_turns"] += int(diag.get("fifo_drift_turns") or 0)
        if srec is None:
            r = diag["excluded_reason"] or "empty"
            excluded[r] = excluded.get(r, 0) + 1
            continue
        if diag["pending_nonempty_eof"]:
            diagnostics["pending_eof_sessions"] += 1
        sessions.append(asdict(srec))
        turns.extend(asdict(t) for t in trecs)

    sessions.sort(key=lambda r: (r["start_utc"], r["session_hash"]))
    turns.sort(key=lambda r: (r["ts_utc"], r["session_hash"], r["turn_index"]))

    reconciliation = verify_reconciliation(sessions, turns)
    if not reconciliation["ok"]:
        raise RuntimeError(f"Reconciliation invariant failed: {reconciliation}")

    return {
        "schema": "causal_depth_corpus.v3",
        "cutoff_utc": cutoff_utc,
        "pushback_version": PUSHBACK_VERSION,
        "sessions_count": len(sessions),
        "turns_count": len(turns),
        "excluded": excluded,
        "diagnostics": diagnostics,
        "pending_eof_sessions": diagnostics["pending_eof_sessions"],
        "reconciliation": reconciliation,
        "sessions": sessions,
        "turns": turns,
    }


def verify_reconciliation(sessions: list[dict[str, Any]], turns: list[dict[str, Any]]) -> dict[str, Any]:
    """Fail-closed exact reconciliation between session rollups and turn rows."""
    sess_hashes = {s["session_hash"] for s in sessions}
    turn_hashes = {t["session_hash"] for t in turns}
    orphan_turn_sessions = sorted(turn_hashes - sess_hashes)

    nonneg_ok = all(
        int(t["planner_steps"]) >= 0
        and int(t["thinking_steps"]) >= 0
        and int(t["output_tokens"]) >= 0
        and int(t["final_reply_chars"]) >= 0
        and int(t["tool_calls"]) >= 0
        and int(t["edits_attempted"]) >= 0
        and int(t["edits_succeeded"]) >= 0
        and int(t["edits_missed_target"]) >= 0
        and int(t["edits_missed_other"]) >= 0
        and int(t["blind_edits"]) >= 0
        and int(t["reread_after_edit_fail"]) >= 0
        and int(t["verified_after_edit"]) >= 0
        and int(t["distinct_primary_sources"]) >= 0
        and int(t["thinking_chars"]) >= 0
        and int(t["primary_reads"]) >= 0
        and int(t["falsification_signals"]) >= 0
        and int(t["self_correction_events"]) >= 0
        and int(t["repeat_fail_loops"]) >= 0
        and int(t["non_hook_tool_errors"]) >= 0
        and int(t["peephole_fragmentation_events"]) >= 0
        and int(t["scope_lock_interrupts"]) >= 0
        and int(t["other_hook_denies"]) >= 0
        and int(t["stop_blocks"]) >= 0
        and int(t["pantheon_misroute_flag"]) >= 0
        and int(t["l1_leak_flag"]) >= 0
        and int(t["fifo_drift_tainted"]) >= 0
        and int(t["has_next_owner_turn"]) >= 0
        and int(t["transport_errors"]) >= 0
        for t in turns
    ) and all(
        int(s["planner_steps"]) >= 0
        and int(s["tool_calls"]) >= 0
        and int(s["edits_attempted"]) >= 0
        and int(s["edits_succeeded"]) >= 0
        and int(s["edits_missed_target"]) >= 0
        and int(s["edits_missed_other"]) >= 0
        and int(s["blind_edits"]) >= 0
        and int(s["verified_edit_turns"]) >= 0
        and int(s["edit_turns_total"]) >= 0
        and int(s["distinct_primary_sources_total"]) >= 0
        and int(s["distinct_primary_sources_unique_session"]) >= 0
        and int(s["owner_pushback_turns"]) >= 0
        and int(s["owner_eval_turns"]) >= 0
        and int(s["thinking_chars_total"]) >= 0
        and int(s["primary_reads_total"]) >= 0
        and int(s["falsification_signals_total"]) >= 0
        and int(s["reread_after_edit_fail_total"]) >= 0
        and int(s["self_correction_events_total"]) >= 0
        and int(s["repeat_fail_loops_total"]) >= 0
        and int(s["peephole_fragmentation_total"]) >= 0
        and int(s["scope_lock_interrupts_total"]) >= 0
        and int(s["other_hook_denies_total"]) >= 0
        and int(s["stop_blocks_total"]) >= 0
        and int(s["pantheon_turns"]) >= 0
        and int(s["pantheon_omni_turns"]) >= 0
        and int(s["pantheon_misroute_turns"]) >= 0
        and int(s["transport_errors_total"]) >= 0
        and int(s["l1_leak_turns"]) >= 0
        and int(s["fifo_drift_turns"]) >= 0
        for s in sessions
    )
    edits_bounds_ok = all(
        int(t["edits_succeeded"]) <= int(t["edits_attempted"])
        and int(t["blind_edits"]) <= int(t["edits_attempted"])
        and (int(t["edits_succeeded"]) + int(t["edits_missed_target"]) + int(t["edits_missed_other"])) <= int(t["edits_attempted"])
        for t in turns
    ) and all(
        int(s["edits_succeeded"]) <= int(s["edits_attempted"])
        and int(s["blind_edits"]) <= int(s["edits_attempted"])
        and (int(s["edits_succeeded"]) + int(s["edits_missed_target"]) + int(s["edits_missed_other"])) <= int(s["edits_attempted"])
        for s in sessions
    )
    session_bounds_ok = all(
        int(s["owner_pushback_turns"]) <= int(s["owner_eval_turns"])
        and int(s["verified_edit_turns"]) <= int(s["edit_turns_total"])
        and int(s["edit_turns_total"]) <= int(s["turns_count"])
        and int(s["distinct_primary_sources_unique_session"]) <= int(s["distinct_primary_sources_total"])
        for s in sessions
    )

    # Per-session rollup verification (prevents offsetting cross-session swaps from passing global sums!)
    turns_by_sess: dict[str, list[dict[str, Any]]] = {}
    for t in turns:
        turns_by_sess.setdefault(str(t["session_hash"]), []).append(t)

    per_session_rollups_ok = True
    for s in sessions:
        sturns = turns_by_sess.get(str(s["session_hash"]), [])
        if (
            int(s["turns_count"]) != len(sturns)
            or int(s["planner_steps"]) != sum(int(t["planner_steps"]) for t in sturns)
            or int(s["tool_calls"]) != sum(int(t["tool_calls"]) for t in sturns)
            or int(s["edits_attempted"]) != sum(int(t["edits_attempted"]) for t in sturns)
            or int(s["edits_succeeded"]) != sum(int(t["edits_succeeded"]) for t in sturns)
            or int(s["edits_missed_target"]) != sum(int(t["edits_missed_target"]) for t in sturns)
            or int(s["edits_missed_other"]) != sum(int(t["edits_missed_other"]) for t in sturns)
            or int(s["edit_turns_total"]) != sum(1 for t in sturns if int(t["edits_attempted"]) > 0)
            or int(s["verified_edit_turns"]) != sum(1 for t in sturns if int(t["edits_attempted"]) > 0 and int(t["verified_after_edit"]) > 0)
            or int(s["blind_edits"]) != sum(int(t["blind_edits"]) for t in sturns)
            or int(s["reread_after_edit_fail_total"]) != sum(int(t["reread_after_edit_fail"]) for t in sturns)
            or int(s["thinking_chars_total"]) != sum(int(t["thinking_chars"]) for t in sturns)
            or int(s["primary_reads_total"]) != sum(int(t["primary_reads"]) for t in sturns)
            or int(s["distinct_primary_sources_total"]) != sum(int(t["distinct_primary_sources"]) for t in sturns)
            or int(s["falsification_signals_total"]) != sum(int(t["falsification_signals"]) for t in sturns)
            or int(s["self_correction_events_total"]) != sum(int(t["self_correction_events"]) for t in sturns)
            or int(s["repeat_fail_loops_total"]) != sum(int(t["repeat_fail_loops"]) for t in sturns)
            or int(s["owner_pushback_turns"]) != sum(1 for t in sturns if t.get("has_next_owner_turn") == 1 and t.get("owner_pushback_next") == 1)
            or int(s["owner_eval_turns"]) != sum(1 for t in sturns if t.get("has_next_owner_turn") == 1)
            or int(s["peephole_fragmentation_total"]) != sum(int(t["peephole_fragmentation_events"]) for t in sturns)
            or int(s["scope_lock_interrupts_total"]) != sum(int(t["scope_lock_interrupts"]) for t in sturns)
            or int(s["other_hook_denies_total"]) != sum(int(t["other_hook_denies"]) for t in sturns)
            or int(s["stop_blocks_total"]) != sum(int(t["stop_blocks"]) for t in sturns)
            or int(s["pantheon_turns"]) != sum(1 for t in sturns if t.get("pantheon_mode") != "none")
            or int(s["pantheon_omni_turns"]) != sum(1 for t in sturns if t.get("pantheon_mode") == "omni_world")
            or int(s["pantheon_misroute_turns"]) != sum(int(t["pantheon_misroute_flag"]) for t in sturns)
            or int(s["transport_errors_total"]) != sum(int(t["transport_errors"]) for t in sturns)
            or int(s["l1_leak_turns"]) != sum(int(t["l1_leak_flag"]) for t in sturns)
            or int(s["fifo_drift_turns"]) != sum(int(t["fifo_drift_tainted"]) for t in sturns)
        ):
            per_session_rollups_ok = False
            break

    checks = {
        "unique_session_hashes": len(sess_hashes) == len(sessions),
        "per_session_rollups_match": per_session_rollups_ok,
        "turn_count_match": sum(int(s["turns_count"]) for s in sessions) == len(turns),
        "planner_steps_match": sum(int(s["planner_steps"]) for s in sessions) == sum(int(t["planner_steps"]) for t in turns),
        "tool_calls_match": sum(int(s["tool_calls"]) for s in sessions) == sum(int(t["tool_calls"]) for t in turns),
        "edits_match": sum(int(s["edits_attempted"]) for s in sessions) == sum(int(t["edits_attempted"]) for t in turns),
        "edits_succeeded_match": sum(int(s["edits_succeeded"]) for s in sessions) == sum(int(t["edits_succeeded"]) for t in turns),
        "edits_missed_target_match": sum(int(s["edits_missed_target"]) for s in sessions) == sum(int(t["edits_missed_target"]) for t in turns),
        "edits_missed_other_match": sum(int(s["edits_missed_other"]) for s in sessions) == sum(int(t["edits_missed_other"]) for t in turns),
        "edit_turns_total_match": sum(int(s["edit_turns_total"]) for s in sessions) == sum(1 for t in turns if int(t["edits_attempted"]) > 0),
        "verified_edit_turns_match": sum(int(s["verified_edit_turns"]) for s in sessions) == sum(1 for t in turns if int(t["edits_attempted"]) > 0 and int(t["verified_after_edit"]) > 0),
        "blind_edits_match": sum(int(s["blind_edits"]) for s in sessions) == sum(int(t["blind_edits"]) for t in turns),
        "reread_after_edit_fail_match": sum(int(s["reread_after_edit_fail_total"]) for s in sessions) == sum(int(t["reread_after_edit_fail"]) for t in turns),
        "thinking_chars_match": sum(int(s["thinking_chars_total"]) for s in sessions) == sum(int(t["thinking_chars"]) for t in turns),
        "primary_reads_match": sum(int(s["primary_reads_total"]) for s in sessions) == sum(int(t["primary_reads"]) for t in turns),
        "distinct_primary_sources_match": sum(int(s["distinct_primary_sources_total"]) for s in sessions) == sum(int(t["distinct_primary_sources"]) for t in turns),
        "falsification_match": sum(int(s["falsification_signals_total"]) for s in sessions) == sum(int(t["falsification_signals"]) for t in turns),
        "self_correction_match": sum(int(s["self_correction_events_total"]) for s in sessions) == sum(int(t["self_correction_events"]) for t in turns),
        "repeat_fail_loops_match": sum(int(s["repeat_fail_loops_total"]) for s in sessions) == sum(int(t["repeat_fail_loops"]) for t in turns),
        "owner_pushback_match": sum(int(s["owner_pushback_turns"]) for s in sessions) == sum(1 for t in turns if t.get("has_next_owner_turn") == 1 and t.get("owner_pushback_next") == 1),
        "owner_eval_match": sum(int(s["owner_eval_turns"]) for s in sessions) == sum(1 for t in turns if t.get("has_next_owner_turn") == 1),
        "peephole_match": sum(int(s["peephole_fragmentation_total"]) for s in sessions) == sum(int(t["peephole_fragmentation_events"]) for t in turns),
        "scope_locks_match": sum(int(s["scope_lock_interrupts_total"]) for s in sessions) == sum(int(t["scope_lock_interrupts"]) for t in turns),
        "other_hook_denies_match": sum(int(s["other_hook_denies_total"]) for s in sessions) == sum(int(t["other_hook_denies"]) for t in turns),
        "stop_blocks_match": sum(int(s["stop_blocks_total"]) for s in sessions) == sum(int(t["stop_blocks"]) for t in turns),
        "pantheon_turns_match": sum(int(s["pantheon_turns"]) for s in sessions) == sum(1 for t in turns if t.get("pantheon_mode") != "none"),
        "pantheon_omni_turns_match": sum(int(s["pantheon_omni_turns"]) for s in sessions) == sum(1 for t in turns if t.get("pantheon_mode") == "omni_world"),
        "pantheon_misroute_match": sum(int(s["pantheon_misroute_turns"]) for s in sessions) == sum(int(t["pantheon_misroute_flag"]) for t in turns),
        "transport_errors_match": sum(int(s["transport_errors_total"]) for s in sessions) == sum(int(t["transport_errors"]) for t in turns),
        "l1_leak_turns_match": sum(int(s["l1_leak_turns"]) for s in sessions) == sum(int(t["l1_leak_flag"]) for t in turns),
        "fifo_drift_match": sum(int(s["fifo_drift_turns"]) for s in sessions) == sum(int(t["fifo_drift_tainted"]) for t in turns),
        "non_negative_counts": nonneg_ok,
        "edits_bounds_ok": edits_bounds_ok,
        "session_bounds_ok": session_bounds_ok,
        "no_orphan_turn_sessions": len(orphan_turn_sessions) == 0,
    }
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "orphan_turn_sessions_count": len(orphan_turn_sessions),
    }
