"""Recursive POSIX & PowerShell command parser for allowlist-first policy (M2, M3).

Splits unquoted newlines (`\\n`, `\\r\\n`), extracts command substitutions (`$(...)` and
backticks), detects I/O redirections and background operators, and recursively unwraps
wrappers (`sudo`, `doas`, `env`, `nohup`, `timeout`, ...) and subshells (`bash -c`,
`sh -c`, `zsh -c`, `cmd /c`, `pwsh -Command`, `powershell -Command`).
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

_POWERSHELL_CMDLET_HINT_RE = re.compile(
    r"(?i)^(?:(?:get|set|new|remove|add|clear|copy|move|rename|invoke|start|stop|"
    r"select|out|write|read|format|measure|test|import|export|convertto|convertfrom|"
    r"resolve|split|join|foreach|where|sort|group|tee|expand|compress)-[a-z]+|"
    r"(?:cmd|pwsh|powershell)(?:\.exe)?)\b"
)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_REDIR_OPS = frozenset({">", ">>", ">|", "&>", "<", "<<", "<<<", "1>", "1>>", "2>", "2>>", "&>>"})
_OUT_REDIR_OPS = frozenset({">", ">>", ">|", "&>", "1>", "1>>", "2>", "2>>", "&>>"})
_REDIR_PREFIX_RE = re.compile(r"^(?:\d|&)?(?:>>?|\|>|<<?<?)(.+)$")

_WRAPPERS = frozenset(
    {
        "sudo",
        "doas",
        "su",
        "runas",
        "pkexec",
        "env",
        "nohup",
        "command",
        "builtin",
        "exec",
        "time",
        "nice",
        "ionice",
        "timeout",
        "stdbuf",
        "setsid",
    }
)
_WRAPPER_FLAGS_WITH_ARG: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-r", "-t", "-c", "-D"}),
    "doas": frozenset({"-u", "-C"}),
    "su": frozenset({"-c", "-s", "-g", "-G"}),
    "env": frozenset({"-u", "-C", "-S"}),
    "nice": frozenset({"-n"}),
    "ionice": frozenset({"-c", "-n", "-p"}),
    "timeout": frozenset({"-k", "-s", "--signal", "--kill-after"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
}
_POSIX_SUBSHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash", "fish"})
_PS_SUBSHELLS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_CMD_SUBSHELLS = frozenset({"cmd", "cmd.exe"})
_MAX_DEPTH = 4


@dataclass(frozen=True)
class ParsedShellCommand:
    segments: tuple[list[str], ...]
    parse_ok: bool
    has_redirection: bool = False
    redirection_targets: tuple[str, ...] = ()
    has_substitution: bool = False
    has_wrapper_or_subshell: bool = False
    has_background: bool = False


def cmd_base(token: str) -> str:
    return token.strip().lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]


def _split_unquoted_lines(command: str) -> tuple[list[str], bool]:
    """Split on unquoted newlines; if a line has an unclosed quote, record parse_ok=False."""
    lines: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    parse_ok = True
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote is not None:
            if ch in ("\\", "`") and quote == '"' and i + 1 < n:
                buf.append(ch)
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
                buf.append(ch)
            elif ch in ("\n", "\r"):
                # Unclosed quote across newline: still recover next line for deny detection
                parse_ok = False
                quote = None
                line = "".join(buf).strip()
                if line:
                    lines.append(line)
                buf.clear()
            else:
                buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n and command[i + 1] not in ("\n", "\r"):
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in ("\n", "\r"):
            line = "".join(buf).strip()
            if line:
                lines.append(line)
            buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    if quote is not None:
        parse_ok = False
    tail = "".join(buf).strip()
    if tail:
        lines.append(tail)
    return lines, parse_ok


def _extract_substitutions(command: str, *, force_powershell: bool) -> tuple[list[str], bool, bool]:
    """Extract `$(...)`, backticks (POSIX), and detect `<(...)`/`>(...)` process substitution."""
    found: list[str] = []
    has_sub = False
    ok = True
    quote: str | None = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\" and not force_powershell and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            quote = None if quote == '"' else '"'
            i += 1
            continue
        if ch == "'" and quote is None:
            quote = "'"
            i += 1
            continue
        if ch in ("<", ">") and quote is None and i + 1 < n and command[i + 1] == "(":
            has_sub = True
            i += 2
            continue
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            has_sub = True
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if command[j] == "(":
                    depth += 1
                elif command[j] == ")":
                    depth -= 1
                j += 1
            if depth == 0:
                inner = command[i + 2 : j - 1].strip()
                if inner:
                    found.append(inner)
                i = j
            else:
                ok = False
                i += 2
            continue
        if ch == "`" and not force_powershell:
            has_sub = True
            end = command.find("`", i + 1)
            if end == -1:
                ok = False
                break
            inner = command[i + 1 : end].strip()
            if inner:
                found.append(inner)
            i = end + 1
            continue
        i += 1
    return found, has_sub, ok


def _tokenize_powershell_line(line: str) -> list[str] | None:
    """Tokenize one PowerShell line preserving backslashes and unescaping backticks (M2)."""
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(line)

    def _flush() -> None:
        if buf:
            tokens.append("".join(buf))
            buf.clear()

    while i < n:
        ch = line[i]
        if quote is not None:
            if ch == "`" and quote == '"' and i + 1 < n:
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "`" and i + 1 < n:
            buf.append(line[i + 1])
            i += 2
            continue
        if ch.isspace():
            _flush()
            i += 1
            continue
        if ch == ";":
            _flush()
            tokens.append(";")
            i += 1
            continue
        if ch in ("&", "|", ">", "<"):
            _flush()
            if i + 1 < n and line[i + 1] == ch:
                tokens.append(ch + ch)
                i += 2
            else:
                tokens.append(ch)
                i += 1
            continue
        buf.append(ch)
        i += 1

    if quote is not None:
        return None
    _flush()
    return tokens


def _tokenize_line(line: str, *, force_powershell: bool) -> list[str] | None:
    if force_powershell or _POWERSHELL_CMDLET_HINT_RE.match(line.strip()):
        return _tokenize_powershell_line(line)
    try:
        lexer = shlex.shlex(line, posix=True, punctuation_chars=";|&><")
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return None


def _split_tokens_into_segments(
    raw_tokens: list[str],
) -> tuple[list[list[str]], bool, list[str], bool]:
    """Split flat token list into segments while extracting redirections and background `&`."""
    segments: list[list[str]] = []
    current: list[str] = []
    has_redir = False
    redir_targets: list[str] = []
    has_bg = False
    i = 0
    n = len(raw_tokens)
    while i < n:
        tok = raw_tokens[i]
        if tok in (";", "&&", "||", "|"):
            if current:
                segments.append(current)
                current = []
            i += 1
            continue
        if tok == "&":
            has_bg = True
            if current:
                segments.append(current)
                current = []
            i += 1
            continue
        if tok in _REDIR_OPS:
            has_redir = True
            if i + 1 < n and tok in _OUT_REDIR_OPS:
                redir_targets.append(raw_tokens[i + 1])
                i += 2
            elif i + 1 < n:
                i += 2
            else:
                i += 1
            continue
        m_pref = _REDIR_PREFIX_RE.match(tok)
        if m_pref and (tok.startswith((">", "<", "1>", "2>", "&>")) or ">" in tok[:3] or "<" in tok[:3]):
            has_redir = True
            if ">" in tok[:3]:
                redir_targets.append(m_pref.group(1))
            i += 1
            continue
        current.append(tok)
        i += 1
    if current:
        segments.append(current)
    return segments, has_redir, redir_targets, has_bg


def _unwrap_wrapper_segment(seg: list[str]) -> tuple[list[str] | None, bool]:
    """Unwrap leading `KEY=VAL` or wrapper command (`sudo`, `env`, `timeout`, ...) if present."""
    if not seg:
        return None, False
    idx = 0
    had_env = False
    while idx < len(seg) and _ENV_ASSIGN_RE.match(seg[idx]):
        had_env = True
        idx += 1
    if had_env:
        return (seg[idx:] if idx < len(seg) else None), True

    base = cmd_base(seg[0])
    if base not in _WRAPPERS:
        return None, False
    i = 1
    flags_with_arg = _WRAPPER_FLAGS_WITH_ARG.get(base, frozenset())
    while i < len(seg):
        tok = seg[i]
        if tok == "--":
            i += 1
            break
        if tok in flags_with_arg:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if base == "env" and _ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        if base == "timeout" and re.match(r"^\d+(?:\.\d+)?[smhd]?$", tok):
            i += 1
            continue
        break
    return (seg[i:] if i < len(seg) else None), True


def _extract_subshell_script(seg: list[str]) -> tuple[str | None, bool]:
    """If seg invokes `bash -c`, `cmd /c`, or `pwsh -Command`, return (script, force_ps)."""
    if len(seg) < 3:
        return None, False
    base = cmd_base(seg[0])
    if base in _POSIX_SUBSHELLS:
        for i in range(1, len(seg) - 1):
            t = seg[i]
            if t == "-c" or (t.startswith("-") and not t.startswith("--") and "c" in t[1:]):
                return seg[i + 1], False
    elif base in _CMD_SUBSHELLS:
        for i in range(1, len(seg) - 1):
            if seg[i].lower() in ("/c", "/k"):
                return seg[i + 1], True
    elif base in _PS_SUBSHELLS:
        for i in range(1, len(seg) - 1):
            if seg[i].lower() in ("-c", "-command", "-cmd"):
                return seg[i + 1], True
    return None, False


def _parse_recursive(command: str, *, force_powershell: bool, depth: int) -> ParsedShellCommand:
    if depth > _MAX_DEPTH:
        return ParsedShellCommand(segments=(), parse_ok=False, has_wrapper_or_subshell=True)
    stripped = command.strip()
    if not stripped:
        return ParsedShellCommand(segments=(), parse_ok=True)

    all_segments: list[list[str]] = []
    redir_targets: list[str] = []
    has_redir = False
    has_sub = False
    has_wrap = False
    has_bg = False

    is_ps_tokenize = force_powershell or bool(_POWERSHELL_CMDLET_HINT_RE.match(stripped))
    lines, parse_ok = _split_unquoted_lines(stripped)
    sub_payloads, sub_found, sub_ok = _extract_substitutions(stripped, force_powershell=force_powershell)
    has_sub = has_sub or sub_found
    parse_ok = parse_ok and sub_ok

    for line in lines:
        toks = _tokenize_line(line, force_powershell=is_ps_tokenize)
        if toks is None:
            parse_ok = False
            continue
        segs, r_hit, r_tgts, bg_hit = _split_tokens_into_segments(toks)
        has_redir = has_redir or r_hit
        redir_targets.extend(r_tgts)
        has_bg = has_bg or bg_hit
        for seg in segs:
            all_segments.append(seg)
            # Unwrap wrappers iteratively
            cur = seg
            for _ in range(_MAX_DEPTH):
                inner, is_wrap = _unwrap_wrapper_segment(cur)
                if not is_wrap:
                    break
                has_wrap = True
                if not inner:
                    break
                all_segments.append(inner)
                cur = inner
            # Unwrap subshell script recursively
            script, sub_ps = _extract_subshell_script(cur)
            if script is not None:
                has_wrap = True
                nested = _parse_recursive(script, force_powershell=sub_ps, depth=depth + 1)
                all_segments.extend(nested.segments)
                parse_ok = parse_ok and nested.parse_ok
                has_redir = has_redir or nested.has_redirection
                redir_targets.extend(nested.redirection_targets)
                has_sub = has_sub or nested.has_substitution
                has_bg = has_bg or nested.has_background

    for sub_cmd in sub_payloads:
        nested = _parse_recursive(sub_cmd, force_powershell=force_powershell, depth=depth + 1)
        all_segments.extend(nested.segments)
        parse_ok = parse_ok and nested.parse_ok
        has_redir = has_redir or nested.has_redirection
        redir_targets.extend(nested.redirection_targets)
        has_wrap = has_wrap or nested.has_wrapper_or_subshell
        has_bg = has_bg or nested.has_background

    return ParsedShellCommand(
        segments=tuple(all_segments),
        parse_ok=parse_ok,
        has_redirection=has_redir,
        redirection_targets=tuple(redir_targets),
        has_substitution=has_sub,
        has_wrapper_or_subshell=has_wrap,
        has_background=has_bg,
    )


def parse_shell_command(command: str, *, force_powershell: bool = False) -> ParsedShellCommand:
    """Parse POSIX or PowerShell command into recursively unwrapped segments and flags (M2/M3)."""
    return _parse_recursive(command, force_powershell=force_powershell, depth=0)
