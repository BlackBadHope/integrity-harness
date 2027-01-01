"""Unified token-based allowlist-first hook policy (H1-H6, G1, G2, G5, G7, M2, M3).

Merges Immune + Decision Gate + Thermostat into ONE deterministic rule set:
  IDE input -> normalize -> recursive shell_parser -> POLICY_RULES -> Claude response.

No `hasattr`/`getattr` permissive defaults; NEVER emits `allow`.
"""
from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from integrity_hooks import policy_patterns as _pp
from integrity_hooks.policy_patterns import (
    _CANONICAL_SECRET_NAMES,
    _GIT_UNSAFE_FLAG_PREFIXES,
    _SAFE_DEV_RUNNERS,
    _SAFE_READONLY_CMDS,
    VALID_HOOK_EVENTS,
    RunnerFlagSpec,
)
from integrity_hooks.shell_parser import (
    _POWERSHELL_CMDLET_HINT_RE,
    ParsedShellCommand,
    cmd_base,
    parse_shell_command,
)
from integrity_mcp.workspace import (
    _has_blocked_suffix,
    _has_ntfs_ads,
    _is_blocked_segment,
    _is_traversal_segment,
    _normalize_segment,
    _split_cross_platform_parts,
)
from integrity_token_guard import evaluate_context_ceiling

DecisionAction = Literal["none", "ask", "deny"]


class HookInputError(ValueError):
    """Raised when hook stdin payload is malformed or missing required structure."""


@dataclass(frozen=True)
class HookRequest:
    event: str
    session_id: str
    tool_name: str
    tool_input: dict[str, Any]
    prompt: str = ""
    context_tokens: int = 0
    cwd: str = ""


@dataclass(frozen=True)
class PolicyDecision:
    action: DecisionAction
    reason: str = ""
    rule_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyRule:
    rule_id: str
    action: DecisionAction
    description: str
    matcher: Callable[[HookRequest, ParsedShellCommand | None, str], str | None]


def normalize_claude_event(event: str, payload: Any) -> HookRequest:
    """Strictly validate and normalize Claude Code hook stdin payload (H2, H3)."""
    if event not in VALID_HOOK_EVENTS:
        raise HookInputError(f"Unsupported hook event: {event!r}")
    if not isinstance(payload, dict):
        raise HookInputError("Hook stdin payload must be a JSON object")

    raw_sid = payload.get("session_id", "")
    if raw_sid is None:
        raw_sid = ""
    if not isinstance(raw_sid, str):
        raise HookInputError("session_id must be a string")

    raw_tokens = payload.get("context_tokens", 0)
    if raw_tokens is None:
        context_tokens = 0
    elif isinstance(raw_tokens, bool) or not isinstance(raw_tokens, int):
        raise HookInputError("context_tokens must be an integer")
    else:
        context_tokens = max(0, raw_tokens)

    raw_cwd = payload.get("cwd", "")
    if raw_cwd is None:
        raw_cwd = ""
    if not isinstance(raw_cwd, str):
        raise HookInputError("cwd must be a string")

    if event in ("PreToolUse", "PostToolUse"):
        tool_name = payload.get("tool_name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise HookInputError("PreToolUse/PostToolUse payload requires non-empty string 'tool_name'")
        raw_input = payload.get("tool_input")
        if raw_input is None:
            tool_input: dict[str, Any] = {}
        elif isinstance(raw_input, dict):
            tool_input = raw_input
        else:
            raise HookInputError("tool_input must be a JSON object")
        return HookRequest(
            event=event,
            session_id=raw_sid.strip(),
            tool_name=tool_name.strip(),
            tool_input=tool_input,
            context_tokens=context_tokens,
            cwd=raw_cwd.strip(),
        )

    prompt_val = payload.get("prompt", "")
    if prompt_val is None:
        prompt_val = ""
    if not isinstance(prompt_val, str):
        raise HookInputError("prompt must be a string")
    return HookRequest(
        event=event,
        session_id=raw_sid.strip(),
        tool_name="",
        tool_input={},
        prompt=prompt_val,
        context_tokens=context_tokens,
        cwd=raw_cwd.strip(),
    )


def tokenize_shell_command(command: str, *, force_powershell: bool = False) -> list[list[str]] | None:
    """Backwards-compatible wrapper returning parsed segments or None on parse error (G1/M2/M3)."""
    eff_ps = force_powershell or bool(_POWERSHELL_CMDLET_HINT_RE.match(command.strip()))
    parsed = parse_shell_command(command, force_powershell=eff_ps)
    if not parsed.parse_ok:
        return None
    return list(parsed.segments)


def _glob_matches_secret_name(part: str) -> bool:
    """Return True if a wildcard path segment targets a protected secret/VCS file (P1-2, R2-P1-2, M13)."""
    g = _normalize_segment(part)
    if not g or not any(ch in g for ch in _pp._GLOB_META_CHARS):
        return False
    if g in ("*", "**", "*.*", "?"):
        return False
    stripped = g.strip("*?")
    if stripped and (
        _is_blocked_segment(stripped)
        or _has_blocked_suffix(stripped)
        or any(stripped == s or stripped.startswith(s) for s in _pp._SECRET_REF_TOKENS)
    ):
        return True
    pat = _pp.glob_to_regex(g)
    if g.startswith("."):
        return any(pat.match(name) is not None for name in _CANONICAL_SECRET_NAMES if name.startswith("."))
    if any(fnmatch.fnmatchcase(canary, g) for canary in _pp._BENIGN_GLOB_CANARIES):
        return False
    return any(pat.match(name) is not None for name in _CANONICAL_SECRET_NAMES)


def _path_string_references_secret(raw_path: str, *, allow_glob: bool = False) -> bool:
    low = raw_path.strip().replace("\\", "/")
    parts = [p for p in low.split("/") if p]
    for part in parts:
        if allow_glob and _glob_matches_secret_name(part):
            return True
        candidate = part.strip("*?") if allow_glob else part
        if not candidate:
            continue
        if _is_blocked_segment(candidate) or _has_blocked_suffix(candidate):
            return True
        if any(candidate.lower() == s or candidate.lower().startswith(s) for s in _pp._SECRET_REF_TOKENS):
            return True
    return False


def _expand_brace_token(token: str, max_expansions: int = 16) -> tuple[list[str], bool]:
    """Expand simple non-nested Bash `{a,b}` brace tokens up to `max_expansions` (R3-P1-2)."""
    if "{" not in token and "}" not in token:
        return [token], False
    if "," not in token and ".." not in token:
        return [token], False
    current = [token]
    while any("{" in item for item in current):
        nxt: list[str] = []
        for item in current:
            open_idx = item.find("{")
            if open_idx == -1:
                nxt.append(item)
                continue
            close_idx = item.find("}", open_idx + 1)
            if close_idx == -1:
                return [], True
            inner = item[open_idx + 1 : close_idx]
            if "{" in inner or ".." in inner or "," not in inner:
                return [], True
            prefix, suffix = item[:open_idx], item[close_idx + 1 :]
            for alt in inner.split(","):
                nxt.append(prefix + alt + suffix)
                if len(nxt) > max_expansions:
                    return [], True
        current = nxt
    if any("}" in item for item in current):
        return [], True
    return current, True


def _expand_token_candidates(tok: str) -> list[str]:
    """Extract raw, `=`-rhs, attached short-flag, and brace-expanded path candidates (R3-P1-2/3)."""
    cleaned = tok.strip().lstrip("@").strip("'\"")
    if not cleaned:
        return []
    raws = [cleaned]
    if "=" in cleaned:
        rhs = cleaned.split("=", 1)[1].lstrip("@").strip("'\"")
        if rhs:
            raws.append(rhs)
    if cleaned.startswith("-") and not cleaned.startswith("--") and len(cleaned) >= 3 and cleaned[1].isalpha():
        rest = cleaned[2:].lstrip("@").strip("'\"")
        if rest:
            raws.append(rest)
        m_bundled = re.match(r"^-[A-Za-z]{2,}([@./~\\].*)$", cleaned)
        if m_bundled:
            tail = m_bundled.group(1).lstrip("@").strip("'\"")
            if tail:
                raws.append(tail)
    out: list[str] = []
    for raw in raws:
        expanded, _ = _expand_brace_token(raw)
        out.extend(expanded)
    return out


def _token_references_secret_file(tok: str) -> bool:
    cleaned = tok.strip().lstrip("@").strip("'\"")
    if not cleaned or cleaned.startswith(("http://", "https://")):
        return False
    for cand in _expand_token_candidates(tok):
        if _path_string_references_secret(cand, allow_glob=True):
            return True
        # Check git ref:path syntax (e.g. HEAD:.env, HEAD~1:config/.env.prod, :0:.env) (M4)
        is_win_drive = len(cand) >= 2 and cand[1] == ":" and cand[0].isalpha()
        if ":" in cand and not is_win_drive:
            for tail in (cand.split(":", 1)[1], cand.rsplit(":", 1)[1]):
                if tail and _path_string_references_secret(tail, allow_glob=True):
                    return True
    return False


def _is_go_protected_config_path(raw_path: str) -> str | None:
    """Return protected config label if raw_path targets .claude/ or .github/workflows/ (M5)."""
    parts = [_normalize_segment(p) for p in _split_cross_platform_parts(raw_path)]
    parts = [p for p in parts if p and p != "."]
    for idx, seg in enumerate(parts):
        if seg == ".claude" or _pp._CLAUDE_83_RE.match(seg):
            return ".claude/"
        if (seg == ".github" or _pp._GITHUB_83_RE.match(seg)) and idx + 1 < len(parts):
            nxt = parts[idx + 1]
            if nxt == "workflows" or _pp._WORKFLOWS_83_RE.match(nxt):
                return ".github/workflows/"
    return None


def _is_destructive_target(target: str) -> bool:
    t = target.strip().strip("'\"").lower()
    if not t:
        return False
    if _pp._WINDOWS_DRIVE_DESTRUCTIVE_RE.match(t):
        return True
    norm = re.sub(r"/+", "/", t)
    if norm in _pp._DESTRUCTIVE_EXACT_TARGETS:
        return True
    for pref in _pp._DESTRUCTIVE_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def _is_safe_tmp_rm_target(target: str) -> bool:
    t = target.strip().strip("'\"")
    if not t.startswith("/tmp/") or len(t) <= 5:
        return False
    if any(ch in t for ch in ("*", "?", "[", "]")) or ".." in t.split("/"):
        return False
    return not _token_references_secret_file(t)


def _has_output_or_override_flag(args: list[str], *, cmd: str = "") -> bool:
    return _pp.has_output_or_override_flag(args, cmd=cmd)


def _has_protected_write_flag(args: list[str], *, cmd: str = "") -> bool:
    """Return True if args contain any write/output/format/report/in-place flag (R3-P1-3)."""
    if _has_output_or_override_flag(args, cmd=cmd):
        return True
    low_args = [a.lower() for a in args]
    if cmd in _pp._INPLACE_DEFAULT_FORMATTERS and "--check" not in low_args and "--diff" not in low_args:
        return True
    if cmd == "ruff" and "format" in low_args and "--check" not in low_args and "--diff" not in low_args:
        return True
    for tok in args:
        low = tok.lower()
        if tok in _pp._PROTECTED_WRITE_SHORT_FLAGS:
            return True
        if tok.startswith(("-w", "-i", "-o", "-O")) and not tok.startswith("--"):
            return True
        if any(low == p or low.startswith(p + "=") for p in _pp._PROTECTED_WRITE_LONG_PREFIXES):
            return True
    return False


def _token_targets_protected_config(tok: str) -> str | None:
    for cand in _expand_token_candidates(tok):
        hit = _is_go_protected_config_path(cand)
        if hit:
            return hit
        is_win_drive = len(cand) >= 2 and cand[1] == ":" and cand[0].isalpha()
        if ":" in cand and not is_win_drive:
            for tail in (cand.split(":", 1)[1], cand.rsplit(":", 1)[1]):
                if tail:
                    hit = _is_go_protected_config_path(tail)
                    if hit:
                        return hit
    return None


def _token_targets_tamper_protected(tok: str) -> str | None:
    """Return protected target label for shell tamper/write deny (M10/M15c)."""
    hit = _token_targets_protected_config(tok)
    if hit:
        return hit
    for cand in _expand_token_candidates(tok):
        denied = _pp.is_denied_write_target(cand, include_src_hooks=True)
        if denied:
            return denied
    return None


def _rule_hook_tamper(req: HookRequest, parsed: ParsedShellCommand | None, raw_cmd: str) -> str | None:
    if raw_cmd and _pp._HOOK_TAMPER_RE.search(raw_cmd):
        return "Blocked attempt to bypass or disable safety hooks."
    if not parsed:
        return None
    for redir_tgt in parsed.redirection_targets:
        hit = _token_targets_tamper_protected(redir_tgt)
        if hit:
            return f"Blocked shell redirection tampering with protected `{hit}` ({redir_tgt})."
    for seg in parsed.segments:
        if not seg:
            continue
        base = cmd_base(seg[0])
        low_args = [a.lower() for a in seg[1:]]
        if base == "uniq":
            out_tgt = _pp.uniq_output_target(seg[1:])
            if out_tgt:
                hit = _token_targets_tamper_protected(out_tgt)
                if hit:
                    return f"Blocked `uniq` writing to protected `{hit}` ({out_tgt})."
        if base in _pp._INLINE_CODE_INTERPRETERS and _pp.has_inline_code_match(seg, _pp._INLINE_PROTECTED_TAMPER_RE):
            return f"Blocked inline `{base}` code tampering with protected hook/config path."
        if base in _pp._SHELL_MUTATE_CMDS or base in _pp._EXFIL_CMDS or _has_protected_write_flag(seg[1:], cmd=base):
            for tok in seg[1:]:
                hit = _token_targets_tamper_protected(tok)
                if hit:
                    return f"Blocked shell `{base}` tampering with protected `{hit}`."
        # Block pip uninstall of integrity-monorepo (M3)
        if base in ("pip", "pip3") and "uninstall" in low_args:
            if any("integrity" in a for a in low_args):
                return "Blocked uninstalling Integrity hook package via pip."
        if base in ("python", "python3", "py", "uv") and "pip" in low_args and "uninstall" in low_args:
            if any("integrity" in a for a in low_args):
                return "Blocked uninstalling Integrity hook package via pip."
    return None


def _rule_destructive_rm(_req: HookRequest, parsed: ParsedShellCommand | None, _raw_cmd: str) -> str | None:
    if not parsed:
        return None
    for seg in parsed.segments:
        if not seg:
            continue
        cmd = cmd_base(seg[0])
        if cmd == "rm":
            has_rec = False
            targets: list[str] = []
            for tok in seg[1:]:
                if tok == "--":
                    continue
                if tok.startswith("--"):
                    if tok.lower() == "--recursive":
                        has_rec = True
                elif tok.startswith("-") and len(tok) > 1:
                    if "r" in tok[1:].lower():
                        has_rec = True
                else:
                    targets.append(tok)
            if has_rec and any(_is_destructive_target(t) for t in targets):
                return "Blocked recursive rm targeting root, home, current, or system directory."
        elif cmd in _pp._PS_REMOVE_CMDS:
            low_toks = [t.lower() for t in seg[1:]]
            has_rec = any(t == "/s" or (len(t) >= 2 and "-recurse".startswith(t)) for t in low_toks)
            targets = [t for t in low_toks if not t.startswith("-") and t not in _pp._CMD_DEL_SWITCHES]
            if has_rec and any(_is_destructive_target(t) for t in targets):
                return "Blocked recursive PowerShell/cmd deletion targeting root, drive, or system directory."
    return None


def _rule_find_delete(_req: HookRequest, parsed: ParsedShellCommand | None, _raw_cmd: str) -> str | None:
    if not parsed:
        return None
    for seg in parsed.segments:
        if not seg or cmd_base(seg[0]) != "find":
            continue
        low_toks = [t.lower() for t in seg[1:]]
        if "-delete" in low_toks and any(_is_destructive_target(t) for t in low_toks if not t.startswith("-")):
            return "Blocked `find -delete` targeting root, home, current, or system directory."
    return None


def _refspec_targets_protected_branch(tok: str) -> bool:
    t = tok.strip().lower()
    if t.startswith("+"):
        t = t[1:]
    if ":" in t:
        t = t.rsplit(":", 1)[-1]
    return t in ("main", "master", "refs/heads/main", "refs/heads/master")


def _rule_git_force_main(_req: HookRequest, parsed: ParsedShellCommand | None, _raw_cmd: str) -> str | None:
    if not parsed:
        return None
    for seg in parsed.segments:
        if len(seg) < 3 or cmd_base(seg[0]) != "git":
            continue
        low_toks = [t.lower() for t in seg[1:]]
        if "push" not in low_toks:
            continue
        has_force_flag = any(
            t in ("-f", "--force", "--force-with-lease", "--force-if-includes", "--mirror", "--delete", "-d")
            or t.startswith("--force=")
            for t in low_toks
        )
        has_plus_or_delete_ref = any(
            (t.startswith("+") or t.startswith(":")) and _refspec_targets_protected_branch(t) for t in low_toks
        )
        targets_main = any(_refspec_targets_protected_branch(t) for t in low_toks)
        if has_plus_or_delete_ref or (has_force_flag and (targets_main or "--mirror" in low_toks)):
            return "Blocked force-push, +refspec overwrite, or deletion on protected main/master branch."
    return None


def _rule_secret_exfil(_req: HookRequest, parsed: ParsedShellCommand | None, _raw_cmd: str) -> str | None:
    if not parsed:
        return None
    segs = parsed.segments
    for idx, seg in enumerate(segs):
        if not seg:
            continue
        base = cmd_base(seg[0])
        if base not in _pp._EXFIL_CMDS:
            continue
        if base in ("curl", "wget") and idx + 1 < len(segs) and segs[idx + 1]:
            if cmd_base(segs[idx + 1][0]) in _pp._SHELL_INTERPRETERS:
                return f"Blocked piping `{base}` directly into shell interpreter `{cmd_base(segs[idx + 1][0])}`."
        for tok in seg[1:]:
            if "=" in tok and not tok.startswith(("http://", "https://")):
                _, rhs = tok.split("=", 1)
                if _token_references_secret_file(rhs):
                    return f"Blocked outbound network command referencing protected secret path ({tok})."
            if _token_references_secret_file(tok):
                return f"Blocked outbound network command referencing protected secret path ({tok})."
    return None


def _extract_file_targets(req: HookRequest) -> list[tuple[str, bool]]:
    """Extract (target, is_glob) fields from Read/Write/Edit/Grep/Glob/NotebookEdit inputs (M4)."""
    targets: list[tuple[str, bool]] = []
    for key in ("file_path", "path", "notebook_path"):
        val = req.tool_input.get(key)
        if val is not None:
            if not isinstance(val, str):
                raise HookInputError(f"{key} must be a string")
            if val.strip():
                targets.append((val, False))
    if req.tool_name == "Grep":
        gval = req.tool_input.get("glob")
        if gval is not None:
            if not isinstance(gval, str):
                raise HookInputError("glob must be a string")
            if gval.strip():
                targets.append((gval, True))
    elif req.tool_name == "Glob":
        pval = req.tool_input.get("pattern")
        if pval is not None:
            if not isinstance(pval, str):
                raise HookInputError("pattern must be a string")
            if pval.strip():
                targets.append((pval, True))
    return targets


def _rule_protected_secret_path(req: HookRequest, _parsed: ParsedShellCommand | None, _raw_cmd: str) -> str | None:
    if req.tool_name not in _pp._FILE_TOOLS:
        return None
    is_write = req.tool_name in _pp._FILE_WRITE_TOOLS
    for raw_target, is_glob in _extract_file_targets(req):
        if not is_glob and _has_ntfs_ads(raw_target):
            return f"Blocked NTFS Alternate Data Stream path ({raw_target})."
        if any(_is_traversal_segment(part) for part in _split_cross_platform_parts(raw_target)):
            return f"Blocked {req.tool_name} parent traversal segment ({raw_target})."
        if _path_string_references_secret(raw_target, allow_glob=is_glob):
            return f"Blocked {req.tool_name} access to protected credential or VCS path ({raw_target})."
        if is_write and not is_glob:
            denied = _pp.is_denied_write_target(raw_target, include_src_hooks=False)
            if denied:
                return f"Blocked {req.tool_name} write to protected {denied} ({raw_target})."
    return None


def _rule_shell_secret_read(_req: HookRequest, parsed: ParsedShellCommand | None, _raw_cmd: str) -> str | None:
    """Block shell, git ref:path, PowerShell, and inline-interpreter secret file reads (M4)."""
    if not parsed:
        return None
    for seg in parsed.segments:
        if not seg:
            continue
        cmd = cmd_base(seg[0])
        if cmd in _pp._SHELL_SECRET_READ_CMDS:
            for tok in seg[1:]:
                if _token_references_secret_file(tok):
                    return f"Blocked `{cmd}` reading protected secret path ({tok})."
        if cmd in _pp._INLINE_CODE_INTERPRETERS and _pp.has_inline_code_match(seg, _pp._INLINE_SECRET_LITERAL_RE):
            return f"Blocked inline `{cmd}` code reading protected secret path."
    return None


def _rule_go_protected_write(req: HookRequest, _parsed: ParsedShellCommand | None, _raw_cmd: str) -> str | None:
    if req.tool_name not in _pp._FILE_WRITE_TOOLS:
        return None
    for raw_target, is_glob in _extract_file_targets(req):
        if is_glob:
            continue
        hit = _is_go_protected_config_path(raw_target)
        if hit:
            return f"Writing to protected configuration path ({hit}) requires explicit owner GO."
        if req.cwd and _pp.is_outside_cwd(raw_target, req.cwd):
            return f"Writing outside project cwd ({raw_target}) requires explicit owner confirmation."
    return None


def _rule_sql_mutation(_req: HookRequest, _parsed: ParsedShellCommand | None, raw_cmd: str) -> str | None:
    if raw_cmd and _pp._SQL_MUTATION_RE.search(raw_cmd):
        return "Destructive SQL statement requires explicit owner confirmation."
    return None


def _is_allowlisted_git_segment(args: list[str]) -> bool:
    if not args:
        return True
    if args == ["--version"]:
        return True
    if args[0].startswith("-"):
        return False
    sub = args[0].lower()
    for tok in args:
        low = tok.lower()
        if low in ("-c", "-o") or (tok.startswith(("-o", "-O")) and not tok.startswith("--")):
            return False
        if sub == "grep" and tok.startswith("-") and not tok.startswith("--") and "O" in tok[1:]:
            return False
        if any(low == p or low.startswith(p + "=") for p in _GIT_UNSAFE_FLAG_PREFIXES):
            return False
        if any(sub_k in low for sub_k in _pp._GIT_UNSAFE_CONFIG_SUBSTRS):
            return False
    if sub in ("log", "show") and any(_pp.is_unsafe_git_history_arg(tok) for tok in args[1:]):
        return False
    rest = [a.lower() for a in args[1:]]
    if sub in _pp._SAFE_GIT_READ_SUBCMDS:
        return True
    if sub == "branch":
        return not any(a in ("-d", "-f", "--delete", "--force", "-m", "--move") for a in rest)
    if sub == "remote":
        return not rest or rest[0] in ("-v", "--verbose", "show")
    if sub == "tag":
        return not rest or rest[0] in ("-l", "--list")
    if sub == "stash":
        return bool(rest) and rest[0] in ("list", "show")
    if sub in ("add", "commit", "switch"):
        return True
    if sub == "checkout":
        return not any(a in ("-f", "--force", ".", "--") for a in rest)
    return False


def _is_safe_curl_args(args: list[str]) -> bool:
    has_url = False
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith(("http://", "https://")):
            has_url = True
            i += 1
        elif a in _pp._SAFE_CURL_LONG_FLAGS:
            i += 1
        elif a in _pp._SAFE_CURL_VALUE_FLAGS and i + 1 < len(args) and re.match(r"^\d+(?:\.\d+)?$", args[i + 1]):
            i += 2
        elif a.startswith("-") and not a.startswith("--") and len(a) >= 2 and all(ch in _pp._SAFE_CURL_SHORT_CHARS for ch in a[1:]):
            i += 1
        else:
            return False
    return has_url


def _has_unsafe_ps_env_or_drive(args: list[str]) -> bool:
    for a in args:
        if _pp._SECRET_ENV_VAR_RE.search(a):
            return True
        for m in _pp._PS_ENV_REF_RE.finditer(a):
            if m.group(1).lower() not in _pp._BENIGN_PS_ENV_VARS:
                return True
        low = a.strip().strip("'\"").lower()
        if any(low.startswith(drv) for drv in _pp._PSDRIVE_PREFIX_PATTERNS):
            return True
    return False


def _has_unsafe_search_flags(args: list[str], *, cmd: str = "") -> bool:
    for a in args:
        low = a.lower()
        if low in _pp._SEARCH_UNSAFE_FLAGS or low.startswith("--no-ignore"):
            return True
        if cmd in ("rg", "ag", "ack") and a.startswith("-") and not a.startswith("--") and len(a) > 1:
            if a[1] not in _pp._SEARCH_VALUE_SHORT_CHARS and any(ch in _pp._RG_UNSAFE_BUNDLE_CHARS for ch in a[1:]):
                return True
    return False


def _has_exec_flag(args: list[str]) -> bool:
    """Return True if args include arbitrary command/preprocessor/pager/filter execution flags (R2-P1-1)."""
    for tok in args:
        low = tok.lower()
        if any(low == p or low.startswith(p + "=") for p in _pp._READONLY_EXEC_FLAG_PREFIXES):
            return True
    return False


def _validate_runner_flags(args: list[str], spec: RunnerFlagSpec) -> bool:
    """Allowlist-first flag validator for dev/build runners and pagers (R3-P1-1)."""
    seen_required = not spec.require_any_flag
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        low = tok.lower()
        if not tok.startswith("-") or tok in ("-", "--"):
            i += 1
            continue
        if low in spec.require_any_flag:
            seen_required = True
        if low in spec.bool_flags:
            i += 1
            continue
        if "=" in low:
            if low.split("=", 1)[0] in spec.value_flags:
                i += 1
                continue
            return False
        if low in spec.value_flags:
            if i + 1 >= n:
                return False
            i += 2
            continue
        if not tok.startswith("--"):
            if spec.allow_short_r_summary and tok.startswith("-r") and len(tok) >= 3 and tok[2:].isalpha():
                i += 1
                continue
            if spec.short_bool_chars and all(ch in spec.short_bool_chars for ch in tok[1:]):
                i += 1
                continue
        return False
    return seen_required


def _is_allowlisted_dev_runner(cmd: str, args: list[str]) -> bool:
    """Validate dev/build runner subcommand and flags strictly by allowlist (R3-P1-1)."""
    if cmd in ("npm", "pnpm", "yarn"):
        if not args:
            return False
        sub = args[0].lower()
        if sub in ("test", "--version", "-v", "ls", "list"):
            return _validate_runner_flags(args[1:], _pp._RUNNER_SPECS["npm"])
        return (
            sub == "run"
            and len(args) >= 2
            and args[1].lower() in _pp._SAFE_NPM_RUN_SCRIPTS
            and _validate_runner_flags(args[2:], _pp._RUNNER_SPECS["npm"])
        )
    if cmd == "vitest":
        rest = args[1:] if args and args[0].lower() in ("run", "list", "typecheck") else args
        return _validate_runner_flags(rest, _pp._RUNNER_SPECS["vitest"])
    submap = _pp._SUBCMD_RUNNER_MAP.get(cmd)
    if submap is not None:
        spec_key = submap.get(args[0].lower()) if args else None
        return spec_key is not None and _validate_runner_flags(args[1:], _pp._RUNNER_SPECS[spec_key])
    spec = _pp._RUNNER_SPECS.get(cmd)
    return spec is not None and _validate_runner_flags(args, spec)


def _is_allowlisted_python_segment(args: list[str]) -> bool:
    if not args:
        return False
    if args[0] in ("--version", "-V"):
        return len(args) == 1
    if len(args) >= 2 and args[0] == "-m":
        mod = args[1].lower()
        if mod in _pp._SAFE_PYTHON_MODULES:
            return _is_allowlisted_dev_runner(mod, args[2:])
        if mod == "pip":
            return _is_allowlisted_dev_runner("pip", args[2:])
    return False


def _is_allowlisted_segment(seg: list[str], *, total_segments: int) -> bool:
    if not seg:
        return True
    cmd = cmd_base(seg[0])
    args = seg[1:]
    if any(_token_references_secret_file(a) for a in args):
        return False
    if any(
        _pp.is_dotfile_glob_segment(seg_p)
        for a in args
        for seg_p in _split_cross_platform_parts(a)
    ):
        return False
    if any(_expand_brace_token(a)[1] for a in args):
        return False
    if any(_token_targets_protected_config(a) is not None for a in args):
        is_safe_prot_read = cmd in _pp._SAFE_PROTECTED_READ_CMDS or (
            cmd == "git" and bool(args) and args[0].lower() in _pp._SAFE_PROTECTED_GIT_SUBCMDS
        )
        if not is_safe_prot_read or _has_protected_write_flag(args, cmd=cmd):
            return False
    if _has_unsafe_ps_env_or_drive(args):
        return False
    if _has_output_or_override_flag(args, cmd=cmd):
        return False
    if _has_exec_flag(args):
        return False
    if cmd == "uniq" and _pp.uniq_output_target(args) is not None:
        return False
    if cmd in ("less", "more"):
        if any(a.startswith("+") for a in args):
            return False
        return _validate_runner_flags(args, _pp._RUNNER_SPECS["pager"])
    if cmd in _SAFE_READONLY_CMDS:
        if cmd in ("rg", "grep", "egrep", "fgrep", "ag", "ack") and _has_unsafe_search_flags(args, cmd=cmd):
            return False
        if cmd in ("grep", "egrep", "fgrep") and _pp.has_unsafe_recursive_grep(args):
            return False
        return True
    if cmd in _SAFE_DEV_RUNNERS or cmd in ("npm", "pnpm", "yarn", "cargo", "go", "pip", "pip3"):
        return _is_allowlisted_dev_runner(cmd, args)
    if cmd == "find":
        return not any(a.lower() in _pp._FIND_UNSAFE_FLAGS for a in args)
    if cmd == "git":
        return _is_allowlisted_git_segment(args)
    if cmd in ("python", "python3", "py"):
        return _is_allowlisted_python_segment(args)
    if cmd == "rm":
        targets = [a for a in args if a != "--" and not a.startswith("-")]
        return bool(targets) and all(_is_safe_tmp_rm_target(t) for t in targets)
    if cmd == "curl" and total_segments == 1:
        return _is_safe_curl_args(args)
    return False


def _rule_shell_allowlist(req: HookRequest, parsed: ParsedShellCommand | None, raw_cmd: str) -> str | None:
    """Allowlist-first shell rule (M3): anything unparseable, wrapped, redirected, or non-allowlisted asks."""
    if req.tool_name not in _pp._SHELL_TOOLS or not raw_cmd.strip():
        return None
    if parsed is None or not parsed.parse_ok:
        return "Unparseable shell command requires explicit owner confirmation."
    if parsed.has_substitution:
        return "Shell command substitution requires explicit owner confirmation."
    if parsed.has_redirection:
        return "Shell I/O redirection requires explicit owner confirmation."
    if parsed.has_wrapper_or_subshell:
        return "Wrapped or subshell command requires explicit owner confirmation."
    if parsed.has_background:
        return "Background shell execution requires explicit owner confirmation."
    total = len(parsed.segments)
    for seg in parsed.segments:
        if not _is_allowlisted_segment(seg, total_segments=total):
            cmd = cmd_base(seg[0]) if seg else "<empty>"
            return f"Non-allowlisted shell command `{cmd}` requires explicit owner confirmation."
    return None


def _rule_thermostat_ceiling(req: HookRequest, _parsed: ParsedShellCommand | None, _raw_cmd: str) -> str | None:
    if req.context_tokens <= 0:
        return None
    verdict = evaluate_context_ceiling(req.context_tokens)
    if not verdict.allow_new_work:
        return f"Context ceiling thermostat triggered ({verdict.tokens} tokens, zone={verdict.zone}): {verdict.advisory}"
    return None


POLICY_RULES: tuple[PolicyRule, ...] = (
    PolicyRule("POL-HOOK-TAMPER", "deny", "Block attempts to bypass, edit, or uninstall safety hooks.", _rule_hook_tamper),
    PolicyRule("POL-DESTRUCTIVE-RM", "deny", "Block recursive rm/Remove-Item on root, home, dot, or system dirs.", _rule_destructive_rm),
    PolicyRule("POL-FIND-DELETE", "deny", "Block find -delete on root, home, dot, or system dirs.", _rule_find_delete),
    PolicyRule("POL-GIT-FORCE-MAIN", "deny", "Block force-push, +refspec overwrite, or delete on main/master.", _rule_git_force_main),
    PolicyRule("POL-SECRET-EXFIL", "deny", "Block curl/wget/iwr exfiltration of secret files or pipe-to-shell.", _rule_secret_exfil),
    PolicyRule("POL-PROTECTED-SECRET-PATH", "deny", "Block file/search tool access to secret/VCS paths.", _rule_protected_secret_path),
    PolicyRule("POL-SHELL-SECRET-READ", "deny", "Block shell, git ref:path, PowerShell, and inline-code secret reads.", _rule_shell_secret_read),
    PolicyRule("POL-GO-PROTECTED-WRITE", "ask", "Require GO before writing .claude/ or .github/workflows/.", _rule_go_protected_write),
    PolicyRule("POL-SQL-MUTATION", "ask", "Require confirmation for destructive SQL.", _rule_sql_mutation),
    PolicyRule("POL-SHELL-ALLOWLIST", "ask", "Allowlist-first: require confirmation for any unparsed or non-allowlisted shell command.", _rule_shell_allowlist),
    PolicyRule("POL-THERMOSTAT-CEILING", "ask", "Require confirmation when context exceeds hard ceiling.", _rule_thermostat_ceiling),
)


def evaluate_policy(req: HookRequest, *, rules: tuple[PolicyRule, ...] = POLICY_RULES) -> PolicyDecision:
    """Evaluate normalized hook request against unified POLICY_RULES (H1, H6, G1, G2, G5, G7, M2, M3)."""
    if req.event != "PreToolUse":
        return PolicyDecision(action="none")

    raw_cmd = ""
    parsed: ParsedShellCommand | None = None
    if req.tool_name in _pp._SHELL_TOOLS:
        cmd_val = req.tool_input.get("command", "")
        if not isinstance(cmd_val, str):
            raise HookInputError("Shell tool_input.command must be a string")
        raw_cmd = cmd_val
        parsed = parse_shell_command(raw_cmd, force_powershell=req.tool_name in _pp._POWERSHELL_TOOLS)

    ask_reasons: list[str] = []
    ask_ids: list[str] = []
    for rule in rules:
        hit = rule.matcher(req, parsed, raw_cmd)
        if hit is not None:
            if rule.action == "deny":
                return PolicyDecision(action="deny", reason=hit, rule_ids=(rule.rule_id,))
            if rule.action == "ask":
                ask_reasons.append(hit)
                ask_ids.append(rule.rule_id)

    if ask_ids:
        return PolicyDecision(action="ask", reason="; ".join(ask_reasons), rule_ids=tuple(ask_ids))
    return PolicyDecision(action="none")


def format_claude_response(req: HookRequest, decision: PolicyDecision) -> dict[str, Any]:
    """Format PolicyDecision into official Claude Code hook JSON (NEVER emits 'allow', H6)."""
    if req.event != "PreToolUse" or decision.action == "none":
        return {}
    if decision.action not in ("deny", "ask"):
        raise ValueError(f"Forbidden hook decision action: {decision.action!r}")
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision.action,
            "permissionDecisionReason": decision.reason,
        }
    }
