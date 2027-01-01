"""Fail-closed GO-Token, tool-permission policy gate, and secret redactor.

Stdlib-only. Zero network calls. Default decision is always ``reject``.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import os
import re
import shlex
from collections.abc import Callable
from typing import Any

READ_KINDS = frozenset({"read", "search"})
WRITE_KINDS = frozenset({"edit", "delete", "move"})
KNOWN_KINDS = READ_KINDS | WRITE_KINDS | frozenset({"think", "execute", "fetch", "switch_mode", "other"})

# Harmless bookkeeping tools that never mutate host state.
FREE_TOOL_NAMES = frozenset({"update_steps", "finish", "wait"})

SECRET_PATH_RE = re.compile(
    r"(?i)(^|[/\\])(\.env[^/\\]*|\.ssh|\.gnupg|\.netrc|\.pgpass|\.git-credentials|\.aws|"
    r"keys?|secrets?)([/\\]|$)"
    r"|secret|token|passw|credential|cred[s_.\-]|oauth|apikey|api_key|id_rsa|id_ed25519|id_ecdsa|"
    r"\.pem$|\.key$|\.p12$|\.pfx$|\.claude[/\\]\.credentials|/proc/[^/]*/environ"
)
AGENT_CONFIG_DIR_RE = re.compile(r"(?i)(^|[/\\])[._](agents?|claude|codex|cursor|gemini)([/\\]|$)")

CMD_SECRET_RE = re.compile(
    r"(?i)\.ssh/|id_rsa|id_ed25519|oauth|credential|api_key|apikey|_token|token_file|"
    r"/proc/[^ ]*/environ|\bprintenv\b|(^|[\s;|&])env(\s|$)|"
    r"declare\s+-x|export\s+-p|\.claude/\.credentials|secret|passw"
)

SHELL_META = frozenset(";|&<>`$\n\r(){}*?[]!\\")
PATH_KEY_RE = re.compile(r"(?i)(path|file|dir|cwd|target|uri|dest|dst|source|src|location|output|^to$|^from$)")
NONPATH_KEY_RE = re.compile(
    r"(?i)(content|text|instruction|description|code|query|pattern|comment|message|summary|chunk)"
)
COMMAND_KEYS = ("CommandLine", "command_line", "commandLine", "command", "cmd", "Command")
CWD_KEYS = ("Cwd", "cwd", "WorkingDirectory", "working_dir", "workingDir")

READONLY_SIMPLE = frozenset({"ls", "pwd", "wc", "stat", "cat", "head", "tail", "file", "du", "find", "grep"})
GREP_FLAGS = frozenset("nilcvwFEHhoqsx")
FILE_FLAGS = frozenset("biLNk")
FIND_MUTATING_FLAGS = frozenset({"-exec", "-execdir", "-delete", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"})
FIND_UNSAFE_OPTS = frozenset({"-L", "-H", "-follow", "-files0-from"})

MAX_REDACT_STR = 4000
REDACT_MARK = "[REDACTED]"

_VALUE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"\bya29\.[0-9A-Za-z_\-\.]{8,}"),
    re.compile(r"\b1//[0-9A-Za-z_\-]{16,}"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{30,}"),
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9_\-\.=+/]{8,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
)
_KV_SECRET_RE = re.compile(
    r"(?i)(\b[\w\-]*(?:passw(?:or)?d|passwd|secret|token|api[_\-]?key|apikey|"
    r"client[_\-]?secret|private[_\-]?key|credential|authorization|cookie)[\w\-]*\b"
    r"[\"']?\s*[:=]\s*[\"']?)([^\s\"',;]{3,})"
)
_SECRET_KEY_RE = re.compile(
    r"(?i)(passw|secret|token|api[_\-]?key|apikey|credential|authorization|cookie|private[_\-]?key|refresh)"
)


def parse_utc(value: Any) -> _dt.datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = _dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed.astimezone(_dt.timezone.utc)


def redact_str(text: Any, limit: int = MAX_REDACT_STR) -> Any:
    """Mask credential-like patterns and truncate excessively long strings."""
    if not isinstance(text, str):
        return text
    out = text
    for pattern in _VALUE_PATTERNS:
        out = pattern.sub(REDACT_MARK, out)
    out = _KV_SECRET_RE.sub(lambda match: match.group(1) + REDACT_MARK, out)
    if limit and len(out) > limit:
        out = f"{out[:limit]}...[truncated {len(out) - limit} chars]"
    return out


def redact_obj(obj: Any, depth: int = 0) -> Any:
    """Return a deep-redacted copy of nested JSON-like data."""
    if depth > 30:
        return "[too deep]"
    if isinstance(obj, str):
        return redact_str(obj)
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for key, value in obj.items():
            key_str = str(key)
            if _SECRET_KEY_RE.search(key_str) and not isinstance(value, (int, float, bool)) and value is not None:
                result[key_str] = REDACT_MARK
            else:
                result[key_str] = redact_obj(value, depth + 1)
        return result
    if isinstance(obj, (list, tuple)):
        return [redact_obj(item, depth + 1) for item in obj[:500]]
    return obj


def sign_scope_payload(payload: dict[str, Any], signing_key: str) -> str:
    """Compute a deterministic HMAC-SHA256 signature over canonical scope fields."""
    canonical_fields = {
        "task_id": str(payload.get("task_id") or ""),
        "nonce": str(payload.get("nonce") or ""),
        "allowed_commands_regex": list(payload.get("allowed_commands_regex") or []),
        "allowed_write_roots": list(payload.get("allowed_write_roots") or []),
        "allow_shell_meta": payload.get("allow_shell_meta") is True,
        "expires_utc": str(payload.get("expires_utc") or ""),
    }
    blob = json.dumps(canonical_fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(signing_key.encode("utf-8"), blob, hashlib.sha256).hexdigest()


class GoScope:
    """Scoped owner GO authorization for a single bounded task.

    The raw token or signature is never returned by ``describe()``.
    """

    def __init__(self, data: dict[str, Any]) -> None:
        self.token = str(data.get("token") or "")
        self.task_id = str(data.get("task_id") or "")
        self.nonce = str(data.get("nonce") or "")
        self.signature = str(data.get("signature") or "")
        self.commands = [re.compile(rx) for rx in (data.get("allowed_commands_regex") or [])]
        self.write_roots = [str(p) for p in (data.get("allowed_write_roots") or [])]
        self.expires_utc = parse_utc(data.get("expires_utc"))
        self.allow_shell_meta = data.get("allow_shell_meta") is True
        self._raw_payload = dict(data)

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> GoScope:
        with open(path, encoding="utf-8") as handle:
            return cls(json.load(handle))

    def check(
        self,
        presented_token: str | None,
        task_id: str,
        now: _dt.datetime | None = None,
        signing_key: str | None = None,
        used_nonces: set[str] | None = None,
    ) -> tuple[bool, str]:
        """Validate token, task binding, expiry, optional HMAC signature, and nonce replay."""
        now_dt = now or _dt.datetime.now(_dt.timezone.utc)
        if not self.token or not presented_token:
            return False, "go token missing"
        if not hmac.compare_digest(self.token.encode("utf-8"), str(presented_token).encode("utf-8")):
            return False, "go token mismatch"
        if self.task_id != str(task_id):
            return False, "go task_id mismatch"
        if self.expires_utc is None:
            return False, "go expires_utc missing or invalid"
        if now_dt >= self.expires_utc:
            return False, "go expired"
        if signing_key is not None:
            expected_sig = sign_scope_payload(self._raw_payload, signing_key)
            if not self.signature or not hmac.compare_digest(
                self.signature.encode("utf-8"), expected_sig.encode("utf-8")
            ):
                return False, "go signature invalid"
        if used_nonces is not None and self.nonce and self.nonce in used_nonces:
            return False, "go nonce already consumed"
        return True, "go valid"

    def describe(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "nonce": self.nonce or None,
            "commands": [rx.pattern for rx in self.commands],
            "write_roots": list(self.write_roots),
            "allow_shell_meta": self.allow_shell_meta,
            "expires_utc": self.expires_utc.isoformat() if self.expires_utc else None,
        }


class PolicyContext:
    """Evaluation context for tool-call authorization decisions."""

    def __init__(
        self,
        cwd: str | os.PathLike[str],
        read_roots: tuple[str | os.PathLike[str], ...] | list[str | os.PathLike[str]] = (),
        go: GoScope | None = None,
        go_token: str | None = None,
        task_id: str = "",
        now: _dt.datetime | None = None,
        harness_stopped: bool = False,
        signing_key: str | None = None,
        used_nonces: set[str] | None = None,
        clock: Callable[[], _dt.datetime] | None = None,
    ) -> None:
        self.cwd = os.path.realpath(os.fspath(cwd))
        self.read_roots = [self.cwd, *[os.path.realpath(os.fspath(p)) for p in read_roots]]
        self.task_id = task_id
        self.harness_stopped = harness_stopped
        self.clock = clock or (lambda: _dt.datetime.now(_dt.timezone.utc))
        self.go_valid = False
        self.go_reason = "no go"
        self._go: GoScope | None = None
        if go is not None:
            ok, why = go.check(
                go_token,
                task_id,
                now=now or self.clock(),
                signing_key=signing_key,
                used_nonces=used_nonces,
            )
            self.go_valid, self.go_reason = ok, why
            if ok:
                self._go = go

    @property
    def go(self) -> GoScope | None:
        """Re-verify expiry on every access."""
        scope = self._go
        if scope is None:
            return None
        if scope.expires_utc is None or self.clock() >= scope.expires_utc:
            self._go = None
            self.go_valid, self.go_reason = False, "go expired"
            return None
        return scope

    @property
    def write_roots(self) -> list[str]:
        scope = self.go
        if scope is None:
            return []
        return [self.cwd, *[os.path.realpath(p) for p in scope.write_roots]]


def _canon(path: Any, base: str) -> str | None:
    if not isinstance(path, str) or not path.strip():
        return None
    cleaned = path.strip()
    if cleaned.startswith("file://"):
        cleaned = cleaned[7:]
    cleaned = os.path.expanduser(cleaned)
    if not os.path.isabs(cleaned):
        cleaned = os.path.join(base, cleaned)
    return os.path.realpath(cleaned)


def _inside(path: str, roots: list[str]) -> bool:
    norm_path = os.path.normcase(path)
    for root in roots:
        norm_root = os.path.normcase(root)
        try:
            if os.path.commonpath([norm_path, norm_root]) == norm_root:
                return True
        except ValueError:
            continue
    return False


def _is_path_key(key: Any) -> bool:
    key_str = str(key)
    return bool(PATH_KEY_RE.search(key_str)) and not NONPATH_KEY_RE.search(key_str)


def _walk_paths(value: Any, out: list[str], keymatch: bool, depth: int) -> None:
    if depth > 12:
        out.append("\0too-deep")
        return
    if isinstance(value, str):
        if keymatch:
            out.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            if depth == 0 and key in CWD_KEYS:
                continue
            _walk_paths(item, out, _is_path_key(key), depth + 1)
    elif isinstance(value, list):
        for item in value:
            _walk_paths(item, out, keymatch, depth + 1)


def _collect_paths(tool_call: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for loc in tool_call.get("locations") or []:
        if isinstance(loc, dict) and isinstance(loc.get("path"), str):
            out.append(loc["path"])
    raw = tool_call.get("rawInput")
    if isinstance(raw, dict):
        _walk_paths(raw, out, False, 0)
    for chunk in tool_call.get("content") or []:
        if isinstance(chunk, dict) and chunk.get("type") == "diff" and isinstance(chunk.get("path"), str):
            out.append(chunk["path"])
    return out


def tool_name(tool_call: dict[str, Any]) -> str:
    name = tool_call.get("name")
    if isinstance(name, str) and name:
        return name
    title = tool_call.get("title") or ""
    match = re.match(r"^(?:Run|Running)\s+([A-Za-z0-9_\-]+)\??$", str(title).strip())
    return match.group(1) if match else ""


def command_of(tool_call: dict[str, Any]) -> str | None:
    raw = tool_call.get("rawInput")
    if isinstance(raw, dict):
        for key in COMMAND_KEYS:
            value = raw.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
            if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
                return " ".join(shlex.quote(item) for item in value)
    return None


def cwd_of(tool_call: dict[str, Any]) -> str | None:
    raw = tool_call.get("rawInput")
    if isinstance(raw, dict):
        for key in CWD_KEYS:
            value = raw.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None


def _path_ok(
    path: str,
    roots: list[str],
    ctx: PolicyContext,
    write: bool = False,
    base: str | None = None,
) -> tuple[bool, str]:
    if isinstance(path, str) and "\0" in path:
        return False, "unparsable path"
    canonical = _canon(path, base or ctx.cwd)
    if canonical is None:
        return False, "empty path"
    if SECRET_PATH_RE.search(path) or SECRET_PATH_RE.search(canonical):
        return False, "secret-like path"
    if write and AGENT_CONFIG_DIR_RE.search(canonical):
        return False, "agent config dir"
    if not _inside(canonical, roots):
        return False, f"outside {'write' if write else 'read'} roots"
    return True, "ok"


def readonly_command_ok(command: str, ctx: PolicyContext, cmd_cwd: str | None = None) -> tuple[bool, str]:
    """Validate a command against the strict read-only allowlist."""
    if any(ch in SHELL_META for ch in command):
        return False, "shell metacharacters"
    if CMD_SECRET_RE.search(command):
        return False, "secret-like command"
    try:
        argv = shlex.split(command, posix=True)
    except ValueError:
        return False, "unparsable command"
    if not argv:
        return False, "empty command"
    base = ctx.cwd
    if cmd_cwd:
        ok, why = _path_ok(cmd_cwd, ctx.read_roots, ctx)
        if not ok:
            return False, f"cwd {why}"
        canon_base = _canon(cmd_cwd, ctx.cwd)
        if canon_base is None:
            return False, "cwd empty path"
        base = canon_base
    prog = os.path.basename(argv[0])
    if prog not in READONLY_SIMPLE:
        return False, "command not on read-only allowlist"
    args = argv[1:]
    paths: list[str] = []
    if prog == "find":
        if any(arg in FIND_MUTATING_FLAGS for arg in args):
            return False, "find with action"
        if any(arg in FIND_UNSAFE_OPTS for arg in args):
            return False, "find option not allowed"
        for arg in args:
            if arg.startswith(("-", "(", "!")):
                break
            paths.append(arg)
        paths = paths or ["."]
    elif prog == "grep":
        words: list[str] = []
        for arg in args:
            if arg.startswith("--"):
                return False, "grep long option"
            if arg.startswith("-") and len(arg) > 1:
                if not set(arg[1:]) <= GREP_FLAGS:
                    return False, "grep option not allowed"
                continue
            words.append(arg)
        if len(words) < 2:
            return False, "grep needs pattern and explicit file"
        paths = words[1:]
    else:
        for arg in args:
            if arg.startswith("-"):
                if prog in {"head", "tail"} and re.match(r"^-(n)?\d+$|^-n$", arg):
                    continue
                if prog in {"ls", "wc", "du", "stat"} and re.match(r"^-[A-Za-z]+$", arg):
                    continue
                if prog == "file" and len(arg) > 1 and set(arg[1:]) <= FILE_FLAGS:
                    continue
                if prog == "cat" and re.match(r"^-[nAbsvET]+$", arg):
                    continue
                return False, "option not allowed"
            if re.match(r"^\d+$", arg) and prog in {"head", "tail"}:
                continue
            paths.append(arg)
        if prog in {"cat", "head", "tail", "wc", "file", "stat"} and not paths:
            return False, "needs explicit file"
        if not paths:
            paths = ["."]
    for path_item in paths:
        ok, why = _path_ok(path_item, ctx.read_roots, ctx, base=base)
        if not ok:
            return False, f"path {why}"
    return True, f"allowlist {prog}"


def _evaluate_execute(tool_call: dict[str, Any], ctx: PolicyContext) -> tuple[str, str]:
    if ctx.harness_stopped:
        return "reject", "harness stop: execute blocked"
    command = command_of(tool_call)
    if not command:
        return "reject", "execute without a readable command"
    cmd_cwd = cwd_of(tool_call)
    ok, why = readonly_command_ok(command, ctx, cmd_cwd)
    if ok:
        return "allow", why
    scope = ctx.go
    if scope is None:
        return "reject", f"execute denied ({why}); no valid GO ({ctx.go_reason})"
    if CMD_SECRET_RE.search(command):
        return "reject", "secret-like command (GO does not cover secrets)"
    if not scope.allow_shell_meta and any(ch in SHELL_META for ch in command):
        return "reject", "GO: shell metacharacters (allow_shell_meta not set)"
    if cmd_cwd:
        ok_cwd, why_cwd = _path_ok(cmd_cwd, ctx.read_roots + ctx.write_roots, ctx)
        if not ok_cwd:
            return "reject", f"GO: cwd {why_cwd}"
    for pattern in scope.commands:
        if pattern.fullmatch(command):
            return "allow", "GO command match"
    return "reject", "GO present but command not in scope"


def effective_kind(tool_call: dict[str, Any], tracked_kind: str | None = None) -> str:
    kind = tool_call.get("kind") or tracked_kind
    if not isinstance(kind, str) or kind not in KNOWN_KINDS:
        return "other"
    return kind


def decide(tool_call: Any, ctx: PolicyContext, tracked_kind: str | None = None) -> tuple[str, str]:
    """Return ``("allow" | "reject", reason)`` for an agent tool call."""
    if not isinstance(tool_call, dict):
        return "reject", "malformed tool call"
    tcid = str(tool_call.get("toolCallId") or "")
    if tcid.startswith("interaction_"):
        return "reject", "native agent question; harness cannot answer"
    req_kind = tool_call.get("kind")
    if (
        isinstance(tracked_kind, str)
        and tracked_kind
        and isinstance(req_kind, str)
        and req_kind
        and req_kind != tracked_kind
    ):
        return "reject", f"kind mismatch: request {req_kind!r} vs tool_call {tracked_kind!r}"
    kind = effective_kind(tool_call, tracked_kind)

    if command_of(tool_call):
        return _evaluate_execute(tool_call, ctx)
    if kind == "think":
        if _collect_paths(tool_call) or cwd_of(tool_call):
            return "reject", "think with a path payload"
        return "allow", "think"
    if kind in READ_KINDS or kind in WRITE_KINDS:
        write = kind in WRITE_KINDS
        if write:
            if ctx.harness_stopped:
                return "reject", "harness stop: writes blocked"
            if ctx.go is None:
                return "reject", f"{kind} needs a valid GO ({ctx.go_reason})"
        roots = ctx.write_roots if write else ctx.read_roots
        base = ctx.cwd
        tc_cwd = cwd_of(tool_call)
        if tc_cwd:
            ok, why = _path_ok(tc_cwd, roots, ctx, write=write)
            if not ok:
                return "reject", f"{kind}: cwd {why}"
            canon_cwd = _canon(tc_cwd, ctx.cwd)
            if canon_cwd is None:
                return "reject", f"{kind}: empty cwd"
            base = canon_cwd
        paths = _collect_paths(tool_call)
        if not paths:
            return "reject", f"{kind} without a path (fail closed)"
        for path_item in paths:
            ok, why = _path_ok(path_item, roots, ctx, write=write, base=base)
            if not ok:
                return "reject", f"{kind}: {why}"
        return "allow", f"{kind} inside {'write' if write else 'read'} roots"
    if kind == "execute":
        return _evaluate_execute(tool_call, ctx)
    if kind == "fetch":
        return "reject", "network fetch not allowed"
    if kind == "switch_mode":
        return "reject", "mode switch not allowed (permission gate must stay on)"
    if not ctx.harness_stopped and tool_name(tool_call) in FREE_TOOL_NAMES and not command_of(tool_call):
        return "allow", f"free bookkeeping tool {tool_name(tool_call)}"
    return "reject", f"kind {kind} denied by default"


def choose_option(options: list[dict[str, Any]] | None, decision: str) -> Any:
    """Pick optionId by kind: allow -> allow_once, reject -> reject_once (never allow_always)."""
    want = "allow_once" if decision == "allow" else "reject_once"
    for option in options or []:
        if isinstance(option, dict) and option.get("kind") == want and option.get("optionId") is not None:
            return option["optionId"]
    return None


UPLOAD_CMD_RE = re.compile(r"(?i)\b(scp|pscp|rsync|sftp)\b")
DEFAULT_SCRIPT_EXTS = (".pl", ".pm", ".py", ".sh", ".cgi", ".bash", ".conf", ".service")
_SEGMENT_SPLIT_RE = re.compile(r"\n|;|&&|\|\||\|")


def strip_shell_comments(cmd: str) -> str:
    """Quote-aware stripping of ``#`` shell comments so inline comments cannot bypass policy guards."""
    out_lines: list[str] = []
    for line in str(cmd or "").splitlines():
        buf: list[str] = []
        in_single = False
        in_double = False
        for i, ch in enumerate(line):
            if ch == "'" and not in_double:
                in_single = not in_single
                buf.append(ch)
            elif ch == '"' and not in_single:
                in_double = not in_double
                buf.append(ch)
            elif ch == "#" and not in_single and not in_double:
                if i == 0 or line[i - 1].isspace() or line[i - 1] in ";|&":
                    break
                buf.append(ch)
            else:
                buf.append(ch)
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


def split_shell_segments(cmd: str) -> list[str]:
    """Strip shell comments and split a command into trimmed executable segments."""
    clean = strip_shell_comments(cmd)
    return [seg.strip() for seg in _SEGMENT_SPLIT_RE.split(clean) if seg.strip()]


def check_command_segments(
    cmd: str,
    *,
    exempt_head_patterns: tuple[re.Pattern[str], ...] = (),
) -> list[str]:
    """Fail-closed per-segment secret/policy inspection after quote-aware comment stripping.

    Ensures an exempted helper command in segment 1 (or inside a comment) can never mask
    a secret-accessing command in a subsequent segment.
    """
    problems: list[str] = []
    for seg in split_shell_segments(cmd):
        if any(pat.match(seg) for pat in exempt_head_patterns):
            continue
        if CMD_SECRET_RE.search(seg):
            problems.append(f"segment matches protected secret pattern: {redact_str(seg, limit=120)}")
    return problems


def check_crlf_upload_sources(
    cmd: str,
    *,
    script_extensions: tuple[str, ...] = DEFAULT_SCRIPT_EXTS,
) -> list[str]:
    """Check local script files uploaded via scp/pscp/rsync/sftp for CRLF line endings."""
    clean = strip_shell_comments(cmd)
    if not UPLOAD_CMD_RE.search(clean):
        return []
    try:
        toks = [t.strip("\"'") for t in shlex.split(clean, posix=False)]
    except ValueError:
        toks = clean.split()

    sources: list[str] = []
    for i, tok in enumerate(toks):
        base = os.path.basename(tok).replace(".exe", "")
        if UPLOAD_CMD_RE.fullmatch(base):
            args = [a for a in toks[i + 1 :] if not a.startswith("-")]
            for candidate in args[:-1]:
                if candidate.lower().endswith(script_extensions) and ":" not in candidate[2:]:
                    sources.append(candidate)

    problems: list[str] = []
    for src in sources:
        if not os.path.isfile(src):
            continue
        try:
            with open(src, "rb") as fh:
                n_crlf = fh.read().count(b"\r\n")
        except OSError:
            continue
        if n_crlf:
            problems.append(f"{src} contains CRLF line endings ({n_crlf} lines); convert to LF before upload")
    return problems


def _template_to_regex(template: str) -> re.Pattern[str]:
    out = ""
    pos = 0
    for match in re.finditer(r"\{(\w+)\}", template):
        out += re.escape(template[pos : match.start()]) + rf"(?P<{match.group(1)}>[^\s]+)"
        pos = match.end()
    out += re.escape(template[pos:])
    out = out.replace(r"\ ", r"\s+")
    return re.compile(r"^\s*" + out + r"\s*$", re.IGNORECASE)


def validate_registry_commands(
    registry: dict[str, Any] | None,
    profile: str,
    lines: list[str],
) -> list[str]:
    """Fail-closed validation of CLI write/read lines against a verified command registry profile.

    Checks:
      - Registry is present and contains ``profile``.
      - Every non-empty line matches a known template for ``profile``.
      - ``read_only`` profiles refuse all write commands.
      - Only ``status == "verified"`` commands are accepted.
      - Optional numeric bounds (e.g. ``max_port``) are strictly enforced.
    """
    if not isinstance(registry, dict):
        return ["command registry is missing or unreadable (fail-closed)"]
    profiles = registry.get("profiles")
    if not isinstance(profiles, dict) or profile not in profiles:
        return [f"profile {profile!r} is not present in command registry"]
    prof = profiles[profile]
    if not isinstance(prof, dict):
        return [f"profile {profile!r} has invalid schema"]

    templates: list[tuple[str, str, re.Pattern[str], bool]] = []
    for entry in prof.get("commands") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("template"), str):
            continue
        key = str(entry.get("key") or "cmd")
        status = str(entry.get("status") or "unverified").lower()
        is_write = bool(entry.get("write", True))
        templates.append((key, status, _template_to_regex(entry["template"]), is_write))

    max_port = prof.get("max_port")
    problems: list[str] = []
    for raw_line in lines:
        line = str(raw_line or "").strip()
        if not line:
            continue
        matched: tuple[str, str, re.Match[str], bool] | None = None
        for key, status, rx, is_write in templates:
            m = rx.match(line)
            if m:
                matched = (key, status, m, is_write)
                break
        if matched is None:
            problems.append(f"line not in registry profile {profile}: {line!r}")
            continue
        key, status, m, is_write = matched
        if is_write and prof.get("read_only"):
            problems.append(f"profile {profile} is read_only; write line refused: {line!r}")
        if status != "verified":
            problems.append(f"registry command {key} has status {status!r} (not verified): {line!r}")
        port = m.groupdict().get("port")
        if port and max_port is not None and port.isdigit() and int(port) > int(max_port):
            problems.append(f"port {port} exceeds max_port {max_port} for {profile}: {line!r}")
    return problems
