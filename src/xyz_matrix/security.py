"""Fail-closed guardrails, symlink/junction checks, secret redaction, and local HMAC-SHA256 self-attestation.

Pure Python 3.10+ stdlib only. Local keyring discipline with strict domain separation
(`xyz.certificate.v1|hmac-sha256|v1.0`).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import posixpath
import re
import secrets
import stat
import subprocess
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

XYZ_CERT_SCHEMA = "xyz.certificate.v1"
XYZ_CERT_ALG = "HMAC-SHA256"
XYZ_CERT_DOMAIN = "xyz.certificate.v1|hmac-sha256|v1.0"
DEFAULT_CERT_TTL_S = 86400
MAX_CERT_TTL_S = 604800
MAX_CLOCK_SKEW_S = 60

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

# Wall #1: Destructive OS/service/firewall mutation keywords
_PROD_MUTATION_RE = re.compile(
    r"(?i)(?:\b(?:iptables|nftables|firewall-cmd|ufw|mkfs|fdisk|parted|"
    r"systemctl\s+(?:restart|stop|reload)|reboot|shutdown|poweroff)\b)"
)

# Wall #2: Credential / Token / Private-Key inline patterns
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GOOGLE_API_KEY", re.compile(r"AIza[0-9A-Za-z\-_]{20,}")),
    ("OPENAI_SK", re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{12,}")),
    ("BASIC_AUTH", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{12,}")),
    ("URI_CREDENTIALS", re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^\s/@:]+:[^\s/@]+@[^\s/]+")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    (
        "INLINE_SECRET_KV",
        re.compile(
            r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|"
            r"secret[_-]?key|client[_-]?secret|password|passwd|cookie|session[_-]?id|"
            r"private[_-]?key|secret|token|jwt)\b['\"]?\s*[:=]\s*['\"]?[^\s'\",;}{]{6,}"
        ),
    ),
)

_SENSITIVE_DICT_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|"
    r"secret|password|passwd|cookie|private[_-]?key|bearer|authorization)"
)

_SECRET_ENV_SUBSTRINGS: tuple[str, ...] = (
    "TOKEN",
    "SECRET",
    "KEY",
    "PASS",
    "COOKIE",
    "AUTH",
    "CREDENTIAL",
    "PRIVATE",
)

# Hard Wall #3: Protected control-plane / live-hook / repo metadata segments
_PROTECTED_PATH_PARTS: frozenset[str] = frozenset({
    ".git",
    ".gnupg",
    "keyring",
})

_PROTECTED_PATH_SUBSTRINGS: tuple[str, ...] = (
    "signing_key",
    "authorized_keys",
    "id_rsa",
    "id_ed25519",
    ".env",
)

_PROTECTED_FILE_EXTS: frozenset[str] = frozenset({
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".sqlite",
    ".sqlite3",
    ".db",
})

# Hard Wall #4: Irreversible delete / public publish shell verbs
_DESTRUCTIVE_OR_PUBLIC_STEMS: frozenset[str] = frozenset({
    "rm",
    "rmdir",
    "del",
    "erase",
    "format",
    "diskpart",
    "cipher",
    "shred",
    "curl",
    "wget",
    "scp",
    "sftp",
    "ssh",
    "git",
    "nc",
    "ncat",
    "netcat",
    "telnet",
    "ftp",
    "env",
    "xargs",
    "robocopy",
    "certutil",
    "bitsadmin",
    "reg",
    "schtasks",
    "wmic",
    "taskkill",
    "ln",
    "mklink",
    "icacls",
    "takeown",
    "find",
    "mv",
    "move",
    "cp",
    "copy",
    "xcopy",
    "rsync",
    "tar",
    "chmod",
    "chown",
    "dd",
})

_SHELL_WRAPPER_STEMS: frozenset[str] = frozenset({
    "cmd",
    "powershell",
    "pwsh",
    "sh",
    "bash",
    "zsh",
    "dash",
    "wsl",
    "wscript",
    "cscript",
    "mshta",
})

_INTERPRETER_PREFIXES: tuple[str, ...] = (
    "python",
    "py",
    "node",
    "perl",
    "ruby",
    "php",
)

_SAFE_INTERPRETER_FLAGS: frozenset[str] = frozenset({
    "-u",
    "-B",
    "-s",
    "-S",
    "-E",
    "-I",
    "-O",
    "-OO",
})

_SHELL_META_RE = re.compile(r"(?:&&|\|\||[;|`<>]|\$\(|\r|\n|\x00)")


class HardWallError(RuntimeError):
    """Fail-closed error raised when a Hard Wall or trust-boundary check is violated."""

    def __init__(self, wall: str, detail: str) -> None:
        self.wall = wall
        self.detail = detail
        super().__init__(f"[{wall}] {detail}")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(ts: Any) -> datetime | None:
    if not isinstance(ts, str):
        return None
    s = ts.strip()
    if not _UTC_ISO_RE.match(s):
        return None
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_canonical(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(obj))


def strip_win_long_prefix(path_str: str) -> str:
    if path_str[:8].upper() == "\\\\?\\UNC\\":
        return "\\\\" + path_str[8:]
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    return path_str


_ALLOWED_CLI_STEMS: frozenset[str] = frozenset({
    "python",
    "pythonw",
    "py",
    "pytest",
    "node",
    "ruff",
    "sqlite3",
})


def _is_allowed_cli_stem(stem: str) -> bool:
    if stem in _ALLOWED_CLI_STEMS:
        return True
    return bool(re.match(r"^(?:pythonw?|py)\d+(?:\.\d+)*$", stem))


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink, Windows junction, NTFS reparse point, or hardlinked regular file (st_nlink > 1)."""
    try:
        if path.is_symlink():
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if bool(attrs & reparse_flag):
        return True
    if stat.S_ISREG(st.st_mode) and int(getattr(st, "st_nlink", 1)) > 1:
        return True
    return False


def assert_no_reparse_in_chain(path: Path, *, label: str = "path") -> None:
    """Fail-closed if target or any traversed/ancestor component is a symlink/junction/reparse point."""
    raw_str = strip_win_long_prefix(str(path))
    raw_p = Path(raw_str)
    # Walk unnormalized prefix components BEFORE os.path.abspath collapses symlink/.. segments!
    base = raw_p if raw_p.is_absolute() else (Path(os.getcwd()) / raw_p)
    cur: Path | None = None
    for part in base.parts:
        cur = Path(part) if cur is None else (cur / part)
        if part not in (".", "..") and is_reparse_or_symlink(cur):
            raise HardWallError("WALL_3_SYMLINK_ESCAPE", f"Symlink/junction rejected on {label}: {cur}")
    abs_p = Path(strip_win_long_prefix(os.path.abspath(raw_str)))
    for cand in (abs_p, *abs_p.parents):
        if cand.parent == cand:
            break
        if is_reparse_or_symlink(cand):
            raise HardWallError("WALL_3_SYMLINK_ESCAPE", f"Symlink/junction rejected on {label}: {cand}")


def assert_safe_write_path(path: Path, *, allowed_root: Path | None = None) -> Path:
    """Enforce Hard Wall #3 on any write destination (blocks protected dirs, control plane, symlinks, NTFS ADS, trailing dots, escapes)."""
    assert_no_reparse_in_chain(path, label="write_target")
    abs_p = Path(strip_win_long_prefix(os.path.abspath(str(path))))
    # Block Windows NTFS Alternate Data Streams (':') and trailing dots/spaces after drive anchor
    rel_parts = abs_p.parts[1:] if abs_p.anchor else abs_p.parts
    for seg in rel_parts:
        if ":" in seg:
            raise HardWallError("WALL_3_NTFS_ADS", f"Alternate data stream (':') forbidden in write path: {abs_p}")
        if seg.endswith(".") or seg.endswith(" "):
            raise HardWallError("WALL_3_NTFS_TRAILING", f"Trailing dot/space forbidden in write path segment: {seg!r}")
    norm_lower = abs_p.as_posix().lower()
    parts_lower = {p.rstrip(". ").lower() for p in abs_p.parts}
    if parts_lower & _PROTECTED_PATH_PARTS:
        raise HardWallError("WALL_3_PROTECTED_DIR", f"Write blocked into protected directory: {abs_p}")
    for sub in _PROTECTED_PATH_SUBSTRINGS:
        if sub in norm_lower:
            raise HardWallError("WALL_3_CONTROL_PLANE", f"Write blocked into protected path ({sub}): {abs_p}")
    clean_name = abs_p.name.rstrip(". ")
    if Path(clean_name).suffix.lower() in _PROTECTED_FILE_EXTS:
        raise HardWallError("WALL_3_PROTECTED_EXT", f"Write blocked for protected extension: {abs_p}")
    if allowed_root is not None:
        assert_no_reparse_in_chain(allowed_root, label="allowed_root")
        abs_r = Path(strip_win_long_prefix(os.path.abspath(str(allowed_root))))
        try:
            abs_p.relative_to(abs_r)
        except ValueError as exc:
            raise HardWallError("WALL_3_SCOPE_ESCAPE", f"Write target escapes allowed root ({abs_r}): {abs_p}") from exc
    return abs_p


def atomic_write_bytes(path: Path, data: bytes, *, allowed_root: Path | None = None) -> None:
    """Windows-safe atomic write with fsync + PermissionError retry + reparse guard."""
    target = assert_safe_write_path(path, allowed_root=allowed_root)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}.{time.time_ns()}")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        assert_no_reparse_in_chain(target, label="atomic_replace_target")
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(tmp, target)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.04 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, obj: Any, *, allowed_root: Path | None = None) -> None:
    text = json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    atomic_write_bytes(path, text.encode("utf-8"), allowed_root=allowed_root)


def scan_secrets(text: str) -> list[str]:
    """Return list of secret/PII pattern names found in text (empty if clean)."""
    if not text:
        return []
    hits: list[str] = []
    for name, rx in _SECRET_PATTERNS:
        if rx.search(text):
            hits.append(name)
    return hits


def redact_secrets(text: str) -> tuple[str, list[str]]:
    """Scrub secret/PII matches from text, returning (redacted_text, hit_names)."""
    if not text:
        return "", []
    out = text
    hits: list[str] = []
    for name, rx in _SECRET_PATTERNS:
        if rx.search(out):
            hits.append(name)
            out = rx.sub(f"<REDACTED:{name}>", out)
    return out, hits


def _scan_obj_recursive(obj: Any, hits: set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if _SENSITIVE_DICT_KEY_RE.search(ks) and isinstance(v, str) and len(v.strip()) >= 6 and not v.strip().startswith("<REDACTED:"):
                hits.add(f"SENSITIVE_KEY:{ks}")
            _scan_obj_recursive(v, hits)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _scan_obj_recursive(item, hits)
    elif isinstance(obj, str):
        for h in scan_secrets(obj):
            hits.add(h)


def assert_no_secrets_in_obj(obj: Any, *, context: str = "payload") -> None:
    hits: set[str] = set()
    _scan_obj_recursive(obj, hits)
    raw = json.dumps(obj, ensure_ascii=False, default=str)
    for h in scan_secrets(raw):
        hits.add(h)
    if hits:
        raise HardWallError("WALL_2_SECRETS_PII", f"Secret/PII pattern(s) detected in {context}: {', '.join(sorted(hits))}")


def sanitize_subprocess_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a clean subprocess environment with inherited secret vars (by name OR value) stripped."""
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(tok in ku for tok in _SECRET_ENV_SUBSTRINGS):
            continue
        if scan_secrets(str(v)):
            continue
        env[k] = v
    if extra_env:
        for k, v in extra_env.items():
            ku = str(k).upper()
            if any(tok in ku for tok in _SECRET_ENV_SUBSTRINGS):
                raise HardWallError("WALL_2_SECRET_ENV", f"Refused secret-like env var in probe: {k}")
            if scan_secrets(str(v)):
                raise HardWallError("WALL_2_SECRET_ENV", f"Secret value detected in probe env var: {k}")
            env[str(k)] = str(v)
    return env


_SCRIPT_HOST_EXTS: frozenset[str] = frozenset({
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".msc",
    ".hta",
})

_EXECUTABLE_STRIP_EXTS: tuple[str, ...] = (
    ".exe",
    ".cmd",
    ".bat",
    ".com",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".msc",
    ".hta",
)


def _exe_stem(exe_token: str) -> str:
    name = Path(exe_token.strip()).name.rstrip(". ").lower()
    for ext in _EXECUTABLE_STRIP_EXTS:
        if name.endswith(ext):
            name = name[: -len(ext)].rstrip(". ")
            break
    return name


def _is_interpreter_stem(stem: str) -> bool:
    for pref in _INTERPRETER_PREFIXES:
        if stem == pref or re.match(rf"^{re.escape(pref)}w?(?:\d+(?:\.\d+)*)?$", stem):
            return True
    return False


def extract_local_cli_files(argv: list[Any], campaign_dir: Path) -> list[Path]:
    """Extract existing local files inside campaign_dir referenced by cli_command argv (reparse-checked before resolve).

    Note: Dynamic per-vector templates containing unresolved `{...}` tokens are skipped during static manifest
    hashing and tracked per-run inside `_run_cli_command` after template substitution.
    """
    assert_no_reparse_in_chain(campaign_dir, label="cli_campaign_dir")
    raw_cdir = Path(strip_win_long_prefix(os.path.abspath(str(campaign_dir))))
    assert_no_reparse_in_chain(raw_cdir, label="cli_campaign_dir")
    res_cdir = raw_cdir.resolve()
    norm_cdir = os.path.normcase(str(raw_cdir))
    found: list[Path] = []
    for raw_tok in argv:
        tok_s = str(raw_tok).replace("{campaign_dir}", str(res_cdir)).strip()
        if not tok_s:
            continue
        cands = [tok_s]
        if tok_s.startswith("@") and len(tok_s) > 1:
            cands.append(tok_s[1:].strip())
        if "=" in tok_s:
            cands.append(tok_s.split("=", 1)[1].strip())
        for cs in cands:
            if not cs or cs.startswith("-") or "{" in cs or "}" in cs:
                continue
            p_obj = Path(cs)
            cand_unnorm = p_obj if p_obj.is_absolute() else (raw_cdir / p_obj)
            cand_raw = Path(strip_win_long_prefix(os.path.abspath(str(cand_unnorm))))
            norm_cand = os.path.normcase(str(cand_raw))
            try:
                in_cdir = os.path.commonpath([norm_cdir, norm_cand]) == norm_cdir and norm_cand != norm_cdir
            except ValueError:
                in_cdir = False
            if in_cdir and os.path.lexists(str(cand_raw)):
                assert_no_reparse_in_chain(cand_unnorm, label="cli_probe_local_file")
                assert_no_reparse_in_chain(cand_raw, label="cli_probe_local_file")
                cand_res = cand_raw.resolve()
                try:
                    cand_res.relative_to(res_cdir)
                except ValueError as exc:
                    raise HardWallError("WALL_3_SCOPE_ESCAPE", f"cli_command local file escapes campaign_dir: {cand_res}") from exc
                if cand_res.is_file():
                    found.append(cand_res)
    return list(dict.fromkeys(found))


def validate_cli_argv(argv: list[str]) -> list[str]:
    """Fail-closed argv validator for cli_command adapter (blocks shell wrappers, versioned inline exec, bundled flags, metachars, prod/destructive verbs)."""
    if not isinstance(argv, list) or not argv:
        raise HardWallError("WALL_3_INVALID_ARGV", "cli_command requires a non-empty list[str] argv")
    cleaned: list[str] = []
    for idx, raw in enumerate(argv):
        if not isinstance(raw, str) or not raw.strip():
            raise HardWallError("WALL_3_INVALID_ARGV", f"Empty or non-string argv element at index {idx}")
        if _SHELL_META_RE.search(raw):
            raise HardWallError("WALL_3_SHELL_META", f"Shell metacharacter rejected in argv[{idx}]")
        hits = scan_secrets(raw)
        if hits:
            raise HardWallError("WALL_2_SECRETS_PII", f"Secret/PII rejected in argv[{idx}]: {', '.join(hits)}")
        cleaned.append(raw)

    exe_raw = cleaned[0]
    if exe_raw != exe_raw.strip() or exe_raw.endswith(".") or exe_raw.endswith(" "):
        raise HardWallError("WALL_3_INVALID_ARGV", f"Trailing dot or whitespace forbidden in argv[0]: {exe_raw!r}")
    exe_clean_name = Path(exe_raw).name.rstrip(". ").lower()
    if Path(exe_clean_name).suffix.lower() in _SCRIPT_HOST_EXTS:
        raise HardWallError("WALL_3_SHELL_WRAPPER", f"Windows script-host executable forbidden in cli_command: {exe_clean_name}")
    stem = _exe_stem(exe_raw)
    if stem in _SHELL_WRAPPER_STEMS:
        raise HardWallError("WALL_3_SHELL_WRAPPER", f"Shell wrapper forbidden in cli_command: {stem}")
    if stem in _DESTRUCTIVE_OR_PUBLIC_STEMS:
        raise HardWallError("WALL_4_DESTRUCTIVE_OR_PUBLIC", f"Forbidden executable in cli_command: {stem}")
    if not _is_allowed_cli_stem(stem):
        raise HardWallError("WALL_3_CLI_NOT_ALLOWLISTED", f"Executable not in cli_command allowlist (LOLBin/arbitrary binary blocked): {stem}")
    if _is_interpreter_stem(stem):
        # Fail-closed strict allowlist of zero-value safe interpreter flags before the positional script path
        # Blocks -c/-e/-m/-p/-r AND value-taking flags like -W/-X that could hide inline exec behind a value token
        for arg in cleaned[1:]:
            if arg == "--":
                break
            if not arg.startswith("-"):
                break
            if arg not in _SAFE_INTERPRETER_FLAGS:
                raise HardWallError("WALL_3_INLINE_EXEC", f"Disallowed interpreter flag for {stem}: {arg}")

    joined = " ".join(cleaned)
    if _PROD_MUTATION_RE.search(joined):
        raise HardWallError("WALL_1_SYSTEM_MUTATION", "Destructive system/service mutation keyword blocked fail-closed in cli_command")
    return cleaned


def validate_loopback_ro_url(url: str, *, method: str = "GET") -> tuple[str, str]:
    """Fail-closed validator for http_ro_probe: strictly loopback IP/localhost, http, GET/HEAD, no userinfo."""
    m_up = str(method or "GET").strip().upper()
    if m_up not in ("GET", "HEAD"):
        raise HardWallError("WALL_1_HTTP_METHOD", f"http_ro_probe allows only GET/HEAD, got {m_up}")
    if not isinstance(url, str) or not url.strip():
        raise HardWallError("WALL_1_HTTP_URL", "Empty URL")
    if scan_secrets(url):
        raise HardWallError("WALL_2_SECRETS_PII", "Secret/PII rejected in HTTP URL")
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() != "http":
        raise HardWallError("WALL_1_HTTP_SCHEME", f"http_ro_probe requires local http:// scheme, got {parsed.scheme!r}")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise HardWallError("WALL_1_HTTP_USERINFO", "Userinfo (@) forbidden in http_ro_probe URL")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise HardWallError("WALL_1_HTTP_HOST", "Missing host in URL")
    try:
        port = parsed.port
    except ValueError as exc:
        raise HardWallError("WALL_1_HTTP_PORT", f"Invalid or out-of-range port in URL: {url.strip()!r}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise HardWallError("WALL_1_HTTP_PORT", f"Port out of range (1..65535): {port}")
    effective_url = url.strip()
    if host == "localhost":
        # Pin 'localhost' explicitly to 127.0.0.1 so misconfigured hosts/DNS cannot resolve externally
        netloc = f"127.0.0.1:{port}" if port is not None else "127.0.0.1"
        effective_url = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
    else:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError as exc:
            raise HardWallError("WALL_1_SSRF_NON_LOOPBACK", f"Non-loopback hostname rejected: {host}") from exc
        if not ip.is_loopback:
            raise HardWallError("WALL_1_SSRF_NON_LOOPBACK", f"Non-loopback IP rejected: {host}")
    return effective_url, m_up


def hash_file_raw(path: Path) -> tuple[int, str, str]:
    """Single-open read + fstat hash to prevent TOCTOU drift."""
    assert_no_reparse_in_chain(path, label="hash_file")
    with open(path, "rb") as fh:
        data = fh.read()
        st = os.fstat(fh.fileno())
    mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return len(data), sha256_bytes(data), mtime_iso


def normalize_rel_posix(path: Path, root: Path) -> str:
    abs_p = Path(strip_win_long_prefix(os.path.abspath(str(path))))
    abs_r = Path(strip_win_long_prefix(os.path.abspath(str(root))))
    try:
        rel = abs_p.relative_to(abs_r).as_posix()
    except ValueError:
        rel = abs_p.as_posix()
    rel = posixpath.normpath(rel)
    return rel.lower() if os.name == "nt" else rel


def compute_tree_hashes(root: Path, files: list[Path]) -> tuple[str, list[dict[str, Any]], dict[str, str]]:
    """Deterministic SHA-256 tree hash over explicit file list (missing files recorded as tombstones; canonical case preserved in manifest)."""
    assert_no_reparse_in_chain(root, label="tree_root")
    abs_r = Path(strip_win_long_prefix(os.path.abspath(str(root))))
    seen: dict[str, tuple[Path, str]] = {}
    for fp in files:
        key = normalize_rel_posix(fp, root)
        if key not in seen:
            abs_p = Path(strip_win_long_prefix(os.path.abspath(str(fp))))
            try:
                disp_rel = posixpath.normpath(abs_p.relative_to(abs_r).as_posix())
            except ValueError:
                disp_rel = posixpath.normpath(abs_p.as_posix())
            seen[key] = (fp, disp_rel)

    hasher = hashlib.sha256()
    entries: list[dict[str, Any]] = []
    file_hashes: dict[str, str] = {}
    for rel_key in sorted(seen.keys()):
        fp, disp_rel = seen[rel_key]
        # Fail-closed on dangling symlinks/junctions BEFORE .exists()!
        assert_no_reparse_in_chain(fp, label=f"tree_entry:{rel_key}")
        if fp.exists() and fp.is_file():
            size, digest, mtime_iso = hash_file_raw(fp)
            status = "present"
        else:
            size, digest, mtime_iso = 0, sha256_text(f"MISSING:{rel_key}"), ""
            status = "missing"
        file_hashes[rel_key] = digest
        entries.append({"path": disp_rel, "sha256": digest, "bytes": size, "mtime_utc": mtime_iso, "status": status})
        hasher.update(f"{rel_key}\0{status}\0{size}\0{digest}\n".encode("utf-8"))
    return hasher.hexdigest(), entries, file_hashes


def default_local_keyring_dir() -> Path:
    """Resolve OS-level local keyring directory outside repository trees."""
    env_dir = (os.environ.get("XYZ_MATRIX_KEYRING_DIR") or "").strip()
    if env_dir:
        return Path(env_dir)
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
        return base / "xyz-matrix" / "keyring"
    xdg_state = (os.environ.get("XDG_STATE_HOME") or "").strip()
    base = Path(xdg_state) if xdg_state else (Path.home() / ".local" / "state")
    return base / "xyz-matrix" / "keyring"


def default_signing_key_path() -> Path:
    return default_local_keyring_dir() / "signing_key.hex"


def _assert_safe_keyring_location(kp: Path) -> None:
    if {p.lower() for p in kp.parts} & {".git", ".gnupg"}:
        raise HardWallError("WALL_2_KEYRING_LOCATION", f"Signing key forbidden inside .git/.gnupg: {kp}")
    repo_root = Path(__file__).resolve().parents[2]
    try:
        kp.relative_to(repo_root)
        raise HardWallError("WALL_2_KEYRING_LOCATION", f"Signing key forbidden inside repository tree ({repo_root}): {kp}")
    except ValueError:
        pass


def _assert_safe_keyring_permissions(kp: Path) -> None:
    """Fail-closed audit of signing key file permissions (POSIX mode 0o077 + Windows broad ACL check)."""
    st = os.lstat(kp)
    if os.name != "nt":
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise HardWallError("WALL_2_KEYRING_PERMS", f"Signing key has overly broad POSIX permissions ({oct(stat.S_IMODE(st.st_mode))}): {kp}")
    else:
        try:
            proc = subprocess.run(
                ["icacls", str(kp)],
                capture_output=True,
                text=True,
                timeout=5.0,
                creationflags=_NO_WINDOW,
            )
            out_l = (proc.stdout or "").lower()
            for broad in ("everyone:", "builtin\\users:", "authenticated users:"):
                if broad in out_l:
                    raise HardWallError("WALL_2_KEYRING_PERMS", f"Signing key has overly broad Windows ACL ({broad.rstrip(':')}): {kp}")
        except HardWallError:
            raise
        except Exception:
            pass


def load_or_create_signing_key(key_path: Path | None = None, *, create_if_missing: bool = True) -> tuple[bytes, str]:
    """Load 32-byte HMAC signing key (creating outside repo/protected dirs if missing); returns (key_bytes, key_id_sha16)."""
    unnorm_kp = Path(key_path) if key_path is not None else default_signing_key_path()
    # Check reparse/symlink on unnormalized path BEFORE os.path.abspath/.resolve() so symlink/.. cannot collapse!
    assert_no_reparse_in_chain(unnorm_kp, label="signing_key")
    raw_kp = Path(os.path.abspath(str(unnorm_kp)))
    assert_no_reparse_in_chain(raw_kp, label="signing_key")
    kp = raw_kp.resolve()
    assert_no_reparse_in_chain(kp, label="signing_key_resolved")
    _assert_safe_keyring_location(kp)
    if kp.exists():
        _assert_safe_keyring_permissions(kp)
        raw = kp.read_text(encoding="utf-8").strip()
        if not _HEX_64_RE.match(raw):
            raise HardWallError("WALL_2_KEYRING_CORRUPT", f"Invalid 64-hex signing key at {kp}")
        kb = bytes.fromhex(raw)
        return kb, hashlib.sha256(kb).hexdigest()[:16]
    if not create_if_missing:
        raise HardWallError("WALL_2_KEYRING_MISSING", f"Signing key missing: {kp}")
    kp.parent.mkdir(parents=True, exist_ok=True)
    kb = secrets.token_bytes(32)
    tmp = kp.with_name(f".{kp.name}.tmp.{os.getpid()}.{time.time_ns()}")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write((kb.hex() + "\n").encode("ascii"))
            fh.flush()
            os.fsync(fh.fileno())
        assert_no_reparse_in_chain(raw_kp, label="signing_key_replace")
        os.replace(tmp, kp)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return kb, hashlib.sha256(kb).hexdigest()[:16]


def load_verification_keys(key_path: Path | None = None) -> list[tuple[bytes, str]]:
    """Load active + non-expired retired verification keys (fail-closed on corrupt retired JSON)."""
    unnorm_kp = Path(key_path) if key_path is not None else default_signing_key_path()
    assert_no_reparse_in_chain(unnorm_kp, label="verification_key")
    raw_kp = Path(os.path.abspath(str(unnorm_kp)))
    assert_no_reparse_in_chain(raw_kp, label="verification_key")
    kp = raw_kp.resolve()
    _assert_safe_keyring_location(kp)
    keys: list[tuple[bytes, str]] = []
    if kp.exists():
        keys.append(load_or_create_signing_key(kp, create_if_missing=False))
    retired_path = kp.parent / "signing_key_retired.json"
    # Check reparse/symlink BEFORE .exists() so dangling symlinks fail closed!
    assert_no_reparse_in_chain(retired_path, label="retired_keyring")
    if retired_path.exists():
        try:
            payload = json.loads(retired_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise HardWallError("WALL_2_KEYRING_CORRUPT", f"Corrupt retired keyring JSON: {exc}") from exc
        items = payload.get("keys") if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            raise HardWallError("WALL_2_KEYRING_CORRUPT", "Retired keyring must contain a list of keys")
        now = datetime.now(timezone.utc)
        for entry in items:
            if not isinstance(entry, dict):
                raise HardWallError("WALL_2_KEYRING_CORRUPT", "Retired keyring entry must be a dict with key_hex and expires_utc")
            exp = parse_utc_iso(entry.get("expires_utc"))
            if exp is None:
                raise HardWallError("WALL_2_KEYRING_CORRUPT", "Retired keyring entry missing or malformed expires_utc")
            if now > exp:
                continue
            hex_k = entry.get("key_hex")
            if not isinstance(hex_k, str) or not _HEX_64_RE.match(hex_k.strip()):
                raise HardWallError("WALL_2_KEYRING_CORRUPT", "Invalid key_hex in retired keyring")
            kb = bytes.fromhex(hex_k.strip())
            keys.append((kb, hashlib.sha256(kb).hexdigest()[:16]))
    return keys


def cert_canonical_body(cert: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in cert.items() if k not in ("cert_sha256", "attestation")}


def compute_cert_hmac(body: dict[str, Any], key_bytes: bytes, *, domain: str = XYZ_CERT_DOMAIN) -> str:
    msg = domain.encode("ascii") + b"\x00" + canonical_json_bytes(body)
    return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()


def sign_certificate_dict(
    cert: dict[str, Any],
    *,
    key_path: Path | None = None,
    ttl_s: int = DEFAULT_CERT_TTL_S,
) -> dict[str, Any]:
    """Attach canonical digest + domain-separated HMAC-SHA256 attestation."""
    ttl = max(60, min(int(ttl_s), MAX_CERT_TTL_S))
    now = datetime.now(timezone.utc)
    signed = dict(cert)
    signed["schema"] = XYZ_CERT_SCHEMA
    signed["issued_utc"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    signed["expires_utc"] = (now + timedelta(seconds=ttl)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = cert_canonical_body(signed)
    cert_digest = sha256_canonical(body)
    key_bytes, key_id = load_or_create_signing_key(key_path, create_if_missing=True)
    sig = compute_cert_hmac(body, key_bytes, domain=XYZ_CERT_DOMAIN)
    signed["cert_sha256"] = cert_digest
    signed["attestation"] = {
        "alg": XYZ_CERT_ALG,
        "domain": XYZ_CERT_DOMAIN,
        "key_id": key_id,
        "hmac_sha256": sig,
    }
    return signed
